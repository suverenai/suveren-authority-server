import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, unauthorizedResponse, authErrorResponse } from '@/lib/auth';
import {
  isValidAuthorizationId,
  getAuthorization,
  getRetainedAuthzAttestations,
  getAttestedDomains,
  getAuthzRevocation,
  type StoredAuthzAttestation,
} from '@/lib/authz-store';
import { getProfileLimits } from '@/lib/limits-store';
import { withTransaction, getDb, type Executor } from '@/lib/db';
import {
  getWindowedConsumption,
  storeReceipt,
  createReceiptId,
  getReceipt,
  getReceiptByIdempotencyKey,
  claimIdempotencyKeyTx,
  lockBudget,
  getAttestationReceipts,
  buildCumulativeState,
  type ExecutionReceipt,
  type WindowedConsumption,
} from '@/lib/receipts-store';
import { getPrivateKeyBytes, getIssuerDid } from '@/lib/keys';
import {
  getProposal,
  getProposalActionType,
  getProposalSubmitter,
  executeProposalAtomic,
  refuseProposalAtomic,
  type Proposal,
} from '@/lib/proposal-store';
import {
  decodeMandateBlob,
  verifyMandateSignature,
  signTicket,
  computeBoundsHash,
  isSupportedVersion,
  checkExecutionValues,
  missingSumFields,
  HapError,
  type Mandate,
  type BoundType,
  type ProfileBoundsField,
  type TicketPayload,
} from '@humanagencyp/hap-core';
import { mandateVersionExercised, GRANT_AGAIN_MESSAGE, isV08, deciderLeftGroup } from '@/lib/hap-version';
import { selectBound, boundActionTypeScope } from '@/lib/bound-selection';
import { amountOf, checkBound, type BoundFailure } from '@/lib/bound-check';
import { computeToolArgsContentHash } from '@/lib/proposal-content';
import { resolvePinnedProfile } from '@/lib/profile-pin';
import { isUngovernedActionType, findInvalidAmount, findSwitchedOff } from '@/lib/ticket-governance';
import { APPROVER_LEFT_MESSAGE } from '@/lib/member-side-effects';
import { resolveProfileConfig, carryOverUnreadable } from '@/lib/profile-config-inherit';
import { areaIsOn } from '@/lib/profile-config-store';
import { getGroup, getGroupMember, isTeamGroup, memberStatus } from '@/lib/groups-store';
import { getUserByDid, getUserById } from '@/lib/users';
import { awaitingReconfirmation, eligibleApproverIds } from '@/lib/device-keys/approver-confirmation';
import { mandateOwnerIdentityEnded } from '@/lib/device-keys/identity-reset';
import { guardMandateGrant } from '@/lib/device-keys/mandate-grants';
import { DeviceRouteError, deviceErrorResponse } from '@/lib/device-keys/errors';
import { personalPausedError } from '@/lib/active-workspace';
import { readClientIdentity, checkClientCompat, describeClient, noteUnidentifiedClient } from '@/lib/client-compat';
import { errorResponse, type StructuredError } from '@/lib/error-envelope';
import { ticketSignedSubset } from '@/lib/ticket-signed-subset';

/**
 * MUST be dynamic. This route touches Postgres (lib/db.ts) — without
 * this, `next build` prerenders it as a static response (see
 * api/as/pubkey/route.ts for the canonical example of the failure mode:
 * a build-time snapshot served forever instead of a live answer), and a
 * `next build` run with no reachable database (Docker image build, a
 * Vercel preview build) fails outright trying to connect.
 */
export const dynamic = 'force-dynamic';
// The ticket route can read a profile's history from GitHub (up to 15 s) before it checks anything: allow for it, as proposals/route.ts does.
export const maxDuration = 30;

/**
 * POST /api/as/ticket — issue a signed mandate ticket (v0.7; moved from
 * POST /api/as/receipt, which now answers 410 — see lib/retired-route.ts).
 *
 * - The authoritative `commitment_mode` comes from the signed MANDATE blob
 *   (decoded + signature-verified here), never from the cached authorization
 *   record. A compromised AS cannot flip review → automatic without
 *   invalidating the signature.
 * - Review-mode tickets require a `proposalId`. The proposal must be in
 *   `committed` state, must reference the same authorization, and its stored
 *   tool/toolArgs/executionContext must match the ticket request.
 *   review_above_cap requests one synchronously like automatic, until a cap
 *   is exceeded (APPROVAL_REQUIRED), then replays with a proposalId.
 * - The `committed → executed` state transition is atomic.
 * - Parent mandate expiry is enforced independently of revocation. A
 *   pre-0.7 mandate is refused with VERSION_UNSUPPORTED (re-approve).
 * - Canonical v0.7 error codes throughout (BOUND_EXCEEDED,
 *   CUMULATIVE_LIMIT_EXCEEDED, MANDATE_NOT_FOUND/EXPIRED/REVOKED,
 *   MALFORMED_TICKET_REQUEST, APPROVAL_REQUIRED, ...) — no LIMIT_EXCEEDED
 *   or other retired/non-canonical code.
 * - Structured error envelope: `{ approved: false, errors: [{ code, ... }] }`.
 * - Ticket signed via hap-core's `signTicket` (base64url), over the exact
 *   v0.7 TicketPayload shape — never the AS's own storage row, which also
 *   carries internal-only fields (`path`, `identity`) the signature does
 *   not cover.
 */

// ── Error envelope helpers ──────────────────────────────────────────────────
// StructuredError + errorResponse now live in lib/error-envelope.ts (shared
// with the mandate route and the retired-route stubs, so every /api/as/*
// refusal uses one envelope shape) — imported above.

// ── Deep equality for proposal match checks ────────────────────────────────

function deepEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== typeof b) return false;
  if (a === null || b === null) return a === b;
  if (typeof a !== 'object') return false;
  const aKeys = Object.keys(a as object).sort();
  const bKeys = Object.keys(b as object).sort();
  if (aKeys.length !== bKeys.length) return false;
  for (let i = 0; i < aKeys.length; i++) {
    if (aKeys[i] !== bKeys[i]) return false;
    const av = (a as Record<string, unknown>)[aKeys[i]];
    const bv = (b as Record<string, unknown>)[bKeys[i]];
    if (!deepEqual(av, bv)) return false;
  }
  return true;
}

// ── Proposal match check ───────────────────────────────────────────────────

function findProposalMismatch(
  proposal: Proposal,
  request: {
    authorizationId: string;
    action: string;
    executionContext: Record<string, unknown>;
  },
): StructuredError | null {
  if (proposal.authorizationId !== request.authorizationId) {
    return {
      code: 'PROPOSAL_MANDATE_MISMATCH',
      message: 'Proposal was approved for a different authorization',
      field: 'authorizationId',
      expected: proposal.authorizationId,
      actual: request.authorizationId,
    };
  }
  if (proposal.tool !== request.action) {
    return {
      code: 'PROPOSAL_MISMATCH',
      message: 'Receipt request action does not match proposal tool',
      field: 'action',
      expected: proposal.tool,
      actual: request.action,
    };
  }
  // executionContext is readable to the AS (it is the
  // bound-enforced values, never the action's content), so a mismatch here
  // may still echo expected/actual.
  if (!deepEqual(proposal.executionContext, request.executionContext)) {
    return {
      code: 'PROPOSAL_MISMATCH',
      message: 'Receipt request executionContext does not match the approved proposal',
      field: 'executionContext',
      expected: proposal.executionContext,
      actual: request.executionContext,
    };
  }
  return null;
}

/**
 * the content match
 * check, by FINGERPRINT only — the AS never sees `toolArgs` for an encrypted
 * proposal, so it cannot deep-equal them the way `findProposalMismatch` used
 * to. A new gateway sends `proposal_content_hash` (what it decrypted and is
 * about to execute); a legacy gateway that still sends readable `toolArgs`
 * is hashed here identically (`computeToolArgsContentHash`, the same JCS the
 * AS uses for a legacy row at create time) so the two are comparable. Either
 * is required — a review-mode ticket request naming neither is malformed,
 * fail-closed rather than skipping the check. On mismatch: a code, NEVER the
 * content (there is none to echo — only the fingerprint ever existed here).
 */
function findProposalContentMismatch(
  proposal: Proposal,
  request: { proposalContentHash?: string; toolArgs?: Record<string, unknown> },
  v08: boolean,
): StructuredError | null {
  const requestHash =
    request.proposalContentHash ?? (request.toolArgs !== undefined ? computeToolArgsContentHash(request.toolArgs) : undefined);
  if (requestHash === undefined) {
    // v0.8 (Ticket Issuance, stage 5): absent where the proposal carried a
    // fingerprint — every proposal does — is PROPOSAL_CONTENT_MISMATCH. A 0.7
    // mandate keeps the pre-0.8 answer (MALFORMED_TICKET_REQUEST).
    return v08
      ? {
          code: 'PROPOSAL_CONTENT_MISMATCH',
          message:
            'Review-path ticket requests carry proposalContentHash — the fingerprint of the proposal content — ' +
            'so content is matched without the Authority Server reading it. None was sent.',
          field: 'proposalContentHash',
        }
      : {
          code: 'MALFORMED_TICKET_REQUEST',
          message:
            'Review-mode ticket requests must include proposal_content_hash (or, for a legacy caller, toolArgs) ' +
            'so content can be matched by fingerprint without the Authority Server reading it.',
          field: 'proposal_content_hash',
        };
  }
  if (requestHash !== proposal.contentHash) {
    // Canonical PROPOSAL_CONTENT_MISMATCH since v0.8; a 0.7 mandate keeps the
    // pre-0.8 Suveren spelling CONTENT_MISMATCH. The refusal carries no content.
    return {
      code: v08 ? 'PROPOSAL_CONTENT_MISMATCH' : 'CONTENT_MISMATCH',
      message: 'The content does not match what was approved for this proposal.',
      field: v08 ? 'proposalContentHash' : 'proposal_content_hash',
    };
  }
  return null;
}

/**
 * Build a refusal response — and, for a review-mode request riding an
 * approved (committed) proposal, atomically mark that proposal `refused`
 * with the SAME code/message FIRST, in the same DB transaction as the bound
 * checks (`trx`) (2026-10-12 fix: a bound refusal here used to leave the
 * proposal permanently `executed`, because the committed→executed CAS used
 * to run BEFORE these checks — see `executeProposalAtomic`'s call site
 * below). `reviewProposal` is null for automatic/first-attempt
 * review_above_cap requests, which never had a committed proposal to begin
 * with — nothing to mark, same as today.
 */
async function refuseTicket(
  trx: Executor,
  reviewProposal: Proposal | null,
  failure: BoundFailure,
): Promise<NextResponse> {
  if (reviewProposal) {
    await refuseProposalAtomic(reviewProposal.id, {
      code: failure.error.code,
      message: failure.error.message,
      ...(typeof failure.error.field === 'string' ? { field: failure.error.field } : {}),
      ...(failure.error.expected !== undefined ? { expected: failure.error.expected } : {}),
      ...(failure.error.actual !== undefined ? { actual: failure.error.actual } : {}),
    }, trx);
  }
  return errorResponse(failure.status, failure.error);
}

// ── Approvals count + "impossible approver set" ───────────────────

/**
 * How many DISTINCT approvals an above-cap proposal under (groupId,
 * profileId) needs, right now, and whether this is TEAM-governed at all.
 * Read fresh from the team's settings. This is the count for a 0.7 mandate
 * only: under a v0.8 mandate the count is the signed `above_cap_approvals`
 * (the callers below prefer it, as `casApprove` does), and the team's
 * setting of the day is used only as the fallback for a mandate without one.
 * `governed` is read from here for both versions.
 *
 * `governed: false` (no `group_profile_configs` row for this group+profile
 * — e.g. a personal workspace, or a team that never configured this
 * profile) means `above_cap_approvers` is the OWNER'S OWN pre-existing
 * choice (checkOwnerSignatureRequirement's sibling mechanism, predates
 * TR5), not a team role list — content/0.7/vectors/required-refusals.json's
 * "above-cap" row pins exactly this case: the owner names THEMSELF as
 * their own sole approver, and it MUST still answer APPROVAL_REQUIRED, not
 * be refused as impossible. TR5's "never approve your own action" /
 * "impossible approver set" rules are about the TEAM role (grantors vs
 * approvers) and only engage when `governed` is true.
 */
async function approvalsRequiredForTeam(
  groupId: string,
  profileId: string,
): Promise<{ approvals: number; governed: boolean }> {
  const resolved = await resolveProfileConfig(groupId, profileId);
  return { approvals: resolved.config?.approvals ?? 1, governed: resolved.config !== null };
}

/**
 * content/0.7/review.md ("Group roles…", rule 4): the proposer of an
 * above-cap action MUST NOT count as one of its approvers, and an approver
 * set that cannot reach `approvals` without them makes the cap hard for
 * that proposer. Rather than create a proposal nobody (other than the
 * proposer) could ever clear, refuse the ticket outright — "no dead
 * proposal". Returns the refusal response, or null when the
 * remaining approver set is large enough.
 */
async function refuseIfApprovalImpossible(
  trx: Executor,
  reviewProposal: Proposal | null,
  fieldName: string,
  approvers: string[],
  approvalsNeeded: number,
  proposerId: string | readonly string[],
): Promise<NextResponse | null> {
  const proposerIds = new Set(typeof proposerId === 'string' ? [proposerId] : proposerId);
  const eligible = approvers.filter((a) => !proposerIds.has(a));
  if (eligible.length >= approvalsNeeded) return null;
  return await refuseTicket(trx, reviewProposal, {
    status: 403,
    error: {
      code: 'APPROVAL_IMPOSSIBLE',
      field: fieldName,
      // approved by the owner (2026-12-23): nobody left, or (any version) some left but fewer than the mandate needs. At the
      // ticket step the request WAS filed: "Nothing ran", not "Nothing was filed" (approved 2026-12-29, text round item 39 A).
      message: eligible.length > 0
        ? 'The people who may approve this have changed since the mandate was given. Nothing ran. Give the mandate again so it names the current approvers.'
        : "Nobody who is still in the team can approve this. The team admin adds an approver in the team's settings.",
      cap: approvalsNeeded,
      requested: eligible.length,
    },
  });
}

/**
 * v0.8: the signed approver DIDs that can no longer decide in a TEAM group —
 * no account carries the DID any more, or its account is not an active member.
 * Outside a team (owner-chosen approvers in a Personal group) membership is not
 * the test, so nothing is excluded there.
 */
async function departedApproverDids(groupId: string, approverDids: readonly string[]): Promise<string[]> {
  const group = await getGroup(groupId);
  if (!group || group.isPersonal) return [];
  const out: string[] = [];
  for (const did of approverDids) {
    const user = await getUserByDid(did);
    const member = user ? await getGroupMember(groupId, user.id) : undefined;
    // A member awaiting a team admin's re-confirmation (a new root DID) does not decide either.
    if (!member || memberStatus(member) === 'disabled' || (user && (await awaitingReconfirmation(groupId, user.id)))) out.push(did);
  }
  return out;
}

// ── Review-path replay (mirrors the automatic-path idempotencyKey replay) ───

/**
 * A proposal is already `executed` — either it genuinely was, or a caller is
 * retrying a request whose response it never received. Mirrors the
 * automatic-mode idempotencyKey replay: return the ORIGINAL receipt unchanged
 * to the SAME requester it was issued to, rather than stranding an approved
 * action the Gatekeeper has no other way to recover. A different caller
 * (never issued that receipt) learns only that the proposal was consumed —
 * PROPOSAL_ALREADY_EXECUTED carries no receipt data across requesters.
 */
async function alreadyExecutedResponse(
  authorizationId: string,
  proposalId: string,
  callerId: string,
  request: { action: string; actionType: string; executionContext: Record<string, unknown>; proposalContentHash?: string; contentHash?: string },
): Promise<NextResponse> {
  const receipts = await getAttestationReceipts(authorizationId);
  const original = receipts.find((r) => r.proposalId === proposalId);
  // v0.8 (Ticket Issuance, stage 3): the original comes back only for the
  // SAME request from the same context; a different request on an executed
  // proposal is PROPOSAL_ALREADY_EXECUTED.
  const sameRequest =
    !!original &&
    original.action === request.action &&
    (original.actionType ?? request.actionType) === request.actionType &&
    deepEqual(original.executionContext, request.executionContext) &&
    (original.proposalContentHash === undefined || request.proposalContentHash === undefined || original.proposalContentHash === request.proposalContentHash) &&
    (original.contentHash ?? undefined) === (request.contentHash ?? undefined);
  if (original && original.userId === callerId && sameRequest) {
    return NextResponse.json({ approved: true, ticket: { ...ticketSignedSubset(original as unknown as Record<string, unknown>), signature: original.signature }, idempotent: true }, { status: 200 });
  }
  return errorResponse(409, {
    code: 'PROPOSAL_ALREADY_EXECUTED',
    message: 'This proposal has already been executed',
    field: 'proposalId',
  });
}

// ── Mandate load + verification (authoritative) ─────────────────────────────

interface VerifiedMandate {
  commitmentMode: 'automatic' | 'review' | 'review_above_cap';
  /** The decoded, signature-verified mandate the commitmentMode came from. */
  mandate: Mandate;
}

type LoadResult =
  /** A verifiable, unexpired mandate — the only basis for a ticket. */
  | { status: 'ok'; verified: VerifiedMandate }
  /** Verifiable, but every blob's signed `expires_at` is in the past. */
  | { status: 'expired'; expiresAt: number }
  /** Every retained blob decodes but names a pre-0.7 `version` — v0.7 has
   * no verification path for 0.5/0.6 mandates (decided by the owner). */
  | { status: 'pre-v07' }
  /** A verifiable v0.7 mandate on a server whose switch is on: still evidence,
   * no longer exercised (protocol.md → Version negotiation, rule 3 exception). */
  | { status: 'not-exercised' }
  /** Nothing decodable/verifiable with a usable commitment_mode. */
  | { status: 'unreadable' };

/**
 * Verify the retained mandates' Ed25519 signatures — resolved from each
 * mandate's own `issuer`, restricted to THIS Authority Server's own DID —
 * before trusting any field, then decide liveness from the SIGNED payload.
 *
 * The signed payload is authoritative — the cached authorization record's
 * commitmentMode is NEVER used as a source of truth here, cached or otherwise:
 * no verifiable signed blob means no basis to issue a ticket, so this fails
 * closed rather than falling back to a value a compromised or stale store
 * could have altered.
 *
 * Expiry likewise comes from `payload.expires_at`, not from whether a row
 * still exists. Blobs used to be TTL'd out of Redis at expiry and the caller
 * inferred "expired" from their absence; retention (see
 * publishAuthzAttestation) makes absence mean "no such artifact" again.
 */
async function loadVerifiedMandate(
  retained: StoredAuthzAttestation[],
  nowSec: number,
): Promise<LoadResult> {
  const issuer = await getIssuerDid();

  // Latest expiry among verifiable-but-expired blobs, for the refusal message.
  let latestExpired: number | null = null;
  let sawPreV07 = false;
  let sawNotExercised = false;

  for (const att of retained) {
    if (!att.blob) continue;
    let decoded: Mandate;
    try {
      decoded = decodeMandateBlob(att.blob);
    } catch {
      continue; // unparseable → don't trust
    }

    // v0.7 only — no verification path for 0.5/0.6 (decided by the owner).
    // Pre-0.7 mandates used a different signed-field vocabulary entirely
    // (attestation_id, context_hash, resolved_owners/resolved_domains), so
    // this is a structural fact, not a signature check.
    const blobVersion = (decoded.payload as { version?: unknown }).version;
    if (!isSupportedVersion(blobVersion)) {
      sawPreV07 = true;
      continue;
    }
    // v0.8 wire: a 0.7 mandate is exercised while the switch is off, and
    // verified as evidence only once SUVEREN_HAP_V08_ONLY=1 (lib/hap-version.ts).
    if (!mandateVersionExercised(blobVersion)) {
      sawNotExercised = true;
      continue;
    }

    try {
      await verifyMandateSignature(decoded, { trustedIssuers: [issuer] });
    } catch {
      continue; // bad signature, or an issuer this AS doesn't trust → don't trust this blob
    }
    const payload = decoded.payload;
    const mode = payload.commitment_mode;
    if (mode !== 'automatic' && mode !== 'review' && mode !== 'review_above_cap') continue;

    // A payload without a usable expires_at cannot be shown to be live.
    if (typeof payload.expires_at !== 'number') continue;

    if (payload.expires_at > nowSec) {
      return { status: 'ok', verified: { commitmentMode: mode, mandate: decoded } };
    }
    latestExpired = Math.max(latestExpired ?? 0, payload.expires_at);
  }

  if (latestExpired !== null) return { status: 'expired', expiresAt: latestExpired };
  if (sawNotExercised) return { status: 'not-exercised' };
  if (sawPreV07) return { status: 'pre-v07' };
  return { status: 'unreadable' };
}

// ── POST handler ───────────────────────────────────────────────────────────

export async function POST(request: NextRequest) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);

    const body = await request.json();
    const {
      authorizationId,
      boundsHash,
      profileId,
      path,
      action,
      actionType,
      executionContext,
      amount,
      proposalId,
      toolArgs,
      idempotencyKey,
      contentHash,
      contentBinding,
      mandateId: requestMandateId,
    } = body;
    // v0.8 names it proposalContentHash on the wire; the pre-0.8 Suveren
    // spelling proposal_content_hash is still read.
    const proposalContentHash: unknown = body.proposalContentHash ?? body.proposal_content_hash;

    // Wire contract: the ticket references the AUTHORIZATION by its
    // per-ceremony id — a content
    // fingerprint is ambiguous between same-bounds grants and is no longer an
    // accepted reference. Retired identifiers (protocol.md -> Ticket Request
    // Schema, rule 5; required-refusals "retired-identifier") MUST be rejected.
    if (body.attestationHash !== undefined || body.frame_hash !== undefined || path !== undefined) {
      return errorResponse(400, {
        code: 'MALFORMED_TICKET_REQUEST',
        message:
          'Ticket requests must use `authorizationId`. `attestationHash`, `frame_hash`, ' +
          'and `path` are retired and MUST NOT be sent.',
      });
    }

    if (!authorizationId || !profileId || !action) {
      return errorResponse(400, {
        code: 'MALFORMED_TICKET_REQUEST',
        message: 'Missing required fields: authorizationId, profileId, action',
      });
    }
    // v0.8 (Ticket Request Schema, rule 1): a mandate_id is never a substitute
    // for the hash — mandateId without boundsHash is refused.
    if (requestMandateId !== undefined && (typeof requestMandateId !== 'string' || boundsHash === undefined)) {
      return errorResponse(400, {
        code: 'MALFORMED_TICKET_REQUEST',
        message: 'mandateId is only accepted together with boundsHash — the id selects, the hash still has to agree.',
        field: 'mandateId',
      });
    }
    // Who is calling. Advisory only — never an authorization input (see
    // lib/client-compat.ts). Read early so it can enrich the errors below.
    const client = readClientIdentity(request.headers);
    const compat = checkClientCompat(client);
    if (compat) {
      return errorResponse(426, {
        code: compat.code,
        message: compat.message,
        expected: compat.minimum,
        actual: compat.received,
      });
    }

    // v0.5+ wire contract: `actionType` is required on every receipt request.
    // It drives cumulative-state partitioning and bounds dispatch; deriving it
    // from the tool name is forbidden (protocol.md → Receipt Request rules).
    // An absent actionType is indistinguishable from unenforced bounds, so it
    // fails closed here rather than falling back to a name-derived guess.
    if (typeof actionType !== 'string' || actionType.length === 0) {
      return errorResponse(400, {
        code: 'INVALID_ACTION_TYPE',
        message:
          'actionType is required on every receipt request. It must be the ' +
          "bounds-level action category from the integration manifest's " +
          'staticExecution.action_type (e.g. "charge", "write", "post"). ' +
          // Name the caller: this error's most likely cause is an integration
          // manifest that declares no action_type, and knowing which build
          // sent it is the difference between a fixable report and a mystery.
          `Request came from ${describeClient(client)}.`,
        field: 'actionType',
      });
    }
    if (typeof authorizationId !== 'string' || !isValidAuthorizationId(authorizationId)) {
      return errorResponse(400, {
        code: 'MALFORMED_TICKET_REQUEST',
        message: 'authorizationId must be in "authz_<uuid>" format.',
        field: 'authorizationId',
      });
    }

    // idempotencyKey, when present, is a bounded identifier — not free text.
    // It is carried verbatim into the SIGNED payload (G4) and used as a
    // lookup key, so an unbounded or arbitrary-charset value is both a
    // storage-growth and an injection-shaped risk for no gain: every real
    // caller sends a UUID (36 chars, hyphens + hex), which this comfortably
    // allows (128 chars ceiling, UUID/ULID/opaque-token-shaped charset).
    if (
      idempotencyKey !== undefined &&
      (typeof idempotencyKey !== 'string' ||
        idempotencyKey.length === 0 ||
        idempotencyKey.length > 128 ||
        !/^[A-Za-z0-9._:-]+$/.test(idempotencyKey))
    ) {
      return errorResponse(400, {
        code: 'MALFORMED_TICKET_REQUEST',
        message:
          'idempotencyKey must be a string of 1-128 characters from [A-Za-z0-9._:-] ' +
          '(a UUID fits comfortably).',
        field: 'idempotencyKey',
      });
    }

    // ── v0.5 Content Provenance (optional) ────────────────────────────────
    // The Gatekeeper may supply a content hash + its canonicalization descriptor.
    // The AS NEVER receives the content and NEVER validates the hash against any
    // content — it only sanity-checks the shape and passes it through into the
    // signed payload. A malformed value is an authoring/wire bug, so fail closed
    // rather than sign a garbage binding.
    if (contentHash !== undefined) {
      if (typeof contentHash !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(contentHash)) {
        return errorResponse(400, {
          code: 'MALFORMED_CONTENT_HASH',
          message: 'contentHash must be formatted "sha256:<64 lowercase hex>".',
          field: 'contentHash',
        });
      }
      const cbKind = (contentBinding as { kind?: unknown } | undefined)?.kind;
      const cbVersion = (contentBinding as { version?: unknown } | undefined)?.version;
      if (
        !contentBinding ||
        (cbKind !== 'jcs' && cbKind !== 'text') ||
        typeof cbVersion !== 'string'
      ) {
        return errorResponse(400, {
          code: 'MALFORMED_CONTENT_BINDING',
          message:
            'When contentHash is present, contentBinding must be { version: string, kind: "jcs" | "text" }.',
          field: 'contentBinding',
        });
      }
      // v0.6 declared-field binding. `fields` is the complete statement of what
      // a verifier must reproduce, so it is signed into the receipt alongside
      // the hash — a hash whose scope is not recorded cannot be checked by
      // anyone who does not already have the profile to hand.
      const cbFields = (contentBinding as { fields?: unknown } | undefined)?.fields;
      if (cbFields !== undefined) {
        if (
          !Array.isArray(cbFields) ||
          cbFields.length === 0 ||
          !cbFields.every((f) => typeof f === 'string' && f.length > 0) ||
          new Set(cbFields as string[]).size !== cbFields.length
        ) {
          return errorResponse(400, {
            code: 'MALFORMED_CONTENT_BINDING',
            message:
              'contentBinding.fields, when present, must be a non-empty array of unique non-empty strings.',
            field: 'contentBinding.fields',
          });
        }
      }
    }

    // ── Resolve the authorization record ──────────────────────────────────
    // requireAuth proves identity; this proves the caller is the mandate's owner (the account that created the
    // authorization). Without it, any authenticated key could post tickets against any authorizationId, consuming
    // another tenant's bounds and misattributing the record.
    //
    // Security review A3-1: any active member of the mandate's team used to pass, so a colleague without the right to
    // give that mandate drew signed tickets under it with a plain login, used up the owner's limits unseen and drew the
    // ticket of a proposal they filed on it. A mandate is one person's grant; a mandate shared by a team would have to
    // say so in what the owner signs. A teammate's own gateway never asks this (it holds only its person's mandates,
    // GET /api/mandates/mine).
    //
    // Checked before this route says anything else about the record: another person's authorization and one that does not exist
    // get the same answer (protocol.md, Ticket Issuance stage 2: "names no mandate of the authenticated owner").
    const record = await getAuthorization(authorizationId);
    if (!record || record.createdBy !== auth.userId) {
      return errorResponse(404, {
        code: 'MANDATE_NOT_FOUND',
        message: 'No authorization found for the given authorizationId',
        field: 'authorizationId',
      });
    }
    // Optional cross-check: when the gateway also sends the fingerprint it
    // verified locally, it must match the record — a mismatch means the
    // gateway and AS disagree about which grant this is. Fail closed.
    if (boundsHash !== undefined && boundsHash !== record.boundsHash && requestMandateId !== undefined) {
      // v0.8 (Ticket Issuance, stage 2): with mandateId, a boundsHash that
      // disagrees with the mandate's is a malformed request.
      return errorResponse(400, {
        code: 'MALFORMED_TICKET_REQUEST',
        message: "boundsHash does not match the mandate named by mandateId — the id selects, the hash still has to agree.",
        field: 'boundsHash',
      });
    }
    if (boundsHash !== undefined && boundsHash !== record.boundsHash) {
      return errorResponse(409, {
        code: 'BOUNDS_HASH_MISMATCH',
        message: 'Supplied boundsHash does not match the authorization record.',
        field: 'boundsHash',
        expected: record.boundsHash,
        actual: boundsHash,
      });
    }

    // ── Idempotency / replay protection ──────────────────────────────
    // Automatic mode issues a receipt and increments cumulative state at call
    // time, so a re-POST of the same logical execution would double-count.
    // (Review mode is already replay-safe via the proposal's commit→executed
    // CAS.) When the gateway supplies a stable idempotencyKey and we've already
    // issued a receipt for it under this attestation AND authenticated caller,
    // return that original receipt unchanged — no second increment, no new side
    // effects. Scoped by (authorizationId, userId): an authorization can be
    // shared by a group, so a key is per-member, not per-authorization — two
    // members reusing the same key string must never resolve to each other's
    // receipt. Returning it here (before revocation/expiry/bound checks) is
    // deliberate: the action already happened, so a replay must reproduce the
    // original result even if the authority has since been revoked or expired.
    // One rule for "the same execution" (security review A6-6): the sequential replay below and the in-transaction claim
    // near the end, where a parallel duplicate with another payload used to receive the winner's ticket instead of 409.
    const sameExecution = (existing: ExecutionReceipt): boolean =>
      existing.profileId === profileId &&
      existing.action === action &&
      (existing.actionType === undefined || existing.actionType === actionType) &&
      deepEqual(existing.executionContext, executionContext ?? {}) &&
      (existing.contentHash ?? undefined) === (contentHash ?? undefined) &&
      deepEqual(existing.contentBinding ?? null, (contentBinding as unknown) ?? null);
    const idempotencyMismatch = () =>
      errorResponse(409, {
        code: 'IDEMPOTENCY_MISMATCH',
        message:
          'This idempotencyKey was already used for a different execution ' +
          '(profile, action, or executionContext differ). A key identifies ' +
          'one execution and cannot be re-pointed.',
        field: 'idempotencyKey',
      });
    let idemKey: string | null = null;
    if (typeof idempotencyKey === 'string' && idempotencyKey.length > 0) {
      idemKey = idempotencyKey;
      const existing = await getReceiptByIdempotencyKey(authorizationId, auth.userId, idemKey);
      if (existing) {
        // A key identifies ONE logical execution. If it is reused with a
        // DIFFERENT payload (profile, action, or execution context), this is a
        // different execution reusing the key — not a retry. Returning the
        // original receipt would silently let the new action proceed under a
        // stale, uncounted receipt, so we reject. Mirrors PROPOSAL_MISMATCH on
        // the review path; "different" is the same triple it compares.
        if (!sameExecution(existing)) {
          return idempotencyMismatch();
        }
        return NextResponse.json(
          { approved: true, ticket: { ...ticketSignedSubset(existing as unknown as Record<string, unknown>), signature: existing.signature }, idempotent: true },
          { status: 200 },
        );
      }
    }

    // ── Personal paused ────────────────────
    // No NEW ticket on a Personal mandate while the mandate owner is active
    // in a team. Placed AFTER the idempotency replay above (a retry of an
    // already-issued ticket must still return it unchanged — that execution
    // already happened) but before every other check, so this never counts
    // consumption or claims an idempotency key for a call that should never
    // have been admitted. Defence-in-depth: joining a team already revokes a
    // Personal mandate the moment its owner moves into a team, so the
    // MANDATE_REVOKED check below would normally catch this first — this
    // closes the gap for the window before that revocation lands, or a
    // legacy mixed account the WS5 migration hasn't reached yet.
    if (record.groupId) {
      const ticketGroup = await getGroup(record.groupId);
      if (ticketGroup) {
        const paused = await personalPausedError(ticketGroup, auth.userId);
        if (paused) {
          return errorResponse(403, { code: paused.code, message: paused.message });
        }
      }
    }

    // ── Multi-owner coverage (protocol.md → Multi-Owner Coverage Rule) ────
    // "If any required owner's attestation is missing → the AS refuses to
    // issue receipts → the agent cannot act." Today every authorization this
    // AS mints has exactly one required domain (personal: 'owner'; team: the
    // attester's userId), so this never fires in practice — and the gateway
    // also filters incomplete grants client-side. Both facts are why the
    // check was absent, and neither is a reason to omit it: a client-side
    // filter is not an enforcement point, and the day a ceremony requires two
    // owners, its absence would silently authorize half-attested authority.
    //
    // Code: COVERAGE_INSUFFICIENT, not OWNER_NOT_COVERED (fixed 2026 review
    // pass — content/0.7/vectors/required-refusals.json's "coverage-insufficient"
    // row names this exact rule, same wording as the comment above
    // ("the union of live mandates does not cover the required approver
    // set"), and requires COVERAGE_INSUFFICIENT. OWNER_NOT_COVERED is a
    // distinct canonical code this AS does not currently emit anywhere; the
    // vector file has no row that calls for it.
    //
    // Placed with revocation/expiry — i.e. AFTER the idempotency replay
    // above — so a retry of an already-issued receipt still returns the
    // original: that execution already happened, and replay must reproduce
    // the original result rather than re-adjudicate it.
    {
      const attestedDomains = await getAttestedDomains(authorizationId);
      const missing = record.requiredDomains.filter(d => !attestedDomains.includes(d));
      if (missing.length > 0) {
        return errorResponse(403, {
          code: 'COVERAGE_INSUFFICIENT',
          message:
            `This authorization is not fully attested: ${missing.join(', ')} ` +
            `${missing.length === 1 ? 'has' : 'have'} not attested yet.`,
          field: 'authorizationId',
          expected: record.requiredDomains,
          actual: attestedDomains,
        });
      }
    }

    // ── Revocation check (permanent, per authorization id) ────────────────
    const revocation = await getAuthzRevocation(authorizationId);
    if (revocation) {
      return errorResponse(403, {
        code: 'MANDATE_REVOKED',
        message: 'This authorization has been revoked',
      });
    }

    // Apply the team's area configuration at ticket time (after the revocation check, so an ended mandate answers
    // MANDATE_REVOKED, which every released gateway already drops): an area the team has not enabled, or has switched off,
    // gets no ticket. Fail closed: an error reading the configuration refuses the ticket.
    if (record.groupId) {
      const ticketGroup = await getGroup(record.groupId);
      if (ticketGroup && !ticketGroup.isPersonal) {
        const teamConfig = await resolveProfileConfig(record.groupId, record.profileId);
        if (!areaIsOn(teamConfig.config)) {
          // Settings exist for another version of this area but the profile source could not be read, so a carry-over
          // could not be worked out: retryable (503), not "switched off". Nothing is refused for good, nothing dropped.
          if (teamConfig.config === null && (await carryOverUnreadable(record.groupId, record.profileId))) {
            return errorResponse(503, {
              code: 'PROFILE_UNAVAILABLE',
              message: 'The rules of this mandate could not be checked just now. Try again in a few minutes. Nothing ran.',
              field: 'profileId',
            });
          }
          return errorResponse(403, {
            code: 'PROFILE_NOT_ENABLED_FOR_GROUP',
            message:
              `Profile "${record.profileId}" is not enabled for group "${ticketGroup.id}", ` +
              `so no ticket is issued under it. Ask an admin of "${ticketGroup.name}" to enable it.`,
            field: 'profile_id',
          });
        }
      }
    }

    // ── Load + verify the signed mandate, then check expiry ───────────────
    // Read RETAINED blobs (expired included): a lapsed mandate must stay
    // readable and verifiable, and "expired" must be a statement about the
    // signed `expires_at`, never about whether a row survived. Absence of any
    // blob is a different fact — there is no artifact — and says nothing about
    // whether authority once existed.
    const retainedAttestations = await getRetainedAuthzAttestations(authorizationId);
    if (retainedAttestations.length === 0) {
      return errorResponse(404, {
        code: 'MANDATE_NOT_FOUND',
        message: 'No mandate blob is stored for this authorization',
        field: 'authorizationId',
      });
    }

    const loaded = await loadVerifiedMandate(
      retainedAttestations,
      Math.floor(Date.now() / 1000),
    );
    if (loaded.status === 'not-exercised') {
      return errorResponse(409, { code: 'VERSION_UNSUPPORTED', message: GRANT_AGAIN_MESSAGE });
    }
    if (loaded.status === 'pre-v07') {
      // Decided: v0.7 only, no verification path
      // for 0.5/0.6 mandates. A stored pre-0.7 mandate is refused with
      // VERSION_UNSUPPORTED and a message telling the owner to re-approve it
      // — never silently treated as merely "unreadable".
      return errorResponse(409, {
        code: 'VERSION_UNSUPPORTED',
        message:
          'This authorization was signed under a pre-0.7 protocol version, which this ' +
          'Authority Server no longer verifies. Please re-approve this mandate.',
      });
    }
    if (loaded.status === 'unreadable') {
      return errorResponse(500, {
        code: 'COMMITMENT_MODE_UNREADABLE',
        message:
          'Could not determine commitment_mode from any verifiable mandate blob',
      });
    }
    if (loaded.status === 'expired') {
      return errorResponse(403, {
        code: 'MANDATE_EXPIRED',
        message: 'The parent mandate has expired',
        expected: loaded.expiresAt,
      });
    }
    const verified = loaded.verified;
    // Defence in depth for a new root DID: a mandate that names a DID the owner
    // gave up when a new root DID took effect is refused, even if its revocation row were missing.
    if (await mandateOwnerIdentityEnded(record.createdBy, verified.mandate.payload.mandate_owners[0]?.did, verified.mandate.payload.issued_at)) {
      return errorResponse(403, {
        code: 'OWNER_IDENTITY_CHANGED',
        message: 'The owner took a new identity since this mandate was granted. Grant it again.',
      });
    }
    // Device keys: the owner of this mandate has a device chain, so the mandate stands on a
    // stored grant that verifies against that chain now and matches every field of the mandate as signed.
    // No grant, a grant that no longer verifies, or one for another mandate: no ticket.
    await guardMandateGrant({ ownerUserId: record.createdBy, payload: verified.mandate.payload, authorizationId, groupId: record.groupId, replaces: record.replaces });
    const commitmentMode = verified.commitmentMode;
    const v08 = isV08(verified.mandate.payload.version);

    // v0.8 (Ticket Issuance, stage 2): mandateId names the mandate exercised.
    if (requestMandateId !== undefined && requestMandateId !== verified.mandate.payload.mandate_id) {
      const knownHere = retainedAttestations.some((att) => {
        try { return decodeMandateBlob(att.blob).payload.mandate_id === requestMandateId; } catch { return false; }
      });
      if (!knownHere) {
        return errorResponse(404, {
          code: 'MANDATE_NOT_FOUND',
          message: 'mandateId names no live mandate of this authorization.',
          field: 'mandateId',
        });
      }
      return errorResponse(400, {
        code: 'MALFORMED_TICKET_REQUEST',
        message: 'mandateId names a mandate that is not the one currently exercised under this authorization.',
        field: 'mandateId',
      });
    }

    // C2 (security plan): the profile the bounds are checked against is the one the SIGNED mandate names,
    // for every protocol version. A request that names another profile id would have been checked against
    // that other profile's (looser) bounds. Code: the spec's MALFORMED_TICKET_REQUEST (v0.8 required-refusals,
    // "profile-id-differs"); a 0.7 mandate had no refusal here at all.
    if (profileId !== verified.mandate.payload.profile_id) {
      return errorResponse(400, {
        code: 'MALFORMED_TICKET_REQUEST',
        message: "profileId differs from the profile the mandate is signed under.",
        field: 'profileId',
        expected: verified.mandate.payload.profile_id,
        actual: profileId,
      });
    }

    // ── Idempotency key REQUIRED on the synchronous path ──────────────────
    // A synchronous receipt (automatic mode, issued at call time with no
    // proposal) MUST carry an idempotencyKey, so exactly-once is a guarantee
    // rather than opt-in: without it a retry would double-count. The review
    // path is exempt — a proposalId-bearing commit is replay-protected by the
    // proposal's committed→executed CAS. (An above-cap automatic authority's
    // post-approval commit also carries a proposalId and is therefore exempt.)
    // review_above_cap requests a ticket SYNCHRONOUSLY for every call
    // (protocol.md -> Commitment Modes, Normative Rules 6) -- like
    // automatic, not like review -- until a cap is exceeded, at which point
    // the bounds-check below answers APPROVAL_REQUIRED and the retry (after
    // approval) carries a proposalId instead.
    // Security review A6-7: the key is required whenever the review branch below is NOT entered. An automatic mandate
    // never enters it, so a proposalId there (any string) used to switch the rule off and the ticket carried no key.
    const entersReview = commitmentMode === 'review' || (commitmentMode === 'review_above_cap' && !!proposalId);
    if (!entersReview && !idempotencyKey) {
      return errorResponse(400, {
        code: 'IDEMPOTENCY_KEY_REQUIRED',
        message:
          'Synchronous (automatic-mode or review_above_cap, no proposalId) ticket requests MUST ' +
          'include an idempotencyKey so the execution is counted exactly once across retries.',
        field: 'idempotencyKey',
      });
    }

    // ── Review-mode branch: require a matching committed proposal ─────────
    // review_above_cap only enters this branch on the POST-approval retry
    // (it carries a proposalId by then); its first, uncapped attempt has no
    // proposalId and falls through to the bounds check below like automatic.
    //
    // `reviewProposal` holds the matched, STILL-`committed` proposal — the
    // committed→executed transition is no longer done here (2026-10-12 fix).
    // It used to run at this point, before the cumulative/bounds checks
    // further down, so a bound refusal discovered there left the proposal
    // permanently `executed` though no ticket was ever issued and nothing
    // ran (see docs/architecture.md §3.3 and the ticket-cumulative-bounds /
    // proposal-transitions store-contract tests). The transition — to
    // `executed` on success, to `refused` on a bound failure — now happens
    // INSIDE the same `withTransaction` block as those checks, atomically
    // with them (`executeProposalAtomic`/`refuseProposalAtomic`, called with
    // `trx` below).
    let reviewProposal: Proposal | null = null;
    if (entersReview) {
      if (!proposalId) {
        return errorResponse(400, {
          code: 'PROPOSAL_REQUIRED',
          message:
            'This mandate uses commitment_mode=review. A proposalId is required.',
          field: 'proposalId',
        });
      }

      const proposal = await getProposal(proposalId);
      if (!proposal) {
        return errorResponse(404, {
          code: 'PROPOSAL_NOT_FOUND',
          message: `Proposal ${proposalId} not found`,
          field: 'proposalId',
        });
      }

      // C7 (security plan): a ticket on a proposal is drawn only by the account that filed it, the mandate's
      // owner, or one of the people who decide it. Any other member of the group may use the mandate for their
      // own actions, but not draw a ticket on a teammate's proposal. A proposal filed before the filer was
      // recorded keeps the earlier rule (any member who passed the check above).
      const submitter = await getProposalSubmitter(proposal.id);
      if (submitter !== null) {
        const mayDraw = new Set<string>([
          submitter,
          record.createdBy,
          ...(proposal.createdBy ? [proposal.createdBy] : []),
          ...(proposal.pendingApprovers ?? []),
          ...Object.keys(proposal.approvedBy ?? {}),
          ...Object.values(proposal.committedBy ?? {}).map((c) => c.userId),
        ]);
        if (!mayDraw.has(auth.userId)) {
          return errorResponse(403, {
            code: 'NOT_AUTHORIZED_FOR_PROPOSAL',
            message: 'This request belongs to someone else.',
            field: 'proposalId',
          });
        }
      }

      // State check — none of these attempt a transition, so reading the
      // current status here (outside any transaction) is safe; the real
      // guard against a concurrent racer is the atomic CAS further down.
      if (proposal.status === 'executed') {
        return await alreadyExecutedResponse(authorizationId, proposalId, auth.userId, {
          action, actionType,
          executionContext: (executionContext as Record<string, unknown>) ?? {},
          proposalContentHash: typeof proposalContentHash === 'string' ? proposalContentHash : undefined,
          contentHash: typeof contentHash === 'string' ? contentHash : undefined,
        });
      }
      if (proposal.status === 'refused') {
        return errorResponse(409, {
          code: 'PROPOSAL_REFUSED',
          message:
            `This proposal was refused by the Authority Server` +
            (proposal.refusal ? ` (${proposal.refusal.code}: ${proposal.refusal.message})` : '') +
            ' and can never be executed. Submit a new proposal.',
          field: 'proposalId',
        });
      }
      // v0.8 names a withdrawal on its own; a 0.7 mandate keeps PROPOSAL_REJECTED.
      if (v08 && proposal.status === 'rejected' && proposal.withdrawnBy) {
        return errorResponse(403, {
          code: 'PROPOSAL_WITHDRAWN',
          message: 'This proposal was withdrawn by its proposer before a decision',
          field: 'proposalId',
        });
      }
      if (proposal.status === 'rejected') {
        return errorResponse(403, {
          code: 'PROPOSAL_REJECTED',
          message: 'This proposal was rejected',
          field: 'proposalId',
        });
      }
      if (proposal.status === 'expired') {
        return errorResponse(403, {
          code: 'PROPOSAL_EXPIRED',
          message: 'This proposal has expired',
          field: 'proposalId',
        });
      }
      if (proposal.status === 'pending') {
        return errorResponse(403, {
          code: 'PROPOSAL_NOT_APPROVED',
          message: 'This proposal is still pending review',
          field: 'proposalId',
        });
      }
      // Group roles, rule 7: a proposal that waits for its Mandate Owner is never ticketed without the owner's commit. Until
      // this fix an approver's decision alone could mark a v0.8 `review` proposal committed with the owner's domain still open
      // (temp/1.0/review-teamcap-stuck.md); such a row stays refused here.
      if (proposal.pendingDomains.some((d) => !(d in (proposal.committedBy ?? {})))) {
        // Closed with the reason: the owner can no longer commit a row that reads committed, and a committed row does not expire.
        const refusal = { code: 'PROPOSAL_NOT_APPROVED', message: 'This proposal still waits for the decision of the person who gave the mandate', field: 'proposalId' };
        await refuseProposalAtomic(proposal.id, refusal);
        return errorResponse(403, refusal);
      }

      // At this point status must be 'committed'. Verify the match: identity
      // fields and executionContext (readable, may echo) via
      // findProposalMismatch, content by FINGERPRINT ONLY via
      // findProposalContentMismatch (PE1 — toolArgs is no longer assumed
      // readable here).
      const mismatch =
        findProposalMismatch(proposal, {
          authorizationId,
          action,
          executionContext: (executionContext as Record<string, unknown>) ?? {},
        }) ??
        findProposalContentMismatch(proposal, {
          proposalContentHash: typeof proposalContentHash === 'string' ? proposalContentHash : undefined,
          toolArgs: toolArgs as Record<string, unknown> | undefined,
        }, v08);
      // A proposal submitted with an action type (device keys: a decision
      // signs it) is ticketed for that action type only. Proposals without one
      // (older gateways, older rows) are not constrained here, as before.
      const storedActionType = mismatch ? null : await getProposalActionType(proposal.id);
      if (storedActionType !== null && storedActionType !== actionType) {
        return errorResponse(400, {
          code: 'PROPOSAL_MISMATCH',
          message: 'Ticket request actionType does not match the action type the proposal was submitted with',
          field: 'actionType',
          expected: storedActionType,
          actual: actionType,
        });
      }
      if (mismatch) {
        return errorResponse(mismatch.code === 'PROPOSAL_CONTENT_MISMATCH' || mismatch.code === 'CONTENT_MISMATCH' ? 409 : 400, mismatch);
      }

      reviewProposal = proposal;
    }

    // ── Cumulative + bounds checks (automatic and review modes) ───────────
    const groupId = record.groupId;
    if (!groupId) {
      return errorResponse(500, {
        code: 'MANDATE_NO_GROUP',
        message: 'Authorization record has no group — malformed record',
      });
    }

    // P8.1: Load profile config for above-cap authorities so we can route
    // limit violations to 409 (approval_required) instead of 422/403 when
    // approvers are configured. Build C: resolveProfileConfig() also covers
    // a carried-over config, so an above-cap mandate still routes to the
    // right approvers if the group's settings moved to a newer version.
    const profileConfigForAboveCap = record.aboveCap
      ? (await resolveProfileConfig(groupId, profileId)).config
      : null;

    // SECURITY FIX (2026-10-15, regression since #86/b4be240): the mandate's
    // own above_cap_caps check below (`!aboveCapAlreadyCleared`) used to be
    // gated on the weaker `!reviewProposal` — true for ANY matched,
    // still-`committed` proposal, which also matches a plain DOMAIN-review
    // proposal (pendingDomains, no pendingApprovers) that the mandate OWNER
    // committed to HIMSELF via POST /api/proposals/:id/resolve. That let the
    // owner clear his own team cap without any above-cap approver ever
    // seeing it. A review_above_cap exceedance is only genuinely CLEARED
    // when the matched proposal (a) carries pendingApprovers (i.e. it was
    // actually raised by the AS's own APPROVAL_REQUIRED response, never by
    // a domain-deferred submission) and (b) has been approved by at least
    // `approvalsNeeded` DISTINCT users other than the proposer — exactly
    // what casApprove (the ONLY writer of `approvedBy`) enforces before it
    // flips status to 'committed'. casCommitDomain (the domain path) never
    // touches `approvedBy` at all, so checking `approvedBy` rather than
    // bare proposal existence is sufficient even against a proposal a
    // caller crafted directly (POST /api/proposals) with both
    // pending_domains AND pending_approvers naming only themself.
    // C3 (security plan): the mandate's own above-cap caps apply whenever it CARRIES them, whatever its mode.
    // A v0.8 `review` mandate in a team carries the team's caps beside `review`; its first attempt used to skip
    // the check, so the owner could approve, as the domain, what the team capped.
    const carriesAboveCap =
      commitmentMode === 'review_above_cap' || verified.mandate.payload.above_cap_caps !== undefined;
    let aboveCapAlreadyCleared = false;
    if (carriesAboveCap && reviewProposal) {
      const hasApproverShape = (reviewProposal.pendingApprovers?.length ?? 0) > 0;
      if (hasApproverShape) {
        // The proposer never counts — but only where a team governs this
        // profile (review.md "Group roles", rule 4). The owner-chosen
        // review_above_cap (a person naming themself as their own sole
        // approver, no team config) keeps working: the published v0.7
        // conformance vector (required-refusals.json, "above-cap") pins it.
        const { approvals, governed } = await approvalsRequiredForTeam(groupId, profileId);
        // v0.8: the count is the SIGNED `above_cap_approvals`, the one casApprove committed the proposal on; the team's setting
        // of the day (raised or lowered since the owner gave the mandate) must not undo or pre-empt an approval that was
        // counted on the signed number. 0.7 reads the team's setting.
        const signedApprovals = verified.mandate.payload.above_cap_approvals;
        const approvalsNeeded = v08 && typeof signedApprovals === 'number' ? signedApprovals : governed ? approvals : 1;
        // The account that filed the proposal never counts as one of its approvers in a team (the filer may be a
        // teammate, not the mandate owner). Outside a team the owner is the filer and may approve their own.
        const filer = isTeamGroup(await getGroup(groupId)) ? await getProposalSubmitter(reviewProposal.id) : null;
        // A decision of someone who has left the team, or was removed from it, since they gave it no longer counts.
        const distinctApprovers: string[] = [];
        const departed: string[] = [];
        for (const uid of Object.keys(reviewProposal.approvedBy ?? {})) {
          if ((governed && uid === record.createdBy) || uid === filer) continue;
          if (await deciderLeftGroup(groupId, uid)) { departed.push(uid); continue; }
          distinctApprovers.push(uid);
        }
        aboveCapAlreadyCleared = distinctApprovers.length >= approvalsNeeded;
        // The count fell short only because someone who approved has left the team since: the action is closed (fail closed) with the
        // reason, so the AI asks again and the people who are still in the team decide the new request. It is NOT reopened for a
        // later approver: the owner's gateway runs a proposal id only with the decisions it first saw (a changed set is refused there),
        // so a reopened proposal could collect approvals that never run.
        if (!aboveCapAlreadyCleared && departed.length > 0 && reviewProposal.status === 'committed') {
          // approved by the owner (2026-12-23): the fact only; the one next step is the gateway's to give. The removal itself closes
          // such a proposal with the same sentence (member-side-effects.ts); this is for one approved before that change.
          const message = APPROVER_LEFT_MESSAGE;
          await refuseProposalAtomic(reviewProposal.id, { code: 'APPROVAL_REQUIRED', message, field: 'approvers' });
          return errorResponse(409, { code: 'APPROVAL_REQUIRED', message, field: 'approvers' });
        }
      }
    }

    const groupProfileLimits = await getProfileLimits(groupId, profileId);

    const effectivePath = path || profileId;

    // Load the profile schema so we can dispatch on each bound field's
    // declared boundType.kind. This replaces the old name-suffix regex
    // approach (stripping `_daily_max` / `_monthly_max` / `_max`) with
    // an explicit switch that doesn't depend on naming conventions.
    // C2 + C10: the bytes the mandate's signed `profile_hash` names — never whatever the publisher serves today.
    const pinned = await resolvePinnedProfile(profileId, verified.mandate.payload.profile_hash);
    if (!pinned.ok) {
      // 403, never 409: released gateways read every 409 from this route as "approval required" and would file a
      // proposal nobody can clear.
      if (pinned.reason === 'mismatch') {
        return errorResponse(403, {
          code: 'PROFILE_HASH_MISMATCH',
          message: 'The rules this mandate was signed under have changed. Grant it again.',
          field: 'profileId',
        });
      }
      if (pinned.reason === 'history_unreadable') {
        // The publisher's history could not be read (rate limit, network): retryable, not a verdict on the mandate.
        return errorResponse(503, {
          code: 'PROFILE_UNAVAILABLE',
          message: 'The rules of this mandate could not be checked just now. Try again in a few minutes. Nothing ran.',
          field: 'profileId',
        });
      }
      return errorResponse(500, {
        code: 'PROFILE_NOT_FOUND',
        message: `Profile ${profileId} not found while evaluating bounds`,
      });
    }
    const profile = pinned.profile;

    // v0.5+ actionTypes registry: when the profile declares one, the request's
    // actionType MUST be a member (protocol.md → Bounds Schema, rule 2). This
    // runs before any cumulative state is read: an unregistered actionType
    // would otherwise land in a cumulative bucket no bound governs. Profiles
    // published before the registry existed declare none — for those,
    // membership cannot be checked (presence was already required above).
    const actionTypeRegistry = (profile.boundsSchema as { actionTypes?: unknown } | undefined)
      ?.actionTypes;
    if (Array.isArray(actionTypeRegistry) && actionTypeRegistry.length > 0
        && !actionTypeRegistry.includes(actionType)) {
      return errorResponse(422, {
        code: 'INVALID_ACTION_TYPE',
        message:
          `actionType "${actionType}" is not in profile ${profileId}'s actionTypes ` +
          `registry (${actionTypeRegistry.join(', ')}).`,
        field: 'actionType',
      });
    }

    // C0 (security plan): an action type that no bound and no capability switch of the profile governs would be
    // ticketed without any limit. Refused for every gateway, released ones included. Code: the specification has
    // none for this (INVALID_ACTION_TYPE is "not in the registry"; this one is in it). BOUND_EXCEEDED is what the
    // gateway's own local refusal uses for "this mandate does not allow <action type>", so the AI hears one thing.
    //
    // What this closes: only an action type with NO bound at all. A capability switch the mandate sets to "none"
    // (for example a delete switch) is refused below, once the signed bounds are bound to the mandate (C0b).
    if (isUngovernedActionType(profile, actionType)) {
      // A committed proposal riding on this request is closed as refused, as for any bound (`refuseTicket`).
      return await refuseTicket(getDb(), reviewProposal, {
        status: 403,
        error: {
          code: 'BOUND_EXCEEDED',
          message: `This mandate does not allow ${actionType}. Ask for a new mandate that limits it.`,
          field: 'actionType',
        },
      });
    }

    // C8 (security plan): a value a bound reads is a finite, non-negative number, for every version. A negative
    // amount lowered the running total of a cumulative_sum bound; a non-numeric one was read as "nothing".
    {
      const invalid = findInvalidAmount((executionContext ?? {}) as Record<string, unknown>, profile, actionType, (record.bounds ?? {}) as Record<string, unknown>);
      if (invalid) {
        return errorResponse(400, {
          code: 'MALFORMED_TICKET_REQUEST',
          message: `executionContext.${invalid} must be a finite, non-negative number.`,
          field: 'executionContext',
        });
      }
    }

    // Cumulative state is tracked per actionType (e.g., "write", "delete"),
    // NOT per tool name — and actionType comes verbatim from the request
    // (required + registry-checked above). The old fallback that derived it
    // from the tool name (`action.split('__')…`) is deleted: name-derived
    // actionTypes are forbidden by the spec and could split cumulative
    // buckets. Windowed consumption of prior receipts, computed from history:
    // rolling daily/weekly + calendar-month (UTC).
    // Record callers that cannot be version-identified, so the deployed
    // population becomes knowable before any minimum version is enforced.
    // Placed here — past every rejection above — so it counts real executions
    // rather than malformed requests.
    noteUnidentifiedClient(client, profileId);

    const boundsFields = profile.boundsSchema?.fields;
    if (!boundsFields) {
      return errorResponse(500, {
        code: 'PROFILE_NO_BOUNDS_SCHEMA',
        message: `Profile ${profileId} has no v0.4 boundsSchema`,
      });
    }

    // LEGACY TOLERANCE ONLY. Records written before attest required plaintext
    // `bounds` stored `{ _hash: <boundsHash> }` as a placeholder, and enforce
    // nothing from authBounds. The attest route can no longer produce this
    // shape (a hash-only request is refused), so the branch exists purely so
    // old records keep answering instead of being read as bounds named `_hash`.
    // Once no such records remain, this check and `hasCleartextBounds` go.
    const hasCleartextBounds =
      record.bounds && Object.keys(record.bounds).length > 0 && !('_hash' in record.bounds);
    const authBounds = (hasCleartextBounds ? record.bounds : {}) as Record<string, string | number>;
    const execCtx = (executionContext ?? {}) as Record<string, string | number>;

    // ── Bind cleartext bounds to the SIGNED bounds_hash ──────────────
    // The signature was already verified in loadVerifiedMandate, whose
    // return is now always a real verified blob (no cached-record fallback).
    // Here we prove the cached record bounds we are about to enforce are the
    // exact ones the human signed, so a tampered or stale store cannot
    // inflate a limit without breaking the hash. Only checkable when the
    // record carries cleartext bounds (pre-hashed-only attestations have no
    // cleartext to recompute from, and enforce nothing from authBounds anyway).
    if (hasCleartextBounds) {
      try {
        const expectedBoundsHash = computeBoundsHash(record.bounds, profile);
        // hap-core 0.7 dropped the dedicated `verifyBoundsHash` helper — this
        // is the trivial equality it performed: the mandate's own SIGNED
        // bounds_hash must equal what we just recomputed from the stored
        // plaintext bounds.
        if (verified.mandate.payload.bounds_hash !== expectedBoundsHash) {
          throw new Error('bounds_hash mismatch');
        }
      } catch {
        // Do not guess at the cause. Tampering and a canonicalisation change
        // are indistinguishable from here, and telling an honest user their
        // storage may be compromised — when what actually happened is that we
        // changed how a hash is computed — is a false security alarm aimed at
        // the one person who did nothing wrong. State the fact and the remedy.
        return errorResponse(403, {
          code: 'BOUNDS_HASH_MISMATCH',
          message:
            'The stored bounds no longer reproduce the hash signed into this ' +
            'authorization, so it can no longer be exercised. This happens when ' +
            'the canonicalisation rules change between the version that signed ' +
            'it and the version verifying it. Re-issue the authorization; the ' +
            'tickets already issued under it remain valid evidence.',
        });
      }
    }

    // C0b (security review 1a): a capability switch that governs this action type and that the mandate sets to the profile's most
    // restrictive value ("none") turns the action off. The Gatekeeper refuses such a call before it asks; this server refuses it too,
    // for a request that did not come through such a Gatekeeper. Read from the signed bounds just bound to `bounds_hash` above. Same
    // code and first sentence as C0 (the gateway's local refusal of a switched-off tool is BOUND_EXCEEDED too); `field`, `expected` and
    // `actual` as the enum branch of the bound check gives them. A committed proposal riding on it is closed as refused (`refuseTicket`).
    {
      const off = findSwitchedOff(profile, authBounds, actionType);
      if (off) {
        return await refuseTicket(getDb(), reviewProposal, {
          status: 403,
          error: {
            code: 'BOUND_EXCEEDED',
            message: `This mandate does not allow ${actionType}.`,
            field: off.field,
            expected: off.values.slice(0, -1),
            actual: off.value,
          },
        });
      }
    }

    const groupProfileLimitsSnapshot = groupProfileLimits ?? {};

    // ── C1/C2 (docs/conformance-detail.md): the consumption read, the bound
    // checks, the idempotency claim, and the receipt insert all happen in ONE
    // transaction, serialized per (groupId, profileId) by
    // `lockBudget`'s advisory lock — see receipts-store.ts's header for why
    // that partition, not the authorizationId, is what must serialize: a
    // cumulative bound counts every action type it governs, so tickets of
    // different action types share it. Ten
    // parallel tickets against a cap of nine now leave exactly one refused;
    // signing is pure local Ed25519 (no I/O) so doing it inside the
    // transaction does not extend how long the lock is held.
    // v0.8 (Ticket Issuance, stages 1 and 7): a reserved `_` key never travels;
    // every value a bound reads is a finite, non-negative number. Decided before
    // any state is read or any bound compared.
    if (v08) {
      try {
        checkExecutionValues(execCtx as Record<string, unknown>, profile);
      } catch (e) {
        const code = e instanceof HapError ? e.code : 'MALFORMED_TICKET_REQUEST';
        return errorResponse(400, { code, message: e instanceof Error ? e.message : String(e), field: 'executionContext' });
      }
    }
    // v0.8 (stage 7): a cumulative_sum bound that governs this action type and
    // reads an absent field refuses with BOUND_EXCEEDED — after the per-
    // transaction and cap checks of the loop below, unless a committed above-
    // cap approval covers the action (then the absent value adds zero).
    const absentSumFields = v08 ? missingSumFields(execCtx as Record<string, unknown>, profile, actionType) : [];

    const settled = await withTransaction(async (trx) => {
      await lockBudget(trx, groupId, profileId);
      // The one instant of this issuance: the windows are read at it and the ticket is stamped with it, so the signed
      // `cumulativeState` can be recomputed from the ticket history and the ticket's own timestamp.
      const nowSec = Math.floor(Date.now() / 1000);
      // This ticket's own (profile, actionType) bucket: what the ticket's
      // `cumulativeState` reports (protocol.md, Cumulative State).
      const windowed = await getWindowedConsumption(groupId, profileId, actionType, nowSec, trx);
      // What a cumulative BOUND is checked against: the receipts of every
      // action type that bound governs (its `appliesTo`, or all action types
      // of the profile when it declares none; protocol.md, Cumulative
      // Tracking rule 4). Read once per distinct scope, inside the lock.
      const boundWindows = new Map<string, Awaited<ReturnType<typeof getWindowedConsumption>>>();
      const windowedFor = async (fieldDef: ProfileBoundsField) => {
        const kind = fieldDef.boundType?.kind;
        if (kind !== 'cumulative_sum' && kind !== 'cumulative_count') return windowed;
        const scope = boundActionTypeScope(fieldDef);
        const key = scope === null ? '*' : JSON.stringify([...scope].sort());
        let w = boundWindows.get(key);
        if (!w) {
          w = await getWindowedConsumption(groupId, profileId, scope, nowSec, trx);
          boundWindows.set(key, w);
        }
        return w;
      };

      // Enforce each bound declared by the profile, walking the profile's
      // field definitions rather than the stored bound values so that any
      // group-only ceiling (a field the user didn't set but the group
      // configured) gets the same treatment as user-set bounds.
      for (const [fieldName, fieldDef] of Object.entries(boundsFields)) {
        if (fieldName === 'profile' || fieldName === 'path') continue;

        // Which action types does this bound govern? Only the profile says:
        // its `appliesTo`, or every action type when it declares none
        // (lib/bound-selection.ts). The field name is never read.
        if (!selectBound(fieldDef as ProfileBoundsField, actionType).applies) continue;

        const authValue = authBounds[fieldName];
        const groupCeiling = groupProfileLimitsSnapshot[fieldName];

        // Bound is not set by the auth and not ceiling'd by the group → skip.
        if (authValue === undefined && groupCeiling === undefined) continue;

        // Effective limit: the stricter of (auth value, group ceiling).
        let effectiveLimit: number | string | undefined;
        if (typeof authValue === 'number' && typeof groupCeiling === 'number') {
          effectiveLimit = Math.min(authValue, groupCeiling);
        } else if (typeof authValue === 'number') {
          effectiveLimit = authValue;
        } else if (typeof groupCeiling === 'number') {
          effectiveLimit = groupCeiling;
        } else if (typeof authValue === 'string') {
          effectiveLimit = authValue;
        }

        if (effectiveLimit === undefined) continue;

        // v0.7 review_above_cap (signed, owner-chosen OR team-promoted
        // mode): the mandate's OWN above_cap_caps, checked BEFORE the
        // regular bound check so a capped field answers APPROVAL_REQUIRED,
        // never BOUND_EXCEEDED (protocol.md -> Review-Above-Cap Mode, "MUST
        // NOT silently downgrade"). Skipped only once `aboveCapAlreadyCleared`
        // (computed above) is true — the FIRST, uncapped review_above_cap
        // attempt (no proposal yet, or a proposal that is not a genuinely
        // approved above-cap exceedance) always runs this check; only a
        // proposal actually approved by the required number of distinct
        // above-cap approvers (never the proposer) skips it, because that
        // approval was already the thing that cleared this exact cap.
        if (carriesAboveCap && !aboveCapAlreadyCleared) {
          const cap = verified.mandate.payload.above_cap_caps?.[fieldName];
          if (typeof cap === 'number') {
            // Dispatch via checkBound itself, against the CAP (not
            // effectiveLimit) — covers per_transaction, cumulative_sum AND
            // cumulative_count uniformly. This used to check per_transaction
            // ONLY (the `of`/raw/actual dance above), so a CUMULATIVE team
            // cap — "emails per day", the most common example —
            // never actually worked. Enum bounds never reach here: an enum
            // cap is always 'hard' (effectiveCapKind in profile-config-store
            // .ts) and is refused at mandate-signing time, never promoted
            // into above_cap_caps.
            const capFailure = checkBound(fieldName, (fieldDef as ProfileBoundsField).boundType, cap, {
              windowed: await windowedFor(fieldDef as ProfileBoundsField),
              execCtx,
              actionType,
              v08,
              asCap: true,
            });
            if (capFailure) {
              const signedApprovers = verified.mandate.payload.above_cap_approvers ?? [];
              // 0.7 names approvers by account id: leave out members awaiting a team admin's re-confirmation
              // (v0.8 does the same below, through their DIDs in departedApproverDids).
              const approvers = v08 ? signedApprovers : await eligibleApproverIds(groupId, signedApprovers);
              // v0.8: the count is SIGNED (above_cap_approvals); 0.7 reads the team config.
              const signedCount = verified.mandate.payload.above_cap_approvals;
              const { approvals: configApprovals, governed } = await approvalsRequiredForTeam(groupId, profileId);
              const approvalsNeeded = v08 ? (signedCount ?? 1) : configApprovals;
              if (governed || v08) {
                // v0.8 (Group roles, rule 5, "Approval that became unreachable"):
                // a signed approver who has left the group can no longer decide.
                const notDeciding = v08 ? await departedApproverDids(groupId, approvers) : [];
                const impossible = await refuseIfApprovalImpossible(
                  trx, reviewProposal, fieldName, approvers, approvalsNeeded,
                  [record.createdBy, verified.mandate.payload.mandate_owners[0]?.did ?? '', ...notDeciding],
                );
                if (impossible) return impossible;
              }
              return await refuseTicket(trx, reviewProposal, {
                status: 409,
                error: {
                  code: 'APPROVAL_REQUIRED',
                  field: fieldName,
                  message: `${fieldName} exceeds the mandate's above_cap_caps entry (${cap}).`,
                  cap,
                  requested: capFailure.error.actual,
                  approvers,
                },
              });
            }
          }
        }

        const result = checkBound(fieldName, (fieldDef as ProfileBoundsField).boundType, effectiveLimit, {
          windowed: await windowedFor(fieldDef as ProfileBoundsField),
          execCtx,
          actionType,
          v08,
        });
        if (result) {
          // Team-ceiling mechanism (group_profile_configs' caps +
          // approvers), older than v0.7. Planned: carry it in a signed
          // review_above_cap mandate (needs owner-DID resolution for
          // approvers). Above-cap authority + approvers
          // configured -> canonical APPROVAL_REQUIRED instead of the
          // hard-rejection response. No approvers -> fall through to the
          // original error response (hard ceiling).
          // Security review A3-7: only a limit that came from the GROUP's ceiling (stricter than the mandate's own value) is
          // routed to approvers. A failure of the mandate's own bound is that bound's refusal: no approval can lift it, so asking
          // colleagues to approve would only produce an approved request that is refused again.
          const fromGroupCeiling =
            typeof groupCeiling === 'number' && (typeof authValue !== 'number' || groupCeiling < authValue);
          if (
            fromGroupCeiling &&
            record.aboveCap === true &&
            profileConfigForAboveCap !== null &&
            (profileConfigForAboveCap?.approvers?.length ?? 0) > 0
          ) {
            // Members awaiting re-confirmation are no approvers, in the count and in the answer.
            const approvers = await eligibleApproverIds(groupId, profileConfigForAboveCap.approvers);
            const approvalsNeeded = profileConfigForAboveCap.approvals ?? 1;
            const impossible = await refuseIfApprovalImpossible(
              trx, reviewProposal, fieldName, approvers, approvalsNeeded, record.createdBy,
            );
            if (impossible) return impossible;
            return await refuseTicket(trx, reviewProposal, {
              status: 409,
              error: {
                code: 'APPROVAL_REQUIRED',
                field: fieldName,
                message: `${fieldName} exceeds the group's configured cap for this profile.`,
                cap: effectiveLimit as number,
                requested: execCtx[fieldName] ?? authBounds[fieldName],
                approvers,
              },
            });
          }
          // 2026-10-12 fix: a bound refusal for a review-mode request riding
          // an approved proposal marks that proposal `refused` atomically
          // (within this same transaction) — never left `committed` (which
          // would look retryable when it is not) or, as the old code did,
          // `executed` (though no ticket was ever issued). See refuseTicket.
          return await refuseTicket(trx, reviewProposal, result);
        }
      }

      // v0.8 (stage 7): the field a governing cumulative_sum bound reads is
      // absent — refused, unless the request rides a proposal committed with
      // the above-cap approvals (the approvers approved an action of unknown
      // amount knowingly, and the absent value adds zero).
      if (absentSumFields.length > 0 && !aboveCapAlreadyCleared) {
        const { bound, field } = absentSumFields[0];
        return await refuseTicket(trx, reviewProposal, {
          status: 403,
          error: {
            code: 'BOUND_EXCEEDED',
            field,
            message:
              `Bound "${bound}" governs "${actionType}" and reads "${field}", but this call carries no ${field}. ` +
              'Refusing: an action without an amount would consume nothing of the limit (v0.8: a missing amount fails safe).',
          },
        });
      }

      // ── Committed → executed, atomically with the bounds check above ────
      // (2026-10-12 fix.) Every bound passed, so THIS is the one point that
      // actually spends the proposal — moved here from before the loop
      // (where `executeProposalAtomic` used to run) so a bound refusal
      // discovered above can never leave a proposal `executed`. Guarded the
      // same way it always was: `ok:false` means a concurrent request
      // consumed (or refused) this proposal between our pre-check further up
      // and this call.
      let executedProposal: Proposal | null = null;
      if (reviewProposal) {
        const transition = await executeProposalAtomic(reviewProposal.id, trx);
        if (!transition.ok) {
          if (transition.reason === 'not_found') {
            return errorResponse(404, {
              code: 'PROPOSAL_NOT_FOUND',
              message: `Proposal ${reviewProposal.id} not found`,
              field: 'proposalId',
            });
          }
          if (transition.actualStatus === 'executed') {
            return errorResponse(409, {
              code: 'PROPOSAL_ALREADY_EXECUTED',
              message: 'This proposal has already been executed',
              field: 'proposalId',
            });
          }
          if (transition.actualStatus === 'refused') {
            return errorResponse(409, {
              code: 'PROPOSAL_REFUSED',
              message: 'This proposal was refused by the Authority Server and can never be executed. Submit a new proposal.',
              field: 'proposalId',
            });
          }
          return errorResponse(403, {
            code: 'PROPOSAL_NOT_APPROVED',
            message: `Proposal is in state ${transition.actualStatus ?? 'unknown'}`,
            field: 'proposalId',
          });
        }
        executedProposal = transition.proposal;
      }

      // ── Compute the post-execution cumulative state for the receipt ──────
      // Bounds passed, so this call is admitted. The new totals = prior windowed
      // consumption + this call's contribution. There is no separate counter to
      // increment: the receipt we store below IS the record future windows
      // are computed from. Derive the sum field from the profile's single
      // cumulative_sum bound (if any) — its `of` names the execution field that
      // carries the summed value (e.g. "amount" for charge, "spend" for purchase).
      let sumAddend = 0;
      let primaryOf: string | null = null;
      for (const fieldDef of Object.values(boundsFields)) {
        const bt = (fieldDef as ProfileBoundsField).boundType;
        if (bt?.kind === 'cumulative_sum') {
          primaryOf = bt.of;
          // The bound check above already refused a value that is no number (amountOf, security review A6-3).
          const n = amountOf(execCtx[bt.of]) ?? 0;
          sumAddend = Number.isNaN(n) ? 0 : n;
          break;
        }
      }

      const receiptId = createReceiptId();
      const cumulativeState = buildCumulativeState(windowed, primaryOf, sumAddend, boundsFields);
      // v0.7 Ticket Payload Schema -> `limits`: "the mandate's plaintext
      // bounds object ... exactly as the AS enforced them for this ticket"
      // -- the mandate's OWN bounds, not the group's ceiling config (that
      // was the pre-v0.7 meaning of this field).
      const ticketLimits = hasCleartextBounds ? record.bounds : groupProfileLimitsSnapshot;

      // ── Build the exact v0.7 TicketPayload shape to sign ────────────────
      // Explicit field-by-field, not a spread of our storage object: the
      // signed bytes must be EXACTLY the wire ticket (protocol.md ->
      // Ticket Payload Schema; "the ticket MUST NOT contain a path field"),
      // never the AS's own extra bookkeeping columns (`path`, `identity`) --
      // with one AS-specific EXTENSION the spec's field list doesn't name:
      // `idempotencyKey` (G4 — "a ticket names the request it answers",
      // covered by the signature, not just a lookup key). The spec defines
      // the required/optional fields a conformant ticket carries; it does
      // not forbid an implementation signing an additional field of its own.
      const ticketPayload: Omit<TicketPayload, 'signature'> & { authorizationId: string } = {
        id: receiptId,
        mandateId: verified.mandate.payload.mandate_id,
        groupId,
        userId: auth.userId,
        boundsHash: record.boundsHash,
        // Authorization Identity extension (not part of the spec's field
        // list, same footing as idempotencyKey below) — a holder-side
        // verifier (the Gatekeeper's ticket-verify.ts) binds a ticket to the
        // grant it requested by this field, so it MUST be part of the signed
        // bytes, not bolted onto the storage row only (see
        // ticket-signed-subset.ts and the "ticket-holder-verification" test
        // this fixes: every genuine ticket failed hap-core's
        // verifyTicketSignature before this field was signed, because the
        // response carried authorizationId — and the AS-internal `path` /
        // `identity` fields — without them ever being part of what was
        // actually signed).
        authorizationId,
        profileId,
        action,
        actionType,
        executionContext: (executionContext ?? {}) as Record<string, unknown>,
        cumulativeState,
        limits: ticketLimits as Record<string, unknown>,
        // A ticket is issued at the version of the mandate it is issued under
        // (Version negotiation, rule 2).
        version: verified.mandate.payload.version,
        issuer: verified.mandate.payload.issuer,
        timestamp: nowSec,
        ...(contentHash !== undefined
          ? { contentHash, contentBinding: contentBinding as TicketPayload['contentBinding'] }
          : {}),
        ...(executedProposal ? { proposalId: executedProposal.id } : {}),
        // v0.8 Ticket Payload rule 5: the proposal's content fingerprint, copied
        // verbatim from the proposal the AS compared the request against.
        ...(executedProposal && v08 ? { proposalContentHash: executedProposal.contentHash } : {}),
        ...(idemKey ? { idempotencyKey: idemKey } : {}),
      };

      const privateKeyBytes = await getPrivateKeyBytes();
      const signedTicket = await signTicket(ticketPayload, privateKeyBytes);

      // ── Storage row: the signed ticket fields plus AS-internal metadata
      // (`path`, `identity`) that was never part of the signed bytes.
      const receiptData: ExecutionReceipt = {
        id: receiptId,
        groupId,
        userId: auth.userId,
        authorizationId,
        boundsHash: record.boundsHash,
        mandateId: ticketPayload.mandateId,
        version: ticketPayload.version,
        issuer: ticketPayload.issuer,
        profileId,
        path: effectivePath,
        action,
        actionType,
        executionContext: ticketPayload.executionContext,
        cumulativeState,
        limits: ticketLimits,
        timestamp: nowSec,
        signature: signedTicket.signature,
      };

      if (executedProposal) {
        receiptData.proposalId = executedProposal.id;
        if (v08) receiptData.proposalContentHash = executedProposal.contentHash;
      }

      // G4: a ticket names the request it answers. `idemKey` is whatever the
      // request sent (required on the automatic path above; optional, carried
      // through when present, on the review path) — never derived or guessed.
      // Omitted entirely (never `null`) when the request sent none.
      if (idemKey) {
        receiptData.idempotencyKey = idemKey;
      }

      // v0.5 Content Provenance: pass the Gatekeeper-supplied hash through
      // (validated for shape above; never recomputed here — the AS has no
      // content). Already part of ticketPayload/the signature above.
      if (contentHash !== undefined) {
        receiptData.contentHash = contentHash;
        receiptData.contentBinding = contentBinding as { version: string; kind: 'jcs' | 'text'; fields?: string[] };
      }

      // v0.6 Identity Assurance: copy the disclosed verified-identity subset
      // from the (signature-verified) mandate into the receipt row, so the
      // verify page can self-disclose who authorized the action. Only when
      // `high`. AS-internal display field (`identity`), not the signed
      // `subjects` ticket field -- ticket.subjects is
      // not populated yet, `identity` continues to serve this case.
      const subj = verified.mandate.payload.subjects?.[0];
      if (subj && subj.assurance === 'high' && subj.disclose?.name && subj.method !== 'self_declared') {
        receiptData.identity = {
          name: subj.disclose.name,
          method: subj.method,
          trust_root: subj.trust_root as 'as' | 'external',
          verifier: subj.verifier ?? '',
        };
      }

      // C2 (docs/conformance-detail.md): claim the idempotency key with a
      // unique-constraint INSERT in the SAME transaction as the receipt
      // insert below. A parallel duplicate never gets a second ticket — the
      // loser's INSERT blocks on the unique index until the winner commits,
      // then sees the conflict and resolves to the winner's receipt.
      if (idemKey) {
        const claim = await claimIdempotencyKeyTx(trx, authorizationId, auth.userId, idemKey, receiptData.id);
        if (claim.kind === 'exists') {
          const existing = await getReceipt(claim.receiptId, trx);
          if (existing) {
            if (!sameExecution(existing)) return idempotencyMismatch();
            return NextResponse.json({ approved: true, ticket: { ...ticketSignedSubset(existing as unknown as Record<string, unknown>), signature: existing.signature }, idempotent: true }, { status: 200 });
          }
          return errorResponse(500, {
            code: 'INTERNAL_ERROR',
            message: 'Idempotency key was claimed but its receipt could not be read back.',
          });
        }
      }

      await storeReceipt(receiptData, trx);
      return receiptData;
    });

    if (settled instanceof NextResponse) return settled;

    return NextResponse.json(
      { approved: true, ticket: { ...ticketSignedSubset(settled as unknown as Record<string, unknown>), signature: settled.signature } },
      { status: 201 },
    );
  } catch (error) {
    if (error instanceof AuthError) return authErrorResponse(error);
    if (error instanceof DeviceRouteError) return deviceErrorResponse(error);
    console.error('[AS] Ticket error:', error);
    return errorResponse(500, {
      code: 'INTERNAL_ERROR',
      message: 'Internal server error',
    });
  }
}
