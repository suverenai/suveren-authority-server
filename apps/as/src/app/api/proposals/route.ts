import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { maybeApplyProposalRetention } from '@/lib/device-keys/proposal-retention';
import { requireAuth, AuthError, unauthorizedResponse, authErrorResponse } from '@/lib/auth';
import { createProposal, getProposalsByDomainForMember, getProposalsForApprover, getProposalsCreatedByCaller, computeProposalExpiry, type ProposalContent } from '@/lib/proposal-store';
import { isValidAuthorizationId, getAuthorization, getDeferredCommitmentDomains, getAuthzAttestations, getAuthzRevocation, getRetainedAuthzAttestations } from '@/lib/authz-store';
import { findNoRoomRefusal } from '@/lib/proposal-room';
import { withMandateEnded } from '@/lib/proposal-mandate-state';
import { resolveProfile } from '@/lib/profiles-store';
import { resolveProfileConfig } from '@/lib/profile-config-inherit';
import { resolvePinnedProfile } from '@/lib/profile-pin';
import { reviewNeedsAboveCapApprovers } from '@/lib/review-above-cap';
import { isUngovernedActionType, findSwitchedOff } from '@/lib/ticket-governance';
import { getGroup } from '@/lib/groups-store';
import { getActiveWorkspace, personalPausedError, NoActiveWorkspaceError } from '@/lib/active-workspace';
import { isOneCompany } from '@/lib/config';
import { NO_TEAM, TEAM_ONLY_TEXT } from '@/lib/company-team';
import { computeToolArgsContentHash, validateProposalContent, validateNormativeProposalContent, legacyAccountKeys } from '@/lib/proposal-content';
import { errorResponse, type StructuredError } from '@/lib/error-envelope';
import { isV08, latestMandatePayloadFor } from '@/lib/hap-version';
import { getUsersByIds, getUserByDid } from '@/lib/users';
import { eligibleApproverIds, awaitingReconfirmation, reconfirmationMessage } from '@/lib/device-keys/approver-confirmation';
import { withDeviceDecisions } from '@/lib/device-keys/decisions';
import { guardMandateGrant } from '@/lib/device-keys/mandate-grants';
import { DeviceRouteError } from '@/lib/device-keys/errors';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { notifyWaitingProposal } from '@/lib/device-keys/push';
import { deviceKeysOf, contextOf, checkSubmittedWraps, type Wrap } from '@/lib/device-keys/proposal-wraps';
import { checkProposalReaders, HapError } from '@humanagencyp/hap-core';

/**
 * MUST be dynamic. This route touches Postgres (lib/db.ts) — without
 * this, `next build` prerenders it as a static response (see
 * api/as/pubkey/route.ts for the canonical example of the failure mode:
 * a build-time snapshot served forever instead of a live answer), and a
 * `next build` run with no reachable database (Docker image build, a
 * Vercel preview build) fails outright trying to connect.
 */
export const dynamic = 'force-dynamic';
// The POST awaits the phone notification (after the proposal is stored). A push service that is down costs up to two
// 5 s timeouts and a 1.5 s pause, so the function must not be killed at the default limit. Next 14 has no stable
// `after()` and `@vercel/functions` is not a dependency, so the limit is raised instead of the work moved.
export const maxDuration = 30;

/**
 * POST /api/proposals — create a proposal (called by gateway)
 * GET  /api/proposals?domain=X — list pending proposals for a domain
 * GET  /api/proposals?status=committed — list committed proposals ready for execution
 * GET  /api/proposals?status=rejected — list this caller's rejections from the
 *   last 7 days (RJ4 follow-up, 2026-10-11) — how the gateway learns outcomes
 *   it missed, to pass on to the AI once.
 * GET  /api/proposals?creator=me — list the CALLER'S OWN still-pending
 *   proposals (suveren-gateway#119's team UI: "what did I propose that is
 *   still waiting", e.g. an above-cap action riding on someone else's
 *   approval). Named to match the existing `?approver=me` mode rather than
 *   introducing a `mine=1`/`status=pending` shape. Strictly
 *   `created_by = caller` (see lib/proposal-store.ts's
 *   getProposalsCreatedByCaller) — not the OR-with-mandate-owner rule the
 *   other two status filters use, since this mode only ever means "I
 *   personally created this".
 *
 * SECURITY: all three ownership-scoped filters are scoped to the caller (see
 * lib/proposal-store.ts's getCommittedProposals / getRejectedProposalsForCaller /
 * getProposalsCreatedByCaller for the ownership rule and why it used to leak
 * every user's committed proposals to every other authenticated user).
 *
 * v0.8 (protocol.md → *Proposals — what the Authority Server receives*; plan
 * suveren-as/docs/v08-wire-plan.md, Track B): under a v0.8 MANDATE the body
 * carries the normative object — `content: { ciphertext, encrypted_keys,
 * readers, unreadable }` and `proposalContentHash` — and nothing readable
 * beside it (`PROPOSAL_NOT_ENCRYPTED` otherwise, rule 5). The deciders come
 * from the SIGNED mandate (rule 6): a caller list or reader set that differs
 * is `PROPOSAL_APPROVERS_INVALID`. Under a v0.7 mandate the pre-0.8 Suveren
 * shape is still accepted: an encrypted `content: { v, alg, ciphertext, keys,
 * hash }` envelope, or — unless `SUVEREN_PROPOSALS_REQUIRE_ENCRYPTED=1`
 * — legacy readable `tool_args`, fingerprinted here.
 */

/**
 * A refusal because the proposal could never be ticketed. The ticket
 * route's envelope (`{ approved: false, errors: [{ code, message }] }`), plus
 * the same message as a top-level `error` string: a gateway that predates
 * this refusal reads `body.error` for its text and would otherwise show a bare
 * status number. Additive — no key a gateway reads today changes.
 */
function deadProposalResponse(status: number, error: StructuredError): NextResponse {
  return NextResponse.json({ approved: false, errors: [error], error: error.message }, { status });
}

export async function POST(request: NextRequest) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);

    const body = await request.json();
    const { authorization_id, profile_id, path, pending_domains, tool, tool_args, content, execution_context, pending_approvers, created_by } = body;
    const proposalContentHash: unknown = body.proposalContentHash ?? body.proposal_content_hash;
    const executionContext = (execution_context ?? body.executionContext ?? {}) as Record<string, string | number>;

    if (!authorization_id || !profile_id || !tool) {
      return NextResponse.json(
        { error: 'Missing required fields: authorization_id, profile_id, tool' },
        { status: 400 },
      );
    }
    if (typeof authorization_id !== 'string' || !isValidAuthorizationId(authorization_id)) {
      return NextResponse.json(
        { error: 'Invalid authorization_id: expected "authz_<uuid>" format' },
        { status: 400 },
      );
    }

    // The proposal must reference a real authorization (per-ceremony identity).
    const record = await getAuthorization(authorization_id);
    if (!record) {
      return NextResponse.json({ error: 'Authorization not found' }, { status: 404 });
    }

    // Authorize the caller against THIS authorization, the same rule the ticket
    // route applies: the mandate's owner only. requireAuth only proves who the caller is;
    // without this, any account could file proposals under another account's mandate.
    // Security review A3-1: any active member of the group used to pass, so a colleague filed an
    // above-cap request on someone else's mandate that its owner never made, and drew its ticket.
    if (record.createdBy !== auth.userId) {
      return NextResponse.json(
        // approved 2026-12-29 (text round item 31.2 A)
        { error: 'Only the person who gave this mandate can ask for an action under it.', code: 'NOT_AUTHORIZED_FOR_MANDATE' },
        { status: 403 },
      );
    }

    // A dead proposal is worse than none: a person would approve it and the
    // ticket would then refuse it. So the three things that make a ticket
    // impossible TODAY are answered here, before anything is stored — with
    // the codes and messages the ticket route uses, in the same envelope.
    // 1. Revoked (permanent). 2. Expired: attestations exist but none is
    // live. A mandate with no attestation at all is not "expired" (a draft
    // awaiting its owners), so it is left to the existing flow.
    if (await getAuthzRevocation(authorization_id)) {
      return deadProposalResponse(403, {
        code: 'MANDATE_REVOKED',
        message: 'This authorization has been revoked',
      });
    }
    const retainedAtts = await getRetainedAuthzAttestations(authorization_id);
    const nowForExpiry = Math.floor(Date.now() / 1000);
    if (retainedAtts.length > 0 && !retainedAtts.some((a) => a.expiresAt > nowForExpiry)) {
      return deadProposalResponse(403, {
        code: 'MANDATE_EXPIRED',
        message: 'The parent mandate has expired',
        expected: Math.max(...retainedAtts.map((a) => a.expiresAt)),
      });
    }

    // Which rule set: the version of the mandate this proposal rides on.
    const mandate = await latestMandatePayloadFor(authorization_id);
    // Device keys: a mandate of an owner with a device chain stands on a valid stored grant;
    // without one no device offers a decision under it, so no proposal is filed under it.
    try {
      await guardMandateGrant({ ownerUserId: record.createdBy, payload: mandate, authorizationId: authorization_id, groupId: record.groupId, replaces: record.replaces });
    } catch (e) {
      if (e instanceof DeviceRouteError) return deadProposalResponse(e.status, { code: e.code, message: e.message, ...e.extra });
      throw e;
    }
    const v08 = isV08(mandate?.version);

    // 4. C0 (+ C0b): an action type no bound of the mandate's profile governs, or a switch turns off, can never be ticketed; refuse it here, not
    // after a person approved it. Needs the actionType; the profile is the one the mandate's hash names.
    {
      const askedType: unknown = body.actionType ?? body.action_type;
      if (typeof askedType === 'string' && askedType.length > 0 && mandate) {
        const pinned = await resolvePinnedProfile(mandate.profile_id, mandate.profile_hash);
        // A type the registry does not list is dropped at submission as before (the ticket refuses it with INVALID_ACTION_TYPE).
        const registry = (pinned.ok ? (pinned.profile.boundsSchema as { actionTypes?: unknown } | undefined)?.actionTypes : undefined);
        if (pinned.ok && Array.isArray(registry) && registry.includes(askedType) && isUngovernedActionType(pinned.profile, askedType)) {
          return deadProposalResponse(403, {
            code: 'BOUND_EXCEEDED',
            message: `This mandate does not allow ${askedType}. Ask for a new mandate that limits it.`,
            field: 'actionType',
          });
        }
        // C0b (security review 1a): a switch of the mandate that turns this action type off ("none") refuses it here too, before a
        // person is asked to approve what the ticket would refuse. Same refusal as the ticket route's.
        const off = pinned.ok ? findSwitchedOff(pinned.profile, (record.bounds ?? {}) as Record<string, unknown>, askedType) : null;
        if (off) {
          return deadProposalResponse(403, {
            code: 'BOUND_EXCEEDED',
            message: `This mandate does not allow ${askedType}.`,
            field: off.field,
            expected: off.values.slice(0, -1),
            actual: off.value,
          });
        }
      }
    }

    // 3. No room today in a cumulative bound that governs this action. Needs
    // the actionType, which gateways send beside the proposal; an older
    // gateway that does not leaves this one question to the ticket.
    const noRoom = await findNoRoomRefusal({
      record,
      profileId: profile_id,
      actionType: body.actionType ?? body.action_type,
      executionContext,
      v08,
    });
    if (noRoom) return deadProposalResponse(noRoom.status, noRoom.error);

    let toolArgsToStore: Record<string, unknown> | null = null;
    let contentToStore: ProposalContent | null = null;
    let contentHashToStore: string;
    // C1 (security plan): who may decide is never taken from the request. v0.8: the deciders the signed mandate
    // names (below). v0.7: the same set the ticket route answered APPROVAL_REQUIRED with — the signed
    // above_cap_approvers of a review_above_cap mandate, else (a mandate flagged above-cap that signs none) the
    // team's stored configuration. The body's `pending_approvers` is read only to be compared for v0.8.
    let pendingApproversToStore: string[] | undefined;
    let readerCandidateIds: string[] = [];
    // v0.8: the signed deciders read every proposal of the mandate (the reader sets, rule 6), also one below the cap they do not decide.
    let signedDeciderIds: string[] = [];

    if (v08 && mandate) {
      // ── v0.8: the normative object, and the signed mandate decides who may decide.
      const result = validateNormativeProposalContent(content, proposalContentHash, tool_args !== undefined);
      if (!result.ok) {
        return errorResponse(result.error.code === 'PROPOSAL_CONTENT_TOO_LARGE' ? 413 : 400, result.error);
      }
      contentToStore = result.content;
      contentHashToStore = result.content.hash;

      const ownerDid = mandate.mandate_owners[0]?.did ?? '';
      const deciderDids = mandate.above_cap_approvers ?? [];
      try {
        checkProposalReaders(
          { ciphertext: result.content.ciphertext, encrypted_keys: result.content.keys, readers: result.content.readers ?? [], unreadable: result.content.unreadable ?? [] },
          { ownerDid, deciders: deciderDids },
        );
      } catch (e) {
        const code = e instanceof HapError ? e.code : 'PROPOSAL_APPROVERS_INVALID';
        return errorResponse(400, { code, message: e instanceof Error ? e.message : String(e), field: 'content.readers' });
      }
      // Transition (gateway 0.41 → 0.40 approvers): beside the DID-keyed
      // `encrypted_keys` a gateway may send the SAME wraps keyed by account id
      // as `keys` — the name every 0.40 gateway decrypts by. Kept on the row
      // next to the DID wraps (only non-DID names, so this can never add a
      // reader the check above did not see); `readers` stays the DID set.
      const legacyKeys = legacyAccountKeys(content);
      if (legacyKeys) contentToStore = { ...result.content, keys: { ...legacyKeys, ...result.content.keys } };
      // Deciders by account, for the approve/reject routes: the signed DIDs,
      // resolved to the accounts that carry them. An unresolvable DID is a
      // decider who can no longer decide (left, or never enrolled here).
      const deciderUsers = (await Promise.all(deciderDids.map((d) => getUserByDid(d)))).filter((u): u is NonNullable<typeof u> => !!u);
      const derivedApproverIds = deciderUsers.map((u) => u.id);
      const bodyApprovers = Array.isArray(pending_approvers) && pending_approvers.length > 0 ? (pending_approvers as string[]) : undefined;
      if (bodyApprovers !== undefined) {
        // The caller may name them by id or by DID; the SET must be the signed one (rule 6).
        const asDids = new Set(deciderDids);
        const asIds = new Set(derivedApproverIds);
        const callerSet = new Set(bodyApprovers);
        const sameSet =
          callerSet.size === asDids.size &&
          [...callerSet].every((x) => asDids.has(x) || asIds.has(x)) &&
          [...asDids].every((d) => callerSet.has(d) || callerSet.has(deciderUsers.find((u) => u.did === d)?.id ?? ''));
        if (!sameSet) {
          return errorResponse(400, {
            code: 'PROPOSAL_APPROVERS_INVALID',
            // approved by the owner (2026-12-23)
            message: "The people who may approve this have changed since the mandate was given. Nothing was filed. Give the mandate again so it names the current approvers.",
            field: 'pending_approvers',
          });
        }
      }
      // Group roles, rule 7: under a `review` mandate that carries the team's caps the approvers decide only a proposal above a cap;
      // below every cap the Mandate Owner alone decides. (Naming them on every proposal took it out of the owner's queue and let the
      // approver's decision commit it without the owner: temp/1.0/review-teamcap-stuck.md.) `review_above_cap` proposals are filed
      // only above a cap.
      let approversDecide = deciderDids.length > 0;
      if (approversDecide && mandate.commitment_mode === 'review') {
        const pinned = await resolvePinnedProfile(mandate.profile_id, mandate.profile_hash);
        approversDecide = reviewNeedsAboveCapApprovers(mandate.above_cap_caps as Record<string, unknown> | undefined, executionContext, pinned.ok ? pinned.profile : null);
      }
      pendingApproversToStore = approversDecide ? derivedApproverIds : undefined;
      signedDeciderIds = derivedApproverIds;
    } else {
      // ── v0.7 (pre-0.8 Suveren shape) — unchanged.
      const requireEncrypted = process.env.SUVEREN_PROPOSALS_REQUIRE_ENCRYPTED === '1';
      if (requireEncrypted && (content === undefined || tool_args !== undefined)) {
        return NextResponse.json(
          {
            error: 'This Authority Server requires encrypted proposal content. Send `content`; do not send `tool_args`.',
            code: 'CONTENT_NOT_ENCRYPTED',
          },
          { status: 400 },
        );
      }
      if (content !== undefined) {
        const result = validateProposalContent(content);
        if (!result.ok) {
          return NextResponse.json(
            { error: result.error.message, code: result.error.code, field: result.error.field },
            { status: 400 },
          );
        }
        contentToStore = result.content;
        contentHashToStore = result.content.hash;
      } else {
        toolArgsToStore = (tool_args ?? {}) as Record<string, unknown>;
        contentHashToStore = computeToolArgsContentHash(toolArgsToStore);
      }
      // C1, v0.7: the deciders come from the mandate and the team's stored configuration, never from the body.
      if (mandate?.commitment_mode === 'review_above_cap' && Array.isArray(mandate.above_cap_approvers)) {
        pendingApproversToStore = mandate.above_cap_approvers.length > 0 ? [...mandate.above_cap_approvers] : undefined;
      } else if (record.aboveCap === true && Array.isArray(pending_domains) && pending_domains.length === 0) {
        // Only the above-cap path (a released gateway files it with an empty `pending_domains`). An ordinary review
        // proposal of the same mandate keeps no approvers, or the owner loses it from their queue and approvers
        // could commit without them.
        const configured = (await resolveProfileConfig(record.groupId, record.profileId)).config?.approvers ?? [];
        pendingApproversToStore = configured.length > 0 ? [...configured] : undefined;
      }
    }

    // Who may decide, before members awaiting re-confirmation are left out: these are readers too (their devices may hold wraps).
    readerCandidateIds = [...new Set([...(pendingApproversToStore ?? []), ...signedDeciderIds])];

    // Device keys: a gateway with a device chain adds `content.device_keys` (one wrap per active
    // device of each reader) and `content.context` (the card context, opaque). Read only with the flag on; with it
    // off both members are ignored as every unknown member of `content` is today. Every key id must be an active
    // device of a reader: the mandate owner, the submitting person, or a person who may decide.
    let deviceKeysToStore: Record<string, Wrap> | null = null;
    let contextToStore: string | null = null;
    if (deviceKeysEnabled() && content && typeof content === 'object' && !Array.isArray(content)) {
      const c = content as Record<string, unknown>;
      try {
        if (c.device_keys !== undefined) {
          deviceKeysToStore = deviceKeysOf(c.device_keys);
          const readerIds = new Set<string>([record.createdBy, auth.userId, ...readerCandidateIds]);
          if (typeof created_by === 'string') readerIds.add(created_by);
          await checkSubmittedWraps(deviceKeysToStore, readerIds);
        }
        if (c.context !== undefined) contextToStore = contextOf(c.context);
      } catch (e) {
        if (e instanceof DeviceRouteError) return errorResponse(e.status, { code: e.code, message: e.message, ...e.extra });
        throw e;
      }
    }

    // No new Personal proposals while the
    // mandate owner is active in a team. The authorization's OWN group
    // decides this, not the caller's workspace generically — a team member
    // acting on a teammate's mandate is a different question the existing
    // membership checks answer.
    const proposalGroup = await getGroup(record.groupId);
    if (proposalGroup) {
      const paused = await personalPausedError(proposalGroup, auth.userId);
      if (paused) {
        return NextResponse.json({ error: paused.message, code: paused.code }, { status: 403 });
      }
    }

    const deferredDomains = await getDeferredCommitmentDomains(authorization_id);

    const rawActionType: unknown = body.actionType ?? body.action_type;
    let actionTypeToStore: string | undefined;
    if (typeof rawActionType === 'string' && rawActionType.length > 0 && rawActionType.length <= 64) {
      const registry = (await resolveProfile(record.profileId))?.boundsSchema as { actionTypes?: unknown } | undefined;
      if (Array.isArray(registry?.actionTypes) && registry.actionTypes.includes(rawActionType)) actionTypeToStore = rawActionType;
    }

    // Approval window: 72h by default (a Friday-evening request survives the
    // weekend), capped at the earliest live attestation expiry — a proposal
    // must never outlive the grant it rides on.
    const now = Math.floor(Date.now() / 1000);
    const liveAttestations = await getAuthzAttestations(authorization_id);
    const expiresAt = computeProposalExpiry(now, liveAttestations.map(a => a.expiresAt));

    // A member awaiting re-confirmation (a new root DID) is no approver. If that empties the
    // list of an above-cap proposal, nobody could clear it: refused, never left to the owner.
    if (pendingApproversToStore && pendingApproversToStore.length > 0) {
      const eligible = await eligibleApproverIds(record.groupId, pendingApproversToStore);
      if (eligible.length === 0) {
        return errorResponse(403, { code: 'APPROVAL_IMPOSSIBLE', message: "Nobody who is still in the team can approve this. The team admin adds an approver in the team's settings.", field: 'pending_approvers' }); // approved 2026-12-23
      }
      // v0.8 (owner's decision 2026-12-23, "Cora can still approve"): someone who left, was removed or is disabled never counts as a
      // decider, but the request still goes to the people who remain while enough of them remain for the count the mandate signs
      // (never the mandate's owner or the filer). With fewer, nobody could clear it as the mandate was given: the mandate has to be
      // given again. (Nobody at all left is the refusal above.)
      if (mandate && proposalGroup && !proposalGroup.isPersonal) {
        // the count the mandate signs (v0.8), or the team's setting for a 0.7 mandate (which signs none)
        const teamApprovals = (await resolveProfileConfig(record.groupId, record.profileId)).config?.approvals;
        const needed = v08
          ? (typeof mandate.above_cap_approvals === 'number' && mandate.above_cap_approvals >= 1 ? mandate.above_cap_approvals : 1)
          : (teamApprovals ?? 1);
        const counting = eligible.filter((id) => id !== record.createdBy && id !== auth.userId);
        if (counting.length < needed) {
          return errorResponse(400, {
            code: 'PROPOSAL_APPROVERS_INVALID',
            message: "The people who may approve this have changed since the mandate was given. Nothing was filed. Give the mandate again so it names the current approvers.", // approved 2026-12-23
            field: 'pending_approvers',
          });
        }
      }
      pendingApproversToStore = eligible;
    }

    const proposal = await createProposal({
      authorizationId: authorization_id,
      profileId: profile_id,
      path: path ?? profile_id,
      // C1: a domain is never named by the caller. The gateway either asks for the mandate's own deferred
      // domains (absent, or a non-empty list) or for none (an empty list, the above-cap path).
      // Group roles, rule 7: under a v0.8 `review` mandate every action waits for its owner, whatever the caller asks.
      pendingDomains: (v08 && mandate?.commitment_mode === 'review') || pending_domains === undefined || (Array.isArray(pending_domains) && pending_domains.length > 0) ? deferredDomains ?? [] : [],
      tool,
      toolArgs: toolArgsToStore,
      content: contentToStore,
      contentHash: contentHashToStore,
      executionContext,
      expiresAt,
      // Above-cap approver routing fields (optional).
      ...(pendingApproversToStore ? { pendingApprovers: pendingApproversToStore } : {}),
      // `created_by` may name only the caller or the mandate's owner. Released
      // gateways send the mandate owner (also from a team member's gateway), and
      // that keeps working unchanged; any other account in the body is replaced
      // by the caller, so nobody can file a proposal in a third person's name.
      ...(typeof created_by === 'string'
        ? { createdBy: created_by === auth.userId || created_by === record.createdBy ? created_by : auth.userId }
        : {}),
      // Kept for device decisions: they sign the action type. Only a
      // value the mandate's profile registers is stored; anything else is dropped here
      // (the submission itself is unchanged), and a device decision on such a proposal
      // is then refused as ACTION_TYPE_UNKNOWN.
      ...(actionTypeToStore ? { actionType: actionTypeToStore } : {}),
      submittedBy: auth.userId,
      ...(deviceKeysToStore ? { contentDeviceKeys: deviceKeysToStore } : {}),
      ...(contextToStore ? { contentContext: contextToStore } : {}),
    });

    // Notifications: tell the phones that hold a wrap of it (never fails the submission; flag off or no VAPID key: nothing).
    if (deviceKeysToStore) await notifyWaitingProposal(proposal.id, Object.keys(deviceKeysToStore));

    return NextResponse.json({ proposal }, { status: 201 });
  } catch (error) {
    if (error instanceof AuthError) return authErrorResponse(error);
    console.error('[SP] Create proposal error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}

export async function GET(request: NextRequest) {
  await ensureInit();
  // Retention: the lazy sweep; a no-op with the switch off, at most once a minute.
  await maybeApplyProposalRetention();

  try {
    const auth = await requireAuth(request);

    const url = new URL(request.url);
    const domain = url.searchParams.get('domain');
    const status = url.searchParams.get('status');
    const approver = url.searchParams.get('approver');
    const creator = url.searchParams.get('creator');

    // Every list a gateway
    // uses is scoped to the caller's ACTIVE workspace (its active team, else
    // Personal) — see lib/active-workspace.ts's header for why this is
    // defence-in-depth rather than the primary control.
    const activeWorkspace = await getActiveWorkspace(auth.userId);

    if (status === 'committed') {
      const { getCommittedProposals } = await import('@/lib/proposal-store');
      const proposals = await getCommittedProposals(auth.userId, activeWorkspace.group.id);
      return NextResponse.json({ proposals: await withDeviceDecisions(auth, proposals) });
    }

    if (status === 'rejected') {
      const { getRejectedProposalsForCaller } = await import('@/lib/proposal-store');
      const proposals = await getRejectedProposalsForCaller(auth.userId, undefined, activeWorkspace.group.id);
      return NextResponse.json({ proposals: await withDeviceDecisions(auth, proposals) });
    }

    // GET /api/proposals?approver=me — proposals awaiting the
    // caller's approval. WS2 follow-up: scoped to the active workspace AND
    // active group membership (getProposalsForApprover's own join) — a
    // former team member no longer sees that team's approver entries.
    if (approver === 'me') {
      if (await awaitingReconfirmation(activeWorkspace.group.id, auth.userId)) {
        return errorResponse(403, { code: 'APPROVER_RECONFIRMATION_REQUIRED', message: await reconfirmationMessage(activeWorkspace.group.id, auth.userId) });
      }
      const proposals = await getProposalsForApprover(auth.userId, activeWorkspace.group.id);
      return NextResponse.json({ proposals: await withDeviceDecisions(auth, await withMandateEnded(proposals)) });
    }

    // suveren-gateway#119: GET /api/proposals?creator=me — the caller's own
    // still-pending proposals, scoped to the active workspace exactly
    // like every other list mode here. See getProposalsCreatedByCaller's
    // doc comment for why this is strictly created_by = caller, not the
    // OR-with-mandate-owner rule the committed/rejected filters use.
    if (creator === 'me') {
      const proposals = await getProposalsCreatedByCaller(auth.userId, activeWorkspace.group.id);
      return NextResponse.json({ proposals: await withDeviceDecisions(auth, await withMandateEnded(proposals)) });
    }

    // Device keys: `readable=me` lists the open proposals that hold a wrap for an active device of
    // the caller, for the re-wrap to a device added later. Only with the switch on; off, the parameter is unknown, as
    // today. A new filter, so the lists released gateways read keep their shapes and contents.
    if (url.searchParams.get('readable') === 'me' && deviceKeysEnabled()) {
      const { getProposalsReadableByCaller } = await import('@/lib/proposal-store');
      const proposals = await getProposalsReadableByCaller(auth.userId, activeWorkspace.group.id);
      return NextResponse.json({ proposals: await withDeviceDecisions(auth, await withMandateEnded(proposals)) });
    }

    if (!domain) {
      return NextResponse.json({ error: 'Missing query parameter: domain, status, approver, or creator' }, { status: 400 });
    }

    // Scoped to groups the caller belongs to AND the active workspace —
    // see getProposalsByDomainForMember.
    const proposals = await getProposalsByDomainForMember(domain, auth.userId, activeWorkspace.group.id);
    // `status=all` (the gateway's All view): pending plus the proposals DECIDED
    // in the last 7 days, so a person sees what they rejected / sent back /
    // replaced, as stored. Default: pending only, as before.
    if (status === 'all') {
      const cutoff = Math.floor(Date.now() / 1000) - 7 * 24 * 60 * 60;
      // 2026-10-12 fix: `refusal.at` (a bound refused by the AS after
      // approval — see docs/architecture.md §3.4) is checked FIRST — a
      // refused proposal has neither `approverRejectedBy` nor `rejectedBy`
      // (it was never a human decision), so without this the fallback below
      // read as the COMMIT time, not when it was actually refused.
      const decidedAt = (p: (typeof proposals)[number]) =>
        p.refusal?.at ?? p.approverRejectedBy?.at ?? p.rejectedBy?.at ?? Math.max(0, ...Object.values(p.committedBy ?? {}).map((c) => c.at));
      const recent = proposals.filter((p) => p.status === 'pending' || decidedAt(p) >= cutoff);
      return NextResponse.json({ proposals: await withDeviceDecisions(auth, await withMandateEnded(recent)) });
    }
    const pending = proposals.filter(p => p.status === 'pending');

    return NextResponse.json({ proposals: await withDeviceDecisions(auth, await withMandateEnded(pending)) });
  } catch (error) {
    if (error instanceof AuthError) return authErrorResponse(error);
    // Self-hosted (team only): an account its administrator removed from the team has no workspace.
    if (isOneCompany && error instanceof NoActiveWorkspaceError) {
      return NextResponse.json({ error: TEAM_ONLY_TEXT.noTeam, code: NO_TEAM }, { status: 403 });
    }
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
