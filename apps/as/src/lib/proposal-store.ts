/**
 * Proposal Store — deferred commitment proposals for per-action review.
 * Postgres (`proposals` table). See docs/data-model.md.
 *
 * When an agent calls a tool and the authorization has deferred commitment
 * domains, the gateway creates a proposal here. Domain owners review and
 * commit (or reject) each proposal individually.
 *
 * C3/C4 fix (docs/conformance-detail.md): the resolve/approve/reject routes
 * used to do getProposal → check status → updateProposal with no
 * compare-and-set, so two concurrent transitions could both be answered 200.
 * `casCommitDomain` / `casRejectDomain` / `casApprove` / `casReject` below are
 * single UPDATE statements guarded by `WHERE status = 'pending'` (and, for
 * approve, `AND NOT (approved_by ? userId)`), so exactly one concurrent
 * caller's WHERE clause matches — Postgres's row-level locking serializes the
 * rest, and each one re-evaluates the guard against the now-committed row.
 */

import { randomUUID } from 'crypto';
import { sql, type RawBuilder } from 'kysely';
import { getDb, type Executor } from './db';
import { deleteEndedContent } from './device-keys/proposal-retention';
import {
  computeToolArgsContentHash,
  isReaderDid,
  PROPOSAL_CONTENT_ALG,
  PROPOSAL_CONTENT_VERSION,
  type NoteEncrypted,
  type ProposalContent,
  type ProposalContentKeyEntry,
} from './proposal-content';

export type { ProposalContent, NoteEncrypted, ProposalContentKeyEntry } from './proposal-content';

/**
 * The ways a proposal can end without executing (RJ1, 2026-10-11; `withdrawn`
 * added for suveren-gateway#119). `rejected` is the default for both `reject`
 * routes and for every row written before this field existed — `outcomeOf`
 * below is the single place that applies that default; the stored jsonb
 * itself is never rewritten. `withdrawn` is never accepted as client input
 * (see `validateOutcomeNote`'s OUTCOMES list, which deliberately omits it) —
 * it is set only by `casWithdraw`, so a reader can always tell "the proposer
 * backed out" apart from an actual reject/change_needed/replaced decision by
 * someone else.
 */
export type ProposalOutcome = 'rejected' | 'change_needed' | 'replaced' | 'withdrawn';

/** A domain or approver rejection — PE1 adds `noteEncrypted` (G5) alongside
 * the plaintext `note`: exactly one of the two is ever present. */
interface RejectionDetail {
  at: number;
  outcome?: ProposalOutcome;
  note?: string;
  noteEncrypted?: NoteEncrypted;
}

/**
 * A terminal AS refusal of an APPROVED proposal's ticket — a bound exceeded
 * (or any other refusal discovered after the committed→executed transition
 * point) — distinct from `RejectionDetail`, which is a HUMAN decision made
 * before commit. `code`/`message` mirror the StructuredError the ticket
 * route returned to the caller at the moment of refusal, so a later reader
 * (another device, `check-pending-commitments`) sees exactly what happened,
 * not a re-derived guess.
 */
export interface ProposalRefusal {
  code: string;
  message: string;
  at: number;
  /**
   * The structured facts of the refusal, copied from the ticket route's error
   * so a reader can show "5 of 5" without parsing the English message. All
   * optional: rows written before this change have none, and not every
   * refusal has them. `field` is the bound (e.g. "send_daily_max"),
   * `expected` its limit, `actual` the value that was asked for / counted.
   */
  field?: string;
  expected?: unknown;
  actual?: unknown;
}

/**
 * One entry per DECISION,
 * not per proposal — a multi-party proposal (resolve's pendingDomains, or
 * review_above_cap's pendingApprovers) can have several decisions before it
 * reaches a terminal state, each read at a different time and able to show
 * different history. `hash` is the fingerprint only (`sha256:<64 hex>`,
 * validated by `proposal-content.ts`'s `validateShownHash`); `by` is who
 * decided, `at` the unix-seconds clock already used everywhere else in this
 * store (committedBy/approvedBy/rejectedBy all use unix seconds, not ISO —
 * kept consistent rather than introducing a second time format here).
 */
export interface ShownHashEntry {
  hash: string;
  by: string;
  at: number;
}

/**
 * Keyed the SAME way the proposal already records who decided: by `domain`
 * for the resolve flow (matches `committedBy`/`rejectedBy`'s own key), by
 * `userId` for the above-cap approve/reject flow (matches `approvedBy`/
 * `approverRejectedBy`'s own key) — see `shownHashKey` below. A
 * `review_above_cap` mandate's `deferredCommitmentDomains` is populated
 * alongside its `above_cap_approvers` (mandate route), so a single proposal
 * CAN in principle carry both a pending domain and pending approvers; the
 * `domain:`/`approver:` prefix keeps the two id spaces from ever colliding
 * in this one map, even though in practice a domain name and a userId are
 * rarely the same string.
 */
export type ShownHashes = Record<string, ShownHashEntry>;

/** Builds the prefixed key `shownHashKey` — see `ShownHashes`'s doc comment.
 * Exported so tests (and any other reader that needs to look a specific
 * decision up) build the same key this module does, rather than
 * hardcoding the `"domain:"`/`"approver:"`/`"proposer:"` prefix.
 * `'proposer'` (suveren-gateway#119's withdraw) keys by the SAME userId a
 * `'approver'` entry would use, which is exactly why the two need separate
 * prefixes: a proposer who withdraws is, by TR5, never also in
 * `pendingApprovers` for the SAME proposal, but nothing stops the two
 * prefixes' id spaces from colliding in principle. */
export function shownHashKey(kind: 'domain' | 'approver' | 'proposer', id: string): string {
  return `${kind}:${id}`;
}

/**
 * A withdrawal — the proposal's OWN CREATOR declining to pursue their own
 * still-pending proposal (suveren-gateway#119). Distinct from
 * `RejectionDetail`: it is not an approver's or a domain owner's decision,
 * so it is never counted as one and is recorded on its own `withdrawn_by`
 * column — `note`/`noteEncrypted` follow the same "exactly one of the two"
 * rule as every other decision in this file.
 */
export interface WithdrawalDetail {
  userId: string;
  at: number;
  note?: string;
  noteEncrypted?: NoteEncrypted;
}

/**
 * The `shown_hashes` value expression every CAS decision function below
 * embeds in its own UPDATE's SET clause. `shownHash === undefined` (nothing
 * sent — an older gateway, or a later decider in a multi-party flow who
 * omits it) leaves the map exactly as it is. Otherwise: first write wins
 * per KEY — a repeat decision under the same key (the same domain calling
 * resolve-commit twice before every domain has committed is the one
 * reachable case; the approve route already refuses a repeat by the same
 * user before this is ever called) must never silently replace evidence —
 * "decisions are final" is the same reasoning the refused-proposal state
 * (migration 010) and the content-hash mismatch check both already rest on.
 */
function shownHashesMerge(key: string, shownHash: string | undefined, by: string, at: number): RawBuilder<unknown> {
  if (shownHash === undefined) return sql`shown_hashes`;
  const entry = JSON.stringify({ hash: shownHash, by, at });
  // `${key}::text` is cast explicitly on both uses — jsonb_build_object's
  // first argument is typed "any", so Postgres cannot infer the parameter's
  // type from that position alone, and reusing the same bound parameter in
  // the `?` operator too (ambiguous between the two) makes planning fail
  // outright with "could not determine data type of parameter" otherwise.
  return sql`
    case
      when coalesce(shown_hashes, '{}'::jsonb) ? ${key}::text then coalesce(shown_hashes, '{}'::jsonb)
      else coalesce(shown_hashes, '{}'::jsonb) || jsonb_build_object(${key}::text, ${entry}::jsonb)
    end
  `;
}

export interface Proposal {
  id: string;
  authorizationId: string;
  profileId: string;
  path: string;
  pendingDomains: string[];
  committedBy: Record<string, { userId: string; at: number }>;
  rejectedBy: (RejectionDetail & { domain: string; userId: string }) | null;
  tool: string;
  /**
   * The readable arguments — null for a row whose content is encrypted
   * (PE1: `content` carries it instead). Legacy rows (created before PE1, or
   * by a gateway that has not switched to encryption) keep this populated.
   */
  toolArgs: Record<string, unknown> | null;
  /**
   * The encrypted content envelope — null for a legacy plaintext row. Never
   * decrypted or inspected by the AS; `content.hash` mirrors `contentHash`.
   */
  content: ProposalContent | null;
  /**
   * The content fingerprint — ALWAYS present (computed from `toolArgs` at
   * write time for a legacy row, carried verbatim from `content.hash` for an
   * encrypted one), so a caller can match on it regardless of which shape
   * this row is.
   */
  contentHash: string;
  executionContext: Record<string, string | number>;
  status: 'pending' | 'committed' | 'rejected' | 'expired' | 'executed' | 'refused';
  executionResult: unknown | null;
  createdAt: number;
  expiresAt: number;
  pendingApprovers?: string[];
  approvedBy?: Record<string, { receiptId: string; at: number }>;
  approverRejectedBy?: RejectionDetail & { userId: string; reason?: string };
  createdBy?: string;
  /** Set iff status === 'refused' — see ProposalRefusal's doc comment. */
  refusal?: ProposalRefusal | null;
  /** Set iff the proposal's own creator withdrew it (suveren-gateway#119) —
   * see `WithdrawalDetail`'s doc comment. Status is 'rejected' either way;
   * this is what tells a reader it was the proposer, not an approver or
   * domain owner, who ended it. */
  withdrawnBy?: WithdrawalDetail;
  /**
   * One entry per decision
   * — see `ShownHashes`'s doc comment for the key scheme. Never content,
   * only `sha256:<hex>` per entry — the AS stores it, never compares it to
   * anything. `undefined`/empty for an older gateway that sends none, or a
   * row created before this field existed.
   */
  shownHashes?: ShownHashes;
}

interface ProposalRow {
  id: string;
  authorization_id: string;
  profile_id: string;
  path: string;
  pending_domains: string[];
  committed_by: Record<string, { userId: string; at: number }>;
  rejected_by: (RejectionDetail & { domain: string; userId: string }) | null;
  tool: string;
  tool_args: Record<string, unknown> | null;
  content_ciphertext: string | null;
  content_keys: Record<string, ProposalContentKeyEntry> | null;
  content_unreadable: string[] | null;
  content_hash: string | null;
  execution_context: Record<string, string | number>;
  status: string;
  execution_result: unknown | null;
  created_at: number;
  expires_at: number;
  pending_approvers: string[] | null;
  approved_by: Record<string, { receiptId: string; at: number }> | null;
  approver_rejected_by: (RejectionDetail & { userId: string; reason?: string }) | null;
  created_by: string | null;
  refusal: ProposalRefusal | null;
  shown_hashes: ShownHashes | null;
  withdrawn_by: WithdrawalDetail | null;
}

/**
 * The effective outcome of a rejected proposal. Rows written before this
 * field existed (and system-initiated rejections — member left, authority
 * deleted — which never set it) carry no `outcome`; per the RJ1 contract
 * those are read as `rejected`. Returns `undefined` for a proposal that was
 * never rejected at all (still pending/committed/etc., or `rejectedBy` and
 * `approverRejectedBy` both null).
 */
export function outcomeOf(p: Proposal): ProposalOutcome | undefined {
  if (p.withdrawnBy) return 'withdrawn';
  const stored = p.rejectedBy?.outcome ?? p.approverRejectedBy?.outcome;
  if (stored) return stored;
  return p.rejectedBy || p.approverRejectedBy ? 'rejected' : undefined;
}

function fromRow(row: ProposalRow): Proposal {
  // `content_hash` is set at write time for every row created since
  // this migration (encrypted or legacy — see createProposal). A row from
  // before PE1 existed has it null; compute the same fingerprint the AS
  // would have stored had this code existed then, so an old row is matched
  // identically to a new one rather than exposed as a hole in the contract.
  const contentHash = row.content_hash ?? computeToolArgsContentHash(row.tool_args ?? {});
  const content: ProposalContent | null =
    row.content_ciphertext !== null
      ? {
          v: PROPOSAL_CONTENT_VERSION,
          alg: PROPOSAL_CONTENT_ALG,
          ciphertext: row.content_ciphertext,
          keys: row.content_keys ?? {},
          hash: contentHash,
          // v0.8 envelope (protocol.md → Proposals, rule 2): readers are the
          // DID-named part of the key set (the row may also carry the same
          // wraps by account id for 0.40 gateways — proposals route);
          // `unreadable` the signed deciders without a reader key.
          ...(row.content_unreadable !== null && row.content_unreadable !== undefined
            ? { readers: Object.keys(row.content_keys ?? {}).filter(isReaderDid), unreadable: row.content_unreadable }
            : {}),
        }
      : null;
  return {
    id: row.id,
    authorizationId: row.authorization_id,
    profileId: row.profile_id,
    path: row.path,
    pendingDomains: row.pending_domains,
    committedBy: row.committed_by,
    rejectedBy: row.rejected_by,
    tool: row.tool,
    toolArgs: row.tool_args,
    content,
    contentHash,
    executionContext: row.execution_context,
    status: row.status as Proposal['status'],
    executionResult: row.execution_result,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    pendingApprovers: row.pending_approvers ?? undefined,
    approvedBy: row.approved_by ?? undefined,
    approverRejectedBy: row.approver_rejected_by ?? undefined,
    createdBy: row.created_by ?? undefined,
    refusal: row.refusal ?? undefined,
    shownHashes: row.shown_hashes ?? undefined,
    withdrawnBy: row.withdrawn_by ?? undefined,
  };
}

// ─── Approval window & retention ──────────────────────────────────────────────

/**
 * How long a proposal waits for human approval. 72h so a Friday-evening
 * request survives the weekend.
 */
export const PROPOSAL_APPROVAL_WINDOW_SECONDS = 72 * 3600;

/** Unused by retention (kept for compat with computeProposalExpiry's callers). Rows stay; with SUVEREN_DEVICE_KEYS=on their content is deleted when they end (device-keys/proposal-retention.ts). */
export const PROPOSAL_RETENTION_SECONDS = 7 * 24 * 3600;

/**
 * A proposal's approval deadline: the default window, capped at the earliest
 * live attestation expiry — a proposal must never outlive the grant it rides on.
 */
export function computeProposalExpiry(now: number, attestationExpiries: number[]): number {
  const grantCap = attestationExpiries.length > 0 ? Math.min(...attestationExpiries) : Number.POSITIVE_INFINITY;
  return Math.min(now + PROPOSAL_APPROVAL_WINDOW_SECONDS, grantCap);
}

// ─── Public API ───────────────────────────────────────────────────────────────

export function createProposalId(): string {
  return randomUUID().replace(/-/g, '').slice(0, 12);
}

/**
 * `content`/`contentHash` are OPTIONAL on the way in: a caller that
 * omits both (every pre-PE1 store-level test, and any future direct store
 * caller that only deals in plaintext) gets `content: null` and a
 * `contentHash` computed here from `toolArgs` — the same fallback `fromRow`
 * applies when reading a row written before this existed. The route
 * (POST /api/proposals) is what actually decides, from the wire body,
 * whether this is an encrypted or a legacy create — this function just
 * persists whatever it is given.
 */
export async function createProposal(
  data: Omit<Proposal, 'id' | 'committedBy' | 'rejectedBy' | 'status' | 'executionResult' | 'createdAt' | 'approvedBy' | 'approverRejectedBy' | 'content' | 'contentHash'> & {
    content?: ProposalContent | null;
    contentHash?: string;
    /** Device keys: one wrap per active device of each reader, and the card context (both opaque). Null/absent for a gateway without a chain. */
    contentDeviceKeys?: Record<string, ProposalContentKeyEntry> | null;
    contentContext?: string | null;
    /** The action type the gateway sent beside the proposal; kept for device decisions (4.2), never read back into a response. */
    actionType?: string;
    /** C7: the authenticated account that filed it (`createdBy` is what the gateway named). Never read back into a response. */
    submittedBy?: string;
  },
): Promise<Proposal> {
  const id = createProposalId();
  const now = Math.floor(Date.now() / 1000);
  const hasApprovers = !!data.pendingApprovers && data.pendingApprovers.length > 0;
  const content = data.content ?? null;
  const contentHash = data.contentHash ?? (data.toolArgs !== null ? computeToolArgsContentHash(data.toolArgs) : undefined);
  if (contentHash === undefined) {
    // Defensive: a caller that sends encrypted content (toolArgs: null) MUST
    // also send its hash — there is nothing else to fingerprint it from.
    throw new Error('createProposal: contentHash is required when toolArgs is null');
  }

  await sql`
    insert into proposals (
      id, authorization_id, profile_id, path, pending_domains, committed_by, rejected_by,
      tool, tool_args, content_ciphertext, content_keys, content_unreadable, content_hash, execution_context, status,
      execution_result, created_at, expires_at,
      pending_approvers, approved_by, approver_rejected_by, created_by, withdrawn_by, action_type,
      content_device_keys, content_context, submitted_by
    ) values (
      ${id}, ${data.authorizationId}, ${data.profileId}, ${data.path}, ${data.pendingDomains},
      '{}'::jsonb, null, ${data.tool},
      ${data.toolArgs !== null ? JSON.stringify(data.toolArgs) : null}::jsonb,
      ${content?.ciphertext ?? null},
      ${content ? JSON.stringify(content.keys) : null}::jsonb,
      ${content?.unreadable ? JSON.stringify(content.unreadable) : null}::jsonb,
      ${contentHash},
      ${JSON.stringify(data.executionContext)}::jsonb,
      'pending', null, ${now}, ${data.expiresAt},
      ${data.pendingApprovers ? JSON.stringify(data.pendingApprovers) : null}::jsonb,
      ${hasApprovers ? '{}' : null}::jsonb,
      null, ${data.createdBy ?? null}, null, ${data.actionType ?? null},
      ${data.contentDeviceKeys ? JSON.stringify(data.contentDeviceKeys) : null}::jsonb, ${data.contentContext ?? null},
      ${data.submittedBy ?? null}
    )
  `.execute(getDb());

  return (await getProposal(id))!;
}

/**
 * Read-side expiry rollover: a pending proposal past its deadline reads as
 * 'expired'. Never persisted; every reader derives the same answer from the
 * same clock.
 */
function withExpiryRollover(p: Proposal, now: number): Proposal {
  if (p.status === 'pending' && p.expiresAt < now) return { ...p, status: 'expired' };
  return p;
}

/** C7: who filed the proposal (the authenticated caller), or null for a row filed before this was kept. Deliberately not part of `Proposal`. */
export async function getProposalSubmitter(id: string, trx: Executor = getDb()): Promise<string | null> {
  const { rows } = await sql<{ submitted_by: string | null }>`select submitted_by from proposals where id = ${id}`.execute(trx);
  return rows[0]?.submitted_by ?? null;
}

/** The action type stored at submission (device keys 4.2), or null for a proposal that has none. Deliberately not part of `Proposal`. */
export async function getProposalActionType(id: string, trx: Executor = getDb()): Promise<string | null> {
  const { rows } = await sql<{ action_type: string | null }>`select action_type from proposals where id = ${id}`.execute(trx);
  return rows[0]?.action_type ?? null;
}

export async function getProposal(id: string, trx: Executor = getDb()): Promise<Proposal | null> {
  const now = Math.floor(Date.now() / 1000);
  const { rows } = await sql<ProposalRow>`select * from proposals where id = ${id}`.execute(trx);
  return rows[0] ? withExpiryRollover(fromRow(rows[0]), now) : null;
}

/**
 * Full-row overwrite. Used only by non-racing, single-actor callers (delete
 * authorization's auto-reject, member-removal side effects, and the
 * store-level tests that build fixture state directly). Route handlers that
 * face concurrent callers use the CAS functions below instead.
 *
 * Device keys (retention): it never writes the encrypted content
 * (`content_ciphertext`, `content_keys`, `content_unreadable`) back. Only
 * `createProposal` writes it and only the retention paths clear it, so a caller
 * holding a copy read before the content was deleted cannot restore it. When
 * the write ends the proposal, its content goes in the same transaction.
 */
export async function updateProposal(proposal: Proposal): Promise<void> {
  await getDb().transaction().execute(async (trx) => {
  await sql`
    update proposals set
      authorization_id = ${proposal.authorizationId}, profile_id = ${proposal.profileId}, path = ${proposal.path},
      pending_domains = ${proposal.pendingDomains}, committed_by = ${JSON.stringify(proposal.committedBy)}::jsonb,
      rejected_by = ${proposal.rejectedBy ? JSON.stringify(proposal.rejectedBy) : null}::jsonb,
      tool = ${proposal.tool},
      tool_args = ${proposal.toolArgs !== null ? JSON.stringify(proposal.toolArgs) : null}::jsonb,
      content_hash = ${proposal.contentHash},
      execution_context = ${JSON.stringify(proposal.executionContext)}::jsonb, status = ${proposal.status},
      execution_result = ${proposal.executionResult !== null && proposal.executionResult !== undefined ? JSON.stringify(proposal.executionResult) : null}::jsonb,
      expires_at = ${proposal.expiresAt},
      pending_approvers = ${proposal.pendingApprovers ? JSON.stringify(proposal.pendingApprovers) : null}::jsonb,
      approved_by = ${proposal.approvedBy ? JSON.stringify(proposal.approvedBy) : null}::jsonb,
      approver_rejected_by = ${proposal.approverRejectedBy ? JSON.stringify(proposal.approverRejectedBy) : null}::jsonb,
      created_by = ${proposal.createdBy ?? null},
      refusal = ${proposal.refusal ? JSON.stringify(proposal.refusal) : null}::jsonb,
      shown_hashes = ${proposal.shownHashes ? JSON.stringify(proposal.shownHashes) : null}::jsonb,
      withdrawn_by = ${proposal.withdrawnBy ? JSON.stringify(proposal.withdrawnBy) : null}::jsonb
    where id = ${proposal.id}
  `.execute(trx);
  await deleteEndedContent([proposal.id], trx);
  });
}

/**
 * Pending-domain listing for a CALLER: only proposals whose authorization belongs
 * to a group the caller is an active member of. A domain name alone is not a
 * scope — every personal workspace uses 'owner', so filtering by name returned
 * every personal user's proposals (contents included) to anyone who asked for
 * `?domain=owner`. Same membership rule the resolve route enforces.
 */
/**
 * `activeGroupId`: when supplied, also
 * requires the proposal's authorization to belong to that group — the
 * gateway-facing caller passes its own active workspace (see
 * `lib/active-workspace.ts`), so a team member's key never lists a Personal
 * proposal, or vice versa. Optional (defaults to no extra filter) so direct
 * store-level callers that predate WS2 are unaffected.
 */
export async function getProposalsByDomainForMember(
  domain: string,
  userId: string,
  activeGroupId?: string,
): Promise<Proposal[]> {
  const now = Math.floor(Date.now() / 1000);
  // C7: a member sees a proposal in this list only if they may act on it — they hold the domain asked for
  // (their own account id, or a domain the group gave them), or they filed it, own the mandate, or are one
  // of its named approvers. Asking for another member's domain returns nothing of theirs.
  const group = activeGroupId ? sql`and a.group_id = ${activeGroupId}` : sql``;
  const { rows } = await sql<ProposalRow>`
    select p.* from proposals p
    join authorizations a on a.authorization_id = p.authorization_id
    join group_members m on m.group_id = a.group_id and m.user_id = ${userId}
    where ${domain} = any(p.pending_domains)
      and coalesce(m.status, 'active') <> 'disabled'
      ${group}
      and (
        ${domain} = ${userId}
        or coalesce(m.domains, '[]'::jsonb) ? ${domain}
        or p.created_by = ${userId}
        or p.submitted_by = ${userId}
        or a.created_by = ${userId}
        or coalesce(p.pending_approvers, '[]'::jsonb) @> ${JSON.stringify([userId])}::jsonb
      )
    order by p.created_at desc limit 50
  `.execute(getDb());
  return rows.map((r) => withExpiryRollover(fromRow(r), now));
}

/** Server-internal only (callers filter by authorization) — never expose: a domain name is not a scope. */
export async function getProposalsByDomain(domain: string): Promise<Proposal[]> {
  const now = Math.floor(Date.now() / 1000);
  const { rows } = await sql<ProposalRow>`
    select * from proposals where ${domain} = any(pending_domains) order by created_at desc limit 50
  `.execute(getDb());
  return rows.map((r) => withExpiryRollover(fromRow(r), now));
}

/**
 * Atomic `committed → executed` state transition — the CAS the receipt route
 * relies on so two concurrent receipt requests for one proposal cannot both
 * get a receipt.
 */
export async function executeProposalAtomic(
  proposalId: string,
  trx: Executor = getDb(),
): Promise<
  | { ok: true; proposal: Proposal }
  | { ok: false; reason: 'not_found' | 'not_committed'; actualStatus?: Proposal['status'] }
> {
  const { rows } = await sql<ProposalRow>`
    update proposals set status = 'executed' where id = ${proposalId} and status = 'committed' returning *
  `.execute(trx);

  if (rows.length > 0) {
    // Retention: the proposal ended here, so its content goes in the same transaction.
    await deleteEndedContent([proposalId], trx);
    return { ok: true, proposal: fromRow(rows[0]) };
  }

  const current = await getProposal(proposalId, trx);
  if (!current) return { ok: false, reason: 'not_found' };
  return { ok: false, reason: 'not_committed', actualStatus: current.status };
}

/**
 * Atomic `committed → refused` state transition (2026-10-12 fix). The ticket
 * route's cumulative/bounds checks run AFTER a proposal is matched but
 * BEFORE `executeProposalAtomic` is now ever called — a refusal discovered
 * there (a bound exceeded, or any other refusal) lands HERE instead,
 * recording the exact code/message the caller was told. `committed` is the
 * only status this CAS leaves — a proposal that is already `executed` or
 * `refused` (a concurrent racer won first) is left untouched; the caller's
 * own refusal response still stands for the request it answers.
 *
 * Guarded the same way as `executeProposalAtomic`: `WHERE status =
 * 'committed'` is a single UPDATE, so a concurrent racer's row-level lock on
 * this exact proposal row serializes the two — whichever commits second
 * finds 0 rows and reads back the real terminal state instead of
 * clobbering it.
 */
export async function refuseProposalAtomic(
  proposalId: string,
  refusal: Omit<ProposalRefusal, 'at'>,
  trx: Executor = getDb(),
): Promise<
  | { ok: true; proposal: Proposal }
  | { ok: false; reason: 'not_found' | 'not_committed'; actualStatus?: Proposal['status'] }
> {
  const at = Math.floor(Date.now() / 1000);
  const payload = JSON.stringify({ ...refusal, at });
  const { rows } = await sql<ProposalRow>`
    update proposals set status = 'refused', refusal = ${payload}::jsonb
    where id = ${proposalId} and status = 'committed'
    returning *
  `.execute(trx);

  if (rows.length > 0) {
    // Retention: the proposal ended here, so its content goes in the same transaction.
    await deleteEndedContent([proposalId], trx);
    return { ok: true, proposal: fromRow(rows[0]) };
  }

  const current = await getProposal(proposalId, trx);
  if (!current) return { ok: false, reason: 'not_found' };
  return { ok: false, reason: 'not_committed', actualStatus: current.status };
}

/**
 * Atomic `pending → refused` transition: a proposal that can never be approved
 * because its mandate is dead (revoked or expired). The commit / approve
 * routes call this at the moment they refuse for that reason, so the proposal
 * leaves every queue with the reason on it instead of waiting for ever.
 *
 * Same shape and guard style as `refuseProposalAtomic`, for the other
 * status: `pending` is the only status this CAS leaves, so a proposal already
 * decided by a concurrent caller is left as it is.
 */
export async function refusePendingProposalAtomic(
  proposalId: string,
  refusal: Omit<ProposalRefusal, 'at'>,
  trx: Executor = getDb(),
): Promise<
  | { ok: true; proposal: Proposal }
  | { ok: false; reason: 'not_found' | 'not_pending'; actualStatus?: Proposal['status'] }
> {
  const at = Math.floor(Date.now() / 1000);
  const payload = JSON.stringify({ ...refusal, at });
  const { rows } = await sql<ProposalRow>`
    update proposals set status = 'refused', refusal = ${payload}::jsonb
    where id = ${proposalId} and status = 'pending'
    returning *
  `.execute(trx);

  if (rows.length > 0) {
    // Retention: the proposal ended here, so its content goes in the same transaction.
    await deleteEndedContent([proposalId], trx);
    return { ok: true, proposal: fromRow(rows[0]) };
  }

  const current = await getProposal(proposalId, trx);
  if (!current) return { ok: false, reason: 'not_found' };
  return { ok: false, reason: 'not_pending', actualStatus: current.status };
}

/**
 * CAS: record a domain's commit (legacy pendingDomains flow). Guarded by
 * `status = 'pending'` — a concurrent commit/reject on the same proposal has
 * exactly one winner. Flips to 'committed' in the SAME statement once every
 * pending domain has committed AND, where the proposal also names above-cap
 * approvers (a v0.8 `review` mandate above the team's cap, Group roles rule 7),
 * `requiredApprovals` of them have approved (`casApprove` is the other half).
 * `requiredApprovals` is the caller's (the resolve route), counted as
 * `casApprove` counts; it is not read when the proposal names no approvers.
 * The default (1) never commits a proposal that names approvers without one.
 *
 * `shownHash`: optional,
 * recorded under this DOMAIN's key in `shown_hashes` — see
 * `shownHashesMerge`'s doc comment for the first-write-wins rule.
 */
export async function casCommitDomain(
  proposalId: string,
  domain: string,
  userId: string,
  shownHash?: string,
  trx: Executor = getDb(),
  requiredApprovals = 1,
): Promise<{ ok: true; proposal: Proposal } | { ok: false; actual: Proposal | null }> {
  const at = Math.floor(Date.now() / 1000);
  const entry = JSON.stringify({ [domain]: { userId, at } });
  const { rows } = await sql<ProposalRow>`
    update proposals
    set
      committed_by = committed_by || ${entry}::jsonb,
      status = case
        when not exists (
          select 1 from unnest(pending_domains) d
          where not ((committed_by || ${entry}::jsonb) ? d)
        ) and (
          jsonb_array_length(coalesce(pending_approvers, '[]'::jsonb)) = 0
          or (select count(*) from jsonb_object_keys(coalesce(approved_by, '{}'::jsonb))) >= ${requiredApprovals}
        ) then 'committed'
        else status
      end,
      shown_hashes = ${shownHashesMerge(shownHashKey('domain', domain), shownHash, userId, at)}
    where id = ${proposalId} and status = 'pending'
    returning *
  `.execute(trx);

  if (rows.length > 0) return { ok: true, proposal: fromRow(rows[0]) };
  return { ok: false, actual: await getProposal(proposalId, trx) };
}

/**
 * CAS: reject a proposal on a claimed domain (legacy pendingDomains flow).
 * `outcome` defaults to `rejected` — the resolve route is the only
 * caller that passes a different one, after its own validation. `shownHash`
 * (AU10 phase B) — recorded under this DOMAIN's key; see
 * `shownHashesMerge`'s doc comment.
 */
export async function casRejectDomain(
  proposalId: string,
  domain: string,
  userId: string,
  outcome: ProposalOutcome = 'rejected',
  note?: string,
  noteEncrypted?: NoteEncrypted,
  shownHash?: string,
  trx: Executor = getDb(),
): Promise<{ ok: true; proposal: Proposal } | { ok: false; actual: Proposal | null }> {
  const at = Math.floor(Date.now() / 1000);
  const rejectedBy = JSON.stringify({
    domain,
    userId,
    at,
    outcome,
    ...(note !== undefined ? { note } : {}),
    ...(noteEncrypted !== undefined ? { noteEncrypted } : {}),
  });
  const { rows } = await sql<ProposalRow>`
    update proposals set status = 'rejected', rejected_by = ${rejectedBy}::jsonb,
      shown_hashes = ${shownHashesMerge(shownHashKey('domain', domain), shownHash, userId, at)}
    where id = ${proposalId} and status = 'pending'
    returning *
  `.execute(trx);

  if (rows.length > 0) {
    // Retention: the proposal ended here, so its content goes in the same transaction.
    await deleteEndedContent([proposalId], trx);
    return { ok: true, proposal: fromRow(rows[0]) };
  }
  return { ok: false, actual: await getProposal(proposalId, trx) };
}

/**
 * CAS: record an approver's sign-off (above-cap per-action approver flow).
 * Guarded by `status = 'pending' AND NOT already approved by this user` — a
 * concurrent double-approve by the SAME user, or an approve racing a reject,
 * has exactly one winner.
 *
 * TR5 (content/0.7/review.md "Group roles…", rule 3): flips to 'committed'
 * once `requiredApprovals` DISTINCT approvers have signed off — NOT once
 * every `pendingApprovers` entry has (the pre-TR5 behaviour, which made a
 * threshold a standstill the moment one approver was unavailable).
 * `requiredApprovals` is resolved by the CALLER (the approve route), not
 * read from `pendingApprovers.length` here, because the two are
 * deliberately independent: a profile can list several possible approvers
 * while needing only one (or two) of them to actually approve.
 *
 * `shownHash` (AU10 phase B): recorded under this APPROVER's key — the
 * route-level "already approved" guard means this key is only ever written
 * once per user, so the first-write-wins rule in `shownHashesMerge` never
 * actually triggers here (kept for uniformity with the domain flow, and as
 * a second line of defence).
 */
export async function casApprove(
  proposalId: string,
  userId: string,
  receiptId: string,
  requiredApprovals: number,
  shownHash?: string,
  trx: Executor = getDb(),
): Promise<{ ok: true; proposal: Proposal } | { ok: false; actual: Proposal | null }> {
  const at = Math.floor(Date.now() / 1000);
  const entry = JSON.stringify({ [userId]: { receiptId, at } });
  const { rows } = await sql<ProposalRow>`
    update proposals
    set
      approved_by = coalesce(approved_by, '{}'::jsonb) || ${entry}::jsonb,
      status = case
        when (
          select count(*) from jsonb_object_keys(coalesce(approved_by, '{}'::jsonb) || ${entry}::jsonb)
        ) >= ${requiredApprovals}
        -- Group roles, rule 7: a proposal that also waits for its Mandate Owner (a v0.8 review mandate above the team cap
        -- names both) is committed only once the owner domain committed too (casCommitDomain is the other half).
        and not exists (
          select 1 from unnest(pending_domains) d
          where not (coalesce(committed_by, '{}'::jsonb) ? d)
        ) then 'committed'
        else status
      end,
      shown_hashes = ${shownHashesMerge(shownHashKey('approver', userId), shownHash, userId, at)}
    where id = ${proposalId} and status = 'pending' and expires_at > ${at} and not (coalesce(approved_by, '{}'::jsonb) ? ${userId})
      -- still one of its possible approvers: a removal that took them off between the route's read and this write wins
      and coalesce(pending_approvers, '[]'::jsonb) ? ${userId}
    returning *
  `.execute(trx);

  if (rows.length > 0) return { ok: true, proposal: fromRow(rows[0]) };
  return { ok: false, actual: await getProposal(proposalId, trx) };
}

/**
 * CAS: any required approver rejects (above-cap per-action approver flow).
 * `outcome` defaults to `rejected`: the legacy `{ reason }` body the
 * route still accepts from older gateways goes through this default, with
 * `reason` stored as before and no `note`. `shownHash` (AU10 phase B):
 * recorded under this APPROVER's key — see `casApprove`'s doc comment.
 */
export async function casReject(
  proposalId: string,
  userId: string,
  reason: string | undefined,
  outcome: ProposalOutcome = 'rejected',
  note?: string,
  noteEncrypted?: NoteEncrypted,
  shownHash?: string,
  trx: Executor = getDb(),
): Promise<{ ok: true; proposal: Proposal } | { ok: false; actual: Proposal | null }> {
  const at = Math.floor(Date.now() / 1000);
  const rejectedBy = JSON.stringify({
    userId,
    reason: reason ?? null,
    at,
    outcome,
    ...(note !== undefined ? { note } : {}),
    ...(noteEncrypted !== undefined ? { noteEncrypted } : {}),
  });
  const { rows } = await sql<ProposalRow>`
    update proposals set status = 'rejected', approver_rejected_by = ${rejectedBy}::jsonb,
      shown_hashes = ${shownHashesMerge(shownHashKey('approver', userId), shownHash, userId, at)}
    where id = ${proposalId} and status = 'pending'
    returning *
  `.execute(trx);

  if (rows.length > 0) {
    // Retention: the proposal ended here, so its content goes in the same transaction.
    await deleteEndedContent([proposalId], trx);
    return { ok: true, proposal: fromRow(rows[0]) };
  }
  return { ok: false, actual: await getProposal(proposalId, trx) };
}

/**
 * CAS: the proposal's OWN CREATOR withdraws their still-pending proposal
 * (suveren-gateway#119). Deliberately NOT `casReject` or `casRejectDomain` —
 * the creator need not be in `pendingApprovers` at all (TR5 excludes the
 * proposer from the above-cap approver set, which is precisely why this
 * exists) or in `pendingDomains`. Recorded on its own `withdrawn_by` column
 * so a reader can always tell "the proposer backed out" apart from an
 * actual approver/domain-owner decision — `approved_by`/`approver_rejected
 * _by`/`rejected_by` are left untouched, so a withdrawal is never counted as
 * (or mistaken for) an approver's decision. `shownHash` recorded under the
 * `'proposer'` key (see `shownHashKey`'s doc comment on why that prefix is
 * distinct from `'approver'` even though it can be the same userId).
 *
 * Guarded by `status = 'pending'`, the same CAS shape as every other
 * terminal transition in this file (C3/C4, docs/conformance-detail.md): a
 * concurrent approve racing this withdraw has exactly one winner, and once
 * withdrawn (status 'rejected') the proposal can never later be approved or
 * ticketed — `casApprove` requires `status = 'pending'`, and the ticket
 * route's own `proposal.status === 'rejected'` check (api/as/ticket/
 * route.ts) refuses a ticket request against it with `PROPOSAL_REJECTED`.
 */
export async function casWithdraw(
  proposalId: string,
  userId: string,
  note?: string,
  noteEncrypted?: NoteEncrypted,
  shownHash?: string,
  trx: Executor = getDb(),
): Promise<{ ok: true; proposal: Proposal } | { ok: false; actual: Proposal | null }> {
  const at = Math.floor(Date.now() / 1000);
  const withdrawnBy = JSON.stringify({
    userId,
    at,
    ...(note !== undefined ? { note } : {}),
    ...(noteEncrypted !== undefined ? { noteEncrypted } : {}),
  });
  const { rows } = await sql<ProposalRow>`
    update proposals set status = 'rejected', withdrawn_by = ${withdrawnBy}::jsonb,
      shown_hashes = ${shownHashesMerge(shownHashKey('proposer', userId), shownHash, userId, at)}
    where id = ${proposalId} and status = 'pending'
    returning *
  `.execute(trx);

  if (rows.length > 0) {
    // Retention: the proposal ended here, so its content goes in the same transaction.
    await deleteEndedContent([proposalId], trx);
    return { ok: true, proposal: fromRow(rows[0]) };
  }
  return { ok: false, actual: await getProposal(proposalId, trx) };
}

/**
 * Return proposals where the given userId is in pendingApprovers
 * but has NOT yet approved, and status is 'pending'.
 */
/**
 * WS2 follow-up: `activeGroupId`, when
 * supplied, restricts to the caller's active workspace — someone who left
 * or was removed from a team no longer sees that team's approver entries,
 * even though `pending_approvers` still names them and membership side
 * effects never rewrite that field. Leaving/removal is what makes this
 * work: `getActiveTeamMembership` already excludes a
 * disabled/departed member, so their active workspace becomes Personal and
 * a team authorization's `group_id` no longer matches it.
 *
 * Deliberately NOT a `group_members` join: `pending_approvers` is an ad-hoc
 * per-action approver list (set directly on `POST /api/proposals`, not
 * derived from group config) and does not assume the approver is a member
 * of the authorization's OWN group at all — store-contract/listings.test.ts
 * ("proposals for an approver") pins an approver with no membership in the
 * mandate's group whatsoever, by design. `activeGroupId` optional, same
 * meaning as on the other list functions above — direct store-level
 * callers that predate this (including that test) are unaffected.
 */
export async function getProposalsForApprover(userId: string, activeGroupId?: string): Promise<Proposal[]> {
  const now = Math.floor(Date.now() / 1000);
  const { rows } = activeGroupId
    ? await sql<ProposalRow>`
        select p.* from proposals p
        join authorizations a on a.authorization_id = p.authorization_id
        where p.status = 'pending'
          and p.pending_approvers is not null
          and p.pending_approvers @> ${JSON.stringify([userId])}::jsonb
          and not (coalesce(p.approved_by, '{}'::jsonb) ? ${userId})
          and a.group_id = ${activeGroupId}
      `.execute(getDb())
    : await sql<ProposalRow>`
        select * from proposals
        where status = 'pending'
          and pending_approvers is not null
          and pending_approvers @> ${JSON.stringify([userId])}::jsonb
          and not (coalesce(approved_by, '{}'::jsonb) ? ${userId})
      `.execute(getDb());
  return rows.map((r) => withExpiryRollover(fromRow(r), now)).filter((p) => p.status === 'pending');
}

/**
 * Return all proposals whose authorizationId matches. Used by the authorization
 * delete path to find live proposals that must be auto-rejected before the
 * attestation row can be removed.
 */
export async function getProposalsByAuthorization(authorizationId: string): Promise<Proposal[]> {
  const now = Math.floor(Date.now() / 1000);
  const { rows } = await sql<ProposalRow>`
    select * from proposals where authorization_id = ${authorizationId} order by created_at desc
  `.execute(getDb());
  return rows.map((r) => withExpiryRollover(fromRow(r), now));
}

// ─── Strip legacy plaintext from terminal proposals ──────────────────────

/**
 * once a
 * proposal is `executed` or `rejected`, its readable `tool_args` (and any
 * plaintext `note` inside `rejected_by`/`approver_rejected_by`) are no
 * longer operationally needed on the AS — the gateway's own local
 * execution-log/archive is the source of truth for "what was done" display
 * (docs/architecture.md §3.4), and `content_hash` already lets anyone holding
 * the original content verify it. Only ever touches LEGACY plaintext columns
 * — an encrypted row's `content_ciphertext`/`content_keys`/`note_encrypted`
 * are already opaque to this server and are left untouched.
 *
 * Both functions are idempotent: a second run matches nothing (tool_args is
 * already null, neither note key is present) and does nothing.
 */
/** Count-only scan — never returns which proposals, only how many (PE8 is "counts only"). */
export async function countLegacyPlaintextProposals(): Promise<number> {
  const { rows } = await sql<{ count: string }>`
    select count(*)::text as count from proposals
    where status in ('executed', 'rejected', 'refused')
      and (
        tool_args is not null
        or (rejected_by is not null and rejected_by ? 'note')
        or (approver_rejected_by is not null and approver_rejected_by ? 'note')
      )
  `.execute(getDb());
  return Number(rows[0]?.count ?? '0');
}

/** Writes the strip (--apply). Returns how many rows were changed. */
export async function stripLegacyPlaintext(): Promise<number> {
  const { rows } = await sql<{ id: string }>`
    update proposals set
      tool_args = null,
      rejected_by = case when rejected_by is not null then rejected_by - 'note' else rejected_by end,
      approver_rejected_by = case when approver_rejected_by is not null then approver_rejected_by - 'note' else approver_rejected_by end
    where status in ('executed', 'rejected', 'refused')
      and (
        tool_args is not null
        or (rejected_by is not null and rejected_by ? 'note')
        or (approver_rejected_by is not null and approver_rejected_by ? 'note')
      )
    returning id
  `.execute(getDb());
  return rows.length;
}

/**
 * Creator-scoped PENDING list (suveren-gateway#119 — the gateway's team UI
 * needs "what did I propose that is still waiting"). Unlike
 * `getCommittedProposals`'s OR with the mandate owner below, this filters
 * strictly on `created_by = callerUserId` — the proposal's own creator, full
 * stop. In practice the two coincide today (every current gateway call site
 * that sets `createdBy` sets it to the mandate owner, same as
 * `getCommittedProposals`'s doc comment notes), but the filter itself is
 * deliberately the literal creator field, matching what the withdraw route
 * (`casWithdraw`) also checks.
 *
 * `activeGroupId`: same optional scoping as every other list function
 * here — a team member's key must never list a Personal pending proposal,
 * or vice versa.
 */
export async function getProposalsCreatedByCaller(callerUserId: string, activeGroupId?: string): Promise<Proposal[]> {
  const now = Math.floor(Date.now() / 1000);
  const { rows } = activeGroupId
    ? await sql<ProposalRow>`
        select p.* from proposals p
        join authorizations a on a.authorization_id = p.authorization_id
        where p.status = 'pending'
          and p.created_by = ${callerUserId}
          and a.group_id = ${activeGroupId}
      `.execute(getDb())
    : await sql<ProposalRow>`
        select * from proposals
        where status = 'pending' and created_by = ${callerUserId}
      `.execute(getDb());
  return rows.map((r) => withExpiryRollover(fromRow(r), now)).filter((p) => p.status === 'pending');
}

/**
 * Device keys: the open proposals the caller can ALREADY read, for the gateway's re-wrap to a device
 * added later. A proposal is listed when its `content_device_keys` holds a wrap for an active device of the caller.
 * That is the only rule: it covers the mandate owner whose own proposal carries no `created_by` and no pending domain
 * (review_above_cap with other approvers), an approver's devices, and anything else the caller's chain was encrypted
 * to, and it can never list a proposal the caller cannot open anyway. Scoped to the active workspace like every list
 * here. Pending (after expiry rollover) and committed only; at most 200, newest first.
 */
export async function getProposalsReadableByCaller(callerUserId: string, activeGroupId: string): Promise<Proposal[]> {
  const now = Math.floor(Date.now() / 1000);
  const { rows } = await sql<ProposalRow>`
    select p.* from proposals p
    join authorizations a on a.authorization_id = p.authorization_id
    where p.status in ('pending', 'committed')
      and a.group_id = ${activeGroupId}
      and p.content_device_keys is not null
      and exists (
        select 1 from devices d
        where d.user_id = ${callerUserId} and d.removed_seq is null and p.content_device_keys ? d.key_id
      )
    order by p.created_at desc
    limit 200
  `.execute(getDb());
  return rows.map((r) => withExpiryRollover(fromRow(r), now)).filter((p) => p.status === 'pending' || p.status === 'committed');
}

// ─── Reset (for testing) ──────────────────────────────────────────────────────

export async function resetProposalStore(): Promise<void> {
  await sql`truncate table proposals`.execute(getDb());
}

/**
 * SECURITY FIX (2026-10-11, follow-up to RJ1 on PR #68): this used to be
 * `select * from proposals where status = 'committed'` with NO caller
 * scoping — every authenticated user got every OTHER user's committed
 * proposals (toolArgs included: email bodies, quote details, payment
 * amounts), and every gateway polls `GET /api/proposals?status=committed`
 * every 5s, so the exposure was continuous and automatic, not something a
 * caller had to go looking for.
 *
 * Ownership rule: a committed proposal is executed by the gateway of the
 * person HOLDING the mandate it rides on — not necessarily whoever's tool
 * call produced it (the deferred-domain flow never sends `created_by` today;
 * see sp-client.ts's two `submitProposal` call sites, neither passes it). The
 * mandate's `authorizations.created_by` IS that holder: docs/architecture.md
 * §3.3's note on the `create_mandate` delegation tool is explicit that "the
 * mandate is created under... the owner of the setup mandate, to whom its
 * review requests go" — same ownership this list serves, just for ordinary
 * (non-delegation) mandates too. `proposals.created_by` is kept as a second,
 * OR'd match for forward-compat (a future caller that DOES set it on a
 * per-proposal basis, or an above-cap proposal explicitly created_by the
 * initiating approver) — it's never the ONLY signal, since production rows
 * mostly lack it.
 *
 * `activeGroupId`: optional additional
 * filter to the caller's active workspace — see
 * `getProposalsByDomainForMember`'s doc comment for why it's optional and
 * what it defends against (a team member's key must never list a Personal
 * committed proposal, or vice versa).
 */
export async function getCommittedProposals(callerUserId: string, activeGroupId?: string): Promise<Proposal[]> {
  const { rows } = activeGroupId
    ? await sql<ProposalRow>`
        select p.* from proposals p
        join authorizations a on a.authorization_id = p.authorization_id
        where p.status = 'committed'
          and (a.created_by = ${callerUserId} or p.created_by = ${callerUserId})
          and a.group_id = ${activeGroupId}
      `.execute(getDb())
    : await sql<ProposalRow>`
        select p.* from proposals p
        join authorizations a on a.authorization_id = p.authorization_id
        where p.status = 'committed'
          and (a.created_by = ${callerUserId} or p.created_by = ${callerUserId})
      `.execute(getDb());
  return rows.map(fromRow);
}

/** How far back `getRejectedProposalsForCaller` looks — the gateway's one-time
 * outcome notice only needs recent decisions; `rejectedBy.at` /
 * `approverRejectedBy.at` are unix SECONDS. */
export const REJECTED_PROPOSALS_WINDOW_SECONDS = 7 * 24 * 3600;

/**
 * RJ4 follow-up (2026-10-11): the gateway polls this to learn outcomes it
 * missed (reject/change_needed/replaced) so it can tell the AI once. Same
 * ownership rule and the same SECURITY reasoning as `getCommittedProposals`
 * above — scoped to the caller's own mandates (or proposals they created),
 * never another user's. Limited to the last 7 days, newest first, capped at
 * 100 — this is a "what changed recently" feed, not a full history (that's
 * what GET /api/proposals/:id and the eventual export are for).
 *
 * `activeGroupId`: optional, same
 * meaning and defence as on `getCommittedProposals` above.
 */
export async function getRejectedProposalsForCaller(
  callerUserId: string,
  now: number = Math.floor(Date.now() / 1000),
  activeGroupId?: string,
): Promise<Proposal[]> {
  const cutoff = now - REJECTED_PROPOSALS_WINDOW_SECONDS;
  const { rows } = activeGroupId
    ? await sql<ProposalRow>`
        select p.* from proposals p
        join authorizations a on a.authorization_id = p.authorization_id
        where p.status = 'rejected'
          and (a.created_by = ${callerUserId} or p.created_by = ${callerUserId})
          and a.group_id = ${activeGroupId}
          and coalesce((p.rejected_by->>'at')::bigint, (p.approver_rejected_by->>'at')::bigint) >= ${cutoff}
        order by coalesce((p.rejected_by->>'at')::bigint, (p.approver_rejected_by->>'at')::bigint) desc
        limit 100
      `.execute(getDb())
    : await sql<ProposalRow>`
        select p.* from proposals p
        join authorizations a on a.authorization_id = p.authorization_id
        where p.status = 'rejected'
          and (a.created_by = ${callerUserId} or p.created_by = ${callerUserId})
          and coalesce((p.rejected_by->>'at')::bigint, (p.approver_rejected_by->>'at')::bigint) >= ${cutoff}
        order by coalesce((p.rejected_by->>'at')::bigint, (p.approver_rejected_by->>'at')::bigint) desc
        limit 100
      `.execute(getDb());
  return rows.map(fromRow);
}
