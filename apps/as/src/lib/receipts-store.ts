/**
 * Execution Receipts Store — signed proof of tool execution with cumulative
 * tracking. Postgres (`receipts`, `receipt_idempotency`). See docs/data-model.md.
 *
 * C1 fix (docs/conformance-detail.md): cumulative bounds are shared per
 * (groupId, profile area: the profile id without its version, A6-1) — NOT by authorization — and a bound counts every
 * action type it governs (its `appliesTo`, or all of the profile's when it
 * declares none), so N parallel tickets against a shared budget must
 * serialize across that whole partition, even when they come from different
 * authorizationIds or action types in the same group. `lockBudget` takes a
 * Postgres advisory transaction lock keyed by (groupId, profileId); the
 * receipt route acquires it, re-reads windowed
 * consumption, checks bounds, and inserts the receipt — all inside one
 * transaction — before releasing it (lock auto-releases at commit/rollback).
 * There is no pre-existing "budget row" to `SELECT … FOR UPDATE` (consumption
 * is derived from receipt history, never a counter), so an advisory lock on a
 * computed key is the natural substitute for one, and avoids SERIALIZABLE's
 * retry-on-conflict complexity for what is otherwise a single insert.
 *
 * C2 fix: `claimIdempotencyKeyTx` claims the (authorizationId, userId, key)
 * tuple with a unique-constraint INSERT in the SAME transaction as the
 * receipt insert. Two parallel requests with one key: only one INSERT wins;
 * the loser blocks on the unique index until the winner commits, then sees
 * the conflict and resolves to the winner's (by-then-committed) receipt —
 * never a second ticket.
 */

import { randomUUID } from 'crypto';
import { sql } from 'kysely';
import { getDb, type Executor } from './db';
import type { ProfileLimits } from './limits-store';
import type { AgentBoundsParams, ProfileBoundsField } from '@humanagencyp/hap-core';
import { boundActionTypeScope } from './bound-selection';
import { profileKeyOf } from './profile-versions';

export interface ExecutionReceipt {
  id: string;
  groupId: string;
  userId: string;
  authorizationId?: string;
  attestationHash?: string;
  /**
   * v0.7 Ticket Payload Schema (new, required on every ticket signed from
   * this phase on): `bounds_hash` -- the mandate's bounds_hash this ticket
   * was issued under. Stored directly (migration 007) rather than derived
   * by joining the authorization record, so a ticket stays independently
   * verifiable even after that record is gone ("tickets outlive mandates").
   */
  boundsHash?: string;
  /**
   * v0.7 Ticket Payload Schema (new, required on every ticket signed from
   * this phase on): the `mandate_id` of the mandate this ticket was issued
   * under -- audit/chain-of-custody only, `authorizationId`/`boundsHash`
   * stay the lookup keys. Absent on tickets signed before v0.7 (migration
   * 006; nothing in their signed payload named it either).
   */
  mandateId?: string;
  /** v0.7: the protocol version of the mandate this ticket was issued
   * under. Absent on pre-v0.7 tickets (see migration 006). */
  version?: string;
  /** v0.7: the AS DID, as in the mandate. Absent on pre-v0.7 tickets. */
  issuer?: string;
  proposalId?: string;
  profileId: string;
  path: string;
  action: string;
  actionType?: string;
  executionContext: Record<string, unknown>;
  cumulativeState: CumulativeStateWire;
  /**
   * v0.7 Ticket Payload Schema -> `limits`: "the mandate's plaintext bounds
   * object ... exactly as the AS enforced them for this ticket" -- the
   * mandate's OWN bounds (`AgentBoundsParams`, mixed string|number), not
   * only the group's numeric ceiling config (`ProfileLimits`, the pre-v0.7
   * meaning of this field, still used on legacy hash-only records that
   * carry no cleartext bounds to report instead). Widened to a superset of
   * both -- no stored shape changes, just the type this field can hold.
   */
  limits: ProfileLimits | AgentBoundsParams;
  contentHash?: string;
  contentBinding?: { version: string; kind: 'jcs' | 'text'; fields?: string[] };
  identity?: { name: string; method: 'as_vouched' | 'eudi'; trust_root: 'as' | 'external'; verifier: string };
  /**
   * G4: the request's idempotencyKey, carried verbatim into the SIGNED
   * payload — a ticket names the request it answers. Present whenever the
   * receipt request carried one (required on the automatic path; optional,
   * carried through if sent, on the review path). Absent — never `null` —
   * on receipts stored before this field existed, or whose request sent no
   * key. Never set on a replay response: a replay returns the ORIGINAL
   * stored receipt unchanged, so a pre-migration receipt with no value here
   * verifies exactly as it always did.
   */
  idempotencyKey?: string;
  /** v0.8, review path: the proposal's content fingerprint, signed into the ticket. */
  proposalContentHash?: string;
  timestamp: number;
  signature: string;
}

export interface CumulativeState {
  daily_amount: number;
  daily_count: number;
  weekly_amount: number;
  weekly_count: number;
  monthly_amount: number;
  monthly_count: number;
  daily_reset: string;
  monthly_reset: string;
}

interface ReceiptRow {
  id: string;
  group_id: string;
  user_id: string;
  authorization_id: string | null;
  attestation_hash: string | null;
  bounds_hash: string | null;
  mandate_id: string | null;
  version: string | null;
  issuer: string | null;
  proposal_id: string | null;
  profile_id: string;
  path: string | null;
  action: string;
  action_type: string | null;
  execution_context: Record<string, unknown>;
  cumulative_state: ExecutionReceipt['cumulativeState'];
  limits: ExecutionReceipt['limits'];
  content_hash: string | null;
  content_binding: ExecutionReceipt['contentBinding'] | null;
  identity: ExecutionReceipt['identity'] | null;
  idempotency_key: string | null;
  proposal_content_hash: string | null;
  timestamp: number;
  signature: string;
}

function fromRow(row: ReceiptRow): ExecutionReceipt {
  return {
    id: row.id,
    groupId: row.group_id,
    userId: row.user_id,
    authorizationId: row.authorization_id ?? undefined,
    attestationHash: row.attestation_hash ?? undefined,
    boundsHash: row.bounds_hash ?? undefined,
    mandateId: row.mandate_id ?? undefined,
    version: row.version ?? undefined,
    issuer: row.issuer ?? undefined,
    proposalId: row.proposal_id ?? undefined,
    profileId: row.profile_id,
    path: row.path ?? '',
    action: row.action,
    actionType: row.action_type ?? undefined,
    executionContext: row.execution_context,
    cumulativeState: row.cumulative_state,
    limits: row.limits,
    contentHash: row.content_hash ?? undefined,
    contentBinding: row.content_binding ?? undefined,
    identity: row.identity ?? undefined,
    idempotencyKey: row.idempotency_key ?? undefined,
    proposalContentHash: row.proposal_content_hash ?? undefined,
    timestamp: row.timestamp,
    signature: row.signature,
  };
}

function todayStr(): string {
  return new Date().toISOString().slice(0, 10);
}

// ─── Budget lock (C1) ─────────────────────────────────────────────────────────

/**
 * Serialize concurrent tickets for one (groupId, profileId) cumulative-bounds
 * partition. MUST be called inside the same transaction that then reads
 * consumption and inserts the receipt — `pg_advisory_xact_lock` auto-releases
 * at commit/rollback, never held past the transaction.
 *
 * The key is (team, profile), NOT (team, profile, actionType): a cumulative
 * bound counts every action type it governs (protocol.md, Cumulative Tracking
 * rule 4), so two tickets of different action types can read and spend the
 * same bound. Serializing per action type would let both read the same prior
 * total. One lock per (team, profile) covers every bound of the profile; the
 * critical section is a few indexed queries and a local signature, so tickets
 * of one team and profile queue for milliseconds, and other teams and
 * profiles are not affected.
 */
export async function lockBudget(trx: Executor, groupId: string, profileId: string): Promise<void> {
  // Security review A6-1: the partition is the AREA (the profile id without its version), the same one the reads below count.
  const key = `${groupId}::${profileKeyOf(profileId)}`;
  await sql`select pg_advisory_xact_lock(hashtextextended(${key}, 0))`.execute(trx);
}

// ─── Cumulative windows ────────────────────────────────────────────────
//
// Cumulative consumption is computed from receipt history, never from a
// destructive counter — so it is recomputable and auditable. Window semantics:
//   - daily   → rolling, the trailing 24h from now
//   - weekly  → rolling, the trailing 7 days from now
//     A ticket counts while `now − timestamp` is less than the window's length;
//     one exactly a window old no longer counts (protocol.md, window semantics).
//   - monthly → CALENDAR month, anchored to the 1st at 00:00 UTC (that second included)

const DAY_SECONDS = 86_400;
const WEEK_SECONDS = 7 * 86_400;

export type WindowName = 'daily' | 'weekly' | 'monthly';

export interface WindowAgg {
  count: number;
  sums: Record<string, number>;
}

export interface WindowedConsumption {
  daily: WindowAgg;
  weekly: WindowAgg;
  monthly: WindowAgg;
}

/** One window of a ticket's `cumulativeState`: the totals after this execution. */
export type WindowTotals = { amount: number; count: number };

/**
 * A ticket's `cumulativeState` (protocol 0.7/0.8, Cumulative State): `daily`
 * and `monthly` always; `weekly` only when a bound of the profile declares
 * `window: "weekly"` — so a profile without a weekly bound signs exactly the
 * bytes it signed before.
 */
export type CumulativeStateWire = {
  daily: WindowTotals;
  weekly?: WindowTotals;
  monthly: WindowTotals;
};

/**
 * The post-execution `cumulativeState` for a ticket: prior windowed
 * consumption plus this call (one more count, `sumAddend` more of the
 * profile's summed field). Which windows appear is read from the profile's
 * bounds (`boundType.window`), never from a field name.
 */
export function buildCumulativeState(
  windowed: WindowedConsumption,
  primaryOf: string | null,
  sumAddend: number,
  boundsFields: Record<string, unknown>,
): CumulativeStateWire {
  const totals = (w: WindowName): WindowTotals => ({
    amount: (primaryOf ? windowed[w].sums[primaryOf] ?? 0 : 0) + sumAddend,
    count: windowed[w].count + 1,
  });
  const hasWeekly = Object.values(boundsFields).some((f) => {
    const bt = (f as { boundType?: { kind?: string; window?: string } } | null)?.boundType;
    return (bt?.kind === 'cumulative_count' || bt?.kind === 'cumulative_sum') && bt.window === 'weekly';
  });
  return {
    daily: totals('daily'),
    ...(hasWeekly ? { weekly: totals('weekly') } : {}),
    monthly: totals('monthly'),
  };
}

/** Unix seconds of the 1st of the current month at 00:00 UTC. */
function startOfUtcMonthSeconds(nowSec: number): number {
  const d = new Date(nowSec * 1000);
  return Math.floor(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1) / 1000);
}

function aggregate(receipts: ExecutionReceipt[], inWindow: (timestamp: number) => boolean): WindowAgg {
  const agg: WindowAgg = { count: 0, sums: {} };
  for (const r of receipts) {
    if (!inWindow(r.timestamp)) continue;
    agg.count += 1;
    for (const [k, v] of Object.entries(r.executionContext ?? {})) {
      // Security review A6-3: a stored string counts only as a plain decimal ('' is not 0, '0x64' is not 100).
      const n = typeof v === 'number' ? v : typeof v === 'string' ? (/^\d+(\.\d+)?$/.test(v) ? Number(v) : undefined) : undefined;
      if (n === undefined || Number.isNaN(n)) continue;
      agg.sums[k] = (agg.sums[k] ?? 0) + n;
    }
  }
  return agg;
}

/**
 * The action types a consumption read covers: one action type, a list of
 * them, or `null` for every action type of the profile (a bound without
 * `appliesTo`).
 */
export type ActionTypeScope = string | readonly string[] | null;

/**
 * All receipts for (groupId, the AREA of profileId) of the given action types with
 * timestamp >= sinceSec.
 *
 * Security review A6-1: the area is the profile id without its version (`profileKeyOf`), so every version of one
 * profile spends one budget in a group. Counted per exact version, a member holding mandates on `x@0.11` and
 * `x@0.12` got every cumulative limit once per version: a team's hard daily cap was multiplied by the number of
 * versions in use (a team's settings carry over to a newer version). Action types and the summed field are read
 * by name from each receipt, as before; no profile, version or field is named here.
 */
export async function getReceiptsSince(
  groupId: string,
  profileId: string,
  actionTypes: ActionTypeScope,
  sinceSec: number,
  trx: Executor = getDb(),
): Promise<ExecutionReceipt[]> {
  const list = actionTypes === null ? null : typeof actionTypes === 'string' ? [actionTypes] : actionTypes;
  if (list !== null && list.length === 0) return [];
  const typeFilter = list === null ? sql`` : sql`and action_type in (${sql.join(list.map((t) => sql`${t}`))})`;
  const area = profileKeyOf(profileId);
  const { rows } = await sql<ReceiptRow>`
    select * from receipts
    where group_id = ${groupId} and (profile_id = ${area} or starts_with(profile_id, ${`${area}@`}))
      ${typeFilter} and "timestamp" >= ${sinceSec}
  `.execute(trx);
  // The index serves the group_id prefix (one team's receipts of the window); the area is filtered there. starts_with also
  // matches an id whose own key merely begins with `<area>@` (a name that itself holds an "@"); keep exactly the area.
  return rows.filter((r) => profileKeyOf(r.profile_id) === area).map(fromRow);
}

/**
 * Windowed cumulative consumption of PRIOR receipts (this call is not yet
 * stored, so the caller adds the current call's contribution before comparing
 * to a bound). `actionType` is one action type (the ticket's own bucket), a
 * list, or `null` for all action types of the profile — see
 * `boundActionTypeScope` for what a bound governs.
 */
export async function getWindowedConsumption(
  groupId: string,
  profileId: string,
  actionType: ActionTypeScope,
  nowSec: number = Math.floor(Date.now() / 1000),
  trx: Executor = getDb(),
): Promise<WindowedConsumption> {
  const monthStart = startOfUtcMonthSeconds(nowSec);
  // The read is broad (it may include tickets exactly a window old); each window's edge is decided in `aggregate`.
  const earliest = Math.min(nowSec - WEEK_SECONDS, monthStart);

  const receipts = await getReceiptsSince(groupId, profileId, actionType, earliest, trx);
  return {
    daily: aggregate(receipts, (t) => nowSec - t < DAY_SECONDS),
    weekly: aggregate(receipts, (t) => nowSec - t < WEEK_SECONDS),
    monthly: aggregate(receipts, (t) => t >= monthStart),
  };
}

function toCumulativeState(w: WindowedConsumption, sumOf: string, nowSec: number): CumulativeState {
  return {
    daily_amount: w.daily.sums[sumOf] ?? 0,
    daily_count: w.daily.count,
    weekly_amount: w.weekly.sums[sumOf] ?? 0,
    weekly_count: w.weekly.count,
    monthly_amount: w.monthly.sums[sumOf] ?? 0,
    monthly_count: w.monthly.count,
    daily_reset: todayStr(),
    monthly_reset: new Date(nowSec * 1000).toISOString().slice(0, 7),
  };
}

/**
 * Legacy flat shape for the dashboard display (UsageSummary). `actionType` is
 * one action type, a list, or `null` for every action type of the profile —
 * never a tool name: receipts are stored under their action type, so a tool
 * name matches nothing. Amounts are the summed `amount` field.
 */
export async function getCumulativeState(groupId: string, profileId: string, _path: string, actionType: ActionTypeScope): Promise<CumulativeState> {
  const nowSec = Math.floor(Date.now() / 1000);
  const w = await getWindowedConsumption(groupId, profileId, actionType, nowSec);
  return toCumulativeState(w, 'amount', nowSec);
}

/**
 * The dashboard's running figures per cumulative bound, counted the way the
 * ticket route counts them: the receipts of every action type the bound
 * governs (`boundActionTypeScope`: its `appliesTo`, else all of the profile's).
 * Keyed by bound field name. A sum bound's amount is its declared `of` field.
 * Bounds that are not cumulative have no entry. One read per distinct scope.
 */
export async function getCumulativeStateByBound(
  groupId: string,
  profileId: string,
  boundsFields: Record<string, ProfileBoundsField>,
  nowSec: number = Math.floor(Date.now() / 1000),
): Promise<Record<string, CumulativeState>> {
  const reads = new Map<string, WindowedConsumption>();
  const out: Record<string, CumulativeState> = {};
  for (const [field, def] of Object.entries(boundsFields)) {
    const bt = def.boundType;
    if (bt?.kind !== 'cumulative_sum' && bt?.kind !== 'cumulative_count') continue;
    const scope = boundActionTypeScope(def);
    const key = scope === null ? '*' : JSON.stringify([...scope].sort());
    let w = reads.get(key);
    if (!w) {
      w = await getWindowedConsumption(groupId, profileId, scope, nowSec);
      reads.set(key, w);
    }
    out[field] = toCumulativeState(w, bt.kind === 'cumulative_sum' ? bt.of : 'amount', nowSec);
  }
  return out;
}

export async function storeReceipt(receipt: ExecutionReceipt, trx: Executor = getDb()): Promise<void> {
  await sql`
    insert into receipts (
      id, group_id, user_id, authorization_id, attestation_hash, bounds_hash, mandate_id, version, issuer,
      proposal_id, profile_id, path,
      action, action_type, execution_context, cumulative_state, limits, content_hash, content_binding,
      identity, idempotency_key, proposal_content_hash, "timestamp", signature
    ) values (
      ${receipt.id}, ${receipt.groupId}, ${receipt.userId}, ${receipt.authorizationId ?? null}, ${receipt.attestationHash ?? null},
      ${receipt.boundsHash ?? null},
      ${receipt.mandateId ?? null}, ${receipt.version ?? null}, ${receipt.issuer ?? null},
      ${receipt.proposalId ?? null}, ${receipt.profileId}, ${receipt.path},
      ${receipt.action}, ${receipt.actionType ?? null}, ${JSON.stringify(receipt.executionContext)}::jsonb,
      ${JSON.stringify(receipt.cumulativeState)}::jsonb, ${JSON.stringify(receipt.limits)}::jsonb,
      ${receipt.contentHash ?? null}, ${receipt.contentBinding ? JSON.stringify(receipt.contentBinding) : null}::jsonb,
      ${receipt.identity ? JSON.stringify(receipt.identity) : null}::jsonb, ${receipt.idempotencyKey ?? null}, ${receipt.proposalContentHash ?? null},
      ${receipt.timestamp}, ${receipt.signature}
    )
  `.execute(trx);
}

/**
 * Idempotency (replay protection) for automatic-mode receipts.
 *
 * Automatic mode issues a receipt at call time and increments cumulative state
 * immediately — so a re-POST of the same logical execution would double-count.
 * The gateway sends a stable `idempotencyKey` per logical tool call; the key
 * is scoped by BOTH authorizationId and the authenticated caller.
 */
export function makeIdempotencyKey(authorizationId: string, userId: string, key: string): string {
  return `${authorizationId}::${userId}::${key}`;
}

export async function getReceiptByIdempotencyKey(authorizationId: string, userId: string, key: string): Promise<ExecutionReceipt | null> {
  const { rows } = await sql<{ receipt_id: string }>`
    select receipt_id from receipt_idempotency where authorization_id = ${authorizationId} and user_id = ${userId} and idem_key = ${key}
  `.execute(getDb());
  if (!rows[0]) return null;
  return getReceipt(rows[0].receipt_id);
}

export async function recordIdempotencyKey(authorizationId: string, userId: string, key: string, receiptId: string): Promise<void> {
  await sql`
    insert into receipt_idempotency (authorization_id, user_id, idem_key, receipt_id)
    values (${authorizationId}, ${userId}, ${key}, ${receiptId})
    on conflict (authorization_id, user_id, idem_key) do nothing
  `.execute(getDb());
}

/**
 * C2: claim the idempotency key atomically, in the SAME transaction as the
 * receipt insert. Returns 'claimed' when this call owns the key (proceed to
 * storeReceipt); 'exists' with the winning receiptId when a concurrent
 * request already claimed it (the caller must NOT insert a second receipt —
 * it should fetch and return the winner's receipt instead).
 */
export async function claimIdempotencyKeyTx(
  trx: Executor,
  authorizationId: string,
  userId: string,
  key: string,
  receiptId: string,
): Promise<{ kind: 'claimed' } | { kind: 'exists'; receiptId: string }> {
  const { rows } = await sql<{ receipt_id: string }>`
    insert into receipt_idempotency (authorization_id, user_id, idem_key, receipt_id)
    values (${authorizationId}, ${userId}, ${key}, ${receiptId})
    on conflict (authorization_id, user_id, idem_key) do nothing
    returning receipt_id
  `.execute(trx);

  if (rows.length > 0) return { kind: 'claimed' };

  const { rows: existing } = await sql<{ receipt_id: string }>`
    select receipt_id from receipt_idempotency where authorization_id = ${authorizationId} and user_id = ${userId} and idem_key = ${key}
  `.execute(trx);
  return { kind: 'exists', receiptId: existing[0].receipt_id };
}

export async function getReceipt(receiptId: string, trx: Executor = getDb()): Promise<ExecutionReceipt | null> {
  const { rows } = await sql<ReceiptRow>`select * from receipts where id = ${receiptId}`.execute(trx);
  return rows[0] ? fromRow(rows[0]) : null;
}

export async function getGroupReceipts(
  groupId: string,
  options?: { date?: string; limit?: number; profile?: string },
): Promise<ExecutionReceipt[]> {
  const date = options?.date ?? todayStr();
  const max = options?.limit ?? 50;
  const startSec = Math.floor(new Date(`${date}T00:00:00.000Z`).getTime() / 1000);
  const endSec = startSec + DAY_SECONDS;

  const { rows } = options?.profile
    ? await sql<ReceiptRow>`
        select * from receipts where group_id = ${groupId} and profile_id = ${options.profile}
          and "timestamp" >= ${startSec} and "timestamp" < ${endSec}
        order by "timestamp" desc limit ${max}
      `.execute(getDb())
    : await sql<ReceiptRow>`
        select * from receipts where group_id = ${groupId}
          and "timestamp" >= ${startSec} and "timestamp" < ${endSec}
        order by "timestamp" desc limit ${max}
      `.execute(getDb());

  return rows.map(fromRow);
}

export async function getUserReceipts(
  userId: string,
  options?: { date?: string; limit?: number; profile?: string },
): Promise<ExecutionReceipt[]> {
  const date = options?.date ?? todayStr();
  const max = options?.limit ?? 50;
  const startSec = Math.floor(new Date(`${date}T00:00:00.000Z`).getTime() / 1000);
  const endSec = startSec + DAY_SECONDS;

  const { rows } = options?.profile
    ? await sql<ReceiptRow>`
        select * from receipts where user_id = ${userId} and profile_id = ${options.profile}
          and "timestamp" >= ${startSec} and "timestamp" < ${endSec}
        order by "timestamp" desc limit ${max}
      `.execute(getDb())
    : await sql<ReceiptRow>`
        select * from receipts where user_id = ${userId}
          and "timestamp" >= ${startSec} and "timestamp" < ${endSec}
        order by "timestamp" desc limit ${max}
      `.execute(getDb());

  return rows.map(fromRow);
}

// ─── Paged history walk (keyset pagination + a floor-cursor tail) ────────────
//
// Was a day-window walk (30-day pages, floored at MAX_HISTORY_DAYS): each page
// queried `WHERE timestamp >= start AND timestamp < end`, and a page whose
// window held more than `limit` receipts silently truncated it — the walk
// still advanced a full window on the next call, so anything past `limit`
// within an overflowing window was skipped, never revisited.
//
// Fixed with keyset pagination on `("timestamp", id)` — a total order, id
// being unique — WHENEVER real rows remain: `nextBefore` is the cursor
// strictly after the last row returned, so a page can neither skip nor
// repeat a row no matter how many receipts share a page (see
// receipts-paging.test.ts's "more receipts than the page limit, all sharing
// one instant" case).
//
// The wire contract (hap-e2e/test/receipt-content-binding.test.ts, written
// against the day-window walk) additionally expects `nextBefore` to stay a
// non-null cursor — "Load older" stays clickable — until MAX_HISTORY_DAYS is
// reached, REGARDLESS of whether any real data remains in between (the old
// walk could not tell "empty window" from "no more data ever" without
// scanning to the floor, so it never reported done early). Once a keyset
// query proves no more rows exist, that distinction is real information — a
// precise "no more data" is more useful than a padded countdown — but
// breaking the existing "cursor present until the floor" contract for
// clients already built against it is worse than the extra empty round
// trips, so once real rows run out this switches to `floor` cursors that
// step back by RECEIPTS_WINDOW_DAYS at a time (matching the old walk's cost
// profile and the client-side "keep calling until null" loop bound) until
// crossing MAX_HISTORY_DAYS.

const RECEIPTS_WINDOW_DAYS = 30;
export const MAX_HISTORY_DAYS = 730;

export interface ReceiptPage {
  receipts: ExecutionReceipt[];
  nextBefore: string | null;
}

type Cursor =
  | { kind: 'row'; timestamp: number; id: string }
  | { kind: 'floor'; beforeSec: number };

function utcMidnight(sec: number): number {
  const d = new Date(sec * 1000);
  return Math.floor(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()) / 1000);
}

function dayString(sec: number): string {
  return new Date(sec * 1000).toISOString().slice(0, 10);
}

function encodeRowCursor(r: ExecutionReceipt): string {
  return `${r.timestamp}:${r.id}`;
}

/**
 * Accepts both cursor formats a client could have "in flight" across this
 * change: the day-window walk's plain `YYYY-MM-DD` (this route's own
 * previous shape), and the row cursor `{timestamp}:{id}` this version emits.
 * A day-string cursor here means "everything at or after this whole UTC day
 * was already shown" — same inclusive-day semantics the old walk used.
 */
function decodeCursor(raw: string): Cursor {
  if (/^\d{4}-\d{2}-\d{2}$/.test(raw)) {
    return { kind: 'floor', beforeSec: utcMidnight(Math.floor(new Date(raw + 'T00:00:00.000Z').getTime() / 1000)) + DAY_SECONDS };
  }
  const sep = raw.indexOf(':');
  return { kind: 'row', timestamp: Number(raw.slice(0, sep)), id: raw.slice(sep + 1) };
}

async function walkReceiptPage(
  column: 'group_id' | 'user_id',
  id: string,
  options: { before?: string; profile?: string; limit?: number },
): Promise<ReceiptPage> {
  const limit = options.limit ?? 200;
  const cursor = options.before ? decodeCursor(options.before) : null;
  const rowCursorPredicate = cursor?.kind === 'row'
    ? sql`and ("timestamp", id) < (${cursor.timestamp}, ${cursor.id})`
    : cursor?.kind === 'floor'
      ? sql`and "timestamp" < ${cursor.beforeSec}`
      : sql``;

  // Fetch one extra row to know whether a next page exists, without a
  // separate count query. Row-constructor comparison `(timestamp, id) < (…)`
  // matches `order by timestamp desc, id desc` exactly — the same total
  // order on both sides, so paging can't skip or double-count a row at the
  // boundary the way a coarser (day-bucketed) predicate could.
  const { rows } = column === 'group_id'
    ? await sql<ReceiptRow>`
        select * from receipts
        where group_id = ${id}
        ${options.profile ? sql`and profile_id = ${options.profile}` : sql``}
        ${rowCursorPredicate}
        order by "timestamp" desc, id desc
        limit ${limit + 1}
      `.execute(getDb())
    : await sql<ReceiptRow>`
        select * from receipts
        where user_id = ${id}
        ${options.profile ? sql`and profile_id = ${options.profile}` : sql``}
        ${rowCursorPredicate}
        order by "timestamp" desc, id desc
        limit ${limit + 1}
      `.execute(getDb());

  const hasMore = rows.length > limit;
  const pageRows = hasMore ? rows.slice(0, limit) : rows;
  const receipts = pageRows.map(fromRow);

  if (hasMore) {
    return { receipts, nextBefore: encodeRowCursor(receipts[receipts.length - 1]) };
  }

  // No more real rows below this position (a real, precise answer — this
  // query was unbounded). Keep the floor-cursor contract: step back another
  // RECEIPTS_WINDOW_DAYS from wherever we actually got to, and only report
  // done (null) once that crosses MAX_HISTORY_DAYS.
  const now = Math.floor(Date.now() / 1000);
  const floor = utcMidnight(now) - MAX_HISTORY_DAYS * DAY_SECONDS;
  const searchedFromSec = receipts.length > 0
    ? receipts[receipts.length - 1].timestamp
    : cursor?.kind === 'row' ? cursor.timestamp : cursor?.kind === 'floor' ? cursor.beforeSec : now;
  const nextFloorBoundary = utcMidnight(searchedFromSec) - RECEIPTS_WINDOW_DAYS * DAY_SECONDS;
  const nextBefore = nextFloorBoundary <= floor ? null : dayString(nextFloorBoundary);
  return { receipts, nextBefore };
}

/** Walk a user's receipts backward, newest first. `before` is an opaque cursor from a previous page's `nextBefore`. */
export async function getUserReceiptPage(userId: string, options?: { before?: string; profile?: string; limit?: number }): Promise<ReceiptPage> {
  return walkReceiptPage('user_id', userId, options ?? {});
}

/** Walk a group's receipts backward, newest first. `before` is an opaque cursor from a previous page's `nextBefore`. */
export async function getGroupReceiptPage(groupId: string, options?: { before?: string; profile?: string; limit?: number }): Promise<ReceiptPage> {
  return walkReceiptPage('group_id', groupId, options ?? {});
}

export async function getAttestationReceipts(frameHash: string): Promise<ExecutionReceipt[]> {
  const { rows } = await sql<ReceiptRow>`
    select * from receipts where authorization_id = ${frameHash} or attestation_hash = ${frameHash} order by "timestamp" desc
  `.execute(getDb());
  return rows.map(fromRow);
}

/**
 * Receipts that bind exactly this content, newest first. Unlike the Redis-era index, this needs no
 * separate structure or backfill — content_hash is a plain indexed column,
 * queryable from the receipt's very first day.
 */
export async function getReceiptsByContentHash(contentHash: string): Promise<ExecutionReceipt[]> {
  const { rows } = await sql<ReceiptRow>`
    select * from receipts where content_hash = ${contentHash} order by "timestamp" desc
  `.execute(getDb());
  return rows.map(fromRow);
}

export function createReceiptId(): string {
  return randomUUID();
}

/**
 * Test helper — truncates receipts + the idempotency claim table. Test-only:
 * no production code path calls it. Needed by unit tests that mock
 * storeReceipt (so no real receipt row backs a claimed idempotency key) and
 * reuse a fixed idempotencyKey/authorizationId across cases in one file.
 */
export async function resetReceiptsStore(): Promise<void> {
  await sql`truncate table receipts, receipt_idempotency`.execute(getDb());
}

/**
 * @deprecated Redis-only maintenance tool, retired by this move. content_hash
 * is a plain indexed column on `receipts` from day one — there is no separate
 * structure to backfill. Kept as a no-op so the admin route still answers.
 */
export async function backfillContentIndex(): Promise<{ scanned: number; indexed: number }> {
  return { scanned: 0, indexed: 0 };
}
