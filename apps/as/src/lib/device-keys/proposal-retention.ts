/**
 * Retention of proposal content (device-keys plan section 5 "Retention", DEC-22; build step 17).
 *
 * Only with SUVEREN_DEVICE_KEYS=on. With the switch off every function here returns at once and
 * no row changes: today's behaviour (rows kept as they are) stays exactly as it was.
 *
 * What is deleted, following v0.8 (Proposals, rule 11: "discard the ciphertext once the proposal is
 * decided and its ticket issued or refused"):
 *
 *   - at the end of a proposal: `content_ciphertext`, `content_keys`, `content_device_keys` and
 *     `content_context`. A proposal ends when its ticket is issued (`executed`), when the AS refuses
 *     it (`refused`), when a person rejects it, asks for a change, or the proposer withdraws it
 *     (`rejected`), and when it expires (`pending` past `expires_at`). `content_deleted_at` records
 *     when. The store calls {@link deleteEndedContent} in the same transaction as each of these
 *     transitions; the sweep catches the rest (an expiry is never written; the few non-racing
 *     writers that end a proposal through `updateProposal` or their own SQL).
 *   - the backstop, {@link RETENTION_BACKSTOP_DAYS} (default 30, `SUVEREN_RETENTION_BACKSTOP_DAYS` on a
 *     self-hosted AS) after the proposal was created, for every proposal that is not waiting: ALL content,
 *     including the encrypted notes (`noteEncrypted`) in `rejected_by`, `approver_rejected_by` and
 *     `withdrawn_by`. A change-needed note is NOT deleted at
 *     the end: the submitting gateway reads it after the rejection (check-pending-commitments) to tell
 *     the AI what to change, so only the backstop removes it. The backstop also removes the content of a
 *     `committed` proposal whose ticket was never asked for (the gateway that should have run it did not within
 *     the backstop; it then fails visibly, "could not decrypt", and runs nothing).
 *
 * What is kept: the row, the status, the decision and its device signature, the fingerprint
 * (`content_hash`), `content_unreadable` (who could not read it), the ticket and the refusal.
 *
 * What is NOT touched, on purpose:
 *   - legacy plaintext (`tool_args`, a plaintext `note`): that is PE8, a decision of its own
 *     (scripts/strip-legacy-plaintext; `stripLegacyPlaintext` in proposal-store.ts);
 *
 * Every time is the application clock (Date.now()), as every expiry in the AS.
 */
import { sql } from 'kysely';
import { getDb, type Executor } from '../db';
import { deviceKeysEnabled } from './flag';

const DAY = 24 * 60 * 60;
export const RETENTION_BACKSTOP_DEFAULT_DAYS = 30;
/** How often one process sweeps at most (lazy sweep from the proposal routes). */
export const RETENTION_SWEEP_INTERVAL_SECONDS = 60;

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

/** The backstop in days: `SUVEREN_RETENTION_BACKSTOP_DAYS` (a whole number from 1), else 30. Read per call. */
export function RETENTION_BACKSTOP_DAYS(): number {
  const raw = process.env.SUVEREN_RETENTION_BACKSTOP_DAYS;
  if (raw === undefined || raw.trim() === '') return RETENTION_BACKSTOP_DEFAULT_DAYS;
  const n = Number(raw);
  // A bad value never means "keep for ever" or "delete at once": it falls back to the default, loudly.
  if (!Number.isSafeInteger(n) || n < 1) {
    console.error(`[retention] SUVEREN_RETENTION_BACKSTOP_DAYS=${JSON.stringify(raw)} is not a whole number of days from 1; using ${RETENTION_BACKSTOP_DEFAULT_DAYS}`);
    return RETENTION_BACKSTOP_DEFAULT_DAYS;
  }
  return n;
}

/** How many rows one sweep step changes at most, so the request that triggers the lazy sweep stays fast. */
export const RETENTION_BATCH = 500;
/** Approved dashboard passkey requests are kept this long, then the sweep deletes them. */
export const PASSKEY_REQUEST_KEEP_SECONDS = 30 * DAY;

/** Content columns of a proposal set to nothing; `content_deleted_at` keeps the first deletion time. */
const CLEAR_CONTENT = (now: number) => sql`
  content_ciphertext = null,
  content_keys = null,
  content_device_keys = null,
  content_context = null,
  content_deleted_at = coalesce(content_deleted_at, ${now})`;

/**
 * Delete the content of ended proposals: only `ids` (the transition paths, in their own transaction), or, for the
 * sweep, at most {@link RETENTION_BATCH} rows (`for update skip locked`, so two sweeps never wait on each other or on a
 * transition). Returns how many rows changed. Idempotent. A no-op with the switch off.
 *
 * Every content column is only ever set together with `content_ciphertext` (wraps, keys and the card context exist
 * only beside ciphertext), so `content_ciphertext is not null` finds every row with content; migration 032's partial
 * index `proposals_retention_due` serves exactly that.
 */
export async function deleteEndedContent(ids?: readonly string[], trx: Executor = getDb(), now: number = nowSec()): Promise<number> {
  if (!deviceKeysEnabled()) return 0;
  if (ids !== undefined && ids.length === 0) return 0;
  const ended = sql`(status in ('executed', 'refused', 'rejected') or (status = 'pending' and expires_at < ${now}))`;
  const pick = ids === undefined
    ? sql`id in (select id from proposals where content_ciphertext is not null and ${ended} order by expires_at limit ${RETENTION_BATCH} for update skip locked)`
    : sql`id = any(${[...ids]}::text[])`;
  const { rows } = await sql<{ id: string }>`
    update proposals set ${CLEAR_CONTENT(now)}
    where ${pick} and ${ended}
      and (content_ciphertext is not null or content_keys is not null or content_device_keys is not null or content_context is not null)
    returning id
  `.execute(trx);
  return rows.length;
}

/**
 * The backstop: for every proposal that is not waiting (any status but a `pending` one still inside its window:
 * ended, and also `committed` with no ticket asked for) and was created more than the backstop ago, ALL content
 * goes: ciphertext, keys, wraps, card context and the encrypted notes. At most {@link RETENTION_BATCH} rows.
 */
export async function deleteAllPastBackstop(trx: Executor = getDb(), now: number = nowSec()): Promise<number> {
  if (!deviceKeysEnabled()) return 0;
  const cutoff = now - RETENTION_BACKSTOP_DAYS() * DAY;
  const hasNote = sql`(coalesce(rejected_by ? 'noteEncrypted', false) or coalesce(approver_rejected_by ? 'noteEncrypted', false) or coalesce(withdrawn_by ? 'noteEncrypted', false))`;
  const due = sql`created_at < ${cutoff} and (status <> 'pending' or expires_at < ${now})`;
  const { rows } = await sql<{ id: string }>`
    update proposals set ${CLEAR_CONTENT(now)},
      rejected_by = case when rejected_by ? 'noteEncrypted' then rejected_by - 'noteEncrypted' else rejected_by end,
      approver_rejected_by = case when approver_rejected_by ? 'noteEncrypted' then approver_rejected_by - 'noteEncrypted' else approver_rejected_by end,
      withdrawn_by = case when withdrawn_by ? 'noteEncrypted' then withdrawn_by - 'noteEncrypted' else withdrawn_by end
    where id in (
      select id from proposals
      where ${due} and (content_ciphertext is not null or ${hasNote})
      order by created_at limit ${RETENTION_BATCH} for update skip locked
    )
    returning id
  `.execute(trx);
  return rows.length;
}

/** Dashboard passkey requests: approved ones after 30 days, unapproved ones a day after they expired. */
export async function deleteOldPasskeyRequests(trx: Executor = getDb(), now: number = nowSec()): Promise<number> {
  if (!deviceKeysEnabled()) return 0;
  const { rows } = await sql<{ request_id: string }>`
    delete from passkey_registrations
    where (approved_at is not null and approved_at < ${now - PASSKEY_REQUEST_KEEP_SECONDS})
       or (approved_at is null and expires_at < ${now - DAY})
    returning request_id
  `.execute(trx);
  return rows.length;
}

/** One sweep step: ended content, the backstop, old passkey requests; each bounded. A no-op with the switch off. */
export async function applyProposalRetention(now: number = nowSec()): Promise<{ content: number; backstop: number; passkeyRequests: number }> {
  if (!deviceKeysEnabled()) return { content: 0, backstop: 0, passkeyRequests: 0 };
  const content = await deleteEndedContent(undefined, getDb(), now);
  const backstop = await deleteAllPastBackstop(getDb(), now);
  const passkeyRequests = await deleteOldPasskeyRequests(getDb(), now);
  return { content, backstop, passkeyRequests };
}

const LAST_SWEEP = Symbol.for('suveren.as.retention.lastSweep');
type G = typeof globalThis & { [LAST_SWEEP]?: number };

/**
 * The lazy sweep the proposal routes call: at most once per {@link RETENTION_SWEEP_INTERVAL_SECONDS} per
 * process, one bounded step (awaited, not fire-and-forget: a serverless function may stop once it answered).
 * There is no scheduler on this AS (every other expiry is applied lazily too); a backlog drains a batch a
 * minute per process. A failure is logged and does not fail the request that triggered it; the next request
 * sweeps again.
 */
export async function maybeApplyProposalRetention(): Promise<void> {
  if (!deviceKeysEnabled()) return;
  const g = globalThis as G;
  const now = nowSec();
  if (g[LAST_SWEEP] !== undefined && now - g[LAST_SWEEP]! < RETENTION_SWEEP_INTERVAL_SECONDS && g[LAST_SWEEP]! <= now) return;
  g[LAST_SWEEP] = now;
  try {
    await applyProposalRetention(now);
  } catch (e) {
    g[LAST_SWEEP] = undefined;
    console.error('[retention] sweep failed:', e);
  }
}

/** Tests: forget when the last lazy sweep ran. */
export function resetRetentionSweepClock(): void {
  (globalThis as G)[LAST_SWEEP] = undefined;
}
