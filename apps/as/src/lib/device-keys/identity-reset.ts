/**
 * A new root DID without the recovery code (device-keys plan 10, 6.2, 20.1 item 4;
 * DEC-21, DEC-33, DEC-35, DEC-41; build step 16, AS side).
 *
 * Rules, strictest reading wherever the plan leaves a choice:
 * - Request: only an email-link session of the account (route), only while the
 *   account has a chain, ONE open request per account (partial unique index plus
 *   the row lock). Every active device of the old chain is told.
 * - Cancel: a device session of the SAME account, plus a signed cancel verified
 *   by `verifyIdentityCancel` (identity-cancel.ts; refuses 501 until hap-core has
 *   the object). Refused once the request is overridden, once it is due, and for
 *   a request of another account.
 * - Override (DEC-41), support path for a personal account: see `overrideReset`.
 * - Take effect after 72 hours of the APPLICATION clock (Date.now()): lazily, at
 *   the next request that touches the account's chain, and by `applyDueResets()`,
 *   which is idempotent and meant for a job. Everything happens in one
 *   transaction under the account row lock, the same lock `appendEntry`,
 *   `appendGenesis`, cancel and override take, so those serialise with it.
 * Lock order is always: users row, then identity_resets row.
 */
import { sendDeviceEventMail } from './device-event-mail';
import { installDeviceNoticeChannel } from './device-notice-channel';

// The notice seams go to the real channel in production (a test that sets its own sink replaces it).
installDeviceNoticeChannel();
import { randomBytes } from 'crypto';
import { sql, type Transaction } from 'kysely';
import { b64uEncode, verifyChain, type ChainEntry } from '@humanagencyp/hap-core/device-keys';
import { getDb, type Database } from '../db';
import { generateKeyBearingDid } from '../users';
import { getActiveTeamMembership } from '../groups-store';
import { growPersonalEnabled } from '../grow-personal-epochs';
import { isSoleActiveMember } from '../grow-personal';
import { refuse } from './errors';
import { deleteEndedContent } from './proposal-retention';
import { verifyIdentityCancel, identityResetAvailable, type IdentityCancelEnvelope } from './identity-cancel';
import { notifyIdentityReset, type IdentityResetNoticeKind } from './device-notices';

type Trx = Transaction<Database>;

/** DEC-21: the delay before a request takes effect. */
export const RESET_DELAY_SECONDS = 72 * 60 * 60;
/** 20.1 item 4, personal account. */
export const OVERRIDE_MIN_EARLIER_CANCELLATIONS = 2;
export const OVERRIDE_MIN_AGE_SECONDS = 7 * 24 * 60 * 60;
const CALL_MAX_AGE_SECONDS = 30 * 24 * 60 * 60;

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

function isUniqueViolation(err: unknown): boolean {
  return typeof err === 'object' && err !== null && (err as { code?: string }).code === '23505';
}

interface ResetRow {
  id: string;
  user_id: string;
  state: 'open' | 'cancelled' | 'applied';
  requested_at: number;
  effective_at: number;
  requested_via: string;
  old_root_did: string;
  old_head_seq: number;
  old_head_hash: string;
  cancelled_at: number | null;
  cancelled_by_key_id: string | null;
  override: Record<string, unknown> | null;
  override_at: number | null;
  applied_at: number | null;
}

export interface ResetView {
  id: string;
  state: ResetRow['state'];
  requested_at: number;
  effective_at: number;
  overridden: boolean;
}

function view(r: ResetRow): ResetView {
  return { id: r.id, state: r.state, requested_at: r.requested_at, effective_at: r.effective_at, overridden: r.override !== null };
}

async function lockUser(trx: Trx, userId: string): Promise<{ id: string; root_did: string | null; email: string }> {
  const { rows } = await sql<{ id: string; root_did: string | null; email: string }>`
    select id, root_did, email from users where id = ${userId} for update
  `.execute(trx);
  if (!rows[0]) refuse(404, 'NOT_FOUND', 'account not found');
  return rows[0];
}

async function activeKeyIds(trx: Trx, userId: string): Promise<string[]> {
  const { rows } = await sql<{ key_id: string }>`
    select key_id from devices where user_id = ${userId} and removed_seq is null and retired_reset_id is null
  `.execute(trx);
  return rows.map((r) => r.key_id);
}

async function notify(kind: IdentityResetNoticeKind, userId: string, email: string, r: ResetRow, recipients: string[]): Promise<void> {
  await notifyIdentityReset({ userId, kind, resetId: r.id, effectiveAt: r.effective_at, recipientKeyIds: recipients, accountEmail: email });
  // The account's email (DEC-33: an old device can cancel, so the person must hear of the request; 20.1 item 4).
  const at = Math.floor(Date.now() / 1000);
  if (kind === 'requested') await sendDeviceEventMail(userId, { type: 'new-identity-requested', at, effectiveAt: r.effective_at });
  else if (kind === 'applied') await sendDeviceEventMail(userId, { type: 'new-identity-applied', at });
}

/** The open request of an account, or null. Applies a due one first. */
export async function openResetOf(userId: string): Promise<ResetView | null> {
  await applyDueResets(userId);
  const { rows } = await sql<ResetRow>`select * from identity_resets where user_id = ${userId} and state = 'open'`.execute(getDb());
  return rows[0] ? view(rows[0]) : null;
}

/** Step 1 of plan 10. The caller (route) has proved an email-link session of `userId`. */
export async function requestReset(userId: string): Promise<ResetView> {
  if (!identityResetAvailable()) {
    refuse(501, 'RESET_NOT_AVAILABLE', 'a new root DID without the recovery code is not available yet');
  }
  await applyDueResets(userId);
  let created: { row: ResetRow; email: string; recipients: string[] };
  try {
    created = await getDb().transaction().execute(async (trx) => {
      const user = await lockUser(trx, userId);
      if (!user.root_did) refuse(409, 'NO_CHAIN', 'this account has no device chain; there is nothing to replace');
      const { rows: open } = await sql<{ id: string }>`
        select id from identity_resets where user_id = ${userId} and state = 'open' for update
      `.execute(trx);
      if (open[0]) refuse(409, 'RESET_OPEN', 'a request for a new root DID is already open', { request_id: open[0].id });
      const { rows: head } = await sql<{ seq: number; entry_hash: string }>`
        select seq, entry_hash from device_chain_entries where user_id = ${userId} order by seq desc limit 1
      `.execute(trx);
      if (!head[0]) refuse(409, 'NO_CHAIN', 'this account has no device chain');
      const now = nowSec();
      // base64url of 128 random bits: the id the signed cancel and override name (hap-core requires at least 16 bytes).
      const id = b64uEncode(new Uint8Array(randomBytes(16)));
      const { rows } = await sql<ResetRow>`
        insert into identity_resets (id, user_id, state, requested_at, effective_at, requested_via, old_root_did, old_head_seq, old_head_hash)
        values (${id}, ${userId}, 'open', ${now}, ${now + RESET_DELAY_SECONDS}, 'email-link', ${user.root_did}, ${head[0].seq}, ${head[0].entry_hash})
        returning *
      `.execute(trx);
      return { row: rows[0], email: user.email, recipients: await activeKeyIds(trx, userId) };
    });
  } catch (err) {
    if (isUniqueViolation(err)) refuse(409, 'RESET_OPEN', 'a request for a new root DID is already open');
    throw err;
  }
  await notify('requested', userId, created.email, created.row, created.recipients);
  return view(created.row);
}

/**
 * Cancel by a device of the old chain (DEC-33: any active device). NO session is needed:
 * the signed cancel is the authentication (a signature by an active key of THIS request's
 * account chain, bound to the request id and the head), so a phone can cancel too.
 * Replay: a request is cancelled once; a second use finds it no longer open.
 * The route rate-limits per request id and caller.
 */
export async function cancelReset(requestId: unknown, signed: unknown): Promise<ResetView> {
  if (typeof requestId !== 'string' || requestId.length === 0 || requestId.length > 64) {
    refuse(400, 'MALFORMED', 'request_id is required');
  }
  if (typeof signed !== 'object' || signed === null || Array.isArray(signed)) refuse(400, 'MALFORMED', 'a signed cancel { cancel, sig } is required');
  const { rows: pre } = await sql<{ user_id: string }>`select user_id from identity_resets where id = ${requestId}`.execute(getDb());
  if (!pre[0]) refuse(404, 'RESET_NOT_FOUND', 'no such request');
  const userId = pre[0].user_id;
  await applyDueResets(userId);

  const done = await getDb().transaction().execute(async (trx) => {
    const user = await lockUser(trx, userId);
    const { rows } = await sql<ResetRow>`select * from identity_resets where id = ${requestId} for update`.execute(trx);
    const r = rows[0];
    if (!r) refuse(404, 'RESET_NOT_FOUND', 'no such request');
    if (r.state !== 'open') refuse(409, 'RESET_NOT_OPEN', `this request is already ${r.state}`);
    if (r.effective_at <= nowSec()) refuse(409, 'RESET_DUE', 'the delay has run out; this request can no longer be cancelled');
    // DEC-41: after the override a device of the old chain cannot cancel, however well it signs.
    if (r.override !== null) refuse(403, 'CANCEL_OVERRIDDEN', 'this request was overridden; a device can no longer cancel it');
    if (!user.root_did) refuse(409, 'NO_CHAIN', 'this account has no device chain');

    const { rows: ent } = await sql<{ entry: ChainEntry }>`
      select entry from device_chain_entries where user_id = ${userId} order by seq
    `.execute(trx);
    const chain = await verifyChain({ expectedRootDid: user.root_did, entries: ent.map((e) => e.entry) });
    const signer = await verifyIdentityCancel(signed as IdentityCancelEnvelope, { chain, requestId, now: nowSec() });
    const { rows: dev } = await sql<{ key_id: string }>`
      select key_id from devices
      where key_id = ${signer.key_id} and user_id = ${userId} and removed_seq is null and retired_reset_id is null
    `.execute(trx);
    if (!dev[0]) refuse(403, 'NOT_ACTIVE', 'the signing device is not active in the old chain');

    const { rows: upd } = await sql<ResetRow>`
      update identity_resets set state = 'cancelled', cancelled_at = ${nowSec()}, cancelled_by_key_id = ${signer.key_id}
      where id = ${requestId} and state = 'open' returning *
    `.execute(trx);
    return { row: upd[0], email: user.email, recipients: await activeKeyIds(trx, userId) };
  });
  await notify('cancelled', userId, done.email, done.row, done.recipients);
  return view(done.row);
}

function adminIds(): string[] {
  return (process.env.ADMIN_USER_IDS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
}

export function parseAttestation(input: unknown): { held_at: number; summary: string } {
  const att = input as { held_at?: unknown; summary?: unknown } | null;
  if (
    typeof att !== 'object' || att === null || Array.isArray(att) ||
    !Number.isInteger(att.held_at) || typeof att.summary !== 'string' ||
    att.summary.trim().length === 0 || att.summary.length > 500
  ) {
    refuse(400, 'MALFORMED', 'call_attestation { held_at, summary } is required');
  }
  return { held_at: att.held_at as number, summary: att.summary as string };
}

/** Locks user then request; returns the request and the account's email. Refuses what can never be overridden. */
async function lockOverridable(trx: Trx, resetId: string, adminUserId: string): Promise<{ r: ResetRow; email: string }> {
  const { rows: pre } = await sql<{ user_id: string }>`select user_id from identity_resets where id = ${resetId}`.execute(trx);
  if (!pre[0]) refuse(404, 'RESET_NOT_FOUND', 'no such request');
  const user = await lockUser(trx, pre[0].user_id);
  const { rows } = await sql<ResetRow & { override_proposal: OverrideProposal | null }>`select * from identity_resets where id = ${resetId} for update`.execute(trx);
  const r = rows[0];
  if (!r) refuse(404, 'RESET_NOT_FOUND', 'no such request');
  if (r.state !== 'open' || r.effective_at <= nowSec()) refuse(409, 'RESET_NOT_OPEN', 'this request is not open');
  if (r.override !== null) refuse(409, 'ALREADY_OVERRIDDEN', 'this request was already overridden');
  if (adminUserId === r.user_id) refuse(403, 'ADMIN_IS_ACCOUNT', 'an admin cannot act on an override for their own account');
  return { r, email: user.email };
}

interface OverrideProposal {
  proposed_by: string;
  call_attestation: { held_at: number; summary: string };
  at: number;
}

/** The data checks of 20.1 item 4 for a personal account. Run again at confirmation. */
async function checkOverrideData(trx: Trx, r: ResetRow, heldAt: number): Promise<void> {
  const now = nowSec();
  const team = await getActiveTeamMembership(r.user_id);
  // R4 (option B, switch on): while the account is the only active member of its team, nobody else could vouch
  // for it — the team is treated as Personal here, and this same Personal path applies.
  if (team && !(growPersonalEnabled() && (await isSoleActiveMember(team.group.id, r.user_id, trx)))) {
    refuse(501, 'TEAM_OVERRIDE_NOT_AVAILABLE', 'a team account is overridden by its team admin; that path is not available yet');
  }
  // The CURRENT loop only: the same old root DID, requested after the last reset that took effect.
  // Cancellations and age of an earlier identity do not count (they would let a stranger skip the wait).
  const { rows: last } = await sql<{ t: number | null }>`
    select max(applied_at) as t from identity_resets where user_id = ${r.user_id} and state = 'applied'
  `.execute(trx);
  const since = last[0].t ?? 0;
  const { rows: earlier } = await sql<{ n: string }>`
    select count(*)::text as n from identity_resets
    where user_id = ${r.user_id} and old_root_did = ${r.old_root_did} and requested_at > ${since}
      and state = 'cancelled' and cancelled_by_key_id is not null and requested_at < ${r.requested_at}
  `.execute(trx);
  if (Number(earlier[0].n) < OVERRIDE_MIN_EARLIER_CANCELLATIONS) {
    refuse(403, 'OVERRIDE_CHECK_FAILED', `at least ${OVERRIDE_MIN_EARLIER_CANCELLATIONS} earlier requests must have been cancelled`, { check: 'earlier_cancellations' });
  }
  const { rows: first } = await sql<{ t: number }>`
    select min(requested_at) as t from identity_resets
    where user_id = ${r.user_id} and old_root_did = ${r.old_root_did} and requested_at > ${since}
  `.execute(trx);
  if (now - first[0].t < OVERRIDE_MIN_AGE_SECONDS) {
    refuse(403, 'OVERRIDE_CHECK_FAILED', 'seven days must have passed since the first request', { check: 'seven_days' });
  }
  if (heldAt > now + 60 || heldAt < now - CALL_MAX_AGE_SECONDS) {
    refuse(403, 'OVERRIDE_CHECK_FAILED', 'the call must have been held in the last 30 days', { check: 'call' });
  }
}

/**
 * The override for a PERSONAL account is two steps by two different admins
 * (DEC-41, 20.1 item 4, "two Suveren staff approve").
 * Step 1, `proposeOverride`: admin 1 records the call attestation; the override is
 * only PENDING. A pending proposal changes nothing: devices can still cancel.
 * Step 2, `confirmOverride`: admin 2, in their OWN admin session and a different
 * admin than the proposer, confirms. Only that makes it effective: a device of the
 * old chain can then no longer cancel. The delay still runs.
 * `withdrawOverride`: any admin (not the account itself) withdraws a pending proposal.
 * Every data check (`checkOverrideData`) runs at both steps.
 */
export async function proposeOverride(resetId: string, adminUserId: string, callAttestation: unknown): Promise<ResetView> {
  const att = parseAttestation(callAttestation);
  const row = await getDb().transaction().execute(async (trx) => {
    const { r } = await lockOverridable(trx, resetId, adminUserId);
    const pending = (r as unknown as { override_proposal: OverrideProposal | null }).override_proposal;
    if (pending) refuse(409, 'OVERRIDE_PENDING', 'an override is already proposed and waits for a second admin', { proposed_by: pending.proposed_by });
    await checkOverrideData(trx, r, att.held_at);
    const proposal: OverrideProposal = { proposed_by: adminUserId, call_attestation: att, at: nowSec() };
    const { rows } = await sql<ResetRow>`
      update identity_resets set override_proposal = ${JSON.stringify(proposal)}::jsonb where id = ${resetId} returning *
    `.execute(trx);
    return rows[0];
  });
  return view(row);
}

export async function confirmOverride(resetId: string, adminUserId: string): Promise<ResetView> {
  const done = await getDb().transaction().execute(async (trx) => {
    const { r, email } = await lockOverridable(trx, resetId, adminUserId);
    const pending = (r as unknown as { override_proposal: OverrideProposal | null }).override_proposal;
    if (!pending) refuse(409, 'NO_PENDING_OVERRIDE', 'no override is proposed for this request');
    if (pending.proposed_by === adminUserId) refuse(403, 'SECOND_ADMIN_REQUIRED', 'a second, different admin must confirm');
    await checkOverrideData(trx, r, pending.call_attestation.held_at);
    const now = nowSec();
    const record = { approved_by: [pending.proposed_by, adminUserId], call_attestation: pending.call_attestation, proposed_at: pending.at, at: now };
    const { rows } = await sql<ResetRow>`
      update identity_resets set override = ${JSON.stringify(record)}::jsonb, override_at = ${now}, override_proposal = null
      where id = ${resetId} and state = 'open' and override is null returning *
    `.execute(trx);
    if (!rows[0]) refuse(409, 'RESET_NOT_OPEN', 'this request is not open');
    // The log "with both names" is the stored record; also written to the server log.
    console.info('[device-keys] identity reset override', resetId, 'proposed by', pending.proposed_by, 'confirmed by', adminUserId);
    return { row: rows[0], email, recipients: await activeKeyIds(trx, r.user_id) };
  });
  await notify('overridden', done.row.user_id, done.email, done.row, done.recipients);
  return view(done.row);
}

export async function withdrawOverride(resetId: string, adminUserId: string): Promise<ResetView> {
  const row = await getDb().transaction().execute(async (trx) => {
    const { r } = await lockOverridable(trx, resetId, adminUserId);
    const pending = (r as unknown as { override_proposal: OverrideProposal | null }).override_proposal;
    if (!pending) refuse(409, 'NO_PENDING_OVERRIDE', 'no override is proposed for this request');
    const { rows } = await sql<ResetRow>`update identity_resets set override_proposal = null where id = ${resetId} returning *`.execute(trx);
    return rows[0];
  });
  return view(row);
}

/**
 * Take effect every open request whose delay has run out (optionally of one
 * account). Idempotent; each request in its own transaction. Returns how many
 * took effect. Called lazily by the chain store and by the reset routes, and by a job.
 */
export async function applyDueResets(userId?: string): Promise<number> {
  const now = nowSec();
  // The expiry sweep of sealed mandate bodies rides on the hook the chain reads already run.
  await sql`delete from mandate_bodies where expires_at <= ${now}`.execute(getDb());
  const { rows } = userId === undefined
    ? await sql<{ id: string }>`select id from identity_resets where state = 'open' and effective_at <= ${now}`.execute(getDb())
    : await sql<{ id: string }>`select id from identity_resets where state = 'open' and effective_at <= ${now} and user_id = ${userId}`.execute(getDb());
  let n = 0;
  // One bad row must not stop the others: every due request is tried, then the first
  // failure is thrown, so it stays visible without blocking the rest of the sweep.
  const failures: unknown[] = [];
  for (const r of rows) {
    try {
      if (await applyOne(r.id)) n += 1;
    } catch (err) {
      console.error(`[identity-reset] could not apply ${r.id}:`, err);
      failures.push(err);
    }
  }
  if (failures.length > 0) throw failures[0];
  return n;
}

async function applyOne(resetId: string): Promise<boolean> {
  const placeholderDid = await generateKeyBearingDid(); // a DID whose key nobody holds
  const out = await getDb().transaction().execute(async (trx) => {
    const { rows: pre } = await sql<{ user_id: string }>`select user_id from identity_resets where id = ${resetId}`.execute(trx);
    if (!pre[0]) return null;
    // A request whose account no longer exists (deleted before deleteUser removed its
    // requests) can never take effect: close it, so no sweep meets it again.
    const { rows: exists } = await sql<{ id: string }>`select id from users where id = ${pre[0].user_id}`.execute(trx);
    if (!exists[0]) {
      await sql`
        update identity_resets set state = 'cancelled', cancelled_at = ${nowSec()}
        where id = ${resetId} and state = 'open'
      `.execute(trx);
      console.warn(`[identity-reset] closed ${resetId}: its account no longer exists`);
      return null;
    }
    const user = await lockUser(trx, pre[0].user_id);
    // Re-read under the lock: a cancel that got the lock first has made it 'cancelled'.
    const { rows } = await sql<ResetRow>`
      select * from identity_resets where id = ${resetId} and state = 'open' and effective_at <= ${nowSec()} for update
    `.execute(trx);
    const r = rows[0];
    if (!r) return null;
    const recipients = await activeKeyIds(trx, r.user_id);
    const now = nowSec();

    // The old chain becomes history; the live table is empty for this account.
    await sql`
      insert into device_chain_history (reset_id, user_id, seq, entry_hash, entry, stored_at)
      select ${r.id}, user_id, seq, entry_hash, entry, stored_at from device_chain_entries where user_id = ${r.user_id}
    `.execute(trx);
    await sql`delete from device_chain_entries where user_id = ${r.user_id}`.execute(trx);
    // Every old device is retired for good (key_id stays globally unique) and its sessions end.
    await sql`
      update devices set removed_seq = coalesce(removed_seq, ${r.old_head_seq + 1}), retired_reset_id = ${r.id}
      where user_id = ${r.user_id} and retired_reset_id is null
    `.execute(trx);
    // Step 15: no retired device is notified again.
    await sql`delete from push_subscriptions where user_id = ${r.user_id}`.execute(trx);
    // HIGH 1 (review of step 16): everything the old identity could do ends here, in this transaction.
    // Mandates the account made under the old DID are revoked (a ticket against them is refused), their
    // pending proposals are rejected, every session ends (browser, gateway, email-link, device) and the
    // account key is withdrawn: an account with a chain never uses it (DEC-52).
    await sql`
      insert into authorization_revocations (authorization_id, revoked_by, revoked_at, reason)
      select authorization_id, ${r.user_id}, ${now}, 'The owner took a new root DID'
      from authorizations where created_by = ${r.user_id}
      on conflict (authorization_id) do nothing
    `.execute(trx);
    // The sealed bodies of the old identity's mandates are deleted with them (plan 20.19); the grants stay as history
    // and no longer verify (the old chain is gone).
    await sql`delete from mandate_bodies where user_id = ${r.user_id}`.execute(trx);
    const { rows: ownRejected } = await sql<{ id: string }>`
      update proposals set status = 'rejected',
        rejected_by = ${JSON.stringify({ domain: 'identity-reset', userId: r.user_id, at: now })}::jsonb
      where status = 'pending' and authorization_id in (select authorization_id from authorizations where created_by = ${r.user_id})
      returning id
    `.execute(trx);
    // Retention (step 17): the rejected proposals' content goes in this same transaction.
    await deleteEndedContent(ownRejected.map((x) => x.id), trx);
    await sql`delete from sessions where user_id = ${r.user_id}`.execute(trx);
    // A value no key hashes to, unique per account (users.api_key_hash is unique) and non-empty, so a new key cannot be generated either.
    await sql`update users set api_key_hash = ${'revoked:identity-reset:' + r.user_id} where id = ${r.user_id}`.execute(trx);
    // Pending proposals of OTHER people's mandates where this account is only an approver: the account is dropped
    // from their approver list, and a proposal left with nobody to decide it is rejected, so it does not hang.
    await sql`
      update proposals p set
        pending_approvers = s.nl,
        status = case when jsonb_array_length(s.nl) = 0 then 'rejected' else p.status end,
        rejected_by = case when jsonb_array_length(s.nl) = 0
          then ${JSON.stringify({ domain: 'identity-reset', userId: r.user_id, at: now })}::jsonb else p.rejected_by end
      from (
        select id, coalesce((select jsonb_agg(x) from jsonb_array_elements(pending_approvers) x where x #>> '{}' <> ${r.user_id}), '[]'::jsonb) as nl
        from proposals where status = 'pending' and pending_approvers @> ${JSON.stringify([r.user_id])}::jsonb
      ) s
      where p.id = s.id
      returning p.id
    `.execute(trx).then(async ({ rows }) => {
      // Those left with nobody to decide were rejected: their content goes too (deleteEndedContent skips the pending ones).
      await deleteEndedContent((rows as Array<{ id: string }>).map((x) => x.id), trx);
    });
    // Every passkey of the old identity (the phone's and the dashboard's) was registered by an old device: it ends
    // here (step 17, L4), with any dashboard passkey request still waiting.
    await sql`delete from passkeys where user_id = ${r.user_id}`.execute(trx);
    await sql`delete from passkey_registrations where user_id = ${r.user_id}`.execute(trx);
    // Codes issued for the old situation do not open the new one.
    await sql`update enrolment_codes set used_at = ${now} where user_id = ${r.user_id} and used_at is null`.execute(trx);
    await sql`update connect_codes set used_at = ${now} where user_id = ${r.user_id} and used_at is null`.execute(trx);
    // users.did names no key; mandates and tickets that name the old DID no longer match this account.
    await sql`
      update users set root_did = null, previous_did = did, did = ${placeholderDid} where id = ${r.user_id}
    `.execute(trx);
    // DEC-35: no approver list until a team admin confirms the member again.
    // R4 (option B, switch on): not in a team where the account is the only active member — no other admin exists
    // to confirm it again, so such a team is treated as Personal. A second active member restores the rule.
    await sql`
      update group_members set reconfirm_required = true, confirmed_root_did = null
      where user_id = ${r.user_id} and group_id in (select id from groups where is_personal = false)
        ${growPersonalEnabled() ? sql`and exists (
          select 1 from group_members o where o.group_id = group_members.group_id
            and coalesce(o.status, 'active') = 'active' and o.user_id <> ${r.user_id}
        )` : sql``}
    `.execute(trx);
    const { rows: upd } = await sql<ResetRow>`
      update identity_resets set state = 'applied', applied_at = ${now} where id = ${r.id} returning *
    `.execute(trx);
    return { row: upd[0], email: user.email, recipients };
  });
  if (!out) return false;
  await notify('applied', out.row.user_id, out.email, out.row, out.recipients);
  return true;
}

/**
 * True when `ownerDid` is a root DID the account gave up through a new root DID that took effect
 * (identity_resets.state = 'applied'). The ticket route uses it as a second line behind the revocation
 * that `applyOne` writes. Scoped to retired root DIDs on purpose: accounts that never used device keys
 * (and 0.7 mandates under a DID the AS moved forward, ensureKeyBearingDid) are not touched.
 */
export async function mandateOwnerIdentityEnded(ownerUserId: string, ownerDid: string | undefined, mandateIssuedAt: number): Promise<boolean> {
  if (!ownerDid) return false;
  // Only a mandate granted before the reset took effect is ended by it.
  const { rows } = await sql<{ n: string }>`
    select count(*)::text as n from identity_resets
    where user_id = ${ownerUserId} and state = 'applied' and old_root_did = ${ownerDid} and applied_at >= ${mandateIssuedAt}
  `.execute(getDb());
  return Number(rows[0].n) > 0;
}
