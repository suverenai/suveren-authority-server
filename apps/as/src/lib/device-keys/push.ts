/**
 * Notifications to phones (device-keys plan 8 "Notifications", step 15, stage D4).
 *
 * - A waiting proposal sends one notification to every phone of each reader that holds a wrap of it (a phone that
 *   cannot read the proposal is not told). The payload is `{ "ids": [<proposal id>, ...] }`, encrypted to the phone
 *   (RFC 8291): the push service sees neither the id nor any text. The text the phone shows is fixed and generic and
 *   lives in the app; the notification has no "Approve" action (F14), it opens the app.
 * - Every waiting proposal notifies at once; the server holds nothing back. Grouping (DEC-40) moved to the phone
 *   (owner decision 2026-12-01): the app replaces the notice it shows, and alerts on every push.
 * - Limit per person, not per phone: at most 50 notifications in an hour (DEC-28). A proposal over the hourly cap is
 *   not sent and not held; the app counts the waiting proposals that came without a notification.
 * - Subscriptions: one per phone (`PUT /api/devices/me/push`), only to a known push service over HTTPS
 *   (`SUVEREN_PUSH_EXTRA_ORIGINS` adds exact origins, for a test's own endpoint). Deleted with the device, and when
 *   the push service answers 404 or 410.
 *
 * A send that failed in a retryable way (5xx, 429, network, timeout) is tried once more after a short pause, inside
 * the same call; if that fails too, it is held again; those ids go out together
 * with the person's NEXT notification, or through `/api/push/flush` (POST with `SUVEREN_PUSH_FLUSH_SECRET`, or GET
 * with `CRON_SECRET`). No scheduler calls the flush: there is no cron, since every run would wake the database
 * (owner decision 2026-12-01).
 *
 * Sending never fails the caller: a submission is stored whatever the push service does, and an error is logged
 * with the push service's host only (an endpoint URL is a capability and is never logged).
 */
import { sql } from 'kysely';
import { getDb } from '../db';
import { ISSUER_NAME, isSelfHosted, vapidSubjectProblem } from '../config';
import { deviceKeysEnabled } from './flag';
import { refuse } from './errors';
import { pushFetch } from './push-dispatch';
import { buildPushRequest, isP256Point, vapidKeys, MAX_PLAINTEXT, type VapidKeys } from './web-push';

export const PUSH_HOURLY_CAP = 50;
/**
 * Device notices (recovery started, identity reset, device list changed) have their own budget: proposal
 * notifications never use it up and device notices never count against the proposal cap. A notice is a `push_sends`
 * row with count 0; a proposal notification has count of at least 1.
 */
export const PUSH_NOTICE_HOURLY_CAP = 20;
/** One immediate retry of a transiently failed send, inside the same call, before the ids are held again. */
export const PUSH_RETRY_DELAY_MS = 1500;
/** How long a push service keeps an undelivered message: a proposal waits at most 72 hours, a phone may be off. */
export const PUSH_TTL_SECONDS = 24 * 3600;
const SEND_TIMEOUT_MS = 5000;
const FLUSH_BATCH = 20;

/** Push services of the supported platforms (plan 8, DEC-19): host suffixes, HTTPS only. */
const PUSH_HOST_SUFFIXES = ['fcm.googleapis.com', 'push.apple.com', 'push.services.mozilla.com', 'notify.windows.com'];

const nowSec = () => Math.floor(Date.now() / 1000);

function extraOrigins(): string[] {
  return (process.env.SUVEREN_PUSH_EXTRA_ORIGINS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
}

/** An endpoint the AS may post to: a known push service over HTTPS, or an exact extra origin. */
export function isAllowedEndpoint(endpoint: string): boolean {
  let u: URL;
  try {
    u = new URL(endpoint);
  } catch {
    return false;
  }
  if (u.username || u.password) return false;
  if (extraOrigins().includes(u.origin)) return true;
  if (u.protocol !== 'https:' || u.port !== '') return false;
  const host = u.hostname.toLowerCase();
  return PUSH_HOST_SUFFIXES.some((s) => host === s || host.endsWith(`.${s}`));
}

function b64uBytes(v: unknown, field: string): Uint8Array {
  if (typeof v !== 'string' || !/^[A-Za-z0-9_-]+$/.test(v)) refuse(400, 'MALFORMED', `${field} must be base64url`);
  return new Uint8Array(Buffer.from(v, 'base64url'));
}

/** `PUT /api/devices/me/push` body: the browser's PushSubscription JSON (`endpoint`, `keys.p256dh`, `keys.auth`). */
export function parseSubscription(body: Record<string, unknown>): { endpoint: string; p256dh: string; auth: string } {
  const endpoint = body.endpoint;
  const keys = body.keys as Record<string, unknown> | undefined;
  if (typeof endpoint !== 'string' || endpoint.length > 1024) refuse(400, 'MALFORMED', 'endpoint must be a URL of at most 1024 characters');
  if (!isAllowedEndpoint(endpoint)) refuse(400, 'PUSH_ENDPOINT_NOT_ALLOWED', 'the endpoint is not a known push service');
  if (!keys || typeof keys !== 'object') refuse(400, 'MALFORMED', 'keys.p256dh and keys.auth are required');
  const p256dh = b64uBytes(keys.p256dh, 'keys.p256dh');
  const auth = b64uBytes(keys.auth, 'keys.auth');
  if (!isP256Point(p256dh)) refuse(400, 'MALFORMED', 'keys.p256dh must be an uncompressed P-256 point');
  if (auth.length !== 16) refuse(400, 'MALFORMED', 'keys.auth must be 16 bytes');
  return { endpoint, p256dh: keys.p256dh as string, auth: keys.auth as string };
}

/** Store (or replace) the calling phone's subscription. Push must be configured on this AS. */
export async function storeSubscription(userId: string, keyId: string, body: Record<string, unknown>): Promise<void> {
  if (!vapidKeys()) refuse(503, 'PUSH_NOT_CONFIGURED', 'this Authority Server sends no notifications');
  const s = parseSubscription(body);
  await sql`
    insert into push_subscriptions (key_id, user_id, endpoint, p256dh, auth, created_at)
    values (${keyId}, ${userId}, ${s.endpoint}, ${s.p256dh}, ${s.auth}, ${nowSec()})
    on conflict (key_id) do update set endpoint = excluded.endpoint, p256dh = excluded.p256dh, auth = excluded.auth, created_at = excluded.created_at
    where push_subscriptions.user_id = excluded.user_id
  `.execute(getDb());
}

export async function deleteSubscription(keyId: string): Promise<void> {
  await sql`delete from push_subscriptions where key_id = ${keyId}`.execute(getDb());
}

interface SubRow { key_id: string; user_id: string; endpoint: string; p256dh: string; auth: string }

/** Subscriptions of active phones among `keyIds`. */
async function phoneSubscriptions(keyIds: string[]): Promise<SubRow[]> {
  if (keyIds.length === 0) return [];
  const { rows } = await sql<SubRow>`
    select s.key_id, s.user_id, s.endpoint, s.p256dh, s.auth
    from push_subscriptions s join devices d on d.key_id = s.key_id and d.user_id = s.user_id
    where s.key_id in (${sql.join(keyIds)}) and d.kind = 'approve-app' and d.removed_seq is null and d.retired_reset_id is null
  `.execute(getDb());
  return rows;
}

/** A person's active phones that hold a wrap of any of `proposalIds`, each with the ids IT holds a wrap of (L6). */
async function subscriptionsFor(userId: string, proposalIds: string[]): Promise<Array<SubRow & { ids: string[] }>> {
  if (proposalIds.length === 0) return [];
  const { rows } = await sql<SubRow & { ids: string[] }>`
    select s.key_id, s.user_id, s.endpoint, s.p256dh, s.auth, array_agg(p.id order by p.id) as ids
    from push_subscriptions s
    join devices d on d.key_id = s.key_id and d.user_id = s.user_id
    join proposals p on p.id in (${sql.join(proposalIds)}) and p.content_device_keys ? s.key_id
    where s.user_id = ${userId} and d.kind = 'approve-app' and d.removed_seq is null and d.retired_reset_id is null
    group by s.key_id, s.user_id, s.endpoint, s.p256dh, s.auth
  `.execute(getDb());
  return rows;
}

type Decision = { send: string[]; sentAt: number } | { capped: true };

const lock = (userId: string) => sql`select pg_advisory_xact_lock(hashtext(${'push:' + userId}))`;

/**
 * The limit for one person, under a per-person lock: either the ids to send now (the held ones, left by a failed
 * send, plus `proposalId`), or over the hourly cap. With `proposalId` null it only flushes what is held. The send is counted here,
 * before delivery; {@link undoSend} takes it back when nothing could be delivered for a reason worth retrying.
 */
async function decide(userId: string, proposalId: string | null, now: number): Promise<Decision | null> {
  return getDb().transaction().execute(async (trx) => {
    await lock(userId).execute(trx);
    await sql`delete from push_sends where user_id = ${userId} and sent_at < ${now - 86400}`.execute(trx);
    const { rows: [c] } = await sql<{ hour: string }>`
      select count(*) as hour from push_sends where user_id = ${userId} and sent_at > ${now - 3600} and count > 0
    `.execute(trx);
    if (Number(c.hour) >= PUSH_HOURLY_CAP) return proposalId ? { capped: true } : null;
    // Proposals held after a failed send that are still waiting go out together with this one; the others are dropped.
    const { rows: held } = await sql<{ proposal_id: string }>`
      delete from push_held h using proposals p
      where h.user_id = ${userId} and p.id = h.proposal_id and p.status = 'pending' and p.expires_at > ${now}
      returning h.proposal_id
    `.execute(trx);
    await sql`delete from push_held where user_id = ${userId}`.execute(trx);
    const ids = [...new Set([...held.map((r) => r.proposal_id).sort(), ...(proposalId ? [proposalId] : [])])];
    if (ids.length === 0) return null;
    await sql`insert into push_sends (user_id, sent_at, count) values (${userId}, ${now}, ${ids.length})`.execute(trx);
    return { send: ids, sentAt: now };
  });
}

/**
 * Nothing reached the person, and at least one push service failed in a way worth retrying (5xx, 429, network,
 * timeout): the send is not counted and its ids are held again, for the next notification or the flush (M3).
 * Not covered: a process killed between {@link decide} and this point loses that one notification (the send stays
 * counted, nothing is held); the app then counts the request as one that came without a notice.
 */
async function undoSend(userId: string, ids: string[], sentAt: number): Promise<void> {
  await getDb().transaction().execute(async (trx) => {
    await lock(userId).execute(trx);
    await sql`
      delete from push_sends where ctid in (
        select ctid from push_sends where user_id = ${userId} and sent_at = ${sentAt} and count = ${ids.length} limit 1
      )
    `.execute(trx);
    for (const id of ids) {
      await sql`insert into push_held (user_id, proposal_id, held_at) values (${userId}, ${id}, ${sentAt}) on conflict do nothing`.execute(trx);
    }
  });
}

/** The payload: ids only. Listed beyond what fits in one record, the newest are kept (the app counts the rest). */
export function payloadFor(ids: string[]): Buffer {
  let list = ids;
  for (;;) {
    const p = Buffer.from(JSON.stringify({ ids: list }));
    if (p.length <= MAX_PLAINTEXT || list.length <= 1) return p;
    list = list.slice(1);
  }
}

function hostOf(endpoint: string): string {
  try {
    return new URL(endpoint).host;
  } catch {
    return '?';
  }
}

function subject(): string {
  // Self-hosted: ISSUER_NAME is a company name, not an address, so there is no fallback; start-up checks this.
  if (isSelfHosted) {
    const why = vapidSubjectProblem(process.env.SUVEREN_VAPID_SUBJECT);
    if (why) throw new Error(`[AS] ${why}`);
    return process.env.SUVEREN_VAPID_SUBJECT!.trim();
  }
  return process.env.SUVEREN_VAPID_SUBJECT?.trim() || `https://${ISSUER_NAME}`;
}

/** How much of a refusal's body is read, at most. */
export const REFUSAL_BODY_MAX = 512;

/** The first `max` bytes of a response body; never more, never throws (an unreadable body is empty). */
export async function readCapped(res: Response, max: number): Promise<Uint8Array> {
  const reader = res.body?.getReader();
  if (!reader) return new Uint8Array();
  const parts: Uint8Array[] = [];
  let n = 0;
  try {
    while (n < max) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      parts.push(value.subarray(0, max - n));
      n += Math.min(value.length, max - n);
    }
  } catch {
    // An unreadable body has no reason.
  } finally {
    await reader.cancel().catch(() => undefined);
  }
  return new Uint8Array(Buffer.concat(parts));
}

/**
 * The push service's reason for a refusal, safe to log: the `reason` (Apple), `error` (FCM) or `errno` (Mozilla)
 * field of a JSON body, only if it is a short word (letters, digits, `_`, `-`, `.`, at most 64). Anything else
 * — a free text, an echoed token, a path — is "-": nothing from the body is logged unless it is such a word.
 */
export function refusalReason(body: Uint8Array): string {
  let v: unknown;
  try {
    const j = JSON.parse(Buffer.from(body).toString('utf8')) as Record<string, unknown>;
    v = j.reason ?? (typeof j.error === 'object' && j.error ? (j.error as Record<string, unknown>).status : j.error) ?? j.errno;
  } catch {
    return '-';
  }
  const s = typeof v === 'number' ? String(v) : typeof v === 'string' ? v : '';
  return /^[A-Za-z0-9_.-]{1,64}$/.test(s) ? s : '-';
}

/** What one push service did: delivered, gone (subscription deleted), worth retrying, or refused for good. */
type Outcome = 'ok' | 'gone' | 'retry' | 'failed';

async function sendOne(sub: SubRow, payload: Buffer, keys: VapidKeys): Promise<Outcome> {
  // Checked again at send time: an allowlist change must take effect for stored subscriptions too.
  if (!isAllowedEndpoint(sub.endpoint)) {
    await deleteSubscription(sub.key_id);
    return 'gone';
  }
  try {
    const r = buildPushRequest(
      { endpoint: sub.endpoint, p256dh: new Uint8Array(Buffer.from(sub.p256dh, 'base64url')), auth: new Uint8Array(Buffer.from(sub.auth, 'base64url')) },
      payload, keys, subject(), PUSH_TTL_SECONDS,
    );
    const res = await pushFetch(r.url, { method: 'POST', headers: r.headers, body: new Uint8Array(r.body), redirect: 'manual', signal: AbortSignal.timeout(SEND_TIMEOUT_MS) });
    const ok = res.status >= 200 && res.status < 300;
    const gone = res.status === 404 || res.status === 410;
    // A refusal's first bytes name the reason (Apple: {"reason":"BadJwtToken"}); only that short word is logged.
    // Every other answer's body is never read; the connection is released (L9).
    const reason = ok || gone ? '' : refusalReason(await readCapped(res, REFUSAL_BODY_MAX));
    await res.body?.cancel().catch(() => undefined);
    if (ok) return 'ok';
    if (gone) {
      await sql`delete from push_subscriptions where key_id = ${sub.key_id} and endpoint = ${sub.endpoint}`.execute(getDb());
      return 'gone';
    }
    console.error('[push] push service refused', hostOf(sub.endpoint), res.status, reason);
    return res.status === 429 || res.status >= 500 ? 'retry' : 'failed';
  } catch (err) {
    // A network error or a timeout is worth retrying; a subscription whose stored keys do not encrypt is not.
    const name = (err as Error).name;
    console.error('[push] push service unreachable or request not built', hostOf(sub.endpoint), name);
    return name === 'TypeError' || name === 'TimeoutError' || name === 'AbortError' ? 'retry' : 'failed';
  }
}

async function deliver(userId: string, ids: string[], sentAt: number, keys: VapidKeys): Promise<void> {
  const subs = await subscriptionsFor(userId, ids);
  // Each phone gets the ids it holds a wrap of, in the order decided (held first, the newest last).
  const send = (s: SubRow & { ids: string[] }) => sendOne(s, payloadFor(ids.filter((id) => s.ids.includes(id))), keys);
  const outcomes = await Promise.all(subs.map(send));
  if (outcomes.includes('ok') || !outcomes.includes('retry')) return;
  // Nothing arrived and a push service may recover: one more try, after a short pause, for the phones that failed so.
  await new Promise((r) => setTimeout(r, PUSH_RETRY_DELAY_MS));
  const again = await Promise.all(subs.filter((_, i) => outcomes[i] === 'retry').map(send));
  if (!again.includes('ok')) await undoSend(userId, ids, sentAt);
}

/**
 * Send what is held (after failed sends) for people under the hourly cap (a bounded batch). Only `POST /api/push/flush`
 * (or its secret-protected GET) calls it, by hand: no scheduler does. A submission never pays for other people's
 * notifications (M2). First drops held rows of requests that stopped waiting; the batch skips people at the cap (L5).
 */
export async function flushHeldNotifications(now = nowSec()): Promise<number> {
  const keys = vapidKeys();
  if (!deviceKeysEnabled() || !keys) return 0;
  await sql`
    delete from push_held h
    where not exists (select 1 from proposals p where p.id = h.proposal_id and p.status = 'pending' and p.expires_at > ${now})
  `.execute(getDb());
  const { rows } = await sql<{ user_id: string }>`
    select h.user_id from push_held h
    where not exists (
      select 1 from push_sends s where s.user_id = h.user_id and s.sent_at > ${now - 3600} and s.count > 0
      group by s.user_id
      having count(*) >= ${PUSH_HOURLY_CAP}
    )
    group by h.user_id order by min(h.held_at) limit ${FLUSH_BATCH}
  `.execute(getDb());
  let sent = 0;
  for (const { user_id } of rows) {
    try {
      const d = await decide(user_id, null, now);
      if (d && 'send' in d) {
        await deliver(user_id, d.send, d.sentAt, keys);
        sent++;
      }
    } catch (err) {
      console.error('[push] flush for one person failed', (err as Error).message);
    }
  }
  return sent;
}

/**
 * A proposal is waiting: tell every phone that holds a wrap of it, per person under the hourly cap. Called after the
 * proposal is stored. Each person on their own: one failure never skips another (M1). Never throws.
 */
export async function notifyWaitingProposal(proposalId: string, deviceKeyIds: string[]): Promise<void> {
  try {
    const keys = vapidKeys();
    if (!deviceKeysEnabled() || !keys || deviceKeyIds.length === 0) return;
    const now = nowSec();
    const people = [...new Set((await phoneSubscriptions(deviceKeyIds)).map((s) => s.user_id))];
    await Promise.all(people.map(async (userId) => {
      try {
        const d = await decide(userId, proposalId, now);
        if (d && 'send' in d) await deliver(userId, d.send, d.sentAt, keys);
      } catch (err) {
        console.error('[push] notification for a waiting proposal failed for one person', proposalId, (err as Error).message);
      }
    }));
  } catch (err) {
    console.error('[push] notification for a waiting proposal failed', proposalId, (err as Error).message);
  }
}

/** What a device notice says (the phone shows a fixed text per kind; no label, no id, nothing from the entry). */
export type DeviceNoticeKind = 'devices-changed' | 'recovery-started' | 'identity-reset';

/** The payload of a device notice: the kind only. */
export function noticePayload(kind: DeviceNoticeKind): Buffer {
  return Buffer.from(JSON.stringify({ notice: kind }));
}

/**
 * Tell a person's PHONES that their device list changed, a recovery was started with their recovery code, or a new identity
 * was asked for (device-notice-channel.ts). The kind only, no content; under its own hourly cap (20), separate from the proposal
 * cap: proposals never use it up and it never counts against them (each notice is rare and security-relevant). Never throws.
 */
export async function notifyDeviceNotice(userId: string, recipientKeyIds: string[], kind: DeviceNoticeKind): Promise<number> {
  try {
    const keys = vapidKeys();
    if (!deviceKeysEnabled() || !keys || recipientKeyIds.length === 0) return 0;
    const subs = (await phoneSubscriptions(recipientKeyIds)).filter((s) => s.user_id === userId);
    if (subs.length === 0) return 0;
    const now = nowSec();
    const allowed = await getDb().transaction().execute(async (trx) => {
      await lock(userId).execute(trx);
      const { rows: [c] } = await sql<{ hour: string }>`
        select count(*) as hour from push_sends where user_id = ${userId} and sent_at > ${now - 3600} and count = 0
      `.execute(trx);
      if (Number(c.hour) >= PUSH_NOTICE_HOURLY_CAP) return false;
      await sql`insert into push_sends (user_id, sent_at, count) values (${userId}, ${now}, 0)`.execute(trx);
      return true;
    });
    if (!allowed) return 0;
    const payload = noticePayload(kind);
    const outcomes = await Promise.all(subs.map((sub) => sendOne(sub, payload, keys)));
    return outcomes.filter((o) => o === 'ok').length;
  } catch (err) {
    console.error('[push] device notice failed', kind, (err as Error).message);
    return 0;
  }
}
