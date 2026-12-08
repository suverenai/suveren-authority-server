/**
 * The pairing mailbox (device-keys plan 4.3, 6.1, 6.2; stage D1).
 *
 * Pairing admits a new device into a chain. The two devices share a secret the QR carries and this server never
 * sees; both derive `pairing_id` from it (the server only ever sees that) and `mac_key` (it never sees that). The
 * mailbox is a table named by the pairing id. The server CARRIES the messages: it cannot read a MAC key, so it
 * cannot judge a message, only bound them (5 per mailbox, one per kind, 8 KB each, first one wins, deleted 10
 * minutes after the mailbox was made). A server that drops or delays a message stops the pairing; it cannot forge
 * or change one, because each carries `HMAC-SHA256(mac_key, kind || 0x00 || JCS(body))`.
 *
 * Who may do what: opening a mailbox needs a session of a GRANTING device (one with a check key; the admitter
 * opens it). Reading it and posting to it need nothing but the pairing id (the capability: 128 bits derived from
 * the secret), rate-limited per caller and per id. Reading returns the messages and the chain of the person
 * who opened the mailbox, so the joiner can verify it (3.3). The mailbox row never holds the secret or the code.
 *
 * `storePairingPasskey` holds a new phone's passkey registration under the pairing id for the admitter's `add`
 * (chain-store.ts reads it there and verifies it in full). It is checked here as far as it can be without the
 * device key (origin, relying party, flags, key), so garbage and look-alike origins never fill the table.
 */
import { sql } from 'kysely';
import { PAIRING_KINDS, PAIRING_TTL_SECONDS, b64uBytes, b64uEncode } from '@humanagencyp/hap-core/device-keys';
import { getDb } from '../db';
import { getChainByRootDid, type StoredChain } from './chain-store';
import { parseRegistration } from './passkey-registration';
import { refuse } from './errors';

export const PAIRING_MAX_MESSAGES = 5;
export const PAIRING_MAX_MESSAGE_BYTES = 8 * 1024;
/** What a route reads of a request body before parsing: the message plus its envelope, a registration, an opening. */
export const PAIRING_BODY_LIMIT = PAIRING_MAX_MESSAGE_BYTES + 1024;
export const PAIRING_PASSKEY_BODY_LIMIT = 16 * 1024;
export const PAIRING_OPEN_BODY_LIMIT = 1024;
/** Open mailboxes per person. */
export const PAIRING_MAX_OPEN = 5;
/** How far ahead of the server's clock a QR's `expires_at` may be (the phone's clock may run fast). */
const EXPIRY_SKEW = 60;

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

/** A pairing id: 16 bytes in their one canonical base64url form (22 characters). Checked before it is used for anything, rate-limit keys included. */
export function checkPairingId(id: unknown): string {
  try {
    const bytes = b64uBytes(id, 16, 'pairing_id');
    if (typeof id !== 'string' || id.length !== 22 || b64uEncode(bytes) !== id) throw new Error('not canonical');
  } catch {
    return refuse(400, 'MALFORMED', 'pairing_id must be 16 bytes, base64url');
  }
  return id as string;
}
const checkId = checkPairingId;

/** Postgres refuses U+0000 in jsonb (22P05). A message body with one is a 400, not a 500. */
function hasNul(v: unknown): boolean {
  if (typeof v === 'string') return v.includes('\u0000');
  if (Array.isArray(v)) return v.some(hasNul);
  if (typeof v === 'object' && v !== null) return Object.entries(v).some(([k, x]) => k.includes('\u0000') || hasNul(x));
  return false;
}

interface Box {
  pairing_id: string;
  user_id: string;
  messages: unknown[];
  passkey: unknown;
  expires_at: number;
}

async function liveBox(id: string): Promise<Box> {
  const { rows } = await sql<Box>`select pairing_id, user_id, messages, passkey, expires_at from pairing_mailboxes where pairing_id = ${id}`.execute(getDb());
  const box = rows[0];
  if (!box) return refuse(404, 'NO_PAIRING', 'no such pairing');
  if (box.expires_at <= nowSec()) {
    await sql`delete from pairing_mailboxes where pairing_id = ${id}`.execute(getDb());
    return refuse(404, 'NO_PAIRING', 'no such pairing');
  }
  return box;
}

/** Open a mailbox. `caller` is a device session; only a granting device (a check key in force) may. */
export async function createMailbox(caller: { userId: string; keyId: string }, body: Record<string, unknown>): Promise<{ expires_at: number }> {
  const members = Object.keys(body).sort();
  if (members.length !== 2 || members[0] !== 'expires_at' || members[1] !== 'pairing_id') refuse(400, 'MALFORMED', 'the body is exactly { pairing_id, expires_at }');
  const id = checkId(body.pairing_id);
  const now = nowSec();
  const asked = body.expires_at;
  if (typeof asked !== 'number' || !Number.isSafeInteger(asked) || asked <= now) refuse(400, 'MALFORMED', 'expires_at must be a future epoch second');
  if (asked > now + PAIRING_TTL_SECONDS + EXPIRY_SKEW) refuse(400, 'MALFORMED', 'a pairing lasts 10 minutes');
  const expiresAt = Math.min(asked, now + PAIRING_TTL_SECONDS);

  const { rows: dev } = await sql<{ check: unknown }>`select "check" from devices where key_id = ${caller.keyId} and removed_seq is null`.execute(getDb());
  if (!dev[0] || dev[0].check === null) refuse(403, 'NO_GRANTING_DEVICE', 'only a device with a check key opens a pairing');

  await sql`delete from pairing_mailboxes where expires_at <= ${now}`.execute(getDb());
  const { rows: open } = await sql<{ n: string }>`select count(*)::text as n from pairing_mailboxes where user_id = ${caller.userId}`.execute(getDb());
  if (Number(open[0].n) >= PAIRING_MAX_OPEN) refuse(429, 'TOO_MANY_PAIRINGS', 'too many open pairings; wait for one to expire');
  try {
    await sql`
      insert into pairing_mailboxes (pairing_id, user_id, created_by_key_id, created_at, expires_at)
      values (${id}, ${caller.userId}, ${caller.keyId}, ${now}, ${expiresAt})
    `.execute(getDb());
  } catch (err) {
    if ((err as { code?: string } | null)?.code === '23505') refuse(409, 'PAIRING_EXISTS', 'this pairing id is already in use');
    throw err;
  }
  return { expires_at: expiresAt };
}

/** The messages in arrival order, and the chain of the person who opened the mailbox. */
export async function readMailbox(rawId: string): Promise<{ messages: unknown[]; chain?: { root_did: string; entries: StoredChain['entries']; head: StoredChain['head'] } }> {
  const box = await liveBox(checkId(rawId));
  const { rows } = await sql<{ root_did: string | null }>`select root_did from users where id = ${box.user_id}`.execute(getDb());
  const chain = rows[0]?.root_did ? await getChainByRootDid(rows[0].root_did) : null;
  return { messages: box.messages, ...(chain ? { chain: { root_did: chain.rootDid, entries: chain.entries, head: chain.head } } : {}) };
}

const B64U = /^[A-Za-z0-9_-]{1,64}$/;

/** Append one message `{ kind, body, mac }`. Each kind once; the first wins (409 KIND_EXISTS). */
export async function postMessage(rawId: string, raw: Record<string, unknown>): Promise<void> {
  const id = checkId(rawId);
  const members = Object.keys(raw).sort();
  if (members.length !== 3 || members[0] !== 'body' || members[1] !== 'kind' || members[2] !== 'mac') refuse(400, 'MALFORMED', 'a message is exactly { kind, body, mac }');
  const { kind, body, mac } = raw;
  if (typeof kind !== 'string' || !(PAIRING_KINDS as readonly string[]).includes(kind)) refuse(400, 'MALFORMED', 'unknown kind');
  if (typeof body !== 'object' || body === null || Array.isArray(body)) refuse(400, 'MALFORMED', 'body must be an object');
  if (typeof mac !== 'string' || !B64U.test(mac)) refuse(400, 'MALFORMED', 'mac must be base64url');
  if (hasNul(body)) refuse(400, 'MALFORMED', 'a message body holds no NUL character');
  const text = JSON.stringify({ kind, body, mac });
  if (Buffer.byteLength(text, 'utf8') > PAIRING_MAX_MESSAGE_BYTES) refuse(413, 'MESSAGE_TOO_LARGE', 'a message is at most 8 KB');

  const { rows } = await sql<{ pairing_id: string }>`
    update pairing_mailboxes set messages = messages || ${`[${text}]`}::jsonb
    where pairing_id = ${id} and expires_at > ${nowSec()}
      and jsonb_array_length(messages) < ${PAIRING_MAX_MESSAGES}
      and not exists (select 1 from jsonb_array_elements(messages) m where m->>'kind' = ${kind})
    returning pairing_id
  `.execute(getDb());
  if (rows[0]) return;
  // Why not: no such mailbox (404), this kind is already there (409), or the mailbox is full (409).
  const box = await liveBox(id);
  if (box.messages.some((m) => (m as { kind?: unknown })?.kind === kind)) refuse(409, 'KIND_EXISTS', 'this kind of message was already sent');
  refuse(409, 'MAILBOX_FULL', 'the mailbox holds its five messages');
}

/** A new phone's passkey registration, held under the pairing id until the admitter's `add` names this id. The first one wins. */
export async function storePairingPasskey(rawId: string, raw: unknown): Promise<void> {
  const id = checkId(rawId);
  await liveBox(id);
  const parsed = parseRegistration(raw);
  const { rows } = await sql<{ pairing_id: string }>`
    update pairing_mailboxes set passkey = ${JSON.stringify(parsed.reg)}::jsonb
    where pairing_id = ${id} and expires_at > ${nowSec()} and passkey is null
    returning pairing_id
  `.execute(getDb());
  if (!rows[0]) refuse(409, 'PASSKEY_EXISTS', 'a passkey registration was already stored under this pairing id');
}
