/**
 * Change confirmations: a computer's change to a connector login, confirmed on the person's phone (device-keys plan
 * section 7 "new confirmation for sensitive changes", phone path; 6.1, 6.2, 20.4, 20.13; DEC-29 as revised by DEC-44 and
 * DEC-47; stage D3).
 *
 * The Authority Server CARRIES the request and the answer; it never reads the change. Under DEC-47 the phone path exists
 * only for a computer without its own check key; the gateway decides that, the AS cannot see it.
 *
 *   post     a GATEWAY session sends `{ request_id, envelope, sender_sig, ciphertext, device_keys }`. The envelope is the
 *            gateway's signed `suveren-gateway-envelope` (20.4) over the hash of the plaintext the phone will show; the AS
 *            checks the shape, that the envelope names THIS gateway, and its signature under the gateway's key, so nothing
 *            unsigned is ever carried. Each wrap must be for an active PHONE of the same person. At most
 *            {@link MAX_OPEN_PER_PERSON} unanswered requests per person, counted and inserted under one lock. The row lives
 *            {@link REQUEST_TTL_SECONDS}; the gateway deletes it once it has read the answer.
 *   list     a PHONE session reads the open requests it holds a wrap for, its own wrap only.
 *   answer   the phone posts `{ confirmation, sig, check? }`: a `suveren-change-confirmation` signed with its device key,
 *            with its WebAuthn check over the confirmation's hash for an `allow` (a `deny` needs none: it changes nothing).
 *            The AS checks it names this request, this gateway and the calling phone, and verifies the signature and the
 *            check against the phone's keys as stored (the chain the AS verified). The first answer wins (409 after).
 *   fetch    the SENDING gateway reads the answer and verifies it again against its OWN verified chain (plan 7: "The
 *            gateway fetches the answer and accepts it only if key_id is an active granting device in its own verified
 *            chain and the head check of 3.3 rule 3 passes"). The AS's checks here only keep garbage out.
 *   withdraw the sending gateway deletes its request (the person cancelled on the computer).
 *
 * Nothing here logs a body, a key, a wrap or a ciphertext.
 */
import { sql } from 'kysely';
import { b64uBytes, objectHash, signedBytes, verifyCheck, verifyEd25519, type CheckKey } from '@humanagencyp/hap-core/device-keys';
import { getDb } from '../db';
import { refuse } from './errors';

/** 15 minutes: plan 20.13, "until notifications ship ... a change request lives 15 minutes instead of 300 seconds". */
export const REQUEST_TTL_SECONDS = 15 * 60;
export const MAX_OPEN_PER_PERSON = 5;
/** What a route reads of a request body before parsing. */
export const POST_BODY_LIMIT = 48 * 1024;
export const ANSWER_BODY_LIMIT = 8 * 1024;
const MAX_CIPHERTEXT = 32 * 1024;
const MAX_WRAPS = 5;
/** How far a phone's `confirmed_at` may run ahead of this server's clock. */
const CLOCK_SKEW = 60;

export const ENVELOPE_TYP = 'suveren-gateway-envelope';
export const CONFIRMATION_TYP = 'suveren-change-confirmation';

const B64U = /^[A-Za-z0-9_-]+$/;
const KEY_ID = /^[A-Za-z0-9_-]{43}$/;
const HASH = /^sha256:[0-9a-f]{64}$/;
const HEX64 = /^[0-9a-f]{64}$/;

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function exactMembers(o: Record<string, unknown>, names: readonly string[], what: string): void {
  const got = Object.keys(o).sort();
  const want = [...names].sort();
  if (got.length !== want.length || got.some((k, i) => k !== want[i])) refuse(400, 'MALFORMED', `${what} has exactly the members ${want.join(', ')}`);
}

/** A request id: 16 bytes in their one canonical base64url form (22 characters). */
export function checkRequestId(id: unknown): string {
  if (typeof id !== 'string' || id.length !== 22 || !B64U.test(id)) return refuse(400, 'MALFORMED', 'request_id must be 16 bytes, base64url');
  try {
    b64uBytes(id, 16, 'request_id');
  } catch {
    return refuse(400, 'MALFORMED', 'request_id must be 16 bytes, base64url');
  }
  return id;
}

const isUint = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;

export interface Envelope {
  typ: typeof ENVELOPE_TYP;
  v: 1;
  kind: 'change-request';
  gateway_key_id: string;
  chain_seq: number;
  chain_head: string;
  content_hash: string;
  issued_at: number;
}

function checkEnvelope(e: unknown): Envelope {
  if (!isObj(e)) return refuse(400, 'MALFORMED', 'envelope must be an object');
  exactMembers(e, ['typ', 'v', 'kind', 'gateway_key_id', 'chain_seq', 'chain_head', 'content_hash', 'issued_at'], 'envelope');
  if (e.typ !== ENVELOPE_TYP || e.v !== 1 || e.kind !== 'change-request') refuse(400, 'MALFORMED', 'not a change-request envelope');
  if (typeof e.gateway_key_id !== 'string' || !KEY_ID.test(e.gateway_key_id)) refuse(400, 'MALFORMED', 'gateway_key_id');
  if (!isUint(e.chain_seq) || typeof e.chain_head !== 'string' || !HASH.test(e.chain_head)) refuse(400, 'MALFORMED', 'chain_seq / chain_head');
  if (typeof e.content_hash !== 'string' || !HASH.test(e.content_hash)) refuse(400, 'MALFORMED', 'content_hash');
  if (!isUint(e.issued_at)) refuse(400, 'MALFORMED', 'issued_at');
  return e as unknown as Envelope;
}

export interface Confirmation {
  typ: typeof CONFIRMATION_TYP;
  v: 1;
  root_did: string;
  key_id: string;
  chain_seq: number;
  chain_head: string;
  request_id: string;
  change_hash: string;
  gateway_key_id: string;
  decision: 'allow' | 'deny';
  confirmed_at: number;
}

function checkConfirmation(c: unknown): Confirmation {
  if (!isObj(c)) return refuse(400, 'MALFORMED', 'confirmation must be an object');
  exactMembers(c, ['typ', 'v', 'root_did', 'key_id', 'chain_seq', 'chain_head', 'request_id', 'change_hash', 'gateway_key_id', 'decision', 'confirmed_at'], 'confirmation');
  if (c.typ !== CONFIRMATION_TYP || c.v !== 1) refuse(400, 'MALFORMED', 'not a change confirmation');
  if (typeof c.root_did !== 'string' || !c.root_did.startsWith('did:key:') || c.root_did.length > 128) refuse(400, 'MALFORMED', 'root_did');
  if (typeof c.key_id !== 'string' || !KEY_ID.test(c.key_id)) refuse(400, 'MALFORMED', 'key_id');
  if (!isUint(c.chain_seq) || typeof c.chain_head !== 'string' || !HASH.test(c.chain_head)) refuse(400, 'MALFORMED', 'chain_seq / chain_head');
  checkRequestId(c.request_id);
  if (typeof c.change_hash !== 'string' || !HEX64.test(c.change_hash)) refuse(400, 'MALFORMED', 'change_hash');
  if (typeof c.gateway_key_id !== 'string' || !KEY_ID.test(c.gateway_key_id)) refuse(400, 'MALFORMED', 'gateway_key_id');
  if (c.decision !== 'allow' && c.decision !== 'deny') refuse(400, 'MALFORMED', 'decision');
  if (!isUint(c.confirmed_at)) refuse(400, 'MALFORMED', 'confirmed_at');
  return c as unknown as Confirmation;
}

interface DeviceRow { key_id: string; user_id: string; sign_pub: string; kind: string; check: CheckKey | null; removed_seq: number | null }

async function device(keyId: string): Promise<DeviceRow | null> {
  const { rows } = await sql<DeviceRow>`select key_id, user_id, sign_pub, kind, "check", removed_seq from devices where key_id = ${keyId}`.execute(getDb());
  return rows[0] ?? null;
}

async function verifySig(signPub: string, obj: object, sig: unknown): Promise<boolean> {
  if (typeof sig !== 'string' || !B64U.test(sig) || sig.length > 128) return false;
  try {
    return await verifyEd25519(b64uBytes(signPub, 32, 'sign_pub'), signedBytes(obj), b64uBytes(sig, 64, 'sig'));
  } catch {
    return false;
  }
}

async function sweep(): Promise<void> {
  await sql`delete from change_confirmations where expires_at <= ${nowSec()}`.execute(getDb());
}

export interface Caller { userId: string; keyId: string; kind: 'gateway' | 'approve-app' }

/** A gateway sends a sealed change request for the person's phones. */
export async function postRequest(caller: Caller, body: Record<string, unknown>): Promise<{ request_id: string; expires_at: number }> {
  if (caller.kind !== 'gateway') refuse(403, 'DEVICE_KIND_NOT_ALLOWED', 'only a computer sends a change request');
  exactMembers(body, ['request_id', 'envelope', 'sender_sig', 'ciphertext', 'device_keys'], 'the body');
  const id = checkRequestId(body.request_id);
  const envelope = checkEnvelope(body.envelope);
  if (envelope.gateway_key_id !== caller.keyId) refuse(403, 'NOT_THIS_GATEWAY', 'the envelope names another device');
  const me = await device(caller.keyId);
  if (!me || me.user_id !== caller.userId || me.removed_seq !== null) refuse(401, 'DEVICE_SESSION_REQUIRED', 'a device session of the owner is required');
  if (!(await verifySig(me.sign_pub, envelope, body.sender_sig))) refuse(400, 'BAD_SIGNATURE', 'the envelope signature does not verify');
  if (typeof body.ciphertext !== 'string' || !B64U.test(body.ciphertext) || body.ciphertext.length > MAX_CIPHERTEXT || body.ciphertext.length < 40) refuse(400, 'MALFORMED', 'ciphertext');

  const wraps = body.device_keys;
  if (!isObj(wraps)) return refuse(400, 'MALFORMED', 'device_keys must be an object');
  const keyIds = Object.keys(wraps);
  if (keyIds.length === 0 || keyIds.length > MAX_WRAPS) refuse(400, 'MALFORMED', `device_keys holds 1 to ${MAX_WRAPS} wraps`);
  for (const k of keyIds) {
    const w = wraps[k];
    if (!KEY_ID.test(k) || !isObj(w)) refuse(400, 'MALFORMED', 'device_keys');
    exactMembers(w, ['ct', 'enc'], 'a wrap');
    if (typeof w.ct !== 'string' || !B64U.test(w.ct) || w.ct.length > 256 || typeof w.enc !== 'string' || !B64U.test(w.enc) || w.enc.length > 128) refuse(400, 'MALFORMED', 'a wrap');
    const d = await device(k);
    // A wrap only for an active phone of the same person: the AS never carries a request to anyone else's device.
    if (!d || d.user_id !== caller.userId || d.removed_seq !== null || d.kind !== 'approve-app') refuse(403, 'NOT_YOUR_PHONE', 'a wrap names a device that is not an active phone of this person');
  }

  await sweep();
  const now = nowSec();
  const expiresAt = now + REQUEST_TTL_SECONDS;
  // Only unanswered requests count as open, and the count and the insert are one step per person (an advisory lock held for the
  // transaction): concurrent sends cannot both see 4 and both insert (independent review L4).
  try {
    await getDb().transaction().execute(async (trx) => {
      await sql`select pg_advisory_xact_lock(hashtextextended(${`change-confirmations:${caller.userId}`}, 0))`.execute(trx);
      const { rows: open } = await sql<{ n: string }>`
        select count(*)::text as n from change_confirmations where user_id = ${caller.userId} and answer is null and expires_at > ${now}
      `.execute(trx);
      if (Number(open[0].n) >= MAX_OPEN_PER_PERSON) refuse(429, 'TOO_MANY_REQUESTS', 'too many open change requests; wait for one to end');
      await sql`
        insert into change_confirmations (request_id, user_id, gateway_key_id, envelope, sender_sig, ciphertext, device_keys, created_at, expires_at)
        values (${id}, ${caller.userId}, ${caller.keyId}, ${JSON.stringify(envelope)}::jsonb, ${body.sender_sig as string}, ${body.ciphertext as string},
                ${JSON.stringify(wraps)}::jsonb, ${now}, ${expiresAt})
      `.execute(trx);
    });
  } catch (err) {
    if ((err as { code?: string } | null)?.code === '23505') refuse(409, 'REQUEST_EXISTS', 'this request id is already in use');
    throw err;
  }
  return { request_id: id, expires_at: expiresAt };
}

interface Row {
  request_id: string;
  user_id: string;
  gateway_key_id: string;
  envelope: Envelope;
  sender_sig: string;
  ciphertext: string;
  device_keys: Record<string, { ct: string; enc: string }>;
  answer: Confirmation | null;
  answer_sig: string | null;
  answer_check: unknown;
  answered_by_key_id: string | null;
  answered_at: number | null;
  created_at: number;
  expires_at: number;
}

async function row(id: string): Promise<Row | null> {
  const { rows } = await sql<Row>`select * from change_confirmations where request_id = ${id}`.execute(getDb());
  const r = rows[0];
  if (!r) return null;
  if (r.expires_at <= nowSec()) {
    await sql`delete from change_confirmations where request_id = ${id}`.execute(getDb());
    return null;
  }
  return { ...r, created_at: Number(r.created_at), expires_at: Number(r.expires_at), answered_at: r.answered_at === null ? null : Number(r.answered_at) };
}

/** What a phone is served of one request: its own wrap only, never another device's. */
function forPhone(r: Row, keyId: string) {
  return {
    request_id: r.request_id,
    gateway_key_id: r.gateway_key_id,
    envelope: r.envelope,
    sender_sig: r.sender_sig,
    ciphertext: r.ciphertext,
    device_keys: { [keyId]: r.device_keys[keyId] },
    created_at: r.created_at,
    expires_at: r.expires_at,
    status: r.answer ? 'answered' as const : 'waiting' as const,
  };
}

/** The open requests a phone holds a wrap for (unanswered, not expired), oldest first. */
export async function listForPhone(caller: Caller) {
  if (caller.kind !== 'approve-app') refuse(403, 'DEVICE_KIND_NOT_ALLOWED', 'only a phone reads change requests');
  await sweep();
  const { rows } = await sql<Row>`
    select * from change_confirmations
    where user_id = ${caller.userId} and answer is null and device_keys ? ${caller.keyId}
    order by created_at asc, request_id asc
  `.execute(getDb());
  return rows.map((r) => forPhone({ ...r, created_at: Number(r.created_at), expires_at: Number(r.expires_at) }, caller.keyId));
}

/** One request: for a phone that holds a wrap, the request; for the sending gateway, the status and the answer. */
export async function readOne(caller: Caller, rawId: string) {
  const id = checkRequestId(rawId);
  const r = await row(id);
  // Unknown, expired, another person's, or not addressed to this caller: one answer, so nothing is learned.
  if (!r || r.user_id !== caller.userId) return refuse(404, 'NO_REQUEST', 'no such change request');
  if (caller.kind === 'approve-app') {
    if (!r.device_keys[caller.keyId]) return refuse(404, 'NO_REQUEST', 'no such change request');
    return forPhone(r, caller.keyId);
  }
  if (r.gateway_key_id !== caller.keyId) return refuse(404, 'NO_REQUEST', 'no such change request');
  return {
    request_id: r.request_id,
    status: r.answer ? 'answered' as const : 'waiting' as const,
    expires_at: r.expires_at,
    ...(r.answer ? { answer: { confirmation: r.answer, sig: r.answer_sig, ...(r.answer_check ? { check: r.answer_check } : {}) } } : {}),
  };
}

/** The phone's signed answer. The first one wins. */
export async function postAnswer(caller: Caller, rawId: string, body: Record<string, unknown>): Promise<{ status: 'answered' }> {
  if (caller.kind !== 'approve-app') refuse(403, 'DEVICE_KIND_NOT_ALLOWED', 'only a phone answers a change request');
  const id = checkRequestId(rawId);
  const allowed = ['confirmation', 'sig', 'check'];
  if (Object.keys(body).some((k) => !allowed.includes(k)) || !('confirmation' in body) || !('sig' in body)) refuse(400, 'MALFORMED', 'the body is { confirmation, sig, check? }');
  const c = checkConfirmation(body.confirmation);
  const r = await row(id);
  if (!r || r.user_id !== caller.userId || !r.device_keys[caller.keyId]) return refuse(404, 'NO_REQUEST', 'no such change request');
  if (c.request_id !== id || c.gateway_key_id !== r.gateway_key_id) refuse(400, 'WRONG_REQUEST', 'the answer names another request');
  if (c.key_id !== caller.keyId) refuse(403, 'NOT_THIS_DEVICE', 'the answer is signed for another device');
  if (c.confirmed_at > nowSec() + CLOCK_SKEW || c.confirmed_at < r.created_at - CLOCK_SKEW) refuse(400, 'BAD_TIME', 'confirmed_at is outside the request');
  const { rows: users } = await sql<{ root_did: string | null }>`select root_did from users where id = ${caller.userId}`.execute(getDb());
  if (!users[0]?.root_did || users[0].root_did !== c.root_did) refuse(400, 'WRONG_ROOT', 'the answer names another identity');
  const me = await device(caller.keyId);
  if (!me || me.removed_seq !== null || me.user_id !== caller.userId) refuse(401, 'DEVICE_SESSION_REQUIRED', 'a device session of the owner is required');
  if (!(await verifySig(me.sign_pub, c, body.sig))) refuse(400, 'BAD_SIGNATURE', 'the answer signature does not verify');
  if (c.decision === 'allow') {
    if (!me.check) refuse(403, 'NO_GRANTING_DEVICE', 'this device has no check key');
    if (body.check === undefined) refuse(400, 'CHECK_REQUIRED', 'an allow carries the check');
    if (!(await verifyCheck(me.check, await objectHash(c), body.check))) refuse(400, 'BAD_CHECK', 'the check does not verify over this answer');
  } else if (body.check !== undefined) {
    refuse(400, 'MALFORMED', 'a deny carries no check');
  }
  const { rows } = await sql<{ request_id: string }>`
    update change_confirmations
    set answer = ${JSON.stringify(c)}::jsonb, answer_sig = ${body.sig as string},
        answer_check = ${body.check === undefined ? null : JSON.stringify(body.check)}::jsonb,
        answered_by_key_id = ${caller.keyId}, answered_at = ${nowSec()}
    where request_id = ${id} and answer is null and expires_at > ${nowSec()}
    returning request_id
  `.execute(getDb());
  if (!rows[0]) refuse(409, 'ALREADY_ANSWERED', 'this request was already answered');
  return { status: 'answered' };
}

/** The sending gateway withdraws its request. Deletes only a row this gateway sent; anything else is left as it is (no answer says which). */
export async function withdraw(caller: Caller, rawId: string): Promise<void> {
  if (caller.kind !== 'gateway') refuse(403, 'DEVICE_KIND_NOT_ALLOWED', 'only the computer that sent it withdraws a change request');
  const id = checkRequestId(rawId);
  await sql`delete from change_confirmations where request_id = ${id} and user_id = ${caller.userId} and gateway_key_id = ${caller.keyId}`.execute(getDb());
}
