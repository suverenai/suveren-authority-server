/**
 * Sign-in by device key.
 *
 * - `issueChallenge`: a single-use nonce for one key_id, valid 60 seconds.
 *   Unlike /api/as/challenge (stateless), the nonce is stored and used once.
 * - `signIn`: verifies `{ signin, sig }` against the account's verified chain
 *   (hap-core `verifySignin`: aud, issued_at within 300 s, root DID, key
 *   active, signature, named head), then consumes the nonce. Returns a bearer
 *   token for a 1-hour session of kind 'device'. No cookie.
 * - `resolveDeviceAuth`: the bearer path. `lib/auth.ts` `resolveAuth` calls it as
 *   its third path (after cookie and API key, only with SUVEREN_DEVICE_KEYS=on),
 *   so the routes behind `requireAuth` accept a gateway session; a phone session
 *   is limited there to proposal reads and decisions. A phone's session limits
 * come with stage D; until then a phone cannot sign in at all.
 */
import { randomBytes, randomUUID } from 'crypto';
import { sql } from 'kysely';
import { NextRequest } from 'next/server';
import { b64uEncode, b64uBytes, objectHash, verifyCheck, verifySignin, validateSignin } from '@humanagencyp/hap-core/device-keys';
import { getDb } from '../db';
import { getPublicKeyHex } from '../keys';
import { getUserById, type User } from '../users';
import { verifiedStateOf, type ChainHead } from './chain-store';
import { DeviceRouteError, refuse } from './errors';

export const DEVICE_CHALLENGE_TTL = 60; // seconds
/** Challenge rate limits (6.2): per caller and per key id, per window. */
export const CHALLENGE_LIMIT_PER_CALLER = 30;
export const CHALLENGE_LIMIT_PER_KEY = 10;
export const CHALLENGE_WINDOW_SECONDS = 60;
export const GATEWAY_DEVICE_SESSION_TTL = 60 * 60; // 1 hour; the gateway signs in again by itself
/** A phone's session: 12 hours after the check that opened it, an hour without a write (that hour ends reads too, B3). */
export const PHONE_SESSION_TTL = 12 * 60 * 60;
export const PHONE_IDLE_LIMIT = 60 * 60;

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

export async function issueChallenge(keyId: unknown): Promise<{ nonce: string; expires_at: number; aud: string }> {
  try {
    b64uBytes(keyId, 32, 'key_id');
  } catch {
    refuse(400, 'MALFORMED', 'key_id must be 32 bytes, base64url');
  }
  const nonce = b64uEncode(new Uint8Array(randomBytes(32)));
  const expiresAt = nowSec() + DEVICE_CHALLENGE_TTL;
  await sql`
    insert into device_challenges (nonce, key_id, expires_at) values (${nonce}, ${keyId as string}, ${expiresAt})
  `.execute(getDb());
  // Housekeeping: drop nonces that ended more than an hour ago.
  await sql`delete from device_challenges where expires_at < ${nowSec() - 3600}`.execute(getDb());
  return { nonce, expires_at: expiresAt, aud: await getPublicKeyHex() };
}

export interface DeviceSignInResult {
  token: string;
  expires_at: number;
  user: { id: string; name: string; email: string; did: string };
  head: ChainHead;
}

function signInError(e: unknown): never {
  const code = (e as { name?: string; code?: string })?.name === 'DeviceKeysError' ? (e as { code: string }).code : null;
  if (code) refuse(401, code, `sign-in refused: ${code}`);
  throw e;
}

export async function signIn(body: Record<string, unknown>): Promise<DeviceSignInResult> {
  let keyId: string;
  try {
    keyId = validateSignin(body.signin).key_id;
  } catch (e) {
    return signInError(e);
  }

  const { rows: devs } = await sql<{ user_id: string; kind: string }>`
    select user_id, kind from devices where key_id = ${keyId}
  `.execute(getDb());
  const dev = devs[0];
  if (!dev) refuse(401, 'NOT_ACTIVE', 'unknown device');
  const phone = dev.kind === 'approve-app';
  if (dev.kind !== 'gateway' && !phone) refuse(403, 'DEVICE_KIND_NOT_ALLOWED', 'unknown device kind');

  const user = await getUserById(dev.user_id);
  if (!user || user.status === 'suspended') refuse(401, 'ACCOUNT_SUSPENDED', 'account not active');

  const verified = await verifiedStateOf(user.id).catch(signInError);
  if (!verified) refuse(401, 'NOT_ACTIVE', 'no device chain');
  const signin = await verifySignin(
    { signin: body.signin, sig: body.sig },
    { aud: await getPublicKeyHex(), now: nowSec(), chain: verified.state },
  ).catch(signInError);

  // The kind is the verified chain's, and a passkey is a phone's (recheck R5 F2): a device whose chain record says
  // otherwise than its row, or a computer with a passkey stored before that rule, never gets a computer's session.
  const chained = verified.state.devices[keyId];
  if (!chained || chained.kind !== dev.kind) refuse(403, 'DEVICE_KIND_NOT_ALLOWED', 'the device kind does not match the verified chain');
  if (!phone && chained.check?.type === 'webauthn') refuse(403, 'DEVICE_KIND_NOT_ALLOWED', 'a device with a passkey signs in as a phone only');

  // A phone's check, over exactly this sign-in: the passkey in force in the verified chain (never the devices row).
  if (phone) {
    if (body.check === undefined || body.check === null) refuse(401, 'CHECK_REQUIRED', 'a phone signs in with its passkey check');
    const checkKey = verified.state.devices[keyId]?.check ?? null;
    if (!checkKey) refuse(401, 'CHECK_REQUIRED', 'this phone has no check key');
    if (!(await verifyCheck(checkKey, await objectHash(signin), body.check))) refuse(401, 'BAD_CHECK', 'the check does not verify over this sign-in');
  }

  // Nonce: issued for this key_id, not expired, never used — consumed atomically.
  const { rows: used } = await sql<{ nonce: string }>`
    update device_challenges set used_at = ${nowSec()}
    where nonce = ${signin.nonce} and key_id = ${keyId} and used_at is null and expires_at > ${nowSec()}
    returning nonce
  `.execute(getDb());
  if (!used[0]) refuse(401, 'BAD_NONCE', 'nonce unknown, expired, used, or issued for another key');

  const token = randomUUID();
  const createdAt = nowSec();
  const expiresAt = createdAt + (phone ? PHONE_SESSION_TTL : GATEWAY_DEVICE_SESSION_TTL);
  const lastUse = phone ? createdAt : null;
  // The insert is conditional on the device still being active, and holds a share
  // lock on its row: a reset (which updates that row and deletes the device's
  // sessions in its own transaction) either commits first, so nothing is inserted,
  // or waits for this insert, so it deletes the new session too.
  const { rows: made } = await sql<{ token: string }>`
    insert into sessions (token, user_id, kind, created_at, expires_at, device_key_id, last_use_at)
    select ${token}, d.user_id, 'device', ${createdAt}, ${expiresAt}, d.key_id, ${lastUse}
    from devices d where d.key_id = ${keyId} and d.removed_seq is null
    for share of d
    returning token
  `.execute(getDb());
  if (!made[0]) refuse(401, 'NOT_ACTIVE', 'this device was removed');
  await sql`update devices set last_seen_at = ${createdAt} where key_id = ${keyId}`.execute(getDb());

  return {
    token,
    expires_at: expiresAt,
    user: { id: user.id, name: user.name, email: user.email, did: user.did },
    head: verified.state.head,
  };
}

export interface DeviceAuth {
  userId: string;
  user: User;
  keyId: string;
  token: string;
}

function bearerToken(request: NextRequest): string | null {
  const h = request.headers.get('authorization');
  if (!h) return null;
  const m = /^Bearer ([A-Za-z0-9-]{1,128})$/.exec(h.trim());
  return m ? m[1] : null;
}

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * The device session of a request, or null. Only the device-key routes call this.
 * A phone's session past a limit is deleted. After the idle hour (an hour without a write) every call, a read included,
 * is refused with `SESSION_EXPIRED` (401) (owner decision B3, 2026-12-30: request content is the sensitive part); a read
 * still never refreshes the idle clock. After the 12 hours a write is `SESSION_EXPIRED` and a read is a plain 401.
 */
export async function resolveDeviceAuth(request: NextRequest): Promise<DeviceAuth | null> {
  const token = bearerToken(request);
  if (!token) return null;
  const { rows } = await sql<{ user_id: string; expires_at: number; device_key_id: string | null; removed_seq: number | null; kind: string; last_use_at: number | null }>`
    select s.user_id, s.expires_at, s.device_key_id, d.removed_seq, d.kind, s.last_use_at
    from sessions s join devices d on d.key_id = s.device_key_id
    where s.token = ${token} and s.kind = 'device'
  `.execute(getDb());
  const row = rows[0];
  if (!row || !row.device_key_id) return null;
  const now = nowSec();
  const write = !SAFE_METHODS.has(request.method.toUpperCase());
  const phone = row.kind === 'approve-app';
  const removed = row.removed_seq !== null;
  const over = row.expires_at <= now || removed;
  const idle = !over && phone && row.last_use_at !== null && row.last_use_at + PHONE_IDLE_LIMIT <= now;
  if (over) {
    await sql`delete from sessions where token = ${token}`.execute(getDb());
    if (phone && write && !removed) throw new DeviceRouteError(401, 'SESSION_EXPIRED', 'the phone session ended; check again to continue');
    return null;
  }
  if (idle) {
    // Only a session still idle at the delete ends: a write that refreshed the clock after the select above keeps it (B3 review).
    const { rows: ended } = await sql<{ token: string }>`
      delete from sessions where token = ${token} and last_use_at + ${PHONE_IDLE_LIMIT} <= ${now} returning token
    `.execute(getDb());
    if (ended[0]) throw new DeviceRouteError(401, 'SESSION_EXPIRED', 'the phone session ended; check again to continue');
    // No row deleted: either a write refreshed the clock, or a parallel call ended the session first. Only the first goes on.
    const { rows: still } = await sql<{ last_use_at: number | null }>`
      select last_use_at from sessions where token = ${token}
    `.execute(getDb());
    const lastUse = still[0]?.last_use_at;
    if (lastUse === undefined || lastUse === null || lastUse + PHONE_IDLE_LIMIT <= now) {
      throw new DeviceRouteError(401, 'SESSION_EXPIRED', 'the phone session ended; check again to continue');
    }
  }
  const user = await getUserById(row.user_id);
  if (!user || user.status === 'suspended') return null;
  return { userId: user.id, user, keyId: row.device_key_id, token };
}

/**
 * A phone session's idle clock: refreshed by a WRITE that was allowed, never by a refused one. Called once the caller's
 * kind passed the route's allow-list (`requireAuth`, `requireDeviceCaller`), and after success by the routes that do
 * their own checks. A gateway's session has no clock (`last_use_at` stays null).
 */
export async function touchPhoneSession(token: string): Promise<void> {
  await sql`update sessions set last_use_at = ${nowSec()} where token = ${token} and last_use_at is not null`.execute(getDb());
}

export async function endDeviceSession(token: string): Promise<void> {
  await sql`delete from sessions where token = ${token} and kind = 'device'`.execute(getDb());
}
