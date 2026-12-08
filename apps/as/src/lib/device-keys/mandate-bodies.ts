/**
 * Sealed mandate bodies (device-keys plan 4.4 "Transport", 20.19, DEC-58; build step 13,
 * AS side; the plan's `prepared_mandates` and `mandate_bodies` are one table here).
 *
 * The AS never holds a mandate's scope or intent in the clear. The preparing gateway
 * encrypts them to every active device of the owner and sends ciphertext and one wrap
 * per device. The AS checks only the SHAPE: exactly `ciphertext` and `device_keys`,
 * base64url strings, one wrap `{ ct, enc }` for every active device of the owner's
 * chain and for nothing else. Any other member (a field that could carry plaintext) is
 * refused.
 *
 * Lifetime:
 * - Prepared (no grant stored at that version yet): seven days.
 * - Once the grant is stored: until the mandate's signed expiry (set by the grant).
 * - Deleted on revoke, when a newer version is granted, and at expiry. The sweep runs
 *   at the start of every operation on these rows, on the application clock.
 */
import { sql } from 'kysely';
import { activeDevices, b64uBytes } from '@humanagencyp/hap-core/device-keys';
import { getDb, type Executor } from '../db';
import { verifiedStateOf } from './chain-store';
import { refuse } from './errors';

export const PREPARED_TTL = 7 * 24 * 3600;
export const MAX_PREPARED_PER_USER = 50;
/**
 * The body may come before the grant (prepared) or after it: within this many seconds of the grant
 * being stored, a body for that very version is accepted (the order is the gateway's to choose).
 */
export const GRANT_BODY_WINDOW = 10 * 60;
export const MAX_CIPHERTEXT_CHARS = 128 * 1024;
const MAX_WRAP_CHARS = 512;
const B64U = /^[A-Za-z0-9_-]+$/;

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

export interface Wrap {
  ct: string;
  enc: string;
}

export interface SealedBody {
  mandateId: string;
  mandateVersion: number;
  submittedByKeyId: string;
  ciphertext: string;
  /** The caller's own wrap, or null when this device has none yet (a re-wrap is needed). */
  deviceKey: Wrap | null;
  granted: boolean;
  storedAt: number;
  expiresAt: number;
}

/** Delete every body whose time ran out. */
export async function sweepExpiredBodies(db: Executor = getDb()): Promise<void> {
  await sql`delete from mandate_bodies where expires_at <= ${nowSec()}`.execute(db);
}

export async function deleteBodiesOfMandate(trx: Executor, mandateId: string): Promise<void> {
  await sql`delete from mandate_bodies where mandate_id = ${mandateId}`.execute(trx);
}

export async function deleteBodiesBelowVersion(trx: Executor, mandateId: string, version: number): Promise<void> {
  await sql`delete from mandate_bodies where mandate_id = ${mandateId} and mandate_version < ${version}`.execute(trx);
}

/** The grant is stored: the body now lives until the mandate's signed expiry. */
export async function setBodyExpiry(trx: Executor, mandateId: string, version: number, expiresAt: number): Promise<void> {
  await sql`update mandate_bodies set expires_at = ${expiresAt} where mandate_id = ${mandateId} and mandate_version = ${version}`.execute(trx);
}

function plainObject(x: unknown, what: string): Record<string, unknown> {
  if (typeof x !== 'object' || x === null || Array.isArray(x)) refuse(400, 'MALFORMED', `${what} must be an object`);
  return x as Record<string, unknown>;
}

function wrapOf(x: unknown, keyId: string): Wrap {
  const o = plainObject(x, `the wrap for ${keyId}`);
  const members = Object.keys(o).sort();
  if (members.length !== 2 || members[0] !== 'ct' || members[1] !== 'enc') refuse(400, 'MALFORMED', 'a wrap is exactly { ct, enc }');
  for (const k of ['ct', 'enc'] as const) {
    const v = o[k];
    if (typeof v !== 'string' || v.length === 0 || v.length > MAX_WRAP_CHARS || !B64U.test(v)) refuse(400, 'MALFORMED', `wrap member ${k} must be a base64url string`);
  }
  return { ct: o.ct as string, enc: o.enc as string };
}

function deviceKeysOf(x: unknown): Record<string, Wrap> {
  const o = plainObject(x, 'device_keys');
  const out: Record<string, Wrap> = {};
  for (const [keyId, w] of Object.entries(o)) {
    try {
      b64uBytes(keyId, 32, 'key id');
    } catch {
      refuse(400, 'MALFORMED', 'a device_keys name must be a device key id');
    }
    out[keyId] = wrapOf(w, keyId);
  }
  return out;
}

function mandateIdOf(x: unknown): string {
  if (typeof x !== 'string' || !/^[A-Za-z0-9_-]{8,64}$/.test(x)) refuse(400, 'MALFORMED', 'mandate_id must be 8 to 64 characters of letters, digits, - and _');
  return x;
}

function versionOf(x: unknown): number {
  if (typeof x !== 'number' || !Number.isSafeInteger(x) || x < 1) refuse(400, 'MALFORMED', 'mandate_version must be an integer from 1');
  return x;
}

export const mandateIdIsValid = (x: unknown): x is string => typeof x === 'string' && /^[A-Za-z0-9_-]{8,64}$/.test(x);

/** `POST /api/mandates/prepared`: a gateway of the owner stores a sealed mandate body. */
export async function storePrepared(args: { userId: string; keyId: string; body: Record<string, unknown> }): Promise<{ mandateId: string; mandateVersion: number; expiresAt: number }> {
  const { body } = args;
  const members = Object.keys(body).sort();
  const allowed = ['ciphertext', 'device_keys', 'mandate_id', 'mandate_version'];
  if (members.length !== allowed.length || members.some((m, i) => m !== allowed[i])) {
    refuse(400, 'MALFORMED', 'a prepared mandate is exactly { mandate_id, mandate_version, ciphertext, device_keys }: ciphertext and wraps only');
  }
  const mandateId = mandateIdOf(body.mandate_id);
  const version = versionOf(body.mandate_version);
  if (typeof body.ciphertext !== 'string' || body.ciphertext.length === 0 || body.ciphertext.length > MAX_CIPHERTEXT_CHARS || !B64U.test(body.ciphertext)) {
    refuse(400, 'MALFORMED', 'ciphertext must be a base64url string');
  }
  const deviceKeys = deviceKeysOf(body.device_keys);

  const verified = await verifiedStateOf(args.userId);
  if (!verified) refuse(403, 'NOT_ACTIVE', 'this account has no device chain');
  const active = activeDevices(verified.state).map((d) => d.key_id).sort();
  const wrapped = Object.keys(deviceKeys).sort();
  if (active.length !== wrapped.length || active.some((k, i) => k !== wrapped[i])) {
    refuse(409, 'DEVICE_KEYS_INVALID', 'a sealed body carries one wrap for every active device of the owner, and for no other key', { active_devices: active });
  }

  await sweepExpiredBodies();
  return getDb().transaction().execute(async (trx) => {
    await sql`select id from users where id = ${args.userId} for update`.execute(trx);
    const { rows: others } = await sql<{ user_id: string }>`
      select user_id from mandate_grants where mandate_id = ${mandateId}
      union select user_id from mandate_bodies where mandate_id = ${mandateId}
    `.execute(trx);
    if (others.some((r) => r.user_id !== args.userId)) refuse(409, 'MANDATE_ID_TAKEN', 'this mandate id belongs to another account');
    const { rows: g } = await sql<{ op: string; mandate_version: number; stored_at: string | number; expires_at: string | null }>`
      select op, mandate_version, stored_at, "grant"->>'expires_at' as expires_at from mandate_grants where mandate_id = ${mandateId}
    `.execute(trx);
    if (g.some((r) => r.op === 'revoke')) refuse(409, 'MANDATE_REVOKED', 'this mandate was revoked; a revocation is final');
    const newest = Math.max(0, ...g.map((r) => r.mandate_version));
    const now = nowSec();
    // A body for a version whose grant is already stored: within a short window after the grant, in either order.
    const granted = g.find((r) => r.mandate_version === version);
    let lateExpiry: number | null = null;
    if (granted) {
      if (version !== newest || now - Number(granted.stored_at) > GRANT_BODY_WINDOW) {
        refuse(409, 'GRANT_VERSION_REFUSED', `a body for version ${version} came more than ${GRANT_BODY_WINDOW} seconds after its grant`, { current_version: newest });
      }
      lateExpiry = Number(granted.expires_at);
    } else if (version !== newest + 1) {
      refuse(409, 'GRANT_VERSION_REFUSED', `the next version of this mandate is ${newest + 1}`, { current_version: newest });
    }
    const { rows: n } = await sql<{ n: string }>`
      select count(*)::text as n from mandate_bodies b
      where b.user_id = ${args.userId}
        and not exists (select 1 from mandate_grants g where g.mandate_id = b.mandate_id and g.mandate_version = b.mandate_version and g.op <> 'revoke')
    `.execute(trx);
    if (Number(n[0].n) >= MAX_PREPARED_PER_USER) refuse(429, 'TOO_MANY_PREPARED', 'too many prepared mandates wait for a grant');
    const expiresAt = lateExpiry ?? now + PREPARED_TTL;
    if (lateExpiry !== null && lateExpiry <= now) refuse(409, 'MANDATE_EXPIRED', 'the mandate has expired');
    try {
      await sql`
        insert into mandate_bodies (mandate_id, mandate_version, user_id, submitted_by_key_id, ciphertext, device_keys, stored_at, expires_at)
        values (${mandateId}, ${version}, ${args.userId}, ${args.keyId}, ${body.ciphertext as string}, ${JSON.stringify(deviceKeys)}::jsonb, ${now}, ${expiresAt})
      `.execute(trx);
    } catch (err) {
      if ((err as { code?: string })?.code === '23505') refuse(409, 'PREPARED_EXISTS', 'a body is already stored for this version');
      throw err;
    }
    return { mandateId, mandateVersion: version, expiresAt };
  });
}

interface BodyRow {
  mandate_id: string; mandate_version: number; submitted_by_key_id: string; ciphertext: string;
  device_keys: Record<string, Wrap>; stored_at: string | number; expires_at: string | number; granted: boolean;
}

function toBody(r: BodyRow, keyId: string): SealedBody {
  return {
    mandateId: r.mandate_id, mandateVersion: r.mandate_version, submittedByKeyId: r.submitted_by_key_id, ciphertext: r.ciphertext,
    deviceKey: r.device_keys[keyId] ?? null, granted: r.granted, storedAt: Number(r.stored_at), expiresAt: Number(r.expires_at),
  };
}

const GRANTED = sql`exists (select 1 from mandate_grants g where g.mandate_id = b.mandate_id and g.mandate_version = b.mandate_version and g.op <> 'revoke')`;

/** `GET /api/mandates/prepared`: the owner's waiting bodies (no grant yet), each with the caller's own wrap only. */
export async function preparedFor(userId: string, keyId: string): Promise<SealedBody[]> {
  await sweepExpiredBodies();
  const { rows } = await sql<BodyRow>`
    select b.mandate_id, b.mandate_version, b.submitted_by_key_id, b.ciphertext, b.device_keys, b.stored_at, b.expires_at, false as granted
    from mandate_bodies b where b.user_id = ${userId} and not ${GRANTED} order by b.stored_at
  `.execute(getDb());
  return rows.map((r) => toBody(r, keyId));
}

/** `GET /api/mandates/:id/body`: every stored version of one mandate's body, the caller's own wrap only. */
export async function bodiesOf(userId: string, keyId: string, mandateId: string): Promise<SealedBody[]> {
  await sweepExpiredBodies();
  const { rows } = await sql<BodyRow>`
    select b.mandate_id, b.mandate_version, b.submitted_by_key_id, b.ciphertext, b.device_keys, b.stored_at, b.expires_at, ${GRANTED} as granted
    from mandate_bodies b where b.user_id = ${userId} and b.mandate_id = ${mandateId} order by b.mandate_version
  `.execute(getDb());
  return rows.map((r) => toBody(r, keyId));
}

/**
 * `POST /api/mandates/:id/body`: a device of the owner adds wraps for other active devices of the SAME
 * chain (a computer or phone added later, 20.19 item 3). An existing wrap is never replaced.
 */
export async function addBodyWraps(args: { userId: string; mandateId: string; version: number; deviceKeys: unknown }): Promise<{ added: string[] }> {
  const wraps = deviceKeysOf(args.deviceKeys);
  if (Object.keys(wraps).length === 0) refuse(400, 'MALFORMED', 'device_keys is empty');
  const verified = await verifiedStateOf(args.userId);
  if (!verified) refuse(403, 'NOT_ACTIVE', 'this account has no device chain');
  const active = new Set(activeDevices(verified.state).map((d) => d.key_id));
  for (const k of Object.keys(wraps)) if (!active.has(k)) refuse(409, 'DEVICE_KEYS_INVALID', 'a wrap is for a key that is not an active device of the owner', { key_id: k });
  await sweepExpiredBodies();
  return getDb().transaction().execute(async (trx) => {
    const { rows } = await sql<{ device_keys: Record<string, Wrap> }>`
      select device_keys from mandate_bodies
      where mandate_id = ${args.mandateId} and mandate_version = ${args.version} and user_id = ${args.userId} for update
    `.execute(trx);
    if (!rows[0]) refuse(404, 'BODY_NOT_FOUND', 'no sealed body of yours for this mandate version');
    for (const k of Object.keys(wraps)) if (rows[0].device_keys[k]) refuse(409, 'WRAP_EXISTS', 'a wrap for this device is already stored; it is never replaced', { key_id: k });
    const merged = { ...rows[0].device_keys, ...wraps };
    await sql`update mandate_bodies set device_keys = ${JSON.stringify(merged)}::jsonb where mandate_id = ${args.mandateId} and mandate_version = ${args.version}`.execute(trx);
    return { added: Object.keys(wraps) };
  });
}
