/**
 * A phone's passkey registration, verified (device-keys plan 3.2 rule 2a, 6.1 `passkeys`; stage D1).
 *
 * The phone app makes a WebAuthn credential with attestation "none" and sends what the browser made:
 * `{ cred_id, pub, rp_id, client_data_json, attestation_object }` (all base64url). The Authority Server
 * stores a phone only together with a registration that holds all of this:
 *
 *   - `clientDataJSON.type` is `webauthn.create`, its `origin` is exactly the configured app address
 *     (`SUVEREN_APP_ORIGIN`), it is not cross-origin, and its `challenge` is
 *     `base64url(sha256("suveren-passkey-register-v1" || 0x00 || key_id))`: the registration is made for
 *     ONE device key and cannot be reused for another (the app proposes this challenge; kept);
 *   - the authenticator data names the relying party `sha256(rp_id)` with `rp_id` the host of the app address,
 *     has user-present, user-verified and attested-credential-data set;
 *   - the credential id and the COSE key in the authenticator data are the `cred_id` and `pub` the request
 *     names, and are the ones the entry's `device.check` names;
 *   - the key is an ES256 / P-256 point on the curve (hap-core reads exactly that).
 *
 * What it does NOT do, and why: attestation "none" carries no signature, so a registration does not prove
 * the sender holds the private key; the first sign-in check (assertion) does. The `origin` is a field the
 * client writes, so this guards against a look-alike page in an honest browser, not against a program
 * (plan 3.2 rule 2a says the same). No WebAuthn library is in the dependencies; this is a ~120-line check on
 * Node crypto with a definite-length CBOR reader, because only registration needs it (assertions are
 * verified by hap-core `verifyCheck`).
 *
 * "Phone" is NOT a security class, and nothing may rely on it for a phone-only rule (plan 20.17): `device.kind` is the
 * entry's own claim; a passkey that syncs through the platform's keychain is accepted (a check proves the person's account
 * passkey, not this phone); `sign_count` is stored but never checked; the origin is checked at registration only, not at
 * sign-in (hap-core `verifyCheck` binds the relying-party id, not the origin).
 */
import { createHash, createPublicKey } from 'node:crypto';
import { b64uDecode, b64uEncode, coseEc2ToRawPoint, type CheckKey } from '@humanagencyp/hap-core/device-keys';
import { appAddress, type AppAddress } from './app-origin';
import { DeviceRouteError, refuse } from './errors';

export const REGISTER_LABEL = 'suveren-passkey-register-v1';
const MAX_CLIENT_DATA = 2048;
const MAX_ATTESTATION = 8192;
const MAX_CRED_ID = 1023;

export interface PasskeyRegistration {
  cred_id: string;
  pub: string;
  rp_id: string;
  client_data_json: string;
  attestation_object: string;
}

/** A registration whose structure, origin, relying party and flags are verified; its challenge is not yet matched to a key id. */
export interface ParsedPasskey {
  reg: PasskeyRegistration;
  /** The uncompressed P-256 point `0x04 || x || y`. */
  point: Uint8Array;
  challenge: string;
  origin: string;
  signCount: number;
}

const sha256 = (b: Uint8Array | string): Buffer => createHash('sha256').update(b).digest();

/** The challenge the app asks the authenticator to sign at registration, for one key id. */
export function registrationChallenge(keyId: string): string {
  return b64uEncode(new Uint8Array(sha256(Buffer.concat([Buffer.from(REGISTER_LABEL, 'utf8'), Buffer.from([0]), Buffer.from(keyId, 'utf8')]))));
}

// ─── CBOR: definite lengths only, depth-limited ───────────────────────────────────

type Cbor = number | bigint | Uint8Array | string | Cbor[] | Map<Cbor, Cbor> | boolean | null;

class CborError extends Error {}

function readCbor(b: Uint8Array, at: number, depth = 0): { v: Cbor; end: number } {
  if (depth > 6 || at >= b.length) throw new CborError('shape');
  const initial = b[at];
  const major = initial >> 5;
  const info = initial & 31;
  let p = at + 1;
  let arg: number;
  if (info < 24) arg = info;
  else if (info === 24) { if (p + 1 > b.length) throw new CborError('short'); arg = b[p]; p += 1; }
  else if (info === 25) { if (p + 2 > b.length) throw new CborError('short'); arg = (b[p] << 8) | b[p + 1]; p += 2; }
  else if (info === 26) { if (p + 4 > b.length) throw new CborError('short'); arg = ((b[p] << 24) >>> 0) + (b[p + 1] << 16) + (b[p + 2] << 8) + b[p + 3]; p += 4; }
  else throw new CborError('unsupported'); // 64-bit arguments and indefinite lengths are never in a registration
  switch (major) {
    case 0: return { v: arg, end: p };
    case 1: return { v: -1 - arg, end: p };
    case 2:
    case 3: {
      if (p + arg > b.length) throw new CborError('short');
      const bytes = b.slice(p, p + arg);
      return { v: major === 2 ? bytes : new TextDecoder('utf-8', { fatal: true }).decode(bytes), end: p + arg };
    }
    case 4: {
      if (arg > 64) throw new CborError('big');
      const out: Cbor[] = [];
      for (let i = 0; i < arg; i++) { const r = readCbor(b, p, depth + 1); out.push(r.v); p = r.end; }
      return { v: out, end: p };
    }
    case 5: {
      if (arg > 64) throw new CborError('big');
      const m = new Map<Cbor, Cbor>();
      for (let i = 0; i < arg; i++) {
        const k = readCbor(b, p, depth + 1); p = k.end;
        const v = readCbor(b, p, depth + 1); p = v.end;
        if (typeof k.v !== 'string' && typeof k.v !== 'number') throw new CborError('key');
        if (m.has(k.v)) throw new CborError('duplicate key');
        m.set(k.v, v.v);
      }
      return { v: m, end: p };
    }
    case 7:
      if (info === 20) return { v: false, end: p };
      if (info === 21) return { v: true, end: p };
      if (info === 22) return { v: null, end: p };
      throw new CborError('simple');
    default:
      throw new CborError('tag');
  }
}

// ─── the registration ─────────────────────────────────────────────────────────────

function bad(message: string): never {
  return refuse(400, 'PASSKEY_INVALID', `passkey registration refused: ${message}`);
}

function bytesOf(s: unknown, name: string, max: number): Uint8Array {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]+$/.test(s) || s.length > Math.ceil((max * 4) / 3) + 4) return bad(`${name} is not base64url or too long`);
  const out = b64uDecode(s);
  if (out.length === 0 || out.length > max) return bad(`${name} has the wrong size`);
  return out;
}

const MEMBERS = ['attestation_object', 'client_data_json', 'cred_id', 'pub', 'rp_id'];

/** Shape of the request body member, nothing else. Refuses a missing registration with PASSKEY_REQUIRED. */
export function requireRegistrationShape(raw: unknown): PasskeyRegistration {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return refuse(400, 'PASSKEY_REQUIRED', 'a phone is admitted only together with a passkey registration from the app address');
  }
  const keys = Object.keys(raw).sort();
  if (keys.length !== MEMBERS.length || keys.some((k, i) => k !== MEMBERS[i])) return bad('members must be exactly ' + MEMBERS.join(', '));
  const r = raw as Record<string, unknown>;
  for (const k of MEMBERS) if (typeof r[k] !== 'string') return bad(`${k} must be a string`);
  return r as unknown as PasskeyRegistration;
}

/**
 * Everything that can be checked without knowing which device key the registration is for. Used when the new
 * phone's registration is stored under a pairing id (so garbage and look-alike origins never fill the table) and
 * again, with {@link matchRegistration}, when the `add` arrives.
 */
export function parseRegistration(raw: unknown, address: AppAddress | null = appAddress()): ParsedPasskey {
  try {
    return parseRegistrationUnguarded(raw, address);
  } catch (e) {
    // A refusal stays what it is. Anything else (invalid UTF-8 in a TextDecoder, a malformed key, ...) is a bad registration, never a 500.
    if (e instanceof DeviceRouteError) throw e;
    return bad('the registration could not be read');
  }
}

function parseRegistrationUnguarded(raw: unknown, address: AppAddress | null): ParsedPasskey {
  const reg = requireRegistrationShape(raw);
  if (!address) refuse(503, 'APP_ORIGIN_NOT_CONFIGURED', 'this Authority Server was not told the phone app address, so it admits no phone');
  if (reg.rp_id !== address.rpId) refuse(400, 'PASSKEY_REQUIRED', 'the passkey was not made for the phone app address');

  const credId = bytesOf(reg.cred_id, 'cred_id', MAX_CRED_ID);
  const clientBytes = bytesOf(reg.client_data_json, 'client_data_json', MAX_CLIENT_DATA);
  const attBytes = bytesOf(reg.attestation_object, 'attestation_object', MAX_ATTESTATION);

  let client: Record<string, unknown>;
  try {
    client = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(clientBytes));
  } catch {
    return bad('client_data_json is not JSON');
  }
  if (typeof client !== 'object' || client === null || Array.isArray(client)) return bad('client_data_json is not an object');
  if (client.type !== 'webauthn.create') return bad('client data type is not webauthn.create');
  if (client.origin !== address.origin) return refuse(400, 'PASSKEY_REQUIRED', 'the passkey was not made at the phone app address');
  if (client.crossOrigin === true || client.topOrigin !== undefined) return bad('made in a cross-origin frame');
  if (typeof client.challenge !== 'string') return bad('client data has no challenge');

  let att: Map<Cbor, Cbor>;
  try {
    const top = readCbor(attBytes, 0);
    if (top.end !== attBytes.length || !(top.v instanceof Map)) return bad('attestation object is not one map');
    att = top.v;
  } catch (e) {
    if (e instanceof CborError) return bad('attestation object is not valid CBOR');
    throw e;
  }
  const authData = att.get('authData');
  if (!(authData instanceof Uint8Array) || authData.length < 55) return bad('no authenticator data');
  if (typeof att.get('fmt') !== 'string') return bad('no attestation format');

  const expectedRp = sha256(address.rpId);
  if (!Buffer.from(authData.subarray(0, 32)).equals(expectedRp)) return bad('authenticator data names another relying party');
  const flags = authData[32];
  if ((flags & 0x01) === 0) return bad('user was not present');
  if ((flags & 0x04) === 0) return bad('no user verification (the phone has no screen lock)');
  if ((flags & 0x40) === 0) return bad('no credential in authenticator data');
  const signCount = ((authData[33] << 24) >>> 0) + (authData[34] << 16) + (authData[35] << 8) + authData[36];

  const idLen = (authData[53] << 8) | authData[54];
  if (idLen === 0 || idLen > MAX_CRED_ID || 55 + idLen >= authData.length) return bad('credential id length');
  const idInData = authData.subarray(55, 55 + idLen);
  if (!Buffer.from(idInData).equals(Buffer.from(credId))) return bad('credential id differs from the one named');

  let coseEnd: number;
  try {
    coseEnd = readCbor(authData, 55 + idLen).end;
  } catch (e) {
    if (e instanceof CborError) return bad('credential key is not valid CBOR');
    throw e;
  }
  const coseInData = authData.slice(55 + idLen, coseEnd);
  let point: Uint8Array;
  let named: Uint8Array;
  try {
    point = coseEc2ToRawPoint(coseInData);
    named = coseEc2ToRawPoint(b64uDecode(reg.pub));
  } catch {
    return bad('the key is not an ES256 P-256 key');
  }
  if (!Buffer.from(point).equals(Buffer.from(named))) return bad('pub differs from the key in authenticator data');
  try {
    createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: b64uEncode(point.slice(1, 33)), y: b64uEncode(point.slice(33, 65)) }, format: 'jwk' });
  } catch {
    return bad('the key is not a point on P-256');
  }
  return { reg, point, challenge: client.challenge, origin: client.origin as string, signCount };
}

/**
 * The registration is for exactly this device: its challenge is the one for `keyId`, and the entry's
 * `device.check` names this credential, relying party and key.
 */
export function matchRegistration(p: ParsedPasskey, keyId: string, check: CheckKey | null): void {
  if (p.challenge !== registrationChallenge(keyId)) return bad('the registration was made for another device key');
  if (!check || check.type !== 'webauthn') return refuse(400, 'PASSKEY_REQUIRED', 'a phone names its passkey as its check key');
  if (check.cred_id !== p.reg.cred_id || check.rp_id !== p.reg.rp_id) return bad('the entry names another credential');
  let named: Uint8Array;
  try {
    named = coseEc2ToRawPoint(b64uDecode(check.pub));
  } catch {
    return bad('the entry names no usable key');
  }
  if (!Buffer.from(named).equals(Buffer.from(p.point))) return bad('the entry names another key');
}
