/**
 * Passkey public keys and signatures, on Node crypto (no WebAuthn library is a dependency).
 *
 * A passkey's public key arrives as a COSE_Key (RFC 9052) inside the authenticator data. Which algorithms a passkey
 * may use depends on what its key does:
 *
 *   - A device's check key (the phone's passkey, `device.check` in the chain) signs protocol objects. hap-core
 *     `verifyCheck` verifies those, here, in every gateway and in the phone app, and it reads exactly one key type:
 *     ES256 (EC2, P-256). So `CHECK_KEY_ALGS` is ES256 only.
 *   - A dashboard or administrator sign-in passkey (`passkeys` kinds 'dashboard' and 'admin') only opens a browser
 *     session on this server; nothing else ever verifies it. It may be ES256, RS256 or EdDSA (`SIGN_IN_ALGS`).
 *     Windows Hello often makes RS256 keys, so a relying party that offers ES256 alone shuts many Windows computers
 *     out (WebAuthn Level 3, 5.4: relying parties "SHOULD include at least" -8, -7 and -257).
 *
 * Keys are read strictly: exactly the COSE members of their type, P-256 points on the curve, RSA moduli of 2048 to
 * 4096 bits with an odd exponent, Ed25519 keys of 32 bytes. Signatures: ES256 is ASN.1 DER (what WebAuthn
 * produces), RS256 is RSASSA-PKCS1-v1_5 with SHA-256, EdDSA is Ed25519 (WebAuthn Level 3, 6.5.1 and 6.5.2).
 */
import { constants, createHash, createPublicKey, verify, type KeyObject } from 'node:crypto';
import { b64uEncode } from '@humanagencyp/hap-core/device-keys';

export const ES256 = -7;
export const RS256 = -257;
export const EDDSA = -8;
export type PasskeyAlg = typeof ES256 | typeof RS256 | typeof EDDSA;

/** A device's check key (it signs protocol objects; hap-core reads ES256 only). */
export const CHECK_KEY_ALGS: readonly PasskeyAlg[] = [ES256];
/** A dashboard or administrator sign-in passkey, in the order a browser is asked to prefer them. */
export const SIGN_IN_ALGS: readonly PasskeyAlg[] = [ES256, RS256, EDDSA];

/** What the dashboard asks the browser for when it makes a sign-in passkey. */
export const signInPubKeyCredParams = (): Array<{ type: 'public-key'; alg: number }> =>
  SIGN_IN_ALGS.map((alg) => ({ type: 'public-key' as const, alg }));

const ALG_NAMES: Record<PasskeyAlg, string> = { [ES256]: 'ES256', [RS256]: 'RS256', [EDDSA]: 'EdDSA' };
export const algNames = (algs: readonly PasskeyAlg[]): string => algs.map((a) => ALG_NAMES[a]).join(', ');

// ─── CBOR: definite lengths only, depth-limited ───────────────────────────────────

export type Cbor = number | bigint | Uint8Array | string | Cbor[] | Map<Cbor, Cbor> | boolean | null;

export class CborError extends Error {}

export function readCbor(b: Uint8Array, at: number, depth = 0): { v: Cbor; end: number } {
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

// ─── COSE keys ────────────────────────────────────────────────────────────────────

export class CoseKeyError extends Error {}

export interface PasskeyKey {
  alg: PasskeyAlg;
  key: KeyObject;
  /** ES256 only: the uncompressed P-256 point `0x04 || x || y`. */
  point: Uint8Array | null;
}

const RSA_MIN_BITS = 2048;
const RSA_MAX_BITS = 4096;

function member(m: Map<Cbor, Cbor>, k: number): Uint8Array {
  const v = m.get(k);
  if (!(v instanceof Uint8Array)) throw new CoseKeyError(`member ${k} is not a byte string`);
  return v;
}

function exactMembers(m: Map<Cbor, Cbor>, keys: number[]): void {
  if (m.size !== keys.length || keys.some((k) => !m.has(k))) throw new CoseKeyError('members');
}

/** Node's key import, with its refusal (a point off the curve, a bad modulus) as a CoseKeyError. */
function importJwk(jwk: Record<string, string>): KeyObject {
  try {
    return createPublicKey({ key: jwk, format: 'jwk' });
  } catch {
    throw new CoseKeyError('the key does not import');
  }
}

/** Strip leading zero bytes (an unsigned big-endian integer). */
function unsigned(b: Uint8Array): Uint8Array {
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  return b.subarray(i);
}

/**
 * Read one COSE_Key (the whole of `cose`, nothing after it) as a key of one of `allowed`. Throws CoseKeyError on
 * any defect, including an algorithm outside `allowed`.
 */
export function coseToKey(cose: Uint8Array, allowed: readonly PasskeyAlg[]): PasskeyKey {
  let top: { v: Cbor; end: number };
  try {
    top = readCbor(cose, 0);
  } catch {
    throw new CoseKeyError('not CBOR');
  }
  if (top.end !== cose.length || !(top.v instanceof Map)) throw new CoseKeyError('not one map');
  const m = top.v;
  const kty = m.get(1);
  const alg = m.get(3);
  if (typeof alg !== 'number' || !(allowed as readonly number[]).includes(alg)) throw new CoseKeyError('algorithm not allowed');

  if (alg === ES256) {
    // EC2, P-256: exactly kty, alg, crv, x, y (what hap-core reads).
    exactMembers(m, [1, 3, -1, -2, -3]);
    if (kty !== 2 || m.get(-1) !== 1) throw new CoseKeyError('not EC2 P-256');
    const x = member(m, -2);
    const y = member(m, -3);
    if (x.length !== 32 || y.length !== 32) throw new CoseKeyError('coordinate size');
    // The JWK import refuses a point that is not on the curve.
    const key = importJwk({ kty: 'EC', crv: 'P-256', x: b64uEncode(x), y: b64uEncode(y) });
    const point = new Uint8Array(65);
    point[0] = 0x04;
    point.set(x, 1);
    point.set(y, 33);
    return { alg, key, point };
  }
  if (alg === RS256) {
    // RSA: exactly kty, alg, n, e (WebAuthn Level 3, 6.5.1.1 example).
    exactMembers(m, [1, 3, -1, -2]);
    if (kty !== 3) throw new CoseKeyError('not RSA');
    const n = member(m, -1);
    const e = unsigned(member(m, -2));
    if (n.length === 0 || n[0] === 0) throw new CoseKeyError('modulus encoding');
    const bits = n.length * 8 - Math.clz32(n[0]) + 24;
    if (bits < RSA_MIN_BITS || bits > RSA_MAX_BITS) throw new CoseKeyError('modulus size');
    if (e.length > 4 || (e[e.length - 1] & 1) === 0 || (e.length === 1 && e[0] < 3)) throw new CoseKeyError('exponent');
    const key = importJwk({ kty: 'RSA', n: b64uEncode(n), e: b64uEncode(e) });
    return { alg, key, point: null };
  }
  // EdDSA: OKP, Ed25519 (crv 6), exactly kty, alg, crv, x.
  exactMembers(m, [1, 3, -1, -2]);
  if (kty !== 1 || m.get(-1) !== 6) throw new CoseKeyError('not OKP Ed25519');
  const x = member(m, -2);
  if (x.length !== 32) throw new CoseKeyError('key size');
  const key = importJwk({ kty: 'OKP', crv: 'Ed25519', x: b64uEncode(x) });
  return { alg: EDDSA, key, point: null };
}

/** True when the two keys are the same algorithm and the same public key. */
export function sameKey(a: PasskeyKey, b: PasskeyKey): boolean {
  if (a.alg !== b.alg) return false;
  const da = a.key.export({ type: 'spki', format: 'der' });
  const db = b.key.export({ type: 'spki', format: 'der' });
  return Buffer.compare(da, db) === 0;
}

/** A signature by `k` over `data`, in the WebAuthn encoding of its algorithm. Never throws. */
export function verifyPasskeySignature(k: PasskeyKey, data: Uint8Array, signature: Uint8Array): boolean {
  try {
    if (k.alg === ES256) return verify('sha256', data, { key: k.key, dsaEncoding: 'der' }, signature);
    if (k.alg === RS256) return verify('sha256', data, { key: k.key, padding: constants.RSA_PKCS1_PADDING }, signature);
    return verify(null, data, k.key, signature);
  } catch {
    return false;
  }
}

// ─── a sign-in assertion ──────────────────────────────────────────────────────────

export interface SignInAssertion {
  /** The stored COSE_Key of the credential. */
  cose: Uint8Array;
  rpId: string;
  /** The single-use challenge this server handed out (raw bytes). */
  challenge: Uint8Array;
  authenticatorData: Uint8Array;
  clientDataJSON: Uint8Array;
  signature: Uint8Array;
}

/**
 * A sign-in passkey's assertion (WebAuthn Level 3, 7.2, the parts a sign-in needs): authenticator data names the
 * relying party `sha256(rpId)` with user-present and user-verified set; the client data is `webauthn.get` over
 * exactly `challenge`; the signature by the stored key (ES256, RS256 or EdDSA) covers authenticatorData ||
 * sha256(clientDataJSON). The origin is the caller's to check. Never throws; any defect gives false.
 */
export function verifySignInAssertion(a: SignInAssertion): boolean {
  try {
    const key = coseToKey(a.cose, SIGN_IN_ALGS);
    const authData = a.authenticatorData;
    if (authData.length < 37) return false;
    const sha256 = (b: Uint8Array | string) => createHash('sha256').update(b).digest();
    if (!sha256(a.rpId).equals(Buffer.from(authData.subarray(0, 32)))) return false;
    const flags = authData[32];
    if ((flags & 0x01) === 0 || (flags & 0x04) === 0) return false;
    const client = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(a.clientDataJSON)) as { type?: unknown; challenge?: unknown };
    if (typeof client !== 'object' || client === null) return false;
    if (client.type !== 'webauthn.get') return false;
    if (client.challenge !== b64uEncode(a.challenge)) return false;
    return verifyPasskeySignature(key, Buffer.concat([authData, sha256(a.clientDataJSON)]), a.signature);
  } catch {
    return false;
  }
}
