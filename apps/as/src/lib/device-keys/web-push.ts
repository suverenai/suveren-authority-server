/**
 * Web Push on Node crypto only (device-keys plan 8 "Notifications", step 15). No push library is a dependency
 * (DEC-30 asks for each package to be named first; this needs none).
 *
 * - Message encryption: RFC 8291 (Message Encryption for Web Push) in the `aes128gcm` content coding of RFC 8188,
 *   one record, record size 4096. Test vector: RFC 8291 appendix A (src/__tests__/web-push.test.ts).
 * - Sender identity: RFC 8292 (VAPID), a JWT signed with ES256, sent as `Authorization: vapid t=<jwt>, k=<key>`.
 *
 * The AS's VAPID key is a P-256 private scalar (32 bytes, base64url) in `SUVEREN_VAPID_PRIVATE_KEY`. It is never
 * logged and never leaves this module except as the public key. Without it, push is off (`vapidKeys()` is null).
 */
import { readFileSync } from 'node:fs';
import { createCipheriv, createDecipheriv, createECDH, createPrivateKey, hkdfSync, randomBytes, sign, type KeyObject } from 'node:crypto';

const b64u = (b: Uint8Array): string => Buffer.from(b).toString('base64url');
const fromB64u = (s: string): Buffer => Buffer.from(s, 'base64url');

export const RECORD_SIZE = 4096;
/** One record carries at most rs - 16 (tag) - 1 (delimiter) bytes of plaintext. */
export const MAX_PLAINTEXT = RECORD_SIZE - 17;

export interface PushKeys {
  /** The user agent's P-256 public key, uncompressed (65 bytes). */
  p256dh: Uint8Array;
  /** The user agent's 16-byte authentication secret. */
  auth: Uint8Array;
}

/** Fixed inputs a test passes to reproduce RFC 8291 appendix A; production draws both at random. */
export interface EncryptFixture {
  /** The sender's ephemeral P-256 private scalar (32 bytes). */
  asPrivate: Uint8Array;
  salt: Uint8Array;
}

/** A valid uncompressed P-256 point: 65 bytes, 0x04 prefix, on the curve (ECDH refuses a point off it). */
export function isP256Point(pub: Uint8Array): boolean {
  if (pub.length !== 65 || pub[0] !== 0x04) return false;
  try {
    const e = createECDH('prime256v1');
    e.generateKeys();
    e.computeSecret(Buffer.from(pub));
    return true;
  } catch {
    return false;
  }
}

function hkdf(salt: Uint8Array, ikm: Uint8Array, info: Uint8Array, len: number): Buffer {
  return Buffer.from(hkdfSync('sha256', ikm, salt, info, len));
}

/** RFC 8291 section 3.4 + RFC 8188 section 2: the whole request body, header included. */
export function encryptPayload(plaintext: Uint8Array, keys: PushKeys, fixture?: EncryptFixture): Buffer {
  if (plaintext.length > MAX_PLAINTEXT) throw new Error('push payload too long');
  if (!isP256Point(keys.p256dh)) throw new Error('p256dh is not a P-256 point');
  if (keys.auth.length !== 16) throw new Error('auth secret must be 16 bytes');

  const ecdh = createECDH('prime256v1');
  if (fixture) ecdh.setPrivateKey(Buffer.from(fixture.asPrivate));
  else ecdh.generateKeys();
  const asPublic = ecdh.getPublicKey(); // uncompressed, 65 bytes
  const ecdhSecret = ecdh.computeSecret(Buffer.from(keys.p256dh));
  const salt = fixture ? Buffer.from(fixture.salt) : randomBytes(16);

  // key_info = "WebPush: info" || 0x00 || ua_public || as_public
  const keyInfo = Buffer.concat([Buffer.from('WebPush: info\0', 'latin1'), Buffer.from(keys.p256dh), asPublic]);
  const ikm = hkdf(keys.auth, ecdhSecret, keyInfo, 32);
  const cek = hkdf(salt, ikm, Buffer.from('Content-Encoding: aes128gcm\0', 'latin1'), 16);
  const nonce = hkdf(salt, ikm, Buffer.from('Content-Encoding: nonce\0', 'latin1'), 12);

  const cipher = createCipheriv('aes-128-gcm', cek, nonce);
  // A single, last record: the plaintext, then the delimiter 0x02, no padding.
  const ct = Buffer.concat([cipher.update(Buffer.concat([Buffer.from(plaintext), Buffer.from([0x02])])), cipher.final(), cipher.getAuthTag()]);

  const header = Buffer.alloc(16 + 4 + 1);
  salt.copy(header, 0);
  header.writeUInt32BE(RECORD_SIZE, 16);
  header.writeUInt8(asPublic.length, 20);
  return Buffer.concat([header, asPublic, ct]);
}

/**
 * The receiving side of RFC 8291 (what a browser does). The AS never needs it; it is here so the tests and the
 * e2e push endpoint can read what was sent without a second implementation.
 */
export function decryptPayload(body: Uint8Array, uaPrivate: Uint8Array, auth: Uint8Array): Buffer {
  const b = Buffer.from(body);
  const salt = b.subarray(0, 16);
  const rs = b.readUInt32BE(16);
  const idlen = b.readUInt8(20);
  const asPublic = b.subarray(21, 21 + idlen);
  const ct = b.subarray(21 + idlen);
  if (ct.length > rs) throw new Error('more than one record');
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(Buffer.from(uaPrivate));
  const uaPublic = ecdh.getPublicKey();
  const ecdhSecret = ecdh.computeSecret(asPublic);
  const keyInfo = Buffer.concat([Buffer.from('WebPush: info\0', 'latin1'), uaPublic, asPublic]);
  const ikm = hkdf(auth, ecdhSecret, keyInfo, 32);
  const cek = hkdf(salt, ikm, Buffer.from('Content-Encoding: aes128gcm\0', 'latin1'), 16);
  const nonce = hkdf(salt, ikm, Buffer.from('Content-Encoding: nonce\0', 'latin1'), 12);
  const decipher = createDecipheriv('aes-128-gcm', cek, nonce);
  decipher.setAuthTag(ct.subarray(ct.length - 16));
  const padded = Buffer.concat([decipher.update(ct.subarray(0, ct.length - 16)), decipher.final()]);
  let end = padded.length - 1;
  while (end >= 0 && padded[end] === 0) end--;
  if (end < 0 || padded[end] !== 0x02) throw new Error('missing last-record delimiter');
  return padded.subarray(0, end);
}

export interface VapidKeys {
  /** The public key, uncompressed, base64url: what the app passes as `applicationServerKey`. */
  publicKey: string;
  privateKey: KeyObject;
}

/**
 * The AS's VAPID key from SUVEREN_VAPID_PRIVATE_KEY or, as a secret-store mount, SUVEREN_VAPID_PRIVATE_KEY_FILE
 * (same pattern as SUVEREN_SIGNING_KEY_FILE); null when neither is set or the key is not a valid P-256 scalar.
 * Setting both, or naming a file that cannot be read, throws: an install problem, not a reason to turn push off
 * silently. Never logs the value.
 */
export function vapidKeys(env: Record<string, string | undefined> = process.env): VapidKeys | null {
  const inline = env.SUVEREN_VAPID_PRIVATE_KEY?.trim();
  const file = env.SUVEREN_VAPID_PRIVATE_KEY_FILE?.trim();
  if (inline && file) throw new Error('[AS] Set only one of SUVEREN_VAPID_PRIVATE_KEY and SUVEREN_VAPID_PRIVATE_KEY_FILE, not both.');
  let raw = inline;
  if (file) {
    try {
      raw = readFileSync(file, 'utf8').trim();
    } catch (err) {
      throw new Error(`[AS] Could not read SUVEREN_VAPID_PRIVATE_KEY_FILE (${file}): ${(err as NodeJS.ErrnoException).code ?? 'read error'}`);
    }
  }
  if (!raw) return null;
  try {
    const d = fromB64u(raw);
    if (d.length !== 32) return null;
    const ecdh = createECDH('prime256v1');
    ecdh.setPrivateKey(d);
    const pub = ecdh.getPublicKey();
    const privateKey = createPrivateKey({
      key: { kty: 'EC', crv: 'P-256', d: b64u(d), x: b64u(pub.subarray(1, 33)), y: b64u(pub.subarray(33, 65)) },
      format: 'jwk',
    });
    return { publicKey: b64u(pub), privateKey };
  } catch {
    return null;
  }
}

/** RFC 8292 section 2: `aud` is the push resource's origin, `exp` at most 24 hours ahead (12 here), `sub` a contact. */
export function vapidAuthorization(endpoint: string, keys: VapidKeys, subject: string, nowSec = Math.floor(Date.now() / 1000)): string {
  const aud = new URL(endpoint).origin;
  const header = b64u(Buffer.from(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const claims = b64u(Buffer.from(JSON.stringify({ aud, exp: nowSec + 12 * 3600, sub: subject })));
  const input = `${header}.${claims}`;
  const sig = sign('sha256', Buffer.from(input), { key: keys.privateKey, dsaEncoding: 'ieee-p1363' });
  return `vapid t=${input}.${b64u(sig)}, k=${keys.publicKey}`;
}

export interface PushRequest {
  url: string;
  headers: Record<string, string>;
  body: Buffer;
}

/** The HTTP request for one push message (RFC 8030 section 5, RFC 8291, RFC 8292). TTL in seconds. */
export function buildPushRequest(sub: { endpoint: string } & PushKeys, payload: Uint8Array, keys: VapidKeys, subject: string, ttl: number): PushRequest {
  return {
    url: sub.endpoint,
    headers: {
      authorization: vapidAuthorization(sub.endpoint, keys, subject),
      'content-encoding': 'aes128gcm',
      'content-type': 'application/octet-stream',
      ttl: String(ttl),
      urgency: 'high',
    },
    body: encryptPayload(payload, sub),
  };
}
