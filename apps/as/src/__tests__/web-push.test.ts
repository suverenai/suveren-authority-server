/**
 * Web Push on Node crypto (lib/device-keys/web-push.ts) against the RFCs.
 *
 * RFC 8291 appendix A: the exact encrypted body for fixed keys and salt. A wrong HKDF label, key order, record size
 * or delimiter changes the bytes. RFC 8292: the VAPID JWT verifies with the public key and carries aud/exp/sub.
 */
import { describe, it, expect } from 'vitest';
import { createECDH, createPublicKey, verify } from 'node:crypto';
import {
  encryptPayload, decryptPayload, vapidKeys, vapidAuthorization, isP256Point, buildPushRequest, MAX_PLAINTEXT,
} from '../lib/device-keys/web-push';

const b = (s: string) => new Uint8Array(Buffer.from(s, 'base64url'));

// RFC 8291 appendix A.
const RFC = {
  plaintext: 'When I grow up, I want to be a watermelon',
  asPrivate: 'yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw',
  asPublic: 'BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8',
  uaPrivate: 'q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94',
  uaPublic: 'BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4',
  auth: 'BTBZMqHH6r4Tts7J_aSIgg',
  salt: 'DGv6ra1nlYgDCS1FRnbzlw',
  body:
    'DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN',
};

describe('RFC 8291 message encryption (aes128gcm)', () => {
  it('reproduces the appendix A body byte for byte', () => {
    const body = encryptPayload(Buffer.from(RFC.plaintext), { p256dh: b(RFC.uaPublic), auth: b(RFC.auth) }, { asPrivate: b(RFC.asPrivate), salt: b(RFC.salt) });
    expect(body.toString('base64url')).toBe(RFC.body);
  });

  it('the vector keys are consistent (as_private gives as_public)', () => {
    const e = createECDH('prime256v1');
    e.setPrivateKey(Buffer.from(b(RFC.asPrivate)));
    expect(e.getPublicKey().toString('base64url')).toBe(RFC.asPublic);
  });

  it('the receiving side decrypts the appendix A body', () => {
    expect(decryptPayload(b(RFC.body), b(RFC.uaPrivate), b(RFC.auth)).toString()).toBe(RFC.plaintext);
  });

  it('a random encryption round-trips and differs every time (fresh key and salt)', () => {
    const ua = createECDH('prime256v1');
    ua.generateKeys();
    const auth = new Uint8Array(16).fill(7);
    const keys = { p256dh: new Uint8Array(ua.getPublicKey()), auth };
    const one = encryptPayload(Buffer.from('{"ids":["p1"]}'), keys);
    const two = encryptPayload(Buffer.from('{"ids":["p1"]}'), keys);
    expect(one.equals(two)).toBe(false);
    expect(decryptPayload(one, ua.getPrivateKey(), auth).toString()).toBe('{"ids":["p1"]}');
  });

  it('a changed byte fails to decrypt (GCM tag)', () => {
    const body = Buffer.from(b(RFC.body));
    body[body.length - 20] ^= 1;
    expect(() => decryptPayload(body, b(RFC.uaPrivate), b(RFC.auth))).toThrow();
  });

  it('refuses a key off the curve, a short auth secret and a payload longer than one record', () => {
    const bad = b(RFC.uaPublic);
    bad[40] ^= 1;
    expect(isP256Point(bad)).toBe(false);
    expect(isP256Point(b(RFC.uaPublic))).toBe(true);
    expect(() => encryptPayload(Buffer.from('x'), { p256dh: bad, auth: b(RFC.auth) })).toThrow();
    expect(() => encryptPayload(Buffer.from('x'), { p256dh: b(RFC.uaPublic), auth: new Uint8Array(15) })).toThrow();
    expect(() => encryptPayload(Buffer.alloc(MAX_PLAINTEXT + 1), { p256dh: b(RFC.uaPublic), auth: b(RFC.auth) })).toThrow();
  });
});

describe('RFC 8292 VAPID', () => {
  const env = { SUVEREN_VAPID_PRIVATE_KEY: RFC.uaPrivate } as unknown as NodeJS.ProcessEnv;

  it('no key, a short key or garbage: push is off', () => {
    expect(vapidKeys({} as unknown as NodeJS.ProcessEnv)).toBeNull();
    expect(vapidKeys({ SUVEREN_VAPID_PRIVATE_KEY: 'abc' } as unknown as NodeJS.ProcessEnv)).toBeNull();
    expect(vapidKeys({ SUVEREN_VAPID_PRIVATE_KEY: '!!!' } as unknown as NodeJS.ProcessEnv)).toBeNull();
  });

  it('derives the public key from the private scalar', () => {
    expect(vapidKeys(env)!.publicKey).toBe(RFC.uaPublic);
  });

  it('the JWT verifies with ES256 and names the endpoint origin, a 12-hour expiry and the subject', () => {
    const keys = vapidKeys(env)!;
    const now = 1_700_000_000;
    const h = vapidAuthorization('https://fcm.googleapis.com/fcm/send/abc', keys, 'https://suveren.ai', now);
    const m = /^vapid t=([^.]+)\.([^.]+)\.([^,]+), k=(.+)$/.exec(h)!;
    expect(m).not.toBeNull();
    expect(m[4]).toBe(keys.publicKey);
    expect(JSON.parse(Buffer.from(m[1], 'base64url').toString())).toEqual({ typ: 'JWT', alg: 'ES256' });
    expect(JSON.parse(Buffer.from(m[2], 'base64url').toString())).toEqual({ aud: 'https://fcm.googleapis.com', exp: now + 12 * 3600, sub: 'https://suveren.ai' });
    const pub = Buffer.from(keys.publicKey, 'base64url');
    const jwk = { kty: 'EC', crv: 'P-256', x: pub.subarray(1, 33).toString('base64url'), y: pub.subarray(33).toString('base64url') };
    const ok = verify('sha256', Buffer.from(`${m[1]}.${m[2]}`), { key: createPublicKey({ key: jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363' }, Buffer.from(m[3], 'base64url'));
    expect(ok).toBe(true);
  });

  it('a push request carries the RFC 8030 headers and an aes128gcm body', () => {
    const keys = vapidKeys(env)!;
    const r = buildPushRequest({ endpoint: 'https://web.push.apple.com/x', p256dh: b(RFC.uaPublic), auth: b(RFC.auth) }, Buffer.from('{}'), keys, 'https://suveren.ai', 3600);
    expect(r.headers['content-encoding']).toBe('aes128gcm');
    expect(r.headers.ttl).toBe('3600');
    expect(r.headers.authorization.startsWith('vapid t=')).toBe(true);
    expect(decryptPayload(r.body, b(RFC.uaPrivate), b(RFC.auth)).toString()).toBe('{}');
  });
});
