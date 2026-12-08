/**
 * G2 — the AS proves it holds its signing key before anyone sends it a
 * credential.
 *
 * POST /api/as/challenge is unauthenticated and stateless: given a
 * caller-supplied nonce, it signs `{ typ, nonce, issuedAt }` with the SAME
 * Ed25519 key every ticket uses, but DOMAIN-SEPARATED — the signed bytes are
 * `"hap-as-challenge\0" || JCS({typ,nonce,issuedAt})`, never plain JCS (see
 * `signChallenge` in lib/keys.ts). That prefix is what stops this response
 * from being a validly-signed ticket by this server's own rules; a separate
 * cross-endpoint test (`verify-receipt-ticket-shape.test.ts`) proves
 * `POST /api/as/verify-receipt` actually refuses it.
 *
 * What matters:
 *  - the signature verifies against the real AS public key, over the EXACT
 *    domain-separated bytes (Node's Ed25519, independent of hap-core — no
 *    mocked crypto)
 *  - the OLD construction (plain JCS, no prefix) does NOT verify — proving
 *    this is actually domain-separated, not accidentally the same bytes
 *  - malformed / too-short / too-long nonces are rejected with 400
 *  - the response carries exactly the four documented fields, nothing else
 *  - volume is throttled per caller
 */
import { describe, it, expect } from 'vitest';
import { createPublicKey, verify as nodeVerify, randomBytes } from 'crypto';
import { NextRequest } from 'next/server';
import { canonicalize } from '@humanagencyp/hap-core';
import { POST } from '../app/api/as/challenge/route';
import { getPublicKeyHex } from '../lib/keys';

const ED25519_SPKI_PREFIX = '302a300506032b6570032100';
const CHALLENGE_DOMAIN_PREFIX = Buffer.from('hap-as-challenge\u0000', 'utf8');

function b64url(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function call(body: unknown, ip = '203.0.113.50'): Promise<Response> {
  return POST(
    new NextRequest('http://localhost/api/as/challenge', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-forwarded-for': ip },
      body: JSON.stringify(body),
    }),
  );
}

function decodeSigLikeHapCore(signatureBase64Ish: string): Buffer {
  // Accept either standard base64 or base64url, exactly like hap-core's
  // verifyReceiptSignature does.
  const std = signatureBase64Ish.replace(/-/g, '+').replace(/_/g, '/');
  const padded = std + (std.length % 4 === 0 ? '' : '='.repeat(4 - (std.length % 4)));
  return Buffer.from(padded, 'base64');
}

async function publicKey() {
  const publicKeyHex = await getPublicKeyHex();
  return createPublicKey({
    key: Buffer.concat([Buffer.from(ED25519_SPKI_PREFIX, 'hex'), Buffer.from(publicKeyHex, 'hex')]),
    format: 'der',
    type: 'spki',
  });
}

/**
 * Independently verify a challenge signature against the AS's own public
 * key, using Node's crypto directly (not hap-core, not keys.ts) — a
 * genuinely separate verifier reproducing the EXACT domain-separated byte
 * construction: "hap-as-challenge\0" || JCS({typ,nonce,issuedAt}).
 */
async function verifiesIndependently(
  payload: { typ: string; nonce: string; issuedAt: number },
  signatureBase64Ish: string,
): Promise<boolean> {
  const pk = await publicKey();
  const sigBytes = decodeSigLikeHapCore(signatureBase64Ish);
  const bytes = Buffer.concat([CHALLENGE_DOMAIN_PREFIX, Buffer.from(canonicalize(payload), 'utf8')]);
  return nodeVerify(null, bytes, pk, sigBytes);
}

/** The OLD (pre-domain-separation) construction: plain JCS, no prefix — must NOT verify. */
async function verifiesWithoutDomainSeparation(
  payload: { typ: string; nonce: string; issuedAt: number },
  signatureBase64Ish: string,
): Promise<boolean> {
  const pk = await publicKey();
  const sigBytes = decodeSigLikeHapCore(signatureBase64Ish);
  const bytes = Buffer.from(canonicalize(payload), 'utf8');
  return nodeVerify(null, bytes, pk, sigBytes);
}

describe('POST /api/as/challenge', () => {
  it('signs {typ, nonce, issuedAt} with the real AS key — independently verifiable', async () => {
    const nonce = b64url(randomBytes(32));
    const res = await call({ nonce });
    expect(res.status).toBe(200);
    const json = await res.json();

    expect(json.typ).toBe('hap-as-challenge');
    expect(json.nonce).toBe(nonce);
    expect(typeof json.issuedAt).toBe('number');
    expect(typeof json.signature).toBe('string');

    const ok = await verifiesIndependently(
      { typ: json.typ, nonce: json.nonce, issuedAt: json.issuedAt },
      json.signature,
    );
    expect(ok).toBe(true);
  });

  it('is genuinely domain-separated: the signature does NOT verify over plain JCS (no prefix)', async () => {
    const nonce = b64url(randomBytes(32));
    const res = await call({ nonce });
    const json = await res.json();
    const ok = await verifiesWithoutDomainSeparation(
      { typ: json.typ, nonce: json.nonce, issuedAt: json.issuedAt },
      json.signature,
    );
    expect(ok).toBe(false);
  });

  it('echoes the SAME nonce back verbatim (not re-derived)', async () => {
    const nonce = b64url(randomBytes(32));
    const res = await call({ nonce });
    const json = await res.json();
    expect(json.nonce).toBe(nonce);
  });

  it('returns ONLY typ, nonce, issuedAt, signature — nothing else', async () => {
    const nonce = b64url(randomBytes(32));
    const res = await call({ nonce });
    const json = await res.json();
    expect(Object.keys(json).sort()).toEqual(['issuedAt', 'nonce', 'signature', 'typ']);
  });

  it('a tampered nonce in the response payload fails verification (bound into the signature)', async () => {
    const nonce = b64url(randomBytes(32));
    const res = await call({ nonce });
    const json = await res.json();
    const ok = await verifiesIndependently(
      { typ: json.typ, nonce: b64url(randomBytes(32)), issuedAt: json.issuedAt },
      json.signature,
    );
    expect(ok).toBe(false);
  });

  it('REFUSES a missing nonce: 400 MALFORMED_CHALLENGE', async () => {
    const res = await call({});
    expect(res.status).toBe(400);
    expect((await res.json()).code).toBe('MALFORMED_CHALLENGE');
  });

  it('REFUSES a non-string nonce: 400 MALFORMED_CHALLENGE', async () => {
    const res = await call({ nonce: 12345 });
    expect(res.status).toBe(400);
    expect((await res.json()).code).toBe('MALFORMED_CHALLENGE');
  });

  it('REFUSES a too-short nonce (16 bytes, not 32): 400 MALFORMED_CHALLENGE', async () => {
    const res = await call({ nonce: b64url(randomBytes(16)) });
    expect(res.status).toBe(400);
    expect((await res.json()).code).toBe('MALFORMED_CHALLENGE');
  });

  it('REFUSES a too-long nonce (64 bytes, not 32): 400 MALFORMED_CHALLENGE', async () => {
    const res = await call({ nonce: b64url(randomBytes(64)) });
    expect(res.status).toBe(400);
    expect((await res.json()).code).toBe('MALFORMED_CHALLENGE');
  });

  it('REFUSES a non-base64url string (invalid characters): 400 MALFORMED_CHALLENGE', async () => {
    const res = await call({ nonce: '!!!not-base64url-at-all???' });
    expect(res.status).toBe(400);
    expect((await res.json()).code).toBe('MALFORMED_CHALLENGE');
  });

  it('REFUSES standard base64 (contains "+", "/", or "=") even if it decodes to 32 bytes', async () => {
    // Force a standard-base64-only character by construction: pad and swap.
    const raw = randomBytes(32);
    const std = raw.toString('base64'); // may contain +, /, =
    // Guarantee at least one non-base64url char is present for this case.
    const forced = std.slice(0, -1) + '='; // '=' padding is never valid base64url
    const res = await call({ nonce: forced });
    expect(res.status).toBe(400);
    expect((await res.json()).code).toBe('MALFORMED_CHALLENGE');
  });

  it('REFUSES malformed JSON bodies', async () => {
    const res = await POST(
      new NextRequest('http://localhost/api/as/challenge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-forwarded-for': '203.0.113.51' },
        body: '{not json',
      }),
    );
    expect(res.status).toBe(400);
    expect((await res.json()).code).toBe('MALFORMED_CHALLENGE');
  });

  it('is stateless: the same nonce can be sent twice and both verify independently', async () => {
    const nonce = b64url(randomBytes(32));
    const first = await (await call({ nonce }, '203.0.113.60')).json();
    const second = await (await call({ nonce }, '203.0.113.61')).json();
    expect(first.nonce).toBe(nonce);
    expect(second.nonce).toBe(nonce);
    expect(
      await verifiesIndependently({ typ: first.typ, nonce: first.nonce, issuedAt: first.issuedAt }, first.signature),
    ).toBe(true);
    expect(
      await verifiesIndependently(
        { typ: second.typ, nonce: second.nonce, issuedAt: second.issuedAt },
        second.signature,
      ),
    ).toBe(true);
  });

  it('rate-limits per caller: the 31st request within the window gets 429 with Retry-After', async () => {
    const ip = '203.0.113.99';
    let lastStatus = 0;
    for (let i = 0; i < 30; i++) {
      const res = await call({ nonce: b64url(randomBytes(32)) }, ip);
      lastStatus = res.status;
    }
    expect(lastStatus).toBe(200);
    const res31 = await call({ nonce: b64url(randomBytes(32)) }, ip);
    expect(res31.status).toBe(429);
    expect(Number(res31.headers.get('Retry-After'))).toBeGreaterThan(0);
  });

  it('does not throttle a different caller', async () => {
    const res = await call({ nonce: b64url(randomBytes(32)) }, '203.0.113.100');
    expect(res.status).toBe(200);
  });
});
