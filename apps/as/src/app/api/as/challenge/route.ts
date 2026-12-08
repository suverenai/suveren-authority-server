import { NextRequest, NextResponse } from 'next/server';
import { signChallenge } from '@/lib/keys';
import { rateLimit, callerKey } from '@/lib/rate-limit';

/**
 * POST /api/as/challenge — G2: the AS proves it holds its signing key BEFORE
 * anyone sends it a credential.
 *
 * Unauthenticated and stateless on purpose: a caller who has not yet decided
 * to trust this AS (e.g. a self-hosted deployment it is about to register
 * with, or a gateway about to hand over a credential) needs a way to prove
 * "the key this server signs with is the key it will present as its public
 * key" WITHOUT first giving it anything. The caller supplies a random nonce;
 * this endpoint signs `{ typ, nonce, issuedAt }` with the SAME Ed25519 key
 * every ticket uses, but over DOMAIN-SEPARATED bytes, not plain JCS —
 * `signChallenge` in `lib/keys.ts` prepends the literal `"hap-as-challenge\0"`
 * before the JCS-canonical payload. Without that prefix, this response would
 * BE a validly-signed ticket-shaped object by this server's own signing
 * rules, and `POST /api/as/verify-receipt` would report it `valid: true` —
 * the prefix makes a challenge signature unable to ever equal a real
 * ticket/attestation/approval signature for the same key. See
 * `signChallenge`'s doc comment and `docs/api.md` for the exact byte
 * construction the gateway's verifier must reproduce.
 *
 * No storage: the nonce is never recorded anywhere (there is nothing to
 * replay-protect — this proves key possession, not a session), and every
 * response field is one of the four named below. The 400s intentionally
 * never echo malformed input back.
 *
 * MUST be dynamic. Next.js prerenders a route with no request-dependent
 * output at build time otherwise (see api/as/pubkey/route.ts's doc comment
 * for the canonical failure mode: a build-time key baked into a response
 * served forever). This route also calls rateLimit, which touches Postgres.
 */
export const dynamic = 'force-dynamic';

const CHALLENGE_LIMIT = 30;
const CHALLENGE_WINDOW_SECONDS = 60;

/** base64url charset only — no '+', '/', or '=' padding. */
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

/** Decode a base64url string to bytes, or null if it isn't valid base64(url) at all. */
function decodeBase64Url(s: string): Buffer | null {
  if (!BASE64URL_RE.test(s)) return null;
  const base64 = s.replace(/-/g, '+').replace(/_/g, '/');
  const padding = base64.length % 4 === 0 ? '' : '='.repeat(4 - (base64.length % 4));
  try {
    return Buffer.from(base64 + padding, 'base64');
  } catch {
    return null;
  }
}

function malformed(message: string): NextResponse {
  return NextResponse.json({ code: 'MALFORMED_CHALLENGE', message }, { status: 400 });
}

export async function POST(request: NextRequest) {
  const { ok, retryAfter } = await rateLimit(
    `challenge:${callerKey(request)}`,
    CHALLENGE_LIMIT,
    CHALLENGE_WINDOW_SECONDS,
  );
  if (!ok) {
    return NextResponse.json(
      { code: 'RATE_LIMITED', message: 'Too many challenge requests. Try again shortly.' },
      { status: 429, headers: { 'Retry-After': String(retryAfter) } },
    );
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return malformed('Request body must be JSON.');
  }
  const nonce = (body as { nonce?: unknown } | null)?.nonce;

  if (typeof nonce !== 'string' || nonce.length === 0) {
    return malformed('nonce is required and must be a base64url string.');
  }
  const decoded = decodeBase64Url(nonce);
  if (!decoded || decoded.length !== 32) {
    return malformed('nonce must be base64url-encoded and decode to exactly 32 bytes.');
  }

  const issuedAt = Math.floor(Date.now() / 1000);
  const payload = { typ: 'hap-as-challenge' as const, nonce, issuedAt };
  // Same Signer (Ed25519 key) as every ticket, but domain-separated bytes —
  // see signChallenge's doc comment in lib/keys.ts for exactly why and the
  // exact byte construction.
  const signature = await signChallenge(payload);

  return NextResponse.json({ ...payload, signature }, { status: 200 });
}

export async function OPTIONS() {
  return new NextResponse(null, { status: 204 });
}
