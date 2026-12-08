import { NextResponse } from 'next/server';
import { getPublicKeyHex } from '@/lib/keys';

/**
 * The signing key this server is actually using.
 *
 * MUST be dynamic. Next.js prerenders a GET route handler with no request
 * input at build time, and this one was being baked into a static response:
 * the key served was whichever key existed during `next build`, forever,
 * while the running server signed with the key it resolved at startup.
 *
 * On the hosted deployment the two happen to agree, because the key env vars
 * are present at build time — it worked by luck, not by construction. Anywhere
 * the key is provided only at runtime, or rotated without a rebuild, the AS
 * would publish a public key that verifies nothing it signs. The failure is
 * silent at the server and total at the verifier: every attestation and every
 * receipt fails third-party verification while the AS looks healthy.
 *
 * Found when the e2e harness moved from `next dev` to `next start` and every
 * signature check began failing.
 */
export const dynamic = 'force-dynamic';

export async function GET() {
  const publicKey = await getPublicKeyHex();
  return NextResponse.json({ publicKey });
}
