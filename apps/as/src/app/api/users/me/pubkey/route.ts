import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, authErrorOr401 } from '@/lib/auth';
import { setPubkey, getPubkey } from '@/lib/pubkey-store';

/**
 * MUST be dynamic. This route touches Postgres (lib/db.ts) — without
 * this, `next build` prerenders it as a static response (see
 * api/as/pubkey/route.ts for the canonical example of the failure mode:
 * a build-time snapshot served forever instead of a live answer), and a
 * `next build` run with no reachable database (Docker image build, a
 * Vercel preview build) fails outright trying to connect.
 */
export const dynamic = 'force-dynamic';

/**
 * PUT /api/users/me/pubkey
 *
 * Register or rotate the caller's E2EE public key.
 * Body: { pubkey: string }  — opaque base64 or hex string.
 */
export async function PUT(request: NextRequest) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const body = await request.json();
    const { pubkey } = body;

    if (!pubkey || typeof pubkey !== 'string') {
      return NextResponse.json({ error: 'Missing required field: pubkey (string)' }, { status: 400 });
    }

    await setPubkey(auth.userId, pubkey);
    return NextResponse.json({ userId: auth.userId, pubkey });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}

/**
 * GET /api/users/me/pubkey
 *
 * Fetch the caller's own registered public key.
 */
export async function GET(request: NextRequest) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const pubkey = await getPubkey(auth.userId);
    if (!pubkey) {
      return NextResponse.json({ error: 'No public key registered' }, { status: 404 });
    }
    return NextResponse.json({ userId: auth.userId, pubkey });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
