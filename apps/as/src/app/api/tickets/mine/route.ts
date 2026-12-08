import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, authErrorOr401 } from '@/lib/auth';
import { getUserReceipts, getUserReceiptPage } from '@/lib/receipts-store';

/**
 * MUST be dynamic. This route touches Postgres (lib/db.ts) — without
 * this, `next build` prerenders it as a static response (see
 * api/as/pubkey/route.ts for the canonical example of the failure mode:
 * a build-time snapshot served forever instead of a live answer), and a
 * `next build` run with no reachable database (Docker image build, a
 * Vercel preview build) fails outright trying to connect.
 */
export const dynamic = 'force-dynamic';

/** GET /api/tickets/mine (v0.7; moved from /api/receipts/mine, which now
 * answers 410). */
export async function GET(request: NextRequest) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);

    const url = new URL(request.url);
    const profile = url.searchParams.get('profile') ?? undefined;
    const date = url.searchParams.get('date') ?? undefined;
    const before = url.searchParams.get('before') ?? undefined;
    const limit = parseInt(url.searchParams.get('limit') ?? '50', 10);

    // Explicit single-day query (used by the Action-thread walk) stays exact.
    // Otherwise walk a window of days backward from `before`, returning a cursor
    // so the UI can "Load older" — fixes the prior today-only default that hid
    // every ticket from a past UTC day.
    if (date) {
      const tickets = await getUserReceipts(auth.userId, { profile, date, limit });
      return NextResponse.json({ tickets, nextBefore: null });
    }
    const page = await getUserReceiptPage(auth.userId, { before, profile, limit });
    return NextResponse.json({ tickets: page.receipts, nextBefore: page.nextBefore });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
