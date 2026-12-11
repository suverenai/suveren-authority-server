/**
 * POST /api/admin/backfill-content-index — index receipts issued before the
 * content index existed.
 *
 * The index is written at issue time, so anything older is invisible to content
 * lookup. That matters because an empty lookup reads as "no receipt found" —
 * and on the release badge that is indistinguishable from a build promoted
 * outside the gate. Without this, a correctly-gated release from last week
 * accuses itself.
 *
 * Admin-only (the administrator in person, `adminChange` in lib/admin-in-person.ts) and idempotent: each hash's list is rebuilt rather than appended,
 * so re-running cannot duplicate ids (duplicates would render one release as
 * several).
 */

import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { AuthError, authErrorOr401 } from '@/lib/auth';
import { adminChange } from '@/lib/admin-in-person';
import { backfillContentIndex } from '@/lib/receipts-store';

/**
 * MUST be dynamic. This route touches Postgres (lib/db.ts) — without
 * this, `next build` prerenders it as a static response (see
 * api/as/pubkey/route.ts for the canonical example of the failure mode:
 * a build-time snapshot served forever instead of a live answer), and a
 * `next build` run with no reachable database (Docker image build, a
 * Vercel preview build) fails outright trying to connect.
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  await ensureInit();

  try {
    const admin = await adminChange(request);
    if (admin instanceof NextResponse) return admin;
    const result = await backfillContentIndex();
    console.log(`[SP] Content index backfill: scanned ${result.scanned}, indexed ${result.indexed}`);
    return NextResponse.json({ ok: true, ...result });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    console.error('[SP] Content index backfill error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
