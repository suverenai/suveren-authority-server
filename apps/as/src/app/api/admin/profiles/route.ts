import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { AuthError, authErrorOr401 } from '@/lib/auth';
import { adminChange } from '@/lib/admin-in-person';
import { clearProfileCache, loadAllProfiles } from '@/lib/profile-fetcher';
import { clearProfiles, registerProfile } from '@humanagencyp/hap-core';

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
    // The administrator in person (lib/admin-in-person.ts): the API key alone and a device session are refused.
    const admin = await adminChange(request);
    if (admin instanceof NextResponse) return admin;

    const cleared = clearProfileCache(clearProfiles);
    const profiles = await loadAllProfiles();

    // Re-register in hap-core registry
    for (const [id, profile] of Object.entries(profiles)) {
      registerProfile(id, profile);
    }

    return NextResponse.json({
      ok: true,
      cleared,
      profileCount: Object.keys(profiles).length,
      profileIds: Object.keys(profiles),
    });
  } catch (error) {
    // Not an administrator (a device session included): 403, as before.
    if (error instanceof AuthError && error.message === 'Admin access required') {
      return NextResponse.json({ error: 'Admin access required' }, { status: 403 });
    }
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
