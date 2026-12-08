import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, unauthorizedResponse, authErrorOr401 } from '@/lib/auth';
import { getUserById } from '@/lib/users';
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
    const auth = await requireAuth(request);
    // Admin routes take the dashboard cookie and the API key only, never a device session.
    if (auth.authMode === 'device') {
      return NextResponse.json({ error: 'Admin access required' }, { status: 403 });
    }
    const user = await getUserById(auth.userId);
    if (!user) return unauthorizedResponse();

    const adminIds = (process.env.ADMIN_USER_IDS ?? '').split(',').map(s => s.trim()).filter(Boolean);
    if (!adminIds.includes(user.id)) {
      return NextResponse.json({ error: 'Admin access required' }, { status: 403 });
    }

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
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
