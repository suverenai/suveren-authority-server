import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { resolveAuth, refuseEmailLinkWrite, AuthError, unauthorizedResponse, authErrorOr401 } from '@/lib/auth';
import { listAllProfiles, createCommunityProfile } from '@/lib/profiles-store';

/**
 * MUST be dynamic. This route touches Postgres (lib/db.ts) — without
 * this, `next build` prerenders it as a static response (see
 * api/as/pubkey/route.ts for the canonical example of the failure mode:
 * a build-time snapshot served forever instead of a live answer), and a
 * `next build` run with no reachable database (Docker image build, a
 * Vercel preview build) fails outright trying to connect.
 */
export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  await ensureInit();

  const { searchParams } = new URL(request.url);
  const type = searchParams.get('type') as 'protocol' | 'community' | null;
  const author = searchParams.get('author') ?? undefined;
  const q = searchParams.get('q') ?? undefined;

  const profiles = await listAllProfiles({
    type: type ?? undefined,
    author,
    q,
  });

  return NextResponse.json({
    // Explicit whitelist — a field added to the profile schema is dropped here
    // until it is named, which is why `whatsNew` is listed rather than spread.
    profiles: profiles.map(p => ({
      id: p.id,
      // The area's name, for people — gateways show the newest version's
      // name for every mandate under the profile (UI spec §13.1).
      name: p.name,
      version: p.version,
      description: p.description,
      // One line on what this version changed, shown to owners still holding a
      // grant on an older version. Without it an upgrade prompt is just a
      // number, which is not a reason to re-authorize anything.
      whatsNew: p.whatsNew,
    })),
  });
}

export async function POST(request: NextRequest) {
  await ensureInit();

  try {
    const auth = await resolveAuth(request);
    if (!auth) return unauthorizedResponse();
    // Device keys step 17 (DEC-15): an email-link session of a chain account only reads.
    await refuseEmailLinkWrite(auth, request.method);

    const { profile } = await request.json();
    if (!profile) {
      return NextResponse.json({ error: 'Missing profile object' }, { status: 400 });
    }

    const created = await createCommunityProfile(profile, auth.userId);

    return NextResponse.json({
      profile_id: created.id,
      created_at: Math.floor(Date.now() / 1000),
    }, { status: 201 });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    if (error instanceof Error) {
      const status = error.message.includes('already exists') ? 409 : 400;
      return NextResponse.json({ error: error.message }, { status });
    }
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
