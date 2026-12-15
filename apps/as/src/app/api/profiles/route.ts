import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { listAllProfiles } from '@/lib/profiles-store';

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
  const type = searchParams.get('type');
  const q = searchParams.get('q') ?? undefined;

  // `type=community` is still understood by callers that ask for it; there are no such profiles any more.
  const profiles = type === 'community' ? [] : await listAllProfiles({ q });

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

/**
 * Profiles are not uploaded: they come only from the configured sources (the bundled folder or
 * HAP_PROFILE_SOURCES). A write answers 405 and names what is allowed.
 */
export async function POST() {
  return NextResponse.json(
    { error: 'Profiles come only from the configured sources and cannot be created here.' },
    { status: 405, headers: { Allow: 'GET, OPTIONS' } },
  );
}
