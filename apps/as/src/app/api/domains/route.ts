import { NextResponse } from 'next/server';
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

export async function GET() {
  const profiles = await listAllProfiles();

  // domain name → set of profile IDs that use it
  // Execution paths are no longer part of the protocol; domains are now
  // configured at the profile level in SP group config, not in profile
  // definitions. v0.3's legacy `executionPaths` field (the only source this
  // route ever read) has no hap-core type any more -- it is retired along
  // with the rest of v0.3, so this map is now always empty. Kept as a
  // route (rather than deleted outright) only so existing callers keep
  // getting a well-formed, empty `domains` list instead of a 404.
  const domainMap = new Map<string, Set<string>>();
  void profiles;

  const domains = Array.from(domainMap.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([name, profileSet]) => ({
      name,
      profiles: Array.from(profileSet).sort(),
    }));

  return NextResponse.json({ domains });
}
