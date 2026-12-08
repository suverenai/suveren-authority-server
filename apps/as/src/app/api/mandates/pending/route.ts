import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, authErrorOr401 } from '@/lib/auth';
import {
  getPendingAuthorizationsForDomainAndCaller,
  getAuthzAttestations,
  getAttestedDomains,
} from '@/lib/authz-store';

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
 * GET /api/mandates/pending?domain=X — authorizations awaiting this domain's
 * mandate (multi-owner ceremonies in progress). v0.7; moved from
 * GET /api/attestations/pending, which now answers 410. One row per
 * ceremony, keyed by authorization_id.
 *
 * SECURITY FIX (2026-10-11): this route had no `requireAuth` at all, and
 * answered for ANY domain string with every matching record across every
 * account — profile_id, bounds, required/attested domains included. Now
 * scoped to the caller: only ceremonies whose group the caller is an ACTIVE
 * member of, and where the caller actually holds `domain` (see
 * `getPendingAuthorizationsForDomainAndCaller`'s doc comment in
 * authz-store.ts).
 */
export async function GET(request: NextRequest) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const domain = new URL(request.url).searchParams.get('domain');
    if (!domain) {
      return NextResponse.json({ error: 'Missing query parameter: domain' }, { status: 400 });
    }

    const records = await getPendingAuthorizationsForDomainAndCaller(domain, auth.userId);

    const now = Math.floor(Date.now() / 1000);

    const results = await Promise.all(records.map(async (record) => {
      const [mandates, attestedDomains] = await Promise.all([
        getAuthzAttestations(record.authorizationId),
        getAttestedDomains(record.authorizationId),
      ]);
      const activeExpiries = mandates
        .filter(a => a.expiresAt > now)
        .map(a => a.expiresAt);
      const earliestExpiry = activeExpiries.length > 0 ? Math.min(...activeExpiries) : null;

      return {
        authorization_id: record.authorizationId,
        profile_id: record.profileId,
        frame: record.bounds,
        bounds: record.bounds,
        required_domains: record.requiredDomains,
        attested_domains: attestedDomains,
        missing_domains: record.requiredDomains.filter(d => !attestedDomains.includes(d)),
        created_at: new Date(record.createdAt * 1000).toISOString(),
        earliest_expiry: earliestExpiry ? new Date(earliestExpiry * 1000).toISOString() : null,
        remaining_seconds: earliestExpiry ? earliestExpiry - now : null,
      };
    }));

    return NextResponse.json({ pending: results });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    console.error('[AS] Pending mandates error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
