import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, authErrorOr401 } from '@/lib/auth';
import {
  getUserAuthorizationIds,
  getAuthorization,
  getAuthzAttestations,
  getAttestedDomains,
  getDeferredCommitmentDomains,
  getAuthzRevocation,
} from '@/lib/authz-store';
import { computeAttestationStatus } from '@/lib/auth-status';
import { getActiveWorkspace, NoActiveWorkspaceError } from '@/lib/active-workspace';
import { isSelfHosted } from '@/lib/config';
import { NO_TEAM, TEAM_ONLY_TEXT } from '@/lib/company-team';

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
 * GET /api/mandates/mine — list the caller's authorizations (v0.7; moved
 * from GET /api/attestations/mine, which now answers 410). One row per
 * CEREMONY (authorization_id), read from the per-ceremony identity
 * keyspace. Same-bounds grants are distinct rows with their own status,
 * domains, and version; a fingerprint can never merge two decisions into
 * one row here.
 */
export async function GET(request: NextRequest) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const ids = await getUserAuthorizationIds(auth.userId);

    const now = Math.floor(Date.now() / 1000);

    const results = await Promise.all(
      ids.map(async (id) => {
        const record = await getAuthorization(id);
        if (!record) return null; // index entry without a record — skip defensively

        const [mandates, attestedDomains, deferredDomains, revocation] = await Promise.all([
          getAuthzAttestations(id),
          getAttestedDomains(id),
          getDeferredCommitmentDomains(id),
          getAuthzRevocation(id),
        ]);

        const isComplete = record.requiredDomains.every(d => attestedDomains.includes(d));
        const status = computeAttestationStatus(
          { revoked: revocation !== null, attestations: mandates, isComplete },
          now,
        );

        return {
          authorization_id: id,
          boundsHash: record.boundsHash,
          scopeHash: record.contextHash,
          profileId: record.profileId,
          frame: record.bounds, // bounds double as the display frame (v0.4 shape)
          bounds: record.bounds,
          requiredDomains: record.requiredDomains,
          attestedDomains,
          status,
          createdAt: record.createdAt,
          groupId: record.groupId,
          authMode: 'group' as const,
          title: record.title ?? null,
          deferredCommitmentDomains: deferredDomains,
          approversFrozen: record.approversFrozen ?? [],
          aboveCap: record.aboveCap ?? false,
          commitmentMode: record.commitmentMode ?? null,
          version: record.version,
          mandates: mandates.map(a => ({
            domain: a.domain,
            expiresAt: a.expiresAt,
          })),
        };
      }),
    );

    const rows = results.filter((r): r is NonNullable<typeof r> => r !== null);

    // WS2 (ws-brief, work-plan "Added 2026-10-11"): a gateway only lists the
    // account's ACTIVE workspace (its active team, else Personal) — not
    // every group it has ever attested a mandate under. Browser/history
    // views that need the full history go through a different surface (not
    // this route, which the gateway polls); see lib/active-workspace.ts.
    const activeWorkspace = await getActiveWorkspace(auth.userId);
    const scoped = rows.filter(r => r.groupId === activeWorkspace.group.id);

    // Filter by status if requested
    const statusFilter = new URL(request.url).searchParams.get('status');
    const filtered = statusFilter
      ? scoped.filter(r => r.status === statusFilter)
      : scoped;

    return NextResponse.json({ mandates: filtered });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    // Self-hosted (team only): an account its administrator removed from the team has no workspace.
    if (isSelfHosted && error instanceof NoActiveWorkspaceError) {
      return NextResponse.json({ error: TEAM_ONLY_TEXT.noTeam, code: NO_TEAM }, { status: 403 });
    }
    console.error('[AS] Mandates mine error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
