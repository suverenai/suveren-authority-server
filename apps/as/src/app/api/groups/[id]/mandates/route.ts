import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, forbiddenResponse, authErrorOr401 } from '@/lib/auth';
import { getGroup, getGroupMembers } from '@/lib/groups-store';
import {
  getUserAuthorizationIds,
  getAuthorization,
  getAuthzAttestations,
  getAttestedDomains,
  getDeferredCommitmentDomains,
  getAuthzRevocation,
} from '@/lib/authz-store';
import { getUserById } from '@/lib/users';
import { computeAttestationStatus } from '@/lib/auth-status';

/**
 * GET /api/groups/:id/mandates (v0.7; moved from .../attestations, which
 * now answers 410)
 *
 * Admin-scoped: returns all authorizations created by any member of the group,
 * filtered to only those whose groupId matches this group.
 * 403 if the caller is not the group admin (group.createdBy !== auth.userId).
 *
 * Response shape mirrors /api/mandates/mine plus an `owner` field per row.
 */
export async function GET(request: NextRequest, props: { params: Promise<{ id: string }> }) {
  const params = await props.params;
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const groupId = params.id;

    const group = await getGroup(groupId);
    if (!group) return NextResponse.json({ error: 'Group not found' }, { status: 404 });

    // Admin-only: only group creator may call this endpoint
    if (group.createdBy !== auth.userId) {
      return forbiddenResponse('Only the group admin can view team mandates');
    }

    const members = await getGroupMembers(groupId);
    const now = Math.floor(Date.now() / 1000);

    // Collect authorizations for all members, filtered to this group
    const allResults: unknown[] = [];

    await Promise.all(
      members.map(async (member) => {
        const ids = await getUserAuthorizationIds(member.userId);
        const user = await getUserById(member.userId);

        const memberResults = await Promise.all(
          ids.map(async (id) => {
            const record = await getAuthorization(id);
            if (!record || record.groupId !== groupId) return null;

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
              contextHash: record.contextHash,
              profileId: record.profileId,
              frame: record.bounds,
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
              // P7.1: owner info so the UI can label each row by member
              owner: {
                userId: member.userId,
                name: user?.name ?? undefined,
                email: user?.email ?? undefined,
              },
            };
          }),
        );

        allResults.push(...memberResults.filter(r => r !== null));
      }),
    );

    // Optional status filter (mirrors /api/mandates/mine)
    const statusFilter = new URL(request.url).searchParams.get('status');
    const filtered = statusFilter
      ? allResults.filter((r) => (r as { status: string }).status === statusFilter)
      : allResults;

    return NextResponse.json({ mandates: filtered });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    console.error('[AS] Group mandates error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
