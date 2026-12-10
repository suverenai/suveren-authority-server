import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, authErrorOr401 } from '@/lib/auth';
import { getActiveTeamMembership, getGroup } from '@/lib/groups-store';
import { getJoinRequestForUser } from '@/lib/group-join-requests-store';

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
 * GET /api/groups/me
 *
 * Returns the caller's active team membership, or null if they have none.
 * This is the gateway's source of truth for mode (personal vs. team).
 *
 * Response:
 *   200 { group (+ isAdmin), membership, pendingRequest }  — caller has an active team
 *   200 { group: null, membership: null, pendingRequest }  — no active team (personal mode)
 *
 * `pendingRequest` (WS0, work-plan "Added 2026-10-11"): the caller's own
 * pending join request, if any — `{ groupId, groupName, requestedAt } | null`.
 * A pending request and an active team membership are mutually exclusive
 * (POST /api/groups/join refuses to create one while the other exists), but
 * both are reported independently so the UI never has to assume that.
 */
export async function GET(request: NextRequest) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const [result, joinRequest] = await Promise.all([
      getActiveTeamMembership(auth.userId),
      getJoinRequestForUser(auth.userId),
    ]);

    let pendingRequest: { groupId: string; groupName: string; requestedAt: number } | null = null;
    if (joinRequest) {
      const requestedGroup = await getGroup(joinRequest.groupId);
      pendingRequest = {
        groupId: joinRequest.groupId,
        groupName: requestedGroup?.name ?? joinRequest.groupId,
        requestedAt: joinRequest.requestedAt,
      };
    }

    if (!result) {
      return NextResponse.json({ group: null, membership: null, pendingRequest });
    }

    // `isAdmin` (additive, 2026-12-10): the same fact `GET /api/groups` gives per group. Gateways read their admin views
    // (Team, Mandates, Tickets) from this answer; before it they never switched on.
    return NextResponse.json({ group: { ...result.group, isAdmin: result.group.createdBy === auth.userId }, membership: result.member, pendingRequest });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
