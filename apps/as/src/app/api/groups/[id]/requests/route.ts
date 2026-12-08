import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, forbiddenResponse, authErrorOr401 } from '@/lib/auth';
import { getGroup } from '@/lib/groups-store';
import { getJoinRequestsForGroup } from '@/lib/group-join-requests-store';
import { getUserById } from '@/lib/users';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { sql } from 'kysely';
import { getDb } from '@/lib/db';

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
 * GET /api/groups/:id/requests — WS0 (work-plan "Added 2026-10-11"). Admin
 * only: the Members page's "Requests to join" queue, oldest first.
 *
 * 200 { requests: [{ userId, name, email, requestedAt }] }
 * 403 non-admin
 */
export async function GET(
  request: NextRequest,
  { params }: { params: { id: string } },
) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const { id: groupId } = params;

    const group = await getGroup(groupId);
    if (!group) {
      return NextResponse.json({ error: 'Group not found' }, { status: 404 });
    }
    if (group.createdBy !== auth.userId) {
      return forbiddenResponse('Only the group admin can view join requests');
    }

    const requests = await getJoinRequestsForGroup(groupId);
    const withIdentity = await Promise.all(
      requests.map(async (r) => {
        const user = await getUserById(r.userId);
        // Device keys (DEC-73): the root DID and name the request carries, for the admin's screen. Flag on only.
        const extra = deviceKeysEnabled()
          ? await sql<{ member_did: string | null; member_name: string | null }>`select member_did, member_name from group_join_requests where user_id = ${r.userId}`
              .execute(getDb()).then(({ rows }) => ({ memberDid: rows[0]?.member_did ?? null, memberName: rows[0]?.member_name ?? null }))
          : {};
        return {
          ...extra,
          userId: r.userId,
          name: user?.name ?? r.userId,
          email: user?.email ?? '',
          requestedAt: r.requestedAt,
        };
      }),
    );

    return NextResponse.json({ requests: withIdentity });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
