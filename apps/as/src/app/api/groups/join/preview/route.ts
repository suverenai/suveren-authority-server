import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, authErrorOr401 } from '@/lib/auth';
import { getGroup, resolveInviteCode } from '@/lib/groups-store';
import { getUserById } from '@/lib/users';
import { summarizePersonalEnding } from '@/lib/active-workspace';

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
 * GET /api/groups/join/preview?inviteCode=… — WS0 (work-plan
 * "Added 2026-10-11"). What the join screen shows BEFORE asking "Ask to
 * join": no state change, just what joining would end for the caller.
 *
 * 200 { groupId, groupName, admin: { name }, personalMandates: [...], pendingPersonalProposals: n }
 * 404 invalid code
 */
export async function GET(request: NextRequest) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const inviteCode = new URL(request.url).searchParams.get('inviteCode');
    if (!inviteCode) {
      return NextResponse.json({ error: 'Missing query parameter: inviteCode' }, { status: 400 });
    }

    const groupId = await resolveInviteCode(inviteCode);
    if (!groupId) {
      return NextResponse.json({ error: 'Invalid or expired invite code' }, { status: 404 });
    }
    const group = await getGroup(groupId);
    if (!group) {
      return NextResponse.json({ error: 'Invalid or expired invite code' }, { status: 404 });
    }
    if (group.inviteExpiresAt && group.inviteExpiresAt < Math.floor(Date.now() / 1000)) {
      return NextResponse.json({ error: 'Invalid or expired invite code' }, { status: 404 });
    }

    const admin = await getUserById(group.createdBy);
    const { personalMandates, pendingPersonalProposals } = await summarizePersonalEnding(auth.userId);

    return NextResponse.json({
      groupId: group.id,
      groupName: group.name,
      admin: { name: admin?.name ?? group.createdBy },
      personalMandates,
      pendingPersonalProposals,
    });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
