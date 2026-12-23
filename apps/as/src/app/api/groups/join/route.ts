import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, authErrorOr401 } from '@/lib/auth';
import {
  getActiveTeamMembership,
  getGroup,
  getGroupMember,
  memberStatus,
  resolveInviteCode,
} from '@/lib/groups-store';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { checkJoinStage, labelOf, teamHasList } from '@/lib/device-keys/team-trust';
import { getUserById } from '@/lib/users';
import {
  createJoinRequest,
  deleteJoinRequestForUser,
  getJoinRequestForUser,
} from '@/lib/group-join-requests-store';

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
 * POST /api/groups/join — an account is Personal OR in one team. Entering an invite code no longer makes the
 * caller a member: it creates a PENDING REQUEST. The group admin confirms
 * (-> membership + decision-3 side effects, see
 * api/groups/[id]/requests/[userId]/route.ts) or declines it. Until
 * confirmed the caller stays Personal and everything keeps working.
 *
 * 202 { request: { groupId, groupName, status: 'pending', requestedAt } }
 * 404 invalid/expired code
 * 409 already in an active team
 * 409 already has a pending request (code: 'REQUEST_PENDING')
 * 403 previously disabled in that team ("Contact the team admin...")
 */
export async function POST(request: NextRequest) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const { inviteCode } = await request.json();

    if (!inviteCode) {
      return NextResponse.json({ error: 'Missing required field: inviteCode' }, { status: 400 });
    }

    const targetGroupId = await resolveInviteCode(inviteCode);
    if (!targetGroupId) {
      return NextResponse.json({ error: 'Invalid or expired invite code' }, { status: 404 });
    }
    const targetGroup = await getGroup(targetGroupId);
    if (!targetGroup) {
      return NextResponse.json({ error: 'Invalid or expired invite code' }, { status: 404 });
    }
    if (targetGroup.inviteExpiresAt && targetGroup.inviteExpiresAt < Math.floor(Date.now() / 1000)) {
      return NextResponse.json({ error: 'Invalid or expired invite code' }, { status: 404 });
    }

    // Carried over: a member previously disabled from THIS team cannot
    // request to rejoin — they need the admin to reactivate them directly.
    if (!targetGroup.isPersonal) {
      const existingMember = await getGroupMember(targetGroupId, auth.userId);
      // In a team with a signed member list a removed person asks again like anyone: only a list the admin signs admits them.
      const listAdmits = deviceKeysEnabled() && (await teamHasList(targetGroupId));
      if (existingMember && memberStatus(existingMember) === 'disabled' && !listAdmits) {
        return NextResponse.json(
          { error: 'Contact the team admin to be reactivated.' },
          { status: 403 },
        );
      }
    }

    // One team at a time (singleton-team invariant).
    const activeMembership = await getActiveTeamMembership(auth.userId);
    if (activeMembership) {
      return NextResponse.json(
        { error: 'You already belong to an active team. Leave your current team before joining another.' },
        { status: 409 },
      );
    }

    // One pending request at a time (enforced again by the store's PK, this
    // is just the clean error message for the common case).
    const existingRequest = await getJoinRequestForUser(auth.userId);
    if (existingRequest) {
      return NextResponse.json(
        {
          error: 'You already have a pending request to join a team. Withdraw it before requesting another.',
          code: 'REQUEST_PENDING',
        },
        { status: 409 },
      );
    }

    // Device keys: a team switches stage as a whole, and the request carries the
    // requester's root DID and sign-up name for the admin's screen. Flag off: nothing changes.
    let rootDid: string | null = null;
    if (deviceKeysEnabled() && !targetGroup.isPersonal) {
      try {
        rootDid = await checkJoinStage(targetGroup, auth.userId);
      } catch (e) {
        const x = e as { status?: number; code?: string; message?: string };
        if (x.code === 'TEAM_STAGE_MISMATCH') return NextResponse.json({ error: x.message, code: x.code }, { status: 409 });
        throw e;
      }
    }

    const req = await createJoinRequest(
      targetGroupId,
      auth.userId,
      rootDid ? { memberDid: rootDid, memberName: labelOf((await getUserById(auth.userId))?.name ?? '') } : undefined,
    );

    return NextResponse.json(
      {
        request: {
          groupId: req.groupId,
          groupName: targetGroup.name,
          status: 'pending',
          requestedAt: req.requestedAt,
        },
      },
      { status: 202 },
    );
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}

/**
 * DELETE /api/groups/join — withdraw the caller's own pending request.
 * 200 { withdrawn: true } / 404 if none.
 */
export async function DELETE(request: NextRequest) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const deleted = await deleteJoinRequestForUser(auth.userId);
    if (!deleted) {
      return NextResponse.json({ error: 'No pending request to withdraw' }, { status: 404 });
    }
    return NextResponse.json({ withdrawn: true });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
