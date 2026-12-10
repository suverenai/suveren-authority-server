import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, forbiddenResponse, authErrorOr401 } from '@/lib/auth';
import { addMemberDirect, getActiveTeamMembership, getGroup, getPersonalGroup } from '@/lib/groups-store';
import { deleteJoinRequestForUser, getJoinRequestForUser } from '@/lib/group-join-requests-store';
import { applyMemberSideEffects } from '@/lib/member-side-effects';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { teamHasList } from '@/lib/device-keys/team-trust';

/**
 * POST /api/groups/:id/requests/:userId — WS0 (work-plan "Added 2026-10-11").
 * Admin only: confirm or decline a pending join request.
 *
 * confirm: 200 { member, ended: { mandates: n, proposals: m } }
 *          — joins the team (decision 1: moves the account) and applies
 *          decision 3 to the NEW member's own Personal group (revoke its
 *          live mandates, reject its pending proposals — same mechanism
 *          member-side-effects.ts already uses for leave/disable).
 * decline: 200 { declined: true } — request deleted, nothing else changes.
 */
export async function POST(
  request: NextRequest,
  { params }: { params: { id: string; userId: string } },
) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const { id: groupId, userId: targetUserId } = params;

    const group = await getGroup(groupId);
    if (!group) {
      return NextResponse.json({ error: 'Group not found' }, { status: 404 });
    }
    if (group.createdBy !== auth.userId) {
      return forbiddenResponse('Only the group admin can confirm or decline join requests');
    }

    const body = await request.json().catch(() => ({}));
    const { action } = body as { action?: unknown };
    if (action !== 'confirm' && action !== 'decline') {
      return NextResponse.json({ error: 'action must be "confirm" or "decline"' }, { status: 400 });
    }

    const joinRequest = await getJoinRequestForUser(targetUserId);
    if (!joinRequest || joinRequest.groupId !== groupId) {
      return NextResponse.json({ error: 'No pending request for this user in this group' }, { status: 404 });
    }

    if (action === 'decline') {
      await deleteJoinRequestForUser(targetUserId);
      return NextResponse.json({ declined: true });
    }

    // action === 'confirm'
    // A personal workspace has exactly one member. A request into one can only
    // be a leftover from before the join route refused personal codes; the
    // owner may decline it (above), never confirm it.
    if (group.isPersonal) {
      return NextResponse.json(
        { error: 'A personal workspace cannot take members. Decline this request.', code: 'PERSONAL_WORKSPACE' },
        { status: 409 },
      );
    }
    // Device keys (DEC-73): once a team has a signed member list, only a list admits a member
    // (POST /api/teams/:id/members). Teams without a list keep this route unchanged.
    if (deviceKeysEnabled() && (await teamHasList(groupId))) {
      return NextResponse.json({ error: 'This team admits members with a signed member list.', code: 'LIST_REQUIRED' }, { status: 409 });
    }
    // Decision 1 defence-in-depth: the requester should have no active team
    // by construction (POST /api/groups/join refuses to create a request
    // otherwise), but re-check here rather than silently double-moving them
    // if something else changed their membership in between.
    const alreadyActive = await getActiveTeamMembership(targetUserId);
    if (alreadyActive && alreadyActive.group.id !== groupId) {
      // Follow-up (coordinator review): the request is stale — the
      // requester became active elsewhere since requesting. Delete it here
      // too, same reasoning as POST /api/groups: it must not keep showing
      // up in this admin's "requests to join" queue for a request that can
      // never be confirmed.
      await deleteJoinRequestForUser(targetUserId);
      return NextResponse.json(
        { error: 'This user is already active in another team.' },
        { status: 409 },
      );
    }

    const member = await addMemberDirect(groupId, targetUserId);
    await deleteJoinRequestForUser(targetUserId);

    // Decision 3: the account moves — its Personal mandates are revoked
    // (kept as history) and its Personal pending proposals are rejected.
    // Never deregisters the pubkey (member-side-effects.ts's header explains
    // why the existing "any remaining active team" check already covers
    // that — the new team membership above makes it a no-op here).
    const personal = await getPersonalGroup(targetUserId);
    const counts = personal
      ? await applyMemberSideEffects(
          personal.id,
          targetUserId,
          `Personal paused: joined team "${group.name}"`,
        )
      : { mandatesRevoked: 0, proposalsRejected: 0 };

    return NextResponse.json({
      member,
      ended: { mandates: counts.mandatesRevoked, proposals: counts.proposalsRejected },
    });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
