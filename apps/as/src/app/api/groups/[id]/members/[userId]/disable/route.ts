import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, forbiddenResponse, authErrorOr401 } from '@/lib/auth';
import { getGroup, getGroupMember, memberStatus, disableMember } from '@/lib/groups-store';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { memberIsListed } from '@/lib/device-keys/team-trust';
import { applyMemberSideEffects } from '@/lib/member-side-effects';

/**
 * POST /api/groups/:id/members/:userId/disable
 *
 * Admin-only. Soft-disable a member: sets status → 'disabled', disabledBy → adminUserId.
 * Admin cannot disable themselves (use /leave + admin-transfer instead).
 */
export async function POST(
  request: NextRequest,
  props: { params: Promise<{ id: string; userId: string }> }
) {
  const params = await props.params;
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const { id: groupId, userId: targetUserId } = params;

    const group = await getGroup(groupId);
    if (!group) {
      return NextResponse.json({ error: 'Group not found' }, { status: 404 });
    }

    if (group.createdBy !== auth.userId) {
      return forbiddenResponse('Only the group admin can disable members.');
    }

    if (targetUserId === auth.userId) {
      return NextResponse.json(
        { error: 'Admin cannot disable themselves. Use admin-transfer + leave instead.' },
        { status: 400 },
      );
    }

    const target = await getGroupMember(groupId, targetUserId);
    if (!target) {
      return NextResponse.json({ error: 'Member not found in group.' }, { status: 404 });
    }

    // Device keys: a member the team's signed list names changes through a list or the member's signed leave
    // (POST /api/teams/:id/...). Unlisted members, teams without a list, and flag off keep this route unchanged.
    if (deviceKeysEnabled() && (await memberIsListed(groupId, targetUserId))) {
      return NextResponse.json({ error: 'This team changes its members with a signed member list.', code: 'LIST_REQUIRED' }, { status: 409 });
    }

    if (memberStatus(target) === 'disabled') {
      return NextResponse.json({ error: 'Member is already disabled.' }, { status: 409 });
    }

    const updated = await disableMember(groupId, targetUserId, auth.userId);
    if (!updated) {
      return NextResponse.json({ error: 'Failed to update membership.' }, { status: 500 });
    }

    // Side effects: revoke authorities, reject proposals, deregister pubkey.
    await applyMemberSideEffects(groupId, targetUserId);

    return NextResponse.json({ member: updated });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
