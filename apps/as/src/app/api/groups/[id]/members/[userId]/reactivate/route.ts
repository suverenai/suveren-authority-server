import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, forbiddenResponse, authErrorOr401 } from '@/lib/auth';
import { getGroup, getGroupMember, memberStatus, reactivateMember } from '@/lib/groups-store';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { teamHasList } from '@/lib/device-keys/team-trust';

/**
 * POST /api/groups/:id/members/:userId/reactivate
 *
 * Admin-only. Reactivate a disabled member: sets status → 'active',
 * clears disabledAt and disabledBy.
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
      return forbiddenResponse('Only the group admin can reactivate members.');
    }

    const target = await getGroupMember(groupId, targetUserId);
    if (!target) {
      return NextResponse.json({ error: 'Member not found in group.' }, { status: 404 });
    }

    // Device keys: in a team with a signed member list a person is (re)admitted only by a list the admin signs (POST /api/teams/:id/members,
    // which also makes a removed member active again). Reactivating here would undo a signed removal without any signature.
    // Teams without a list and flag off keep this route unchanged.
    if (deviceKeysEnabled() && (await teamHasList(groupId))) {
      return NextResponse.json({ error: 'This team changes its members with a signed member list.', code: 'LIST_REQUIRED' }, { status: 409 });
    }

    if (memberStatus(target) === 'active') {
      return NextResponse.json({ error: 'Member is already active.' }, { status: 409 });
    }


    const updated = await reactivateMember(groupId, targetUserId);
    if (!updated) {
      return NextResponse.json({ error: 'Failed to update membership.' }, { status: 500 });
    }

    return NextResponse.json({ member: updated });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
