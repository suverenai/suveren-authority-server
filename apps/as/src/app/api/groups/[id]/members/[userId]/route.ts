import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, forbiddenResponse, authErrorOr401 } from '@/lib/auth';
import { getGroup, setMemberDomains, removeMember, getGroupMember } from '@/lib/groups-store';
import { applyMemberSideEffects } from '@/lib/member-side-effects';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { memberIsListed } from '@/lib/device-keys/team-trust';

export async function PUT(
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
      return forbiddenResponse('Only the group admin can assign domains');
    }

    const { domains } = await request.json();
    if (!Array.isArray(domains)) {
      return NextResponse.json({ error: 'domains must be an array of strings' }, { status: 400 });
    }

    const member = await setMemberDomains(groupId, targetUserId, domains);
    if (!member) {
      return NextResponse.json({ error: 'Member not found in group' }, { status: 404 });
    }

    return NextResponse.json({ member });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}

export async function DELETE(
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
      return forbiddenResponse('Only the group admin can remove members');
    }

    if (targetUserId === group.createdBy) {
      return NextResponse.json(
        { error: 'Admin cannot remove themselves from the group' },
        { status: 400 },
      );
    }

    // Device keys: a person the team's signed list names is removed with a new signed list (the admin's gateway), like disable and leave.
    if (deviceKeysEnabled() && (await memberIsListed(groupId, targetUserId))) {
      return NextResponse.json({ error: 'This team changes its members with a signed member list.', code: 'LIST_REQUIRED' }, { status: 409 });
    }

    await removeMember(groupId, targetUserId);

    // Same side effects as leave and disable, same order (membership change
    // first, then effects): revoke authorities, reject proposals, deregister pubkey.
    await applyMemberSideEffects(groupId, targetUserId);

    return NextResponse.json({ ok: true });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
