import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, forbiddenResponse, authErrorOr401 } from '@/lib/auth';
import { getGroup, getGroupMember, memberStatus, transferAdmin } from '@/lib/groups-store';
import { deviceErrorResponse } from '@/lib/device-keys/errors';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { storeHandoverList, teamHasList } from '@/lib/device-keys/team-trust';
import { awaitingReconfirmation, reconfirmationMessage } from '@/lib/device-keys/approver-confirmation';

/**
 * POST /api/groups/:id/admin-transfer
 *
 * Transfer admin ownership to another active member.
 * Only the current admin can call this.
 * Required before the last admin can leave the group.
 *
 * Body: { newAdminUserId: string }
 */
export async function POST(request: NextRequest, props: { params: Promise<{ id: string }> }) {
  const params = await props.params;
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const { id: groupId } = params;

    const group = await getGroup(groupId);
    if (!group) {
      return NextResponse.json({ error: 'Group not found' }, { status: 404 });
    }

    if (group.isPersonal) {
      return forbiddenResponse('Cannot transfer admin on a personal workspace.');
    }

    if (group.createdBy !== auth.userId) {
      return forbiddenResponse('Only the current admin can transfer admin rights.');
    }

    // Device keys: an admin who took a new root DID and awaits a confirmation hands over
    // nothing. Only an account with a device chain can be in that state; with the flag off nothing changes.
    if (deviceKeysEnabled() && (await awaitingReconfirmation(groupId, auth.userId))) {
      return NextResponse.json({ error: await reconfirmationMessage(groupId, auth.userId), code: 'APPROVER_RECONFIRMATION_REQUIRED' }, { status: 403 });
    }

    const body = await request.json();
    const { newAdminUserId } = body;
    if (!newAdminUserId || typeof newAdminUserId !== 'string') {
      return NextResponse.json({ error: 'Missing required field: newAdminUserId' }, { status: 400 });
    }

    if (newAdminUserId === auth.userId) {
      return NextResponse.json({ error: 'newAdminUserId must be a different user.' }, { status: 400 });
    }

    const targetMember = await getGroupMember(groupId, newAdminUserId);
    if (!targetMember) {
      return NextResponse.json({ error: 'Target user is not a member of this group.' }, { status: 404 });
    }

    if (memberStatus(targetMember) === 'disabled') {
      return NextResponse.json(
        { error: 'Cannot transfer admin to a disabled member. Reactivate them first.' },
        { status: 409 },
      );
    }

    // Device keys: a team with a signed member list changes admin only with the two-signature list
    // (the old and the new admin); the list and `created_by` change in one transaction.
    if (deviceKeysEnabled() && (await teamHasList(groupId))) {
      if (!body.list || !body.sigs) {
        return NextResponse.json({ error: 'A change of admin needs the signed member list.', code: 'LIST_REQUIRED' }, { status: 409 });
      }
      try {
        const stored = await storeHandoverList({ teamId: groupId, callerUserId: auth.userId, newAdminUserId, env: { list: body.list, sigs: body.sigs } });
        return NextResponse.json({ group: await getGroup(groupId), list: { version: stored.version, hash: stored.hash } });
      } catch (e) {
        return deviceErrorResponse(e);
      }
    }

    const updated = await transferAdmin(groupId, newAdminUserId);
    if (!updated) {
      return NextResponse.json({ error: 'Failed to update group' }, { status: 500 });
    }

    return NextResponse.json({ group: updated });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
