import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, forbiddenResponse, authErrorOr401 } from '@/lib/auth';
import { getGroup, getGroupMembers, getGroupMember, deleteGroup } from '@/lib/groups-store';
import { getUserById } from '@/lib/users';
import { isOneCompany } from '@/lib/config';
import { TEAM_ONLY, TEAM_ONLY_TEXT } from '@/lib/company-team';

export async function GET(request: NextRequest, props: { params: Promise<{ id: string }> }) {
  const params = await props.params;
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const groupId = params.id;

    const group = await getGroup(groupId);
    if (!group) {
      return NextResponse.json({ error: 'Group not found' }, { status: 404 });
    }

    // Must be a member to view
    const membership = await getGroupMember(groupId, auth.userId);
    if (!membership) {
      return forbiddenResponse('You are not a member of this group');
    }

    const members = await getGroupMembers(groupId);

    // Enrich each member with name + email so the gateway can resolve
    // approver display names without N additional round-trips.
    const enrichedMembers = await Promise.all(
      members.map(async (m) => {
        const u = await getUserById(m.userId);
        return {
          ...m,
          name: u?.name,
          email: u?.email,
        };
      }),
    );

    return NextResponse.json({
      group,
      members: enrichedMembers,
      isAdmin: group.createdBy === auth.userId,
    });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}

export async function DELETE(request: NextRequest, props: { params: Promise<{ id: string }> }) {
  const params = await props.params;
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const groupId = params.id;

    const group = await getGroup(groupId);
    if (!group) {
      return NextResponse.json({ error: 'Group not found' }, { status: 404 });
    }

    // Only admin can delete
    if (group.createdBy !== auth.userId) {
      return forbiddenResponse('Only the group admin can delete this group');
    }

    // Self-hosted: accounts are team only — the company team is never deleted.
    if (isOneCompany) {
      return NextResponse.json({ error: TEAM_ONLY_TEXT.delete, code: TEAM_ONLY }, { status: 403 });
    }

    // Cannot delete personal workspaces
    if (group.isPersonal) {
      return NextResponse.json({ error: 'Personal workspaces cannot be deleted' }, { status: 400 });
    }

    // Require confirmation phrase
    const { confirmation } = (await request.json().catch(() => ({}))) as { confirmation?: string };
    const expected = `Delete team ${group.name}`;
    if (confirmation !== expected) {
      return NextResponse.json({
        error: 'Confirmation required',
        expected,
      }, { status: 400 });
    }

    const deleted = await deleteGroup(groupId, auth.userId);
    if (!deleted) {
      return NextResponse.json({ error: 'Failed to delete group' }, { status: 500 });
    }

    return NextResponse.json({ deleted: true, groupId });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
