import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, forbiddenResponse, authErrorOr401 } from '@/lib/auth';
import { getGroup, getGroupMember, memberStatus, disableMember } from '@/lib/groups-store';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { memberIsListed } from '@/lib/device-keys/team-trust';
import { applyMemberSideEffects } from '@/lib/member-side-effects';
import { isOneCompany } from '@/lib/config';
import { TEAM_ONLY, TEAM_ONLY_TEXT } from '@/lib/company-team';

/**
 * POST /api/groups/:id/leave
 *
 * Soft-leave: sets the caller's membership status to 'disabled', disabledBy 'self'.
 * Does NOT delete the record. Admin must reactivate if the member wants to rejoin.
 *
 * Rules:
 * - Last admin cannot leave — they must transfer admin first.
 * - Already-disabled members cannot leave again (idempotent 200 is fine, but
 *   we return 409 to surface the state clearly).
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
      return forbiddenResponse('Cannot leave a personal workspace.');
    }

    // Self-hosted: accounts are team only — leaving would leave the account with no workspace; the administrator
    // removes the account instead.
    if (isOneCompany) {
      return NextResponse.json({ error: TEAM_ONLY_TEXT.leave, code: TEAM_ONLY }, { status: 403 });
    }

    const member = await getGroupMember(groupId, auth.userId);
    if (!member) {
      return forbiddenResponse('You are not a member of this group.');
    }

    if (memberStatus(member) === 'disabled') {
      return NextResponse.json(
        { error: 'You are already disabled in this group.' },
        { status: 409 },
      );
    }

    // Last-admin guard: if the caller is the admin and no other active members exist,
    // they must transfer admin first.
    if (group.createdBy === auth.userId) {
      return NextResponse.json(
        { error: 'You are the team admin. Transfer admin rights before leaving.' },
        { status: 409 },
      );
    }

    // Device keys: a member the team's signed list names changes through a list or the member's signed leave
    // (POST /api/teams/:id/...). Unlisted members, teams without a list, and flag off keep this route unchanged.
    if (deviceKeysEnabled() && (await memberIsListed(groupId, auth.userId))) {
      return NextResponse.json({ error: 'This team changes its members with a signed member list.', code: 'LIST_REQUIRED' }, { status: 409 });
    }

    const updated = await disableMember(groupId, auth.userId, 'self');
    if (!updated) {
      return NextResponse.json({ error: 'Failed to update membership' }, { status: 500 });
    }

    // Side effects: revoke authorities, reject proposals, deregister pubkey.
    await applyMemberSideEffects(groupId, auth.userId);

    return NextResponse.json({ member: updated });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
