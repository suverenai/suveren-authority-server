import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, forbiddenResponse, authErrorOr401 } from '@/lib/auth';
import { getGroup, getGroupMember } from '@/lib/groups-store';
import { resolveProfileConfig } from '@/lib/profile-config-inherit';
import { getPubkeysForUsers } from '@/lib/pubkey-store';
import { eligibleApproverIds } from '@/lib/device-keys/approver-confirmation';

/**
 * GET /api/groups/:id/profile-config/:profileId/approvers/pubkeys
 *
 * Returns a map of userId → pubkey for all approvers configured on this
 * profile. Used by the gateway at authority-creation time to determine
 * whether intent encryption is needed and for whom.
 *
 * Any group member may call this endpoint.
 * Returns {} if the profile has no config or no approvers.
 */
export async function GET(
  request: NextRequest,
  props: { params: Promise<{ id: string; profileId: string }> }
) {
  const params = await props.params;
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const { id: groupId, profileId } = params;

    const group = await getGroup(groupId);
    if (!group) return NextResponse.json({ error: 'Group not found' }, { status: 404 });

    const member = await getGroupMember(groupId, auth.userId);
    if (!member) return forbiddenResponse('Not a member of this group.');

    // Build C: the effective config may be carried over from an older
    // version — the gateway needs the right approver set to encrypt intent
    // for, whichever version actually governs this grant.
    const { config } = await resolveProfileConfig(groupId, profileId);
    if (!config || config.approvers.length === 0) {
      return NextResponse.json({ pubkeys: {} });
    }

    // No key for an approver a team admin has not confirmed again after a new root DID.
    const pubkeys = await getPubkeysForUsers(await eligibleApproverIds(groupId, config.approvers));
    return NextResponse.json({ pubkeys });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
