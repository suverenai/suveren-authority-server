import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, forbiddenResponse, authErrorOr401 } from '@/lib/auth';
import { getGroup, getGroupMember } from '@/lib/groups-store';
import { getGroupPathDomains, setGroupPathDomains, type GroupPathDomains } from '@/lib/path-domains-store';

/**
 * Group profile-domain configuration.
 *
 * Previously this stored path-level domain requirements
 * (profileId → pathId → domains[]). Execution paths have been removed
 * from the protocol, so this now stores profile-level requirements
 * (profileId → domains[]). The legacy nested format is still accepted
 * on read for backward compatibility.
 */

export async function GET(request: NextRequest, props: { params: Promise<{ id: string }> }) {
  const params = await props.params;
  await ensureInit();

  try {
    const auth = await requireAuth(request);

    const group = await getGroup(params.id);
    if (!group) return NextResponse.json({ error: 'Group not found' }, { status: 404 });

    const member = await getGroupMember(params.id, auth.userId);
    if (!member) return forbiddenResponse('Not a member of this group');

    const pathDomains = await getGroupPathDomains(params.id);
    return NextResponse.json({ pathDomains });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}

/**
 * @deprecated P4.6 — path-domains configuration is no longer used for team groups.
 * Profile approvers and caps are configured via /api/groups/:id/profile-config.
 * Returns 410 Gone.
 */
export async function PUT(
  _request: NextRequest,
  _context: { params: Promise<{ id: string }> },
) {
  return NextResponse.json(
    { error: 'deprecated', use: '/profile-config' },
    { status: 410 },
  );
}
