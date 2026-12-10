import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, forbiddenResponse, authErrorOr401 } from '@/lib/auth';
import { getGroup, getGroupMember, memberStatus } from '@/lib/groups-store';
import { growPersonalEnabled, latestEpoch, earlierRulesMandates } from '@/lib/grow-personal';

/** MUST be dynamic: touches Postgres (see api/groups/route.ts). */
export const dynamic = 'force-dynamic';

/**
 * GET /api/groups/:id/earlier-rules — option B (lib/grow-personal.ts). Mandates of this team signed under earlier
 * rules: before the workspace became a team, or before admin changed hands. 404 while SUVEREN_GROW_PERSONAL is off.
 *
 * Admin: 200 { role: 'admin', notice: { kind: 'grown'|'handover', since } | null, mandates: EarlierRulesMandate[] } — every member's.
 *   `notice` is set while the latest change names the caller as admin and was not dismissed.
 * Member: 200 { role: 'member', notice: null, mandates } — only their own, and only those flagged `signAgain`.
 * Not an active member: 403.
 */
export async function GET(request: NextRequest, { params }: { params: { id: string } }) {
  await ensureInit();
  if (!growPersonalEnabled()) return NextResponse.json({ error: 'Not found' }, { status: 404 });
  try {
    const auth = await requireAuth(request);
    const group = await getGroup(params.id);
    if (!group || group.isPersonal) return NextResponse.json({ error: 'Group not found' }, { status: 404 });
    const member = await getGroupMember(group.id, auth.userId);
    if (!member || memberStatus(member) === 'disabled') return forbiddenResponse('Not a member of this team');

    if (group.createdBy === auth.userId) {
      const latest = await latestEpoch(group.id);
      const notice = latest && latest.adminUserId === auth.userId && latest.dismissedAt === null
        ? { kind: latest.kind, since: latest.at }
        : null;
      return NextResponse.json({ role: 'admin', notice, mandates: await earlierRulesMandates(group.id) });
    }
    const own = await earlierRulesMandates(group.id, auth.userId);
    return NextResponse.json({ role: 'member', notice: null, mandates: own.filter((m) => m.signAgain) });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    console.error('[AS] earlier-rules error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
