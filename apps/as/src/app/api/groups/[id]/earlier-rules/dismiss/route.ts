import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, forbiddenResponse, authErrorOr401 } from '@/lib/auth';
import { getGroup } from '@/lib/groups-store';
import { growPersonalEnabled, dismissLatestEpoch } from '@/lib/grow-personal';

/** MUST be dynamic: touches Postgres (see api/groups/route.ts). */
export const dynamic = 'force-dynamic';

/**
 * POST /api/groups/:id/earlier-rules/dismiss — the admin hides the earlier-rules notice. The list stays readable
 * (GET …/earlier-rules); nothing about any mandate changes. 404 while SUVEREN_GROW_PERSONAL is off.
 * 200 { dismissed: boolean } — false when the team never had a change of rules.
 */
export async function POST(request: NextRequest, { params }: { params: { id: string } }) {
  await ensureInit();
  if (!growPersonalEnabled()) return NextResponse.json({ error: 'Not found' }, { status: 404 });
  try {
    const auth = await requireAuth(request);
    const group = await getGroup(params.id);
    if (!group || group.isPersonal) return NextResponse.json({ error: 'Group not found' }, { status: 404 });
    if (group.createdBy !== auth.userId) return forbiddenResponse('Only the team admin can hide this notice');
    return NextResponse.json({ dismissed: await dismissLatestEpoch(group.id) });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
