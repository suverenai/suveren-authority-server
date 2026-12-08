import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, forbiddenResponse, authErrorOr401 } from '@/lib/auth';
import { getGroup, regenerateInviteCode } from '@/lib/groups-store';

export async function POST(
  request: NextRequest,
  { params }: { params: { id: string } },
) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const groupId = params.id;

    const group = await getGroup(groupId);
    if (!group) {
      return NextResponse.json({ error: 'Group not found' }, { status: 404 });
    }

    if (group.createdBy !== auth.userId) {
      return forbiddenResponse('Only the group admin can regenerate invite codes');
    }

    const body = await request.json().catch(() => ({}));
    const expiresIn = body.expiresIn as number | undefined;

    const result = await regenerateInviteCode(groupId, expiresIn);

    return NextResponse.json(result);
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
