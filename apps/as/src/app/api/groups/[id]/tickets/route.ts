import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, forbiddenResponse, authErrorOr401 } from '@/lib/auth';
import { getGroup, getGroupMember } from '@/lib/groups-store';
import { getGroupReceipts, getUserReceipts, getGroupReceiptPage, getUserReceiptPage } from '@/lib/receipts-store';

/** GET /api/groups/:id/tickets (v0.7; moved from .../receipts, which now
 * answers 410). */
export async function GET(request: NextRequest, props: { params: Promise<{ id: string }> }) {
  const params = await props.params;
  await ensureInit();

  try {
    const auth = await requireAuth(request);

    const group = await getGroup(params.id);
    if (!group) return NextResponse.json({ error: 'Group not found' }, { status: 404 });

    const member = await getGroupMember(params.id, auth.userId);
    if (!member) return forbiddenResponse('Not a member of this group');

    const url = new URL(request.url);
    const profile = url.searchParams.get('profile') ?? undefined;
    const date = url.searchParams.get('date') ?? undefined;
    const before = url.searchParams.get('before') ?? undefined;
    const limit = parseInt(url.searchParams.get('limit') ?? '50', 10);

    const isAdmin = group.createdBy === auth.userId;

    // Explicit single-day query stays exact; otherwise walk a window of days
    // backward and return a cursor for "Load older".
    if (date) {
      const tickets = isAdmin
        ? await getGroupReceipts(params.id, { profile, date, limit })
        : (await getUserReceipts(auth.userId, { profile, date, limit })).filter(r => r.groupId === params.id);
      return NextResponse.json({ tickets, nextBefore: null });
    }

    if (isAdmin) {
      const page = await getGroupReceiptPage(params.id, { before, profile, limit });
      return NextResponse.json({ tickets: page.receipts, nextBefore: page.nextBefore });
    }

    // Non-admin sees only their own tickets, scoped to this group.
    const page = await getUserReceiptPage(auth.userId, { before, profile, limit });
    return NextResponse.json({
      tickets: page.receipts.filter(r => r.groupId === params.id),
      nextBefore: page.nextBefore,
    });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
