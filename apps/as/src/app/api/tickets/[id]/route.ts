import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, authErrorOr401 } from '@/lib/auth';
import { getReceipt } from '@/lib/receipts-store';
import { getAuthorization } from '@/lib/authz-store';
import { getGroupMember, memberStatus } from '@/lib/groups-store';

/** GET /api/tickets/:id (v0.7; moved from /api/receipts/:id, which now
 * answers 410). */
export async function GET(request: NextRequest, props: { params: Promise<{ id: string }> }) {
  const params = await props.params;
  await ensureInit();

  try {
    const auth = await requireAuth(request);

    const ticket = await getReceipt(params.id);
    if (!ticket) return NextResponse.json({ error: 'Ticket not found' }, { status: 404 });

    // C4 (security plan): the full stored ticket (execution context, limits, cumulative state) is for the
    // account it was issued to, the owner of the mandate it was drawn under, and members of its group. Anyone
    // else gets the same answer as for an unknown id. The public view, /t/:id, keeps signed fields only.
    let allowed = ticket.userId === auth.userId;
    if (!allowed && ticket.authorizationId) {
      const record = await getAuthorization(ticket.authorizationId);
      allowed = record?.createdBy === auth.userId;
    }
    if (!allowed && ticket.groupId) {
      const member = await getGroupMember(ticket.groupId, auth.userId);
      allowed = !!member && memberStatus(member) !== 'disabled';
    }
    if (!allowed) return NextResponse.json({ error: 'Ticket not found' }, { status: 404 });

    return NextResponse.json({ ticket });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
