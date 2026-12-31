import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse } from '@/lib/device-keys/errors';
import { refuseCrossSite } from '@/lib/device-keys/enrolment';
import { requireBrowserAdmin } from '@/lib/device-keys/admin-session';
import { confirmSupportConfirmation } from '@/lib/device-keys/member-confirmation';

/**
 * POST /api/admin/groups/:id/members/:userId/identity-confirmation/confirm — the SECOND staff admin,
 * in their own `browser` dashboard session, confirms the pending proposal. Only this lifts the
 * member's re-confirmation. See ../route.ts.
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

export async function POST(
  request: NextRequest,
  props: { params: Promise<{ id: string; userId: string }> }
) {
  const params = await props.params;
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    refuseCrossSite(request);
    const staffId = await requireBrowserAdmin(request);
    return NextResponse.json({ confirmation: await confirmSupportConfirmation(params.id, params.userId, staffId) });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
