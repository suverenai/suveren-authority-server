import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireBrowserAdmin } from '@/lib/device-keys/admin-session';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse } from '@/lib/device-keys/errors';
import { refuseCrossSite } from '@/lib/device-keys/enrolment';
import { confirmOverride } from '@/lib/device-keys/identity-reset';

/**
 * POST /api/admin/identity-resets/:id/override/confirm — the SECOND admin, in their
 * own admin session, confirms the pending override (a different admin than the one
 * who proposed it). Only this makes the override effective. See ../route.ts.
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest, props: { params: Promise<{ id: string }> }) {
  const params = await props.params;
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    refuseCrossSite(request);
    const adminUserId = await requireBrowserAdmin(request);
    return NextResponse.json({ request: await confirmOverride(params.id, adminUserId) });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
