import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody } from '@/lib/device-keys/errors';
import { refuseCrossSite } from '@/lib/device-keys/enrolment';
import { requireBrowserAdmin } from '@/lib/device-keys/admin-session';
import { proposeSupportConfirmation, withdrawSupportConfirmation } from '@/lib/device-keys/member-confirmation';

/**
 * Suveren support confirms a TEAM ADMIN's new root DID, the safety net, in two steps
 * by two different staff admins, with `browser` dashboard sessions only (no email-link session,
 * API key or device session) and cross-site refused, as for the override of a new root DID.
 *
 * POST   .../identity-confirmation          — staff admin 1 proposes `{ call_attestation: { held_at, summary } }` (202, pending).
 * POST   .../identity-confirmation/confirm  — staff admin 2, own session (a different admin).
 * DELETE .../identity-confirmation          — either staff admin withdraws a pending one.
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

type Ctx = { params: Promise<{ id: string; userId: string }> };

export async function POST(request: NextRequest, props: Ctx) {
  const params = await props.params;
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    refuseCrossSite(request);
    const staffId = await requireBrowserAdmin(request);
    const body = await jsonBody(request);
    return NextResponse.json({ confirmation: await proposeSupportConfirmation(params.id, params.userId, staffId, body.call_attestation) }, { status: 202 });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}

export async function DELETE(request: NextRequest, props: Ctx) {
  const params = await props.params;
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    refuseCrossSite(request);
    const staffId = await requireBrowserAdmin(request);
    return NextResponse.json({ confirmation: await withdrawSupportConfirmation(params.id, params.userId, staffId) });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
