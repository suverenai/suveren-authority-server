import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireBrowserAdmin } from '@/lib/device-keys/admin-session';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody } from '@/lib/device-keys/errors';
import { refuseCrossSite } from '@/lib/device-keys/enrolment';
import { proposeOverride, withdrawOverride } from '@/lib/device-keys/identity-reset';

/**
 * The override of a request for a new root DID on a PERSONAL account is made by
 * Suveren support in two steps by two different admins.
 *
 * POST   /api/admin/identity-resets/:id/override          — admin 1 proposes it:
 *        `{ call_attestation: { held_at, summary } }`. Pending; changes nothing yet.
 * POST   /api/admin/identity-resets/:id/override/confirm  — admin 2, own session.
 * DELETE /api/admin/identity-resets/:id/override          — either admin withdraws a pending one.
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
    const body = await jsonBody(request);
    return NextResponse.json({ request: await proposeOverride(params.id, adminUserId, body.call_attestation) }, { status: 202 });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}

export async function DELETE(request: NextRequest, props: { params: Promise<{ id: string }> }) {
  const params = await props.params;
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    refuseCrossSite(request);
    const adminUserId = await requireBrowserAdmin(request);
    return NextResponse.json({ request: await withdrawOverride(params.id, adminUserId) });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
