import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { DeviceRouteError, deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { endDeviceSession, resolveDeviceAuth, signIn } from '@/lib/device-keys/device-session';
import { openResetOf } from '@/lib/device-keys/identity-reset';

/**
 * POST   /api/devices/session — `{ signin, sig }` (device-keys plan 4.1) →
 *        `{ token, expires_at, user, head }`, plus `pending_identity_reset: { id, effective_at }` while a request for a new root DID is open. The token is a bearer token; no cookie.
 * DELETE /api/devices/session — ends the caller's device session.
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const result = await signIn(await jsonBody(request));
    // A request for a new root DID is open: the device must be able to see it (and cancel it) at its next sign-in.
    const pending = await openResetOf(result.user.id);
    return NextResponse.json({ ...result, ...(pending ? { pending_identity_reset: { id: pending.id, effective_at: pending.effective_at } } : {}) });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}

export async function DELETE(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    let session: Awaited<ReturnType<typeof resolveDeviceAuth>>;
    try {
      session = await resolveDeviceAuth(request);
    } catch (e) {
      // A phone session past a limit was deleted just now: ending it is what was asked.
      if (e instanceof DeviceRouteError && e.code === 'SESSION_EXPIRED') return NextResponse.json({ ended: true });
      throw e;
    }
    if (!session) refuse(401, 'DEVICE_SESSION_REQUIRED', 'no device session');
    await endDeviceSession(session.token);
    return NextResponse.json({ ended: true });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
