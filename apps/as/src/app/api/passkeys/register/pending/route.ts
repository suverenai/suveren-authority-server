import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
import { pendingRegistrations } from '@/lib/device-keys/dashboard-passkeys';

/**
 * GET /api/passkeys/register/pending — the dashboard passkeys that wait for one of the person's devices to approve
 * them (plan 6.4 point 3; step 17, the device side). A device session (a gateway or a phone) of the account; only
 * that account's own requests, only those whose passkey the browser has made, not approved, not expired.
 * 200 `{ pending: [{ request_id, cred_id, rp_id, code, created_at, credential_at, expires_at, account: { email, name } }] }`.
 * The device shows `code`, the same six digits the dashboard shows. Flag off: 404.
 */
export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    return NextResponse.json({ pending: await pendingRegistrations(caller.userId) }, { headers: { 'Cache-Control': 'no-store' } });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
