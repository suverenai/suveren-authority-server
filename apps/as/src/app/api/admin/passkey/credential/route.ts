import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody } from '@/lib/device-keys/errors';
import { finishAdminPasskey } from '@/lib/admin-passkey';
import { adminPasskeyCaller } from '@/lib/admin-passkey-route';

/**
 * POST /api/admin/passkey/credential — step 2 of an administrator's own passkey. Body
 * `{ request_id, registration: { cred_id, pub, rp_id, client_data_json, attestation_object } }` (base64url), from the
 * same kind of session as step 1. Verified against the dashboard address and the request's challenge, then stored at
 * once (`passkeys` kind 'admin'). 200 `{ cred_id }`. The session stays as it was opened: the administrator then signs
 * in with the new passkey (api/passkeys/login). Refusals as step 1, plus 400 MALFORMED / PASSKEY_INVALID,
 * 404 NOT_FOUND, 409 PASSKEY_REQUEST_USED / PASSKEY_TAKEN / TOO_MANY_PASSKEYS, 410 PASSKEY_REQUEST_EXPIRED.
 * Device keys off: 404.
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const caller = await adminPasskeyCaller(request);
    const body = await jsonBody(request, 16 * 1024);
    return NextResponse.json(await finishAdminPasskey(caller, body.request_id, body.registration), { headers: { 'Cache-Control': 'no-store' } });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
