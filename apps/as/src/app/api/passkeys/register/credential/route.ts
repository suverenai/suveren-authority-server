import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff, apiKeyRetireEnabled } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody } from '@/lib/device-keys/errors';
import { refuseCrossSite } from '@/lib/device-keys/enrolment';
import { requireBrowserSession } from '@/lib/device-keys/admin-session';
import { submitCredential } from '@/lib/device-keys/dashboard-passkeys';

/**
 * POST /api/passkeys/register/credential — step 2 of a dashboard passkey (plan 6.4; step 17). Body
 * `{ request_id, registration: { cred_id, pub, rp_id, client_data_json, attestation_object } }`, from the same
 * `browser` session that started the request; cross-site refused. The registration is verified against the
 * dashboard address and the request's challenge, then kept on the request. 200 `{ request_id, cred_id, rp_id,
 * expires_at }`: what the dashboard shows (as a QR) for a granting device to approve. Flag off: 404.
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    refuseCrossSite(request);
    const userId = await requireBrowserSession(request, { allowEmailLink: apiKeyRetireEnabled() });
    const body = await jsonBody(request, 16 * 1024);
    return NextResponse.json(await submitCredential(userId, body.request_id, body.registration));
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
