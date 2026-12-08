import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
import { approveRegistration } from '@/lib/device-keys/dashboard-passkeys';

/**
 * POST /api/passkeys/register — step 3: a granting device approves a dashboard passkey (plan 6.4 point 3, 6.2;
 * DEC-20, DEC-47; step 17). A device session (a gateway or a phone) of the account; body
 * `{ register, sig, check }` with `register` = `suveren-passkey-register` { typ, v, root_did, key_id, chain_seq,
 * chain_head, request_id, cred_id, rp_id, issued_at }, signed by the session's device key, with its check over the
 * object hash. The unlock password is never accepted; an email link never registers one. 201 `{ registered: true,
 * cred_id }`. Flag off: 404.
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    const body = await jsonBody(request, 16 * 1024);
    const out = await approveRegistration(caller, body);
    return NextResponse.json({ registered: true, cred_id: out.cred_id }, { status: 201 });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
