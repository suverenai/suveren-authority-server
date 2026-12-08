import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
import { POST_BODY_LIMIT, listForPhone, postRequest } from '@/lib/device-keys/change-confirmations';

/**
 * POST /api/devices/confirmations — a computer's sealed change request for the person's phones (device-keys plan 7, 6.2,
 * 20.4): `{ request_id, envelope, sender_sig, ciphertext, device_keys }` → 201 `{ request_id, expires_at }`. Gateway session only.
 * GET /api/devices/confirmations — the open requests this phone holds a wrap for, its own wrap only. Phone session only.
 * Flag off: 404. MUST be dynamic (Postgres).
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const caller = await requireDeviceCaller(request, ['gateway']);
    return NextResponse.json(await postRequest(caller, await jsonBody(request, POST_BODY_LIMIT)), { status: 201 });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}

export async function GET(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const caller = await requireDeviceCaller(request, ['approve-app']);
    return NextResponse.json({ requests: await listForPhone(caller) }, { headers: { 'Cache-Control': 'no-store' } });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
