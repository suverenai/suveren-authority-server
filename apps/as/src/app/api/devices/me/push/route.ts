import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
import { deleteSubscription, storeSubscription } from '@/lib/device-keys/push';

/**
 * PUT /api/devices/me/push — the calling phone's Web Push subscription, `{ endpoint, keys: { p256dh, auth } }`
 * (the browser's PushSubscription JSON) → 200 `{}`. DELETE removes it → 200 `{}`. A phone session only (plan 6.2,
 * step 15); the endpoint must be a known push service (`PUSH_ENDPOINT_NOT_ALLOWED`); without a VAPID key on this AS
 * `503 PUSH_NOT_CONFIGURED`. Flag off: 404. MUST be dynamic (Postgres).
 */
export const dynamic = 'force-dynamic';

const BODY_LIMIT = 4096;

export async function PUT(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const caller = await requireDeviceCaller(request, ['approve-app']);
    await storeSubscription(caller.userId, caller.keyId, await jsonBody(request, BODY_LIMIT));
    return NextResponse.json({});
  } catch (e) {
    return deviceErrorResponse(e);
  }
}

export async function DELETE(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const caller = await requireDeviceCaller(request, ['approve-app']);
    await deleteSubscription(caller.keyId);
    return NextResponse.json({});
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
