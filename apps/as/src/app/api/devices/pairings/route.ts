import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
import { touchPhoneSession } from '@/lib/device-keys/device-session';
import { PAIRING_OPEN_BODY_LIMIT, createMailbox } from '@/lib/device-keys/pairing';

/**
 * POST /api/devices/pairings — `{ pairing_id, expires_at }` → 201 `{ expires_at }` (device-keys plan 4.3, 6.2).
 * A session of a granting device (a computer with its check key, or a phone) opens the mailbox; it is deleted
 * after 10 minutes. Flag off: 404. MUST be dynamic (Postgres).
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app'], { touch: false });
    const made = await createMailbox(caller, await jsonBody(request, PAIRING_OPEN_BODY_LIMIT));
    await touchPhoneSession(caller.token); // only now: a refused opening is not use
    return NextResponse.json(made, { status: 201 });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
