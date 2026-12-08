import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
import { touchPhoneSession } from '@/lib/device-keys/device-session';
import { ANSWER_BODY_LIMIT, postAnswer } from '@/lib/device-keys/change-confirmations';

/**
 * POST /api/devices/confirmations/:id/answer — the phone's signed `suveren-change-confirmation` (device-keys plan 7):
 * `{ confirmation, sig, check? }` → 201 `{ status: "answered" }`. Phone session only; the first answer wins (409 after).
 * Flag off: 404. MUST be dynamic (Postgres).
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const caller = await requireDeviceCaller(request, ['approve-app'], { touch: false });
    const { id } = await params;
    const out = await postAnswer(caller, id, await jsonBody(request, ANSWER_BODY_LIMIT));
    await touchPhoneSession(caller.token); // only now: a refused answer is not use
    return NextResponse.json(out, { status: 201 });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
