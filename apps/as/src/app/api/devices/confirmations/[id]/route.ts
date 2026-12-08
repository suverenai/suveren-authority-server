import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
import { readOne, withdraw } from '@/lib/device-keys/change-confirmations';

/**
 * GET /api/devices/confirmations/:id — a phone that holds a wrap: the request; the sending gateway: its status and the answer.
 * DELETE /api/devices/confirmations/:id — the sending gateway withdraws its request (204).
 * Flag off: 404. MUST be dynamic (Postgres).
 */
export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    const { id } = await params;
    return NextResponse.json(await readOne(caller, id), { headers: { 'Cache-Control': 'no-store' } });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}

export async function DELETE(request: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const caller = await requireDeviceCaller(request, ['gateway']);
    const { id } = await params;
    await withdraw(caller, id);
    return new NextResponse(null, { status: 204 });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
