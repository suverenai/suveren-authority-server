import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
import { releaseSpend } from '@/lib/device-keys/approval-spends';

/**
 * POST /api/proposals/:id/release — give the claim back after a failed attempt (design 20.21.6).
 * Only the claiming computer, only before the mandate was issued and before `done`; never after.
 * 200 { released: true }; otherwise 409 SPEND_DONE / SPEND_NOT_HELD. Flag off: 404.
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { id } = await params;
    const caller = await requireDeviceCaller(request, ['gateway']);
    await releaseSpend({ proposalId: id, userId: caller.userId, keyId: caller.keyId });
    return NextResponse.json({ released: true, proposal_id: id });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
