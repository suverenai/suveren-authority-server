import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
import { receiptsVisibleTo, storeReceipt } from '@/lib/device-keys/mandate-receipts';
import { mandateIdIsValid } from '@/lib/device-keys/mandate-bodies';

/**
 * POST /api/mandates/:id/receipts — `{ receipt, sig }` (device-keys plan 4.4, DEC-23): the
 *      gateway that received a grant stores its signed `suveren-mandate-receipt`. The AS
 *      checks it is the session's own, verifies against the owner's chain and names the
 *      stored grant, and carries it.
 * GET  /api/mandates/:id/receipts — a device session of someone who may see the mandate
 *      reads the receipts. The reader verifies the signatures itself.
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

type Ctx = { params: { id: string } | Promise<{ id: string }> };

export async function POST(request: NextRequest, ctx: Ctx) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { id } = await ctx.params;
    if (!mandateIdIsValid(id)) refuse(400, 'MALFORMED', 'not a mandate id');
    const caller = await requireDeviceCaller(request, ['gateway']);
    const body = await jsonBody(request);
    const r = await storeReceipt({ userId: caller.userId, sessionKeyId: caller.keyId, mandateId: id, env: { receipt: body.receipt, sig: body.sig } });
    return NextResponse.json({ stored: true, mandate_id: id, mandate_version: r.stored.mandateVersion, key_id: r.stored.keyId }, { status: r.status });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}

export async function GET(request: NextRequest, ctx: Ctx) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { id } = await ctx.params;
    if (!mandateIdIsValid(id)) refuse(400, 'MALFORMED', 'not a mandate id');
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    const receipts = await receiptsVisibleTo(caller.userId, id);
    return NextResponse.json({
      receipts: receipts.map((r) => ({ mandate_id: r.mandateId, mandate_version: r.mandateVersion, key_id: r.keyId, grant_hash: r.grantHash, receipt: r.receipt, sig: r.sig, stored_at: r.storedAt })),
    });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
