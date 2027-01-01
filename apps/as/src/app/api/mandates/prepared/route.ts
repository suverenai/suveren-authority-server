import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
import { preparedFor, storePrepared } from '@/lib/device-keys/mandate-bodies';

/**
 * POST /api/mandates/prepared — a gateway of the owner stores a prepared mandate for
 *      the owner's other devices: `{ mandate_id, mandate_version, ciphertext, device_keys }`,
 *      ciphertext and one wrap per active device only. The
 *      AS never sees scope or intent in the clear. With `grant_members_hash` (the objectHash of the
 *      members the grant of this body carries) it replaces a waiting one nobody granted yet.
 * GET  /api/mandates/prepared — a device of the owner fetches the waiting ones (no grant
 *      stored yet), each with its own wrap only.
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const caller = await requireDeviceCaller(request, ['gateway']);
    const r = await storePrepared({ userId: caller.userId, keyId: caller.keyId, body: await jsonBody(request) });
    return NextResponse.json({ mandate_id: r.mandateId, mandate_version: r.mandateVersion, expires_at: r.expiresAt }, { status: 201 });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}

export async function GET(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    const bodies = await preparedFor(caller.userId, caller.keyId);
    return NextResponse.json({
      prepared: bodies.map((b) => ({
        mandate_id: b.mandateId, mandate_version: b.mandateVersion, submitted_by_key_id: b.submittedByKeyId,
        ciphertext: b.ciphertext, device_key: b.deviceKey, stored_at: b.storedAt, expires_at: b.expiresAt,
      })),
    });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
