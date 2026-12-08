import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
import { addBodyWraps, bodiesOf, mandateIdIsValid } from '@/lib/device-keys/mandate-bodies';

/**
 * GET  /api/mandates/:id/body — a device of the owner reads the sealed body of every stored
 *      version of the mandate (a computer added later receives the active mandates, plan
 *      20.19), with its own wrap only. Deleted on revoke and at the mandate's expiry.
 * POST /api/mandates/:id/body — `{ mandate_version, device_keys }`: a device of the owner adds
 *      wraps for other active devices of the same chain. A wrap is never replaced.
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

type Ctx = { params: { id: string } | Promise<{ id: string }> };

export async function GET(request: NextRequest, ctx: Ctx) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { id } = await ctx.params;
    if (!mandateIdIsValid(id)) refuse(400, 'MALFORMED', 'not a mandate id');
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    const bodies = await bodiesOf(caller.userId, caller.keyId, id);
    return NextResponse.json({
      bodies: bodies.map((b) => ({
        mandate_id: b.mandateId, mandate_version: b.mandateVersion, submitted_by_key_id: b.submittedByKeyId, ciphertext: b.ciphertext,
        device_key: b.deviceKey, granted: b.granted, stored_at: b.storedAt, expires_at: b.expiresAt,
      })),
    });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}

export async function POST(request: NextRequest, ctx: Ctx) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { id } = await ctx.params;
    if (!mandateIdIsValid(id)) refuse(400, 'MALFORMED', 'not a mandate id');
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    const body = await jsonBody(request);
    const members = Object.keys(body).sort();
    if (members.length !== 2 || members[0] !== 'device_keys' || members[1] !== 'mandate_version') refuse(400, 'MALFORMED', 'the body is exactly { mandate_version, device_keys }');
    if (typeof body.mandate_version !== 'number' || !Number.isSafeInteger(body.mandate_version) || body.mandate_version < 1) refuse(400, 'MALFORMED', 'mandate_version must be an integer from 1');
    const r = await addBodyWraps({ userId: caller.userId, mandateId: id, version: body.mandate_version, deviceKeys: body.device_keys });
    return NextResponse.json({ added: r.added }, { status: 201 });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
