import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
import { grantsVisibleTo, storeGrant } from '@/lib/device-keys/mandate-grants';
import { mandateIdIsValid } from '@/lib/device-keys/mandate-bodies';

/**
 * POST /api/mandates/:id/grants — `{ grant, sig, check }` (device-keys plan 4.4): a device
 *      session of the owner stores a mandate grant, a change or a revocation. Verified
 *      against the owner's chain at the AS (signature, check by a granting device, named
 *      head, every member of the mandate). 201 when stored, 200 when the very same grant
 *      was on file. A `revoke` also ends the authorization and deletes the sealed body.
 * GET  /api/mandates/:id/grants — a device session of someone who may see the mandate
 *      (its owner, or a member of its team): `{ grants: [{ grant, sig, check, … }] }`.
 *      The reader verifies each grant itself; the AS only carries them.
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
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    const body = await jsonBody(request);
    const r = await storeGrant(caller.userId, id, { grant: body.grant, sig: body.sig, check: body.check });
    return NextResponse.json(
      { stored: true, mandate_id: id, mandate_version: r.stored.mandateVersion, op: r.stored.op, grant_hash: r.stored.grantHash, as_chain_seq: r.stored.asChainSeq,
        ...(r.revokedAuthorizationId ? { revoked_authorization_id: r.revokedAuthorizationId } : {}) },
      { status: r.status },
    );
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
    const grants = await grantsVisibleTo(caller.userId, id);
    return NextResponse.json({
      grants: grants.map((g) => ({
        mandate_id: g.mandateId, mandate_version: g.mandateVersion, op: g.op, grant: g.grant, sig: g.sig, check: g.check,
        grant_hash: g.grantHash, as_chain_seq: g.asChainSeq, stored_at: g.storedAt,
      })),
    });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
