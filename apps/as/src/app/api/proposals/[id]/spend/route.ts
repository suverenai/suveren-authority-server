import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
import { mandateIdIsValid } from '@/lib/device-keys/mandate-bodies';
import { claimSpend, finishSpend } from '@/lib/device-keys/approval-spends';

/**
 * POST /api/proposals/:id/spend — one approved proposal, one mandate creation (design 20.21.6).
 * Gateway device session of the proposal's owner.
 *   { phase?: "claim" (default), mandate_id }  claim (mandate_id REQUIRED, 400 otherwise; the same computer claiming again with the same mandate_id while live gets 200 again) for 10 minutes, atomically; 200
 *        { claimed: true, claimed_at, expires_at }; a second claim: 409 SPEND_CLAIMED / SPEND_DONE.
 *   { phase: "done", mandate_id }               after the AS issued that mandate (a mandate
 *        issuance of this person must exist); only the claiming computer; 200 { spent: true, spent_at }.
 * Flag off: 404. MUST be dynamic (Postgres).
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { id } = await params;
    const caller = await requireDeviceCaller(request, ['gateway']);
    const body = await jsonBody(request).catch(() => ({} as Record<string, unknown>));
    const phase = body.phase ?? 'claim';
    const mandateId = body.mandate_id;
    if (mandateId !== undefined && mandateId !== null && (typeof mandateId !== 'string' || !mandateIdIsValid(mandateId))) {
      refuse(400, 'MALFORMED', 'mandate_id is not a mandate id');
    }
    if (phase === 'claim') {
      if (typeof mandateId !== 'string') refuse(400, 'MALFORMED', 'claim needs mandate_id (the mandate this approval will create)');
      const r = await claimSpend({ proposalId: id, userId: caller.userId, keyId: caller.keyId, mandateId });
      return NextResponse.json({ claimed: true, proposal_id: id, claimed_at: r.claimedAt, expires_at: r.expiresAt });
    }
    if (phase === 'done') {
      if (typeof mandateId !== 'string') refuse(400, 'MALFORMED', 'done needs mandate_id');
      const r = await finishSpend({ proposalId: id, userId: caller.userId, keyId: caller.keyId, mandateId });
      return NextResponse.json({ spent: true, proposal_id: id, mandate_id: mandateId, spent_at: r.spentAt });
    }
    refuse(400, 'MALFORMED', 'phase must be "claim" or "done"');
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
