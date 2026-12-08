import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, refuse } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
import { committedFor } from '@/lib/device-keys/approval-spends';

/**
 * GET /api/proposals/committed?content_hash=sha256:…[&tool=…] — approval from any own device
 * (design 20.21.6). A gateway device session reads the caller's OWN committed proposals with this
 * content hash: the proposal as `GET /api/proposals/:id` shows it (sealed `content` with the wraps
 * of every device), the person's stored commit decision exactly as stored (`{ decision, sig }`,
 * never vouched for: the gateway verifies it against its own chain), and the spend state.
 * Only the OWNER of the authorization sees these (a creator who is not the owner does not). The owner's
 * own commit decision is required: an AI-proposed mandate is the owner's to approve. `mandate_ended`
 * ('revoked' | 'expired') is present when the mandate behind it is dead. Flag off: 404. MUST be dynamic (Postgres).
 */
export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const caller = await requireDeviceCaller(request, ['gateway']);
    const url = new URL(request.url);
    const contentHash = url.searchParams.get('content_hash') ?? '';
    if (!/^sha256:[0-9a-f]{64}$/.test(contentHash)) refuse(400, 'MALFORMED', 'content_hash must be sha256:<64 hex>');
    const tool = url.searchParams.get('tool') ?? undefined;
    const found = await committedFor(caller.userId, contentHash, tool);
    return NextResponse.json({
      proposals: found.map((f) => ({
        proposal: f.proposal,
        decision: { key_id: f.decision.keyId, decision: f.decision.decision, sig: f.decision.sig, as_chain_seq: f.decision.asChainSeq, stored_at: f.decision.storedAt },
        ...(f.mandateEnded ? { mandate_ended: f.mandateEnded } : {}),
        spend: f.spend.state === 'free' ? { state: 'free' } : {
          state: f.spend.state, key_id: f.spend.keyId, mandate_id: f.spend.mandateId ?? null, claimed_at: f.spend.claimedAt, spent_at: f.spend.spentAt ?? null,
        },
      })),
    });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
