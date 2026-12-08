import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
import { addProposalWraps } from '@/lib/device-keys/proposal-wraps';
import { getProposal } from '@/lib/proposal-store';
import { getAuthorization } from '@/lib/authz-store';

/**
 * POST /api/proposals/:id/wraps — re-wrap for a device added later (device-keys plan 5, build step 8).
 *   { device_keys: { "<key_id>": { ct, enc } } }
 * A device session (gateway or phone) that holds a wrap of this proposal adds wraps for other ACTIVE devices
 * of its OWN person. A wrap for another person's device is refused (409 WRAP_NOT_YOURS); a wrap already stored
 * is never replaced (it is listed under `existing`). The caller's person must be a reader of the proposal: the
 * mandate owner, the person who filed it, or a person who may decide. The AS never reads a wrap.
 *   201 { added: [key_id], existing: [key_id] }
 * Flag off: 404. MUST be dynamic (Postgres).
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { id } = await params;
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    const body = await jsonBody(request);
    const members = Object.keys(body);
    if (members.length !== 1 || members[0] !== 'device_keys') refuse(400, 'MALFORMED', 'the body is exactly { device_keys }');
    const proposal = await getProposal(id);
    if (!proposal) refuse(404, 'PROPOSAL_NOT_FOUND', 'no such proposal');
    const record = await getAuthorization(proposal.authorizationId);
    const isReader = record?.createdBy === caller.userId || proposal.createdBy === caller.userId || (proposal.pendingApprovers ?? []).includes(caller.userId);
    // The same answer for "not yours to see" as for "no such proposal".
    if (!isReader) refuse(404, 'PROPOSAL_NOT_FOUND', 'no such proposal');
    if (proposal.status !== 'pending' && proposal.status !== 'committed') refuse(409, 'PROPOSAL_CLOSED', 'only an open proposal is re-wrapped');
    const r = await addProposalWraps({ proposalId: id, userId: caller.userId, keyId: caller.keyId, deviceKeys: body.device_keys });
    return NextResponse.json({ added: r.added, existing: r.existing }, { status: 201 });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
