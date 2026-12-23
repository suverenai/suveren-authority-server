import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, authErrorResponse } from '@/lib/auth';
import { getProposal } from '@/lib/proposal-store';
import { getAuthorization } from '@/lib/authz-store';
import { deviceDecisionsOf } from '@/lib/device-keys/decisions';
import { awaitingReconfirmation, reconfirmationMessage } from '@/lib/device-keys/approver-confirmation';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, refuse } from '@/lib/device-keys/errors';
import { errorResponse } from '@/lib/error-envelope';

/**
 * GET /api/proposals/:id/decisions — the device-signed decisions on file for one proposal,
 * exactly as stored. Device session only. Visible to whoever may read `GET /api/proposals/:id`
 * (owner of the authorization, creator, or approver; a member awaiting a team admin's re-confirmation reads nothing as an approver).
 * Flag off: 404. MUST be dynamic (Postgres).
 */
export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const auth = await requireAuth(request);
    if (auth.authMode !== 'device') refuse(401, 'DEVICE_SESSION_REQUIRED', 'a device session is required');
    const { id } = await params;
    const proposal = await getProposal(id);
    if (!proposal) refuse(404, 'PROPOSAL_NOT_FOUND', 'proposal not found');
    const record = await getAuthorization(proposal.authorizationId);
    const isOwner = record?.createdBy === auth.userId;
    const isCreator = proposal.createdBy === auth.userId;
    const isApprover = (proposal.pendingApprovers ?? []).includes(auth.userId);
    if (!isOwner && !isCreator && !isApprover) refuse(403, 'FORBIDDEN', 'You do not have access to this proposal');
    if (isApprover && !isOwner && !isCreator && record?.groupId && (await awaitingReconfirmation(record.groupId, auth.userId))) {
      return errorResponse(403, { code: 'APPROVER_RECONFIRMATION_REQUIRED', message: await reconfirmationMessage(record.groupId, auth.userId) });
    }
    const stored = (await deviceDecisionsOf([id]))[id] ?? [];
    return NextResponse.json({
      proposal_id: id,
      decisions: stored.map((d) => ({
        user_id: d.userId, key_id: d.keyId, device_label: d.deviceLabel, decision: d.decision, sig: d.sig,
        as_chain_seq: d.asChainSeq, stored_at: d.storedAt,
      })),
    });
  } catch (e) {
    if (e instanceof AuthError) return authErrorResponse(e);
    return deviceErrorResponse(e);
  }
}
