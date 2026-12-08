/**
 * GET /api/proposals/:id — read one proposal, whatever its status.
 *
 * Exists because the only prior way to look a proposal up was
 * `GET /api/proposals?status=committed`, which returns exactly one status. A
 * caller asking "what happened to this proposal?" therefore got a match only
 * while it sat in `committed`, and silence in every other case — pending,
 * executed, rejected and a wrong id were indistinguishable.
 *
 * That is not a cosmetic problem. The Gatekeeper's `check-pending-commitments`
 * reports this to an AGENT, which acts on the answer: "not found" invites a
 * retry loop against work that has already run, while "executed" ends it. One
 * message covering four states cannot be right for more than one of them.
 *
 * Auth: requireAuth, then the caller must have a reason to see it — they own
 * the underlying authorization, created the proposal, or are an approver on it.
 * A proposal carries `toolArgs` (an email body, a payment amount), so the
 * default is refusal.
 */

import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { maybeApplyProposalRetention } from '@/lib/device-keys/proposal-retention';
import { requireAuth, AuthError, unauthorizedResponse, forbiddenResponse, authErrorResponse } from '@/lib/auth';
import { getProposal } from '@/lib/proposal-store';
import { getAuthorization } from '@/lib/authz-store';
import { withMandateEnded } from '@/lib/proposal-mandate-state';
import { withDeviceDecisions } from '@/lib/device-keys/decisions';
import { awaitingReconfirmation, RECONFIRMATION_MESSAGE } from '@/lib/device-keys/approver-confirmation';
import { errorResponse } from '@/lib/error-envelope';

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  await ensureInit();
  // Retention (device keys step 17): the lazy sweep; a no-op with the switch off, at most once a minute.
  await maybeApplyProposalRetention();

  try {
    const auth = await requireAuth(request);
    const { id } = await params;

    const proposal = await getProposal(id);
    if (!proposal) {
      return NextResponse.json({ error: 'Proposal not found' }, { status: 404 });
    }

    // Visibility: owner of the authorization, creator, or an approver.
    const record = await getAuthorization(proposal.authorizationId);
    const isOwner = record?.createdBy === auth.userId;
    const isCreator = proposal.createdBy === auth.userId;
    const isApprover = (proposal.pendingApprovers ?? []).includes(auth.userId);
    if (!isOwner && !isCreator && !isApprover) {
      return forbiddenResponse('You do not have access to this proposal');
    }
    // DEC-35: an approver awaiting a team admin's re-confirmation (a new root DID) reads nothing as an approver.
    if (isApprover && !isOwner && !isCreator && record?.groupId && (await awaitingReconfirmation(record.groupId, auth.userId))) {
      return errorResponse(403, { code: 'APPROVER_RECONFIRMATION_REQUIRED', message: RECONFIRMATION_MESSAGE });
    }

    const [withState] = await withMandateEnded([proposal]);
    // A device session also gets the device decisions on file (plan 6.3); a
    // cookie or API-key caller gets today's body exactly.
    const [shown] = await withDeviceDecisions(auth, [withState]);
    return NextResponse.json({ proposal: shown });
  } catch (error) {
    if (error instanceof AuthError) return authErrorResponse(error);
    console.error('[SP] Get proposal error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
