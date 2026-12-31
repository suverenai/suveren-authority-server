/**
 * POST /api/proposals/[id]/approve — per-action approval for above-cap authorities.
 *
 * The caller must be in proposal.pendingApprovers and must not
 * already appear in proposal.approvedBy. On success:
 *   1. Issues an `action-approval` receipt signed by the SP.
 *   2. Records { receiptId, at } in proposal.approvedBy[userId].
 *   3. If every pendingApprover is now in approvedBy → flips status to 'committed'.
 *
 * Optional `shown_hash`
 * (`sha256:<64 hex>`) — the fingerprint of what the approval card rendered,
 * recorded on the proposal (never compared to anything). Malformed →
 * 400 MALFORMED_SHOWN_HASH. Omitted → unchanged (older gateway).
 *
 * Returns:
 *   { receipt, status, approvedBy }
 *
 * Auth: requireAuth. Caller must be in pendingApprovers.
 */

import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, unauthorizedResponse, forbiddenResponse, authErrorResponse } from '@/lib/auth';
import { getProposal, getProposalSubmitter, casApprove, refusePendingProposalAtomic } from '@/lib/proposal-store';
import { getGroup, isTeamGroup } from '@/lib/groups-store';
import { getAuthorization } from '@/lib/authz-store';
import { awaitingReconfirmation, reconfirmationMessage } from '@/lib/device-keys/approver-confirmation';
import { deadMandateError, mandateEndedFor } from '@/lib/proposal-mandate-state';
import { resolveProfileConfig } from '@/lib/profile-config-inherit';
import { signPayload } from '@/lib/keys';
import { errorResponse } from '@/lib/error-envelope';
import { contentHashMismatch, validateShownHash } from '@/lib/proposal-content';
import { isV08, mandateVersionFor, latestMandatePayloadFor, deciderLeftGroup } from '@/lib/hap-version';
import { randomUUID } from 'crypto';
import { verifyDeviceDecisionFor, withDeviceDecision, type VerifiedDeviceDecision } from '@/lib/device-keys/decisions';
import { DeviceRouteError, deviceErrorResponse } from '@/lib/device-keys/errors';

export async function POST(request: NextRequest, props: { params: Promise<{ id: string }> }) {
  const params = await props.params;
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const proposalId = params.id;
    // Optional body — { content_hash?: string }, the same defensive
    // fingerprint check the resolve/reject routes apply. AU10 phase B:
    // optional `shown_hash` — see lib/proposal-content.ts's validateShownHash.
    const body = (await request.json().catch(() => ({}))) as { content_hash?: unknown; proposalContentHash?: unknown; shown_hash?: unknown; device_decision?: unknown };

    const shownHashResult = validateShownHash(body.shown_hash);
    if (!shownHashResult.ok) {
      return errorResponse(400, shownHashResult.error);
    }

    const proposal = await getProposal(proposalId);
    if (!proposal) {
      return NextResponse.json({ error: 'Proposal not found' }, { status: 404 });
    }

    // v0.8 (protocol.md → Proposals, rules 7–8): under a v0.8 mandate every
    // decision carries the fingerprint, a non-decider is DECIDER_INVALID, and a
    // second decision — or one on a proposal no longer pending — is
    // PROPOSAL_ALREADY_DECIDED. A v0.7 proposal keeps the pre-0.8 answers.
    const v08 = isV08(await mandateVersionFor(proposal.authorizationId));
    const contentMismatch = contentHashMismatch(proposal, body.proposalContentHash ?? body.content_hash, { required: v08, v08 });
    if (contentMismatch) {
      return errorResponse(409, contentMismatch);
    }

    // Status first: a closed proposal may have no pending approvers left (a departure empties them), and a late decision on
    // it is PROPOSAL_ALREADY_DECIDED, not "the Mandate Owner decides it".
    if (proposal.status !== 'pending') {
      if (v08) return errorResponse(409, { code: 'PROPOSAL_ALREADY_DECIDED', message: `This proposal is already ${proposal.status}; a decision is not changed once made.` });
      return NextResponse.json(
        { error: `Proposal is already ${proposal.status}`, status: proposal.status },
        { status: 400 },
      );
    }

    // Only above-cap proposals with pendingApprovers use this endpoint.
    if (!proposal.pendingApprovers || proposal.pendingApprovers.length === 0) {
      if (v08) return errorResponse(403, { code: 'DECIDER_INVALID', message: 'This proposal has no above-cap deciders; the Mandate Owner decides it.' });
      return NextResponse.json(
        { error: 'This proposal does not use per-action approver routing' },
        { status: 400 },
      );
    }

    // Caller must be in pendingApprovers.
    if (!proposal.pendingApprovers.includes(auth.userId)) {
      if (v08) return errorResponse(403, { code: 'DECIDER_INVALID', message: 'You are not a signed decider for this proposal.' });
      return forbiddenResponse('You are not a required approver for this proposal');
    }

    // Caller must not have already approved.
    if (proposal.approvedBy && auth.userId in proposal.approvedBy) {
      if (v08) return errorResponse(409, { code: 'PROPOSAL_ALREADY_DECIDED', message: 'You already decided on this proposal; a decision is not changed once made.' });
      return NextResponse.json(
        { error: 'You have already approved this proposal' },
        { status: 400 },
      );
    }

    // Parent mandate validity: revocation + expiry. The caller is a required
    // approver (checked above), so the proposal closes as refused with the reason.
    const ended = await mandateEndedFor(proposal.authorizationId);
    if (ended) {
      const error = deadMandateError(ended);
      await refusePendingProposalAtomic(proposal.id, error);
      return errorResponse(403, error);
    }

    const meta = await getAuthorization(proposal.authorizationId);
    if (!meta) {
      return NextResponse.json({ error: 'Parent attestation metadata not found' }, { status: 404 });
    }
    if (await deciderLeftGroup(meta.groupId, auth.userId)) {
      return errorResponse(403, { code: 'DECIDER_INVALID', message: 'You are no longer an active member of this group, so you can no longer decide on its proposals.' });
    }
    // After a new root DID a team member decides nothing until the team admin confirms them again.
    if (meta.groupId && (await awaitingReconfirmation(meta.groupId, auth.userId))) {
      return errorResponse(403, { code: 'APPROVER_RECONFIRMATION_REQUIRED', message: await reconfirmationMessage(meta.groupId, auth.userId) });
    }

    // How many DISTINCT approvals this proposal needs — resolved
    // fresh from the team's current config, not frozen at proposal-creation
    // time (see ticket/route.ts's approvalsRequiredForTeam for the same
    // read, and its doc comment on why this is not yet a signed mandate
    // field). No team config (personal mode, or an owner-chosen
    // review_above_cap outside any team) → the decided default of 1, AND —
    // critically — `governed: false`.
    const resolvedConfig = meta.groupId ? await resolveProfileConfig(meta.groupId, meta.profileId) : null;
    const signedApprovals = v08 ? (await latestMandatePayloadFor(proposal.authorizationId))?.above_cap_approvals : undefined;
    const teamGoverned = resolvedConfig !== null && resolvedConfig.config !== null;
    const requiredApprovals = resolvedConfig?.config?.approvals ?? 1;

    // TR5 (content/0.7/review.md "Group roles…", rule 4): the proposer of
    // an above-cap action never counts as one of its own approvers — even
    // when they are also a configured approver for this profile (the
    // the "Tom" case). `meta.createdBy` is the mandate owner, which is
    // also whoever's gateway proposed this action.
    //
    // Scoped to a TEAM-governed above_cap_approvers list only. An
    // owner-chosen review_above_cap outside any team config (the owner
    // names THEMSELF as their own sole approver — a pre-existing,
    // self-confirmation mechanism this phase does not touch; see
    // ticket/route.ts's approvalsRequiredForTeam doc comment) is left
    // exactly as it worked before TR5 — content/0.7/vectors/
    // required-refusals.json's "above-cap" row pins that case passing
    // through to a receipt, not being refused here.
    if (v08 && meta.createdBy === auth.userId) {
      // Group roles, rule 4: the proposer never counts — in every mode, group or not.
      return errorResponse(403, { code: 'DECIDER_INVALID', message: 'You proposed this action; the proposer never counts as one of its approvers.' });
    }
    // The account that FILED the proposal never approves it in a team — a teammate may file under the owner's mandate.
    if (auth.userId !== meta.createdBy && isTeamGroup(await getGroup(meta.groupId)) && (await getProposalSubmitter(proposal.id)) === auth.userId) {
      return errorResponse(403, { code: v08 ? 'DECIDER_INVALID' : 'APPROVER_IS_PROPOSER', message: 'You filed this action; the one who files it never counts as one of its approvers.' });
    }
    if (teamGoverned && meta.createdBy === auth.userId) {
      return errorResponse(403, {
        code: 'APPROVER_IS_PROPOSER',
        message: 'You requested this action — you cannot approve your own above-cap action. Ask another approver.',
      });
    }

    // Device keys: a device-signed decision, verified here and stored in
    // the same transaction as the state change; flag off or a legacy caller without one: nothing.
    let deviceDecision: VerifiedDeviceDecision | null = null;
    try {
      deviceDecision = await verifyDeviceDecisionFor({ auth, body, proposal, kind: 'commit' });
    } catch (e) {
      if (e instanceof DeviceRouteError) return deviceErrorResponse(e);
      throw e;
    }

    const now = Math.floor(Date.now() / 1000);

    // Build and sign the action-approval receipt.
    const receiptId = randomUUID();
    const receiptPayload = {
      id: receiptId,
      type: 'action-approval' as const,
      approver: auth.userId,
      actionId: proposalId,
      authorityId: proposal.authorizationId,
      tool: proposal.tool,
      executionContext: proposal.executionContext,
      issuedAt: now,
    };
    const signature = await signPayload(receiptPayload);
    const receipt = { ...receiptPayload, signature };

    // Atomic CAS: record the approval and (if this completes every required
    // approver) flip to 'committed', in one statement guarded by
    // status='pending' AND NOT already approved by this user — a concurrent
    // double-approve by the SAME user, or an approve racing a reject, has
    // exactly one winner (C3, docs/conformance-detail.md).
    // v0.8: the count is the SIGNED above_cap_approvals, not the live config.
    const cas = await withDeviceDecision(deviceDecision, (trx) => casApprove(proposalId, auth.userId, receiptId, v08 ? (signedApprovals ?? requiredApprovals) : requiredApprovals, shownHashResult.shownHash, trx));
    if (!cas.ok) {
      const actual = cas.actual;
      if (v08) return errorResponse(409, { code: 'PROPOSAL_ALREADY_DECIDED', message: `This proposal is already ${actual?.status ?? 'decided'}.` });
      if (actual && actual.approvedBy && auth.userId in actual.approvedBy) {
        return NextResponse.json({ error: 'You have already approved this proposal' }, { status: 400 });
      }
      return NextResponse.json(
        { error: `Proposal is already ${actual?.status ?? 'unknown'}`, status: actual?.status },
        { status: 400 },
      );
    }
    const updated = cas.proposal;

    return NextResponse.json(
      {
        receipt,
        status: updated.status,
        approvedBy: updated.approvedBy,
        // How many distinct approvals this proposal needs, and how many
        // it has — NOT "every pendingApprover" (that is just the candidate
        // list; one or two of them suffices once requiredApprovals is met).
        // v0.8: the count the owner signed, which is what decided it (the line above `casApprove`), not the setting of the day.
        requiredApprovals: v08 ? (signedApprovals ?? requiredApprovals) : requiredApprovals,
        approvedCount: Object.keys(updated.approvedBy ?? {}).length,
        remainingApprovers: updated.pendingApprovers!.filter((uid) => !(uid in (updated.approvedBy ?? {}))),
      },
      { status: 200 },
    );
  } catch (error) {
    if (error instanceof AuthError) return authErrorResponse(error);
    if (error instanceof DeviceRouteError) return deviceErrorResponse(error);
    console.error('[SP] Approve proposal error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
