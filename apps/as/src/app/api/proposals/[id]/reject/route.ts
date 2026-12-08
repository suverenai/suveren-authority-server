/**
 * POST /api/proposals/[id]/reject — per-action rejection for above-cap proposals.
 *
 * Phase 6: Any required approver (in pendingApprovers) may reject. Rejection:
 *   1. Sets status to 'rejected'.
 *   2. Records approverRejectedBy (userId, optional reason, at, outcome, note?).
 *   3. Voids any prior approvals (records their receiptIds in the rejection receipt).
 *   4. Issues a signed rejection receipt.
 *
 * RJ1 (2026-10-11, docs/work-plan.md "Reject or ask for a change"): body is
 * `{ outcome?: 'rejected' | 'change_needed' | 'replaced', note?: string }`,
 * validated by `lib/proposal-outcome.ts` (outcome defaults to `rejected`;
 * `note` required 1-500 chars only with `change_needed`). The legacy
 * `{ reason: string }` body older gateways still send keeps working: it is
 * stored as `reason` with `outcome: 'rejected'` and no `note` — the two
 * shapes are mutually exclusive, not merged, so a body combining `reason`
 * with `outcome`/`note` is a 400.
 *
 * PE1 (temp/briefs/pe1-encryption-brief.md): `note` may instead be sent as
 * `note_encrypted: { ciphertext, keys }` (G5); `content_hash`, when sent,
 * must match what is stored (409 CONTENT_MISMATCH).
 *
 * AU10 phase B (doc/au10-request-context.md §8.4): optional `shown_hash`
 * (`sha256:<64 hex>`) — the fingerprint of what the approval card rendered,
 * recorded on the proposal (never compared to anything). Malformed →
 * 400 MALFORMED_SHOWN_HASH. Omitted → unchanged (older gateway).
 *
 * Returns:
 *   { receipt, status, outcome, note?, noteEncrypted? }
 *
 * Auth: requireAuth. Caller must be in pendingApprovers.
 */

import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, unauthorizedResponse, forbiddenResponse, authErrorResponse } from '@/lib/auth';
import { getProposal, casReject, type ProposalOutcome } from '@/lib/proposal-store';
import { getAuthorization } from '@/lib/authz-store';
import { awaitingReconfirmation, RECONFIRMATION_MESSAGE } from '@/lib/device-keys/approver-confirmation';
import { signPayload } from '@/lib/keys';
import { randomUUID } from 'crypto';
import { errorResponse } from '@/lib/error-envelope';
import { validateOutcomeNote } from '@/lib/proposal-outcome';
import { contentHashMismatch, validateShownHash, type NoteEncrypted } from '@/lib/proposal-content';
import { isV08, mandateVersionFor, deciderLeftGroup } from '@/lib/hap-version';
import { verifyDeviceDecisionFor, withDeviceDecision, type VerifiedDeviceDecision } from '@/lib/device-keys/decisions';
import { DeviceRouteError, deviceErrorResponse } from '@/lib/device-keys/errors';

export async function POST(
  request: NextRequest,
  { params }: { params: { id: string } },
) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const proposalId = params.id;

    const body = await request.json().catch(() => ({})) as {
      reason?: unknown;
      outcome?: unknown;
      note?: unknown;
      note_encrypted?: unknown;
      content_hash?: unknown;
      proposalContentHash?: unknown;
      shown_hash?: unknown;
      device_decision?: unknown;
    };
    const hasLegacyReason = body.reason !== undefined;
    const hasNewFields = body.outcome !== undefined || body.note !== undefined || body.note_encrypted !== undefined;

    // AU10 phase B: optional `shown_hash` — validated up front, same as
    // every other decision route.
    const shownHashResult = validateShownHash(body.shown_hash);
    if (!shownHashResult.ok) {
      return errorResponse(400, shownHashResult.error);
    }

    if (hasLegacyReason && hasNewFields) {
      return errorResponse(400, {
        code: 'INVALID_REQUEST',
        message: 'reason (legacy) and outcome/note (RJ1) are mutually exclusive — send one or the other',
      });
    }

    let reason: string | undefined;
    let outcome: ProposalOutcome;
    let note: string | undefined;
    let noteEncrypted: NoteEncrypted | undefined;

    if (hasLegacyReason) {
      // Legacy shape, kept for older gateways: { reason } -> outcome 'rejected', no note.
      if (body.reason !== undefined && typeof body.reason !== 'string') {
        return errorResponse(400, { code: 'INVALID_REQUEST', message: 'reason must be a string', field: 'reason' });
      }
      reason = body.reason as string | undefined;
      outcome = 'rejected';
    } else {
      const outcomeResult = validateOutcomeNote(body.outcome, body.note, body.note_encrypted);
      if (!outcomeResult.ok) {
        return errorResponse(400, outcomeResult.error);
      }
      outcome = outcomeResult.outcome;
      note = outcomeResult.note;
      noteEncrypted = outcomeResult.noteEncrypted;
    }

    const proposal = await getProposal(proposalId);
    if (!proposal) {
      return NextResponse.json({ error: 'Proposal not found' }, { status: 404 });
    }

    // v0.8 (Proposals, rules 7–8) — see approve/route.ts for the same gate.
    const v08 = isV08(await mandateVersionFor(proposal.authorizationId));
    const contentMismatch = contentHashMismatch(proposal, body.proposalContentHash ?? body.content_hash, { required: v08, v08 });
    if (contentMismatch) {
      return errorResponse(409, contentMismatch);
    }

    // Only above-cap proposals with pendingApprovers use this endpoint.
    if (!proposal.pendingApprovers || proposal.pendingApprovers.length === 0) {
      if (v08) return errorResponse(403, { code: 'DECIDER_INVALID', message: 'This proposal has no above-cap deciders; the Mandate Owner decides it.' });
      return NextResponse.json(
        { error: 'This proposal does not use per-action approver routing' },
        { status: 400 },
      );
    }

    if (proposal.status !== 'pending') {
      if (v08) return errorResponse(409, { code: 'PROPOSAL_ALREADY_DECIDED', message: `This proposal is already ${proposal.status}; a decision is not changed once made.` });
      return NextResponse.json(
        { error: `Proposal is already ${proposal.status}`, status: proposal.status },
        { status: 400 },
      );
    }

    // Caller must be in pendingApprovers.
    if (!proposal.pendingApprovers.includes(auth.userId)) {
      if (v08) return errorResponse(403, { code: 'DECIDER_INVALID', message: 'You are not a signed decider for this proposal.' });
      return forbiddenResponse('You are not a required approver for this proposal');
    }

    // A reject is a dismissal that executes nothing, so it is ALWAYS allowed —
    // even if the parent attestation was revoked or expired. (Gating reject on
    // attestation validity would leave a revoked proposal permanently stuck:
    // not committable AND not rejectable.) Revocation/expiry only gate approve.

    const meta = await getAuthorization(proposal.authorizationId);
    if (!meta) {
      return NextResponse.json({ error: 'Parent authorization record not found' }, { status: 404 });
    }
    if (v08 && (await deciderLeftGroup(meta.groupId, auth.userId))) {
      return errorResponse(403, { code: 'DECIDER_INVALID', message: 'You are no longer an active member of this group, so you can no longer decide on its proposals.' });
    }
    // DEC-35: after a new root DID a team member decides nothing until the team admin confirms them again.
    if (meta.groupId && (await awaitingReconfirmation(meta.groupId, auth.userId))) {
      return errorResponse(403, { code: 'APPROVER_RECONFIRMATION_REQUIRED', message: RECONFIRMATION_MESSAGE });
    }

    // Device keys (plan 4.2): a device-signed decision, verified here and stored in
    // the same transaction as the state change; flag off or a legacy caller without one: nothing.
    let deviceDecision: VerifiedDeviceDecision | null = null;
    try {
      deviceDecision = await verifyDeviceDecisionFor({ auth, body, proposal, kind: 'reject' });
    } catch (e) {
      if (e instanceof DeviceRouteError) return deviceErrorResponse(e);
      throw e;
    }

    const now = Math.floor(Date.now() / 1000);

    // Collect prior approval receipt IDs so the rejection receipt can reference them as voided.
    const voidedReceiptIds = Object.values(proposal.approvedBy ?? {}).map(a => a.receiptId);

    // Build and sign the rejection receipt.
    const receiptId = randomUUID();
    const receiptPayload = {
      id: receiptId,
      type: 'action-rejection' as const,
      rejectedBy: auth.userId,
      reason: reason ?? null,
      actionId: proposalId,
      authorityId: proposal.authorizationId,
      tool: proposal.tool,
      voidedReceiptIds,
      issuedAt: now,
    };
    const signature = await signPayload(receiptPayload);
    const receipt = { ...receiptPayload, signature };

    // Atomic CAS: guarded by status='pending' — an approve racing this
    // reject has exactly one winner (C3, docs/conformance-detail.md).
    const cas = await withDeviceDecision(deviceDecision, (trx) => casReject(proposalId, auth.userId, reason, outcome, note, noteEncrypted, shownHashResult.shownHash, trx));
    if (!cas.ok) {
      const actual = cas.actual;
      if (v08) return errorResponse(409, { code: 'PROPOSAL_ALREADY_DECIDED', message: `This proposal is already ${actual?.status ?? 'decided'}.` });
      return NextResponse.json(
        { error: `Proposal is already ${actual?.status ?? 'unknown'}`, status: actual?.status },
        { status: 400 },
      );
    }

    return NextResponse.json({ receipt, status: 'rejected', outcome, note, noteEncrypted }, { status: 200 });
  } catch (error) {
    if (error instanceof AuthError) return authErrorResponse(error);
    if (error instanceof DeviceRouteError) return deviceErrorResponse(error);
    console.error('[SP] Reject proposal error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
