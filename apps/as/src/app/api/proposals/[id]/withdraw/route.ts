/**
 * POST /api/proposals/[id]/withdraw — the proposal's own creator withdraws
 * their still-pending proposal (suveren-gateway#119).
 *
 * Why this exists and isn't just "send a reject": `POST /api/proposals/
 * [id]/reject` requires the caller to be in `pendingApprovers` — and TR5
 * (content/0.7/review.md "Group roles…", rule 4; docs/architecture.md §3.3)
 * deliberately EXCLUDES the proposer from their own above-cap approver set,
 * so the proposer has no way to end their own proposal through that route.
 * `POST /api/proposals/[id]/resolve` has the same shape problem for the
 * domain flow (requires a claimed `domain` the caller holds). A withdrawal
 * is neither an approver's nor a domain owner's decision — it is the
 * proposer declining to pursue their own action — so it gets its own route
 * and its own `withdrawn_by` column (migration 013) rather than being
 * folded into either existing one.
 *
 * Auth: requireAuth. Caller must be the proposal's creator — the SAME
 * ownership check `GET /api/proposals/:id` already uses: the parent
 * authorization's owner (`record.createdBy`) OR the proposal's own
 * `createdBy` (today the gateway always sets the latter to the former, but
 * the check accepts either, matching that route and `getCommittedProposals`'s
 * documented ownership rule). Anyone else gets 403.
 *
 * Body (all optional): `{ note?: string, note_encrypted?: { ciphertext,
 * keys }, content_hash?: string, shown_hash?: string }`. `note`/
 * `note_encrypted` are mutually exclusive (same rule as every other decision
 * route in this file); `content_hash`, when sent, must match what is stored
 * (409 `CONTENT_MISMATCH`) — the same defensive fingerprint check reject/
 * resolve/approve already apply. `shown_hash` (AU10 phase B) is recorded
 * under the proposer's own key (`shownHashKey('proposer', userId)`).
 *
 * A withdrawn proposal can never be approved or ticketed afterward: status
 * flips to 'rejected' via the same CAS-on-'pending' shape every other
 * terminal transition here uses (`casWithdraw`), so a concurrent approve has
 * exactly one winner, and a later ticket request against it is refused by
 * the ticket route's existing `proposal.status === 'rejected'` check
 * (`PROPOSAL_REJECTED`, 403).
 *
 * Returns: `{ status: 'rejected', proposalId, withdrawnBy: { userId, at } }`.
 */

import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, unauthorizedResponse, forbiddenResponse, authErrorResponse } from '@/lib/auth';
import { getProposal, casWithdraw } from '@/lib/proposal-store';
import { getAuthorization } from '@/lib/authz-store';
import { errorResponse } from '@/lib/error-envelope';
import { contentHashMismatch, validateShownHash, validateNoteEncrypted, type NoteEncrypted } from '@/lib/proposal-content';
import { isV08, mandateVersionFor } from '@/lib/hap-version';
import { verifyDeviceDecisionFor, withDeviceDecision, type VerifiedDeviceDecision } from '@/lib/device-keys/decisions';
import { DeviceRouteError, deviceErrorResponse } from '@/lib/device-keys/errors';

export async function POST(request: NextRequest, props: { params: Promise<{ id: string }> }) {
  const params = await props.params;
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const proposalId = params.id;

    const body = (await request.json().catch(() => ({}))) as {
      note?: unknown;
      note_encrypted?: unknown;
      content_hash?: unknown;
      proposalContentHash?: unknown;
      shown_hash?: unknown;
      device_decision?: unknown;
    };

    const shownHashResult = validateShownHash(body.shown_hash);
    if (!shownHashResult.ok) {
      return errorResponse(400, shownHashResult.error);
    }

    const hasNote = body.note !== undefined;
    const hasNoteEncrypted = body.note_encrypted !== undefined;
    if (hasNote && hasNoteEncrypted) {
      return errorResponse(400, {
        code: 'INVALID_REQUEST',
        message: 'note and note_encrypted are mutually exclusive — send one or the other',
        field: 'note',
      });
    }

    let note: string | undefined;
    let noteEncrypted: NoteEncrypted | undefined;
    if (hasNoteEncrypted) {
      const r = validateNoteEncrypted(body.note_encrypted);
      if (!r.ok) return errorResponse(400, r.error);
      noteEncrypted = r.note;
    } else if (hasNote) {
      if (typeof body.note !== 'string') {
        return errorResponse(400, { code: 'INVALID_REQUEST', message: 'note must be a string', field: 'note' });
      }
      const trimmed = body.note.trim();
      if (trimmed.length < 1 || trimmed.length > 500) {
        return errorResponse(400, {
          code: 'INVALID_REQUEST',
          message: 'note must be 1-500 chars after trimming',
          field: 'note',
          actual: trimmed.length,
        });
      }
      note = trimmed;
    }

    const proposal = await getProposal(proposalId);
    if (!proposal) {
      return NextResponse.json({ error: 'Proposal not found' }, { status: 404 });
    }

    // Withdrawing is not a decision (Proposals, rule 7): the fingerprint is
    // optional here even under v0.8; present and different still refuses.
    const v08 = isV08(await mandateVersionFor(proposal.authorizationId));
    const contentMismatch = contentHashMismatch(proposal, body.proposalContentHash ?? body.content_hash, { v08 });
    if (contentMismatch) {
      return errorResponse(409, contentMismatch);
    }

    // Ownership: same rule GET /api/proposals/:id uses for isOwner/isCreator
    // — the parent authorization's owner OR the proposal's own createdBy.
    const record = await getAuthorization(proposal.authorizationId);
    const isOwner = record?.createdBy === auth.userId;
    const isCreator = proposal.createdBy === auth.userId;
    if (!isOwner && !isCreator) {
      return forbiddenResponse('Only the proposal\'s own creator may withdraw it');
    }

    if (proposal.status !== 'pending') {
      if (v08) return errorResponse(409, { code: 'PROPOSAL_ALREADY_DECIDED', message: `This proposal is already ${proposal.status}.` });
      return NextResponse.json(
        { error: `Proposal is already ${proposal.status}`, status: proposal.status },
        { status: 400 },
      );
    }

    // Device keys: a device-signed decision, verified here and stored in
    // the same transaction as the state change; flag off or a legacy caller without one: nothing.
    let deviceDecision: VerifiedDeviceDecision | null = null;
    try {
      deviceDecision = await verifyDeviceDecisionFor({ auth, body, proposal, kind: 'withdraw' });
    } catch (e) {
      if (e instanceof DeviceRouteError) return deviceErrorResponse(e);
      throw e;
    }

    // Atomic CAS: guarded by status='pending' — a concurrent approve racing
    // this withdraw has exactly one winner (same C3/C4 shape every other
    // terminal transition here uses).
    const cas = await withDeviceDecision(deviceDecision, (trx) => casWithdraw(proposalId, auth.userId, note, noteEncrypted, shownHashResult.shownHash, trx));
    if (!cas.ok) {
      const actual = cas.actual;
      return NextResponse.json(
        { error: `Proposal is already ${actual?.status ?? 'unknown'}`, status: actual?.status },
        { status: 400 },
      );
    }
    const updated = cas.proposal;

    return NextResponse.json(
      { status: 'rejected', proposalId: updated.id, withdrawnBy: updated.withdrawnBy },
      { status: 200 },
    );
  } catch (error) {
    if (error instanceof AuthError) return authErrorResponse(error);
    if (error instanceof DeviceRouteError) return deviceErrorResponse(error);
    console.error('[AS] Withdraw proposal error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
