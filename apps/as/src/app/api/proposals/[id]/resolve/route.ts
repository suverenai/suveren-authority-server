import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, unauthorizedResponse, forbiddenResponse, authErrorResponse } from '@/lib/auth';
import { getProposal, casCommitDomain, casRejectDomain, refusePendingProposalAtomic, type ProposalOutcome } from '@/lib/proposal-store';
import { getAuthorization, getAuthzRevocation } from '@/lib/authz-store';
import { deadMandateError, mandateEndedFor } from '@/lib/proposal-mandate-state';
import { getGroupMember } from '@/lib/groups-store';
import { awaitingReconfirmation, reconfirmationMessage } from '@/lib/device-keys/approver-confirmation';
import { errorResponse } from '@/lib/error-envelope';
import { validateOutcomeNote } from '@/lib/proposal-outcome';
import { contentHashMismatch, validateShownHash, type NoteEncrypted } from '@/lib/proposal-content';
import { isV08, mandateVersionFor } from '@/lib/hap-version';
import { aboveCapApprovalsNeeded } from '@/lib/review-above-cap';
import { verifyDeviceDecisionFor, withDeviceDecision, type VerifiedDeviceDecision } from '@/lib/device-keys/decisions';
import { DeviceRouteError, deviceErrorResponse } from '@/lib/device-keys/errors';

/**
 * POST /api/proposals/{id}/resolve — commit or reject a proposal
 *
 * Body: { action: 'commit' | 'reject', domain: string, outcome?: 'rejected' |
 * 'change_needed' | 'replaced', note?: string, note_encrypted?: { ciphertext,
 * keys }, content_hash?: string, shown_hash?: string }
 *
 * `content_hash`, when sent, must
 * match what is stored (409 CONTENT_MISMATCH) — a defensive check that the
 * decision maker is looking at the same content this row carries. A
 * `change_needed` note may be `note_encrypted` instead of plaintext `note`
 * (G5) — see lib/proposal-outcome.ts.
 *
 * Optional `shown_hash`
 * (`sha256:<64 hex>`), accepted on both 'commit' and 'reject' and recorded on
 * the proposal — never compared to anything, never required. Malformed →
 * 400 MALFORMED_SHOWN_HASH. Omitted → unchanged (older gateway).
 *
 * `outcome`
 * and `note` are only meaningful for `action: 'reject'` — see
 * `lib/proposal-outcome.ts` for the validation rules (outcome defaults to
 * `rejected`; `note` required 1-500 chars only with `change_needed`). Either
 * field present with `action: 'commit'` is a 400, since a commit has no
 * outcome to record.
 *
 * v0.4 uniform authorization: every proposal belongs to a group (because
 * every attestation belongs to a group, including personal groups that are
 * auto-provisioned at registration). The caller MUST be an authenticated
 * member of the parent attestation's group and MUST hold the claimed domain.
 * The `if (meta?.groupId)` carve-out that used to exist for personal-mode
 * attestations has been removed — personal groups run through the same
 * checks as team groups.
 *
 * The `action === 'executed'` branch was removed in v0.4. The
 * committed → executed state transition is atomic with receipt issuance
 * in the receipt route, not a separate API call. A gateway that tries to
 * mark a proposal as executed directly will get a 400.
 */

export async function POST(request: NextRequest, props: { params: Promise<{ id: string }> }) {
  const params = await props.params;
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const body = (await request.json()) as {
      action: string;
      domain?: string;
      outcome?: unknown;
      note?: unknown;
      note_encrypted?: unknown;
      content_hash?: unknown;
      proposalContentHash?: unknown;
      shown_hash?: unknown;
      device_decision?: unknown;
    };
    const {
      action,
      domain,
      outcome: outcomeInput,
      note: noteInput,
      note_encrypted: noteEncryptedInput,
      content_hash: contentHashInput,
      shown_hash: shownHashInput,
    } = body;

    if (!action) {
      return NextResponse.json({ error: 'Missing required field: action' }, { status: 400 });
    }

    // Optional `shown_hash`,
    // accepted on both 'commit' and 'reject' — validated before anything
    // else touches the proposal.
    const shownHashResult = validateShownHash(shownHashInput);
    if (!shownHashResult.ok) {
      return errorResponse(400, shownHashResult.error);
    }

    // outcome/note only apply to a reject; a commit has nothing to record.
    if (action === 'commit' && (outcomeInput !== undefined || noteInput !== undefined || noteEncryptedInput !== undefined)) {
      return errorResponse(400, {
        code: 'INVALID_REQUEST',
        message: 'outcome, note, and note_encrypted are not accepted with action "commit"',
      });
    }

    // v0.4: reject the legacy 'executed' action. State transitions from
    // committed → executed happen inside the ticket route, atomic with
    // ticket issuance.
    if (action === 'executed') {
      return NextResponse.json(
        {
          error: 'Action "executed" is no longer accepted by the resolve endpoint. The committed → executed transition is atomic with ticket issuance in v0.4. Request a ticket via POST /api/as/ticket with the proposal_id instead.',
        },
        { status: 400 },
      );
    }

    if (action !== 'commit' && action !== 'reject') {
      return NextResponse.json(
        { error: 'action must be "commit" or "reject"' },
        { status: 400 },
      );
    }

    // action === 'reject' from here. Validate outcome/note before touching
    // the proposal so a bad body never gets closer to a state change.
    let rejectOutcome: ProposalOutcome = 'rejected';
    let rejectNote: string | undefined;
    let rejectNoteEncrypted: NoteEncrypted | undefined;
    if (action === 'reject') {
      const outcomeResult = validateOutcomeNote(outcomeInput, noteInput, noteEncryptedInput);
      if (!outcomeResult.ok) {
        return errorResponse(400, outcomeResult.error);
      }
      rejectOutcome = outcomeResult.outcome;
      rejectNote = outcomeResult.note;
      rejectNoteEncrypted = outcomeResult.noteEncrypted;
    }

    if (!domain) {
      return NextResponse.json({ error: 'Missing required field: domain' }, { status: 400 });
    }

    const proposal = await getProposal(params.id);
    if (!proposal) {
      return NextResponse.json({ error: 'Proposal not found' }, { status: 404 });
    }

    // v0.8 (Proposals, rules 7–8): the fingerprint is required, and a decision
    // on a decided proposal is PROPOSAL_ALREADY_DECIDED.
    const v08 = isV08(await mandateVersionFor(proposal.authorizationId));
    const contentMismatch = contentHashMismatch(proposal, body.proposalContentHash ?? contentHashInput, { required: v08, v08 });
    if (contentMismatch) {
      return errorResponse(409, contentMismatch);
    }

    if (proposal.status !== 'pending') {
      if (v08) return errorResponse(409, { code: 'PROPOSAL_ALREADY_DECIDED', message: `This proposal is already ${proposal.status}; a decision is not changed once made.` });
      return NextResponse.json({
        error: `Proposal is already ${proposal.status}`,
        status: proposal.status,
      }, { status: 400 });
    }

    // Verify claimed domain is one of the pending domains for this proposal
    if (!proposal.pendingDomains.includes(domain)) {
      return NextResponse.json({
        error: `Domain "${domain}" is not a pending commitment domain for this proposal`,
      }, { status: 400 });
    }

    // v0.4: Parent attestation validity check. The resolve endpoint must not
    // allow approvals against attestations that have been revoked or whose
    // TTL has elapsed. Without this, a revoked attestation could still have
    // its pending proposals approved — the approval would show up in audit
    // trails even though the attestation itself is no longer usable.

    const meta = await getAuthorization(proposal.authorizationId);
    if (!meta) {
      return NextResponse.json(
        { error: 'Parent attestation metadata not found' },
        { status: 404 },
      );
    }

    // Revocation/expiry gate ONLY a `commit` — committing issues a ticket and
    // must never run against a revoked/expired mandate. A `reject` is a
    // dismissal that executes nothing, so it MUST always be possible; otherwise a
    // proposal whose parent mandate was revoked is permanently stuck (it can
    // neither be committed nor rejected).
    if (action === 'commit') {
      const ended = await mandateEndedFor(proposal.authorizationId);
      if (ended) {
        const error = deadMandateError(ended);
        // Only someone who may decide this proposal closes it (a stranger who
        // guessed an id gets the same refusal and changes nothing).
        const member = meta.groupId ? await getGroupMember(meta.groupId, auth.userId) : null;
        if (member && (member.domains.includes(domain) || domain === auth.userId)) {
          await refusePendingProposalAtomic(proposal.id, error);
        }
        if (ended === 'revoked') {
          const revocation = await getAuthzRevocation(proposal.authorizationId);
          return errorResponse(403, { ...error, revokedAt: revocation?.revokedAt });
        }
        return errorResponse(403, error);
      }
    }

    // v0.4 uniform group check: every attestation has a group. If meta.groupId
    // is missing, it's a pre-refactor row that should have been purged.
    if (!meta.groupId) {
      return NextResponse.json(
        {
          error: 'Attestation has no group — this is a pre-v0.4 attestation that should have been purged',
        },
        { status: 500 },
      );
    }

    // Verify the authenticated user is a member of the parent attestation's
    // group and holds the claimed domain. This is the check that closes the
    // cross-user approval hole in personal mode: Alice cannot approve Bob's
    // personal proposals because she is not a member of Bob's personal group.
    const member = await getGroupMember(meta.groupId, auth.userId);
    if (!member) {
      if (v08) return errorResponse(403, { code: 'DECIDER_INVALID', message: 'You are not a signed decider for this proposal.' });
      return forbiddenResponse(`You are not a member of this attestation's group`);
    }
    // After a new root DID a team member decides nothing until the team admin confirms them again.
    if (await awaitingReconfirmation(meta.groupId, auth.userId)) {
      return errorResponse(403, { code: 'APPROVER_RECONFIRMATION_REQUIRED', message: await reconfirmationMessage(meta.groupId, auth.userId) });
    }
    // Personal-assignment model: a group member implicitly acts as their own
    // userId — named "domains" are legacy. Together with the pendingDomains
    // check above (line ~79), this lets an owner approve their own team
    // proposals while still closing the cross-user hole: a stranger's userId
    // is never in this proposal's pendingDomains, and they don't hold the
    // owner's userId, so they're rejected either way.
    if (!member.domains.includes(domain) && domain !== auth.userId) {
      return forbiddenResponse(
        `You cannot act as "${domain}" in this group. Your identity: ${auth.userId}` +
          (member.domains.length ? `; legacy domains: [${member.domains.join(', ')}]` : ''),
      );
    }

    // Device keys: a device-signed decision, verified here and stored in
    // the same transaction as the state change; flag off or a legacy caller without one: nothing.
    let deviceDecision: VerifiedDeviceDecision | null = null;
    try {
      deviceDecision = await verifyDeviceDecisionFor({ auth, body, proposal, kind: action === 'commit' ? 'commit' : 'reject' });
    } catch (e) {
      if (e instanceof DeviceRouteError) return deviceErrorResponse(e);
      throw e;
    }

    // Atomic CAS: both branches are guarded by status='pending' — a
    // concurrent commit/reject on the same proposal has exactly one winner
    // (C3, docs/conformance-detail.md).
    if (action === 'reject') {
      const cas = await withDeviceDecision(deviceDecision, (trx) => casRejectDomain(proposal.id, domain, auth.userId, rejectOutcome, rejectNote, rejectNoteEncrypted, shownHashResult.shownHash, trx));
      if (!cas.ok) {
          const actual = cas.actual;
        return NextResponse.json({ error: `Proposal is already ${actual?.status ?? 'unknown'}`, status: actual?.status }, { status: 400 });
      }
      return NextResponse.json({
        status: 'rejected',
        proposalId: proposal.id,
        rejectedBy: domain,
        outcome: rejectOutcome,
        note: rejectNote,
        noteEncrypted: rejectNoteEncrypted,
      });
    }

    // Commit. Group roles, rule 7: a proposal that also names above-cap approvers (a v0.8 `review` mandate above the team's cap)
    // is committed only once they approved too; until then the owner's commit is on file and the proposal stays pending.
    const approvalsNeeded = (proposal.pendingApprovers?.length ?? 0) > 0 ? await aboveCapApprovalsNeeded(proposal.authorizationId, meta, v08) : 1;
    const cas = await withDeviceDecision(deviceDecision, (trx) => casCommitDomain(proposal.id, domain, auth.userId, shownHashResult.shownHash, trx, approvalsNeeded));
    if (!cas.ok) {
      const actual = cas.actual;
      return NextResponse.json({ error: `Proposal is already ${actual?.status ?? 'unknown'}`, status: actual?.status }, { status: 400 });
    }
    const updated = cas.proposal;

    return NextResponse.json({
      status: updated.status,
      proposalId: updated.id,
      committedDomains: Object.keys(updated.committedBy),
      remainingDomains: updated.pendingDomains.filter(d => !(d in updated.committedBy)),
    });
  } catch (error) {
    if (error instanceof AuthError) return authErrorResponse(error);
    if (error instanceof DeviceRouteError) return deviceErrorResponse(error);
    console.error('[AS] Resolve proposal error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
