/**
 * RJ1 — "Reject or ask for a change" (docs/work-plan.md, Added 2026-10-11).
 * Contract: temp/briefs/rj-reject-brief.md "Contract → AS".
 *
 * A reject on either route (`/resolve` domain flow, `/reject` above-cap
 * approver flow) now carries an `outcome` (`rejected` | `change_needed` |
 * `replaced`, defaulting to `rejected`) and an optional `note`, validated by
 * `lib/proposal-outcome.ts`:
 *   - `note` is allowed ONLY alongside `change_needed`, where it is REQUIRED
 *     and must be 1-500 chars after trimming.
 *   - `outcome`/`note` on `action: 'commit'` (resolve route) is refused.
 *   - The `/reject` route's legacy `{ reason }` body keeps working, stored as
 *     `reason` with `outcome: 'rejected'` and no `note`; mixing `reason` with
 *     `outcome`/`note` is refused (the two shapes are not merged).
 * Every refusal uses the canonical error envelope (`errorResponse`, code
 * `INVALID_REQUEST`).
 *
 * Rows written before this field existed (and the two writers that still
 * never set it — member-side-effects.ts, authorizations/[id]/delete/route.ts
 * — because a side-effect reject has no human outcome choice to record) have
 * no `outcome` key. The AS does not inject one when reading: GET returns the
 * stored jsonb unchanged. `outcomeOf()` is the one helper that applies the
 * "no outcome -> rejected" default for a caller that wants the effective
 * outcome.
 */
import { describe, it, expect } from 'vitest';
import { NextRequest } from 'next/server';
import { newActor, newProfile, grant, propose, resolve, reject, code, nowSec, uid } from './harness';
import { GET as getProposalRoute } from '../../app/api/proposals/[id]/route';
import {
  getProposal,
  updateProposal,
  outcomeOf,
  type Proposal,
} from '../../lib/proposal-store';
import { validateOutcomeNote } from '../../lib/proposal-outcome';

// ─── lib/proposal-outcome.ts — pure validation ────────────────────────────────

describe('validateOutcomeNote', () => {
  it('defaults to rejected when outcome is omitted', () => {
    expect(validateOutcomeNote(undefined, undefined)).toEqual({ ok: true, outcome: 'rejected' });
  });

  it('accepts "replaced" with no note', () => {
    expect(validateOutcomeNote('replaced', undefined)).toEqual({ ok: true, outcome: 'replaced' });
  });

  it('accepts "rejected" explicitly, with no note', () => {
    expect(validateOutcomeNote('rejected', undefined)).toEqual({ ok: true, outcome: 'rejected' });
  });

  it('requires a note for change_needed', () => {
    const r = validateOutcomeNote('change_needed', undefined);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error.code).toBe('INVALID_REQUEST');
  });

  it('rejects a non-string note for change_needed', () => {
    expect(validateOutcomeNote('change_needed', 42).ok).toBe(false);
  });

  it('rejects an empty/whitespace-only note for change_needed', () => {
    expect(validateOutcomeNote('change_needed', '   ').ok).toBe(false);
  });

  it('rejects a note over 500 chars after trim for change_needed', () => {
    expect(validateOutcomeNote('change_needed', 'x'.repeat(501)).ok).toBe(false);
  });

  it('accepts a note exactly 500 chars after trim', () => {
    const note = 'x'.repeat(500);
    expect(validateOutcomeNote('change_needed', `  ${note}  `)).toEqual({ ok: true, outcome: 'change_needed', note });
  });

  it('trims the note before returning it', () => {
    expect(validateOutcomeNote('change_needed', '  Lower the discount  ')).toEqual({
      ok: true,
      outcome: 'change_needed',
      note: 'Lower the discount',
    });
  });

  it('rejects a note alongside outcome "rejected"', () => {
    expect(validateOutcomeNote('rejected', 'why though').ok).toBe(false);
  });

  it('rejects a note alongside outcome "replaced"', () => {
    expect(validateOutcomeNote('replaced', 'edited').ok).toBe(false);
  });

  it('rejects an unknown outcome value', () => {
    expect(validateOutcomeNote('maybe_later', undefined).ok).toBe(false);
  });

  it('rejects a non-string outcome', () => {
    expect(validateOutcomeNote(42, undefined).ok).toBe(false);
  });
});

// ─── outcomeOf — the "no outcome -> rejected" default-read ───────────────────

describe('outcomeOf', () => {
  it('is undefined for a proposal that was never rejected', () => {
    expect(outcomeOf({ rejectedBy: null, approverRejectedBy: undefined } as Proposal)).toBeUndefined();
  });

  it('reads an old domain-reject row (no outcome key) as rejected', () => {
    const p = { rejectedBy: { domain: 'owner', userId: 'alice', at: nowSec() }, approverRejectedBy: undefined } as Proposal;
    expect(outcomeOf(p)).toBe('rejected');
  });

  it('reads an old approver-reject row (no outcome key) as rejected', () => {
    const p = { rejectedBy: null, approverRejectedBy: { userId: 'bob', at: nowSec() } } as Proposal;
    expect(outcomeOf(p)).toBe('rejected');
  });

  it('prefers the stored outcome over the default', () => {
    const p = {
      rejectedBy: { domain: 'owner', userId: 'alice', at: nowSec(), outcome: 'change_needed' as const },
      approverRejectedBy: undefined,
    } as Proposal;
    expect(outcomeOf(p)).toBe('change_needed');
  });
});

// ─── Route-level fixtures ──────────────────────────────────────────────────────

async function reviewGrant() {
  const alice = await newActor('alice');
  const profile = await newProfile(alice.user.id, {});
  const authorizationId = await grant(alice, profile, { bounds: {}, commitmentMode: 'review' });
  return { alice, profile, authorizationId };
}

async function reviewProposal() {
  const g = await reviewGrant();
  const r = await propose(g.alice, g.authorizationId, g.profile);
  expect(r.status).toBe(201);
  return { ...g, proposalId: r.body.proposal.id as string };
}

async function approverProposal() {
  const g = await reviewGrant();
  const bob = await newActor('bob');
  const r = await propose(g.alice, g.authorizationId, g.profile, {
    pending_approvers: [g.alice.user.id, bob.user.id],
    created_by: g.alice.user.id,
  });
  return { ...g, bob, proposalId: r.body.proposal.id as string };
}

const status = async (id: string) => (await getProposal(id))?.status;

// ─── /resolve reject: outcome/note rules ──────────────────────────────────────

describe('resolve route reject: outcome/note validation (RJ1)', () => {
  it('no outcome -> defaults to rejected, no note, stored and returned', async () => {
    const { alice, proposalId } = await reviewProposal();
    const r = await resolve(alice, proposalId, 'reject');
    expect(r.status).toBe(200);
    expect(r.body.outcome).toBe('rejected');
    expect(r.body.note).toBeUndefined();
    const stored = await getProposal(proposalId);
    expect(stored?.rejectedBy?.outcome).toBe('rejected');
    expect(stored?.rejectedBy?.note).toBeUndefined();
  });

  it('change_needed with a valid note is stored (trimmed) and returned', async () => {
    const { alice, proposalId } = await reviewProposal();
    const r = await resolve(alice, proposalId, 'reject', 'owner', {
      outcome: 'change_needed',
      note: '  Lower the discount  ',
    });
    expect(r.status).toBe(200);
    expect(r.body.outcome).toBe('change_needed');
    expect(r.body.note).toBe('Lower the discount');
    const stored = await getProposal(proposalId);
    expect(stored?.rejectedBy?.outcome).toBe('change_needed');
    expect(stored?.rejectedBy?.note).toBe('Lower the discount');
  });

  it('replaced with no note is stored and returned', async () => {
    const { alice, proposalId } = await reviewProposal();
    const r = await resolve(alice, proposalId, 'reject', 'owner', { outcome: 'replaced' });
    expect(r.status).toBe(200);
    expect(r.body.outcome).toBe('replaced');
    const stored = await getProposal(proposalId);
    expect(stored?.rejectedBy?.outcome).toBe('replaced');
    expect(stored?.rejectedBy?.note).toBeUndefined();
  });

  it('REFUSES change_needed without a note (400 INVALID_REQUEST); proposal stays pending', async () => {
    const { alice, proposalId } = await reviewProposal();
    const r = await resolve(alice, proposalId, 'reject', 'owner', { outcome: 'change_needed' });
    expect(r.status).toBe(400);
    expect(code(r)).toBe('INVALID_REQUEST');
    expect(await status(proposalId)).toBe('pending');
  });

  it('REFUSES a note alongside outcome "rejected" (400)', async () => {
    const { alice, proposalId } = await reviewProposal();
    const r = await resolve(alice, proposalId, 'reject', 'owner', { outcome: 'rejected', note: 'why' });
    expect(r.status).toBe(400);
    expect(code(r)).toBe('INVALID_REQUEST');
    expect(await status(proposalId)).toBe('pending');
  });

  it('REFUSES an unknown outcome value (400)', async () => {
    const { alice, proposalId } = await reviewProposal();
    const r = await resolve(alice, proposalId, 'reject', 'owner', { outcome: 'maybe_later' });
    expect(r.status).toBe(400);
    expect(code(r)).toBe('INVALID_REQUEST');
    expect(await status(proposalId)).toBe('pending');
  });

  it('REFUSES outcome with action: commit (400); proposal stays pending', async () => {
    const { alice, proposalId } = await reviewProposal();
    const r = await resolve(alice, proposalId, 'commit', 'owner', { outcome: 'rejected' });
    expect(r.status).toBe(400);
    expect(code(r)).toBe('INVALID_REQUEST');
    expect(await status(proposalId)).toBe('pending');
  });

  it('REFUSES note with action: commit (400)', async () => {
    const { alice, proposalId } = await reviewProposal();
    const r = await resolve(alice, proposalId, 'commit', 'owner', { note: 'hello' });
    expect(r.status).toBe(400);
    expect(code(r)).toBe('INVALID_REQUEST');
    expect(await status(proposalId)).toBe('pending');
  });

  it('a valid commit (no outcome/note) is unaffected', async () => {
    const { alice, proposalId } = await reviewProposal();
    const r = await resolve(alice, proposalId, 'commit');
    expect(r.status).toBe(200);
    expect(await status(proposalId)).toBe('committed');
  });
});

// ─── /reject (above-cap approver path): outcome/note + legacy reason ─────────

describe('reject route: outcome/note validation + legacy { reason } (RJ1)', () => {
  it('no body -> defaults to outcome rejected, no note', async () => {
    const { alice, proposalId } = await approverProposal();
    const r = await reject(alice, proposalId);
    expect(r.status).toBe(200);
    expect(r.body.outcome).toBe('rejected');
    expect(r.body.note).toBeUndefined();
    const stored = await getProposal(proposalId);
    expect(stored?.approverRejectedBy?.outcome).toBe('rejected');
  });

  it('change_needed with a note is stored and returned', async () => {
    const { alice, proposalId } = await approverProposal();
    const r = await reject(alice, proposalId, undefined, { outcome: 'change_needed', note: 'Shorter' });
    expect(r.status).toBe(200);
    expect(r.body.outcome).toBe('change_needed');
    expect(r.body.note).toBe('Shorter');
    const stored = await getProposal(proposalId);
    expect(stored?.approverRejectedBy?.outcome).toBe('change_needed');
    expect(stored?.approverRejectedBy?.note).toBe('Shorter');
  });

  it('replaced with no note is stored and returned', async () => {
    const { alice, proposalId } = await approverProposal();
    const r = await reject(alice, proposalId, undefined, { outcome: 'replaced' });
    expect(r.status).toBe(200);
    expect(r.body.outcome).toBe('replaced');
    const stored = await getProposal(proposalId);
    expect(stored?.approverRejectedBy?.outcome).toBe('replaced');
  });

  it('REFUSES change_needed without a note (400); proposal stays pending', async () => {
    const { alice, proposalId } = await approverProposal();
    const r = await reject(alice, proposalId, undefined, { outcome: 'change_needed' });
    expect(r.status).toBe(400);
    expect(code(r)).toBe('INVALID_REQUEST');
    expect(await status(proposalId)).toBe('pending');
  });

  it('REFUSES an unknown outcome value (400)', async () => {
    const { alice, proposalId } = await approverProposal();
    const r = await reject(alice, proposalId, undefined, { outcome: 'nope' });
    expect(r.status).toBe(400);
    expect(code(r)).toBe('INVALID_REQUEST');
  });

  it('old-style { reason } body still works: outcome rejected, no note, reason stored on the receipt and the row', async () => {
    const { alice, proposalId } = await approverProposal();
    const r = await reject(alice, proposalId, 'Not authorized');
    expect(r.status).toBe(200);
    expect(r.body.outcome).toBe('rejected');
    expect(r.body.note).toBeUndefined();
    expect(r.body.receipt.reason).toBe('Not authorized');
    const stored = await getProposal(proposalId);
    expect(stored?.approverRejectedBy?.outcome).toBe('rejected');
    expect(stored?.approverRejectedBy?.reason).toBe('Not authorized');
    expect(stored?.approverRejectedBy?.note).toBeUndefined();
  });

  it('REFUSES combining the legacy reason with outcome/note (400); the two shapes are not merged', async () => {
    const { alice, proposalId } = await approverProposal();
    const r = await reject(alice, proposalId, 'old style', { outcome: 'change_needed', note: 'x' });
    expect(r.status).toBe(400);
    expect(code(r)).toBe('INVALID_REQUEST');
    expect(await status(proposalId)).toBe('pending');
  });
});

// ─── Old rows (no outcome key) are read as rejected ───────────────────────────

describe('old rows without an outcome key are read as rejected', () => {
  it('a domain rejectedBy row with no outcome (pre-RJ1 shape, or member-side-effects.ts\' auto-reject): ' +
     'GET returns it unchanged (no synthesized outcome), but it is still rejected', async () => {
    const { alice, proposalId } = await reviewProposal();
    const before = await getProposal(proposalId);
    await updateProposal({
      ...before!,
      status: 'rejected',
      rejectedBy: { domain: 'owner', userId: alice.user.id, at: nowSec() }, // no outcome
    });
    const stored = await getProposal(proposalId);
    expect(stored?.status).toBe('rejected');
    expect(stored?.rejectedBy?.outcome).toBeUndefined();
    expect(outcomeOf(stored!)).toBe('rejected');
  });

  it('an approverRejectedBy row with no outcome (matches authorizations/[id]/delete/route.ts today): same reading', async () => {
    const { alice, proposalId } = await approverProposal();
    const before = await getProposal(proposalId);
    await updateProposal({
      ...before!,
      status: 'rejected',
      approverRejectedBy: { userId: alice.user.id, reason: 'Authority deleted', at: nowSec() }, // no outcome
    });
    const stored = await getProposal(proposalId);
    expect(stored?.status).toBe('rejected');
    expect(stored?.approverRejectedBy?.outcome).toBeUndefined();
    expect(outcomeOf(stored!)).toBe('rejected');
  });
});

// ─── GET /api/proposals/:id returns outcome/note unchanged ───────────────────

function getReq(url: string, apiKey: string): NextRequest {
  return new NextRequest(url, { method: 'GET', headers: { 'X-API-Key': apiKey } });
}

describe('GET /api/proposals/:id returns outcome/note unchanged', () => {
  it('after a change_needed reject, GET carries outcome + note through verbatim', async () => {
    const { alice, proposalId } = await reviewProposal();
    await resolve(alice, proposalId, 'reject', 'owner', { outcome: 'change_needed', note: 'Other recipient' });

    const res = await getProposalRoute(getReq(`http://localhost/api/proposals/${proposalId}`, alice.apiKey), {
      params: Promise.resolve({ id: proposalId }),
    });
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.proposal.rejectedBy.outcome).toBe('change_needed');
    expect(body.proposal.rejectedBy.note).toBe('Other recipient');
  });

  it('an unknown proposal id is a 404', async () => {
    const { alice } = await reviewGrant();
    const res = await getProposalRoute(getReq(`http://localhost/api/proposals/${uid('nope')}`, alice.apiKey), {
      params: Promise.resolve({ id: uid('nope') }),
    });
    expect(res.status).toBe(404);
  });
});
