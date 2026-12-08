/**
 * SEAM 2 — proposal state transitions.
 *
 * Allowed:   pending → committed → executed
 *            pending → rejected
 *            pending → expired      (derived on read once expiresAt has passed)
 * Everything else is refused, and a proposal only ever takes ONE of the paths:
 * two concurrent transitions on the same proposal → exactly one wins.
 *
 * Store level: createProposal / getProposal / updateProposal /
 * executeProposalAtomic (the committed → executed CAS the receipt route relies
 * on). Route level: /api/proposals/[id]/resolve (domain flow),
 * /approve + /reject (above-cap approver flow) and the receipt route's
 * consumption of a committed proposal.
 *
 * KNOWN VIOLATIONS (reported to the lead, 2026-09-30): see the `it.fails`
 * cases at the bottom. The resolve/approve/reject routes do
 * getProposal → check status → updateProposal with no compare-and-set, so two
 * concurrent transitions can BOTH be answered 200 (e.g. "committed" to one
 * caller and "rejected" to the other, last write wins). This is true on Redis
 * today, not only in memory. `it.fails` asserts the intended contract and is
 * expected to fail until fixed; when it starts passing, vitest reports it as a
 * failure — flip it to `it` then (via the lead, see README).
 */
import { describe, it, expect } from 'vitest';
import { newActor, newProfile, grant, propose, resolve, approve, reject, ticket, listProposals, code, nowSec, uid } from './harness';
import {
  createProposal,
  getProposal,
  updateProposal,
  executeProposalAtomic,
  refuseProposalAtomic,
  type Proposal,
} from '../../lib/proposal-store';
import { mintAuthorizationId } from '../../lib/authz-store';
import { getAttestationReceipts, getWindowedConsumption } from '../../lib/receipts-store';
import { setProfileConfig } from '../../lib/profile-config-store';

type NewProposal = Parameters<typeof createProposal>[0];

function draft(overrides: Partial<NewProposal> = {}): NewProposal {
  return {
    authorizationId: mintAuthorizationId(),
    profileId: 'community/u/p',
    path: 'community/u/p',
    pendingDomains: ['owner'],
    tool: 'pay__charge',
    toolArgs: { amount: 5, to: 'acme' },
    executionContext: { amount: 5 },
    expiresAt: nowSec() + 3600,
    ...overrides,
  };
}

async function stored(overrides: Partial<NewProposal> = {}, status?: Proposal['status']): Promise<Proposal> {
  const p = await createProposal(draft(overrides));
  if (status) await updateProposal({ ...p, status });
  return (await getProposal(p.id))!;
}

// ─── Store level ──────────────────────────────────────────────────────────────

describe('proposal-store: create and read', () => {
  it('a new proposal is pending with empty decision fields and reads back', async () => {
    const d = draft({ pendingApprovers: ['bob', 'carol'], createdBy: 'alice' });
    const p = await createProposal(d);
    expect(p).toMatchObject({ ...d, status: 'pending', committedBy: {}, rejectedBy: null, executionResult: null, approvedBy: {} });
    expect(await getProposal(p.id)).toEqual(p);
  });

  it('ids are unique across creates', async () => {
    const ids = await Promise.all(Array.from({ length: 20 }, () => createProposal(draft()).then(p => p.id)));
    expect(new Set(ids).size).toBe(20);
  });

  it('unknown id reads as null', async () => {
    expect(await getProposal(uid('nope'))).toBeNull();
  });

  it('updateProposal persists a status change', async () => {
    const p = await stored({}, 'committed');
    expect(p.status).toBe('committed');
  });

  it('a pending proposal past its deadline reads as expired', async () => {
    const p = await stored({ expiresAt: nowSec() - 1 });
    expect(p.status).toBe('expired');
  });
});

describe('proposal-store: executeProposalAtomic (committed → executed CAS)', () => {
  it('committed → executed succeeds once and persists', async () => {
    const p = await stored({}, 'committed');
    const r = await executeProposalAtomic(p.id);
    expect(r.ok).toBe(true);
    expect((await getProposal(p.id))?.status).toBe('executed');
  });

  it('REFUSES a second execute (not_committed / executed)', async () => {
    const p = await stored({}, 'committed');
    await executeProposalAtomic(p.id);
    expect(await executeProposalAtomic(p.id)).toEqual({ ok: false, reason: 'not_committed', actualStatus: 'executed' });
  });

  it('REFUSES to execute a pending proposal', async () => {
    const p = await stored();
    expect(await executeProposalAtomic(p.id)).toEqual({ ok: false, reason: 'not_committed', actualStatus: 'pending' });
    expect((await getProposal(p.id))?.status).toBe('pending');
  });

  it('REFUSES to execute a rejected proposal', async () => {
    const p = await stored({}, 'rejected');
    expect(await executeProposalAtomic(p.id)).toEqual({ ok: false, reason: 'not_committed', actualStatus: 'rejected' });
  });

  it('REFUSES to execute an expired proposal', async () => {
    const p = await stored({ expiresAt: nowSec() - 1 });
    expect(await executeProposalAtomic(p.id)).toEqual({ ok: false, reason: 'not_committed', actualStatus: 'expired' });
  });

  it('REFUSES an unknown id (not_found)', async () => {
    expect(await executeProposalAtomic(uid('nope'))).toEqual({ ok: false, reason: 'not_found' });
  });

  // In memory this CAS is synchronous, so it cannot race today. Against
  // Postgres each call is a round-trip: only a conditional UPDATE … WHERE
  // status = 'committed' (or a row lock) keeps it to one winner.
  it('parallel executes on one committed proposal → exactly one ok', async () => {
    const p = await stored({}, 'committed');
    const rs = await Promise.all(Array.from({ length: 8 }, () => executeProposalAtomic(p.id)));
    expect(rs.filter(r => r.ok)).toHaveLength(1);
    expect(rs.filter(r => !r.ok && r.reason === 'not_committed' && r.actualStatus === 'executed')).toHaveLength(7);
  });
});

// 2026-10-12 fix: the committed→executed CAS used to run BEFORE the ticket
// route's cumulative/bounds checks, so a bound refusal discovered there left
// the proposal permanently 'executed' though no ticket was ever issued and
// nothing ran. `refuseProposalAtomic` is the committed→refused counterpart
// the route now uses for that case — same CAS shape as executeProposalAtomic
// above, same guarantees.
describe('proposal-store: refuseProposalAtomic (committed → refused CAS)', () => {
  it('committed → refused succeeds once and persists the reason', async () => {
    const p = await stored({}, 'committed');
    const r = await refuseProposalAtomic(p.id, { code: 'CUMULATIVE_LIMIT_EXCEEDED', message: 'over the daily cap' });
    expect(r.ok).toBe(true);
    const after = await getProposal(p.id);
    expect(after?.status).toBe('refused');
    expect(after?.refusal).toMatchObject({ code: 'CUMULATIVE_LIMIT_EXCEEDED', message: 'over the daily cap' });
    expect(after?.refusal?.at).toBeTypeOf('number');
  });

  it('REFUSES to refuse an already-executed proposal; it stays executed, untouched', async () => {
    const p = await stored({}, 'committed');
    await executeProposalAtomic(p.id);
    expect(await refuseProposalAtomic(p.id, { code: 'X', message: 'x' }))
      .toEqual({ ok: false, reason: 'not_committed', actualStatus: 'executed' });
    expect((await getProposal(p.id))?.status).toBe('executed');
  });

  it('REFUSES a second refuse (not_committed / refused)', async () => {
    const p = await stored({}, 'committed');
    await refuseProposalAtomic(p.id, { code: 'A', message: 'first' });
    expect(await refuseProposalAtomic(p.id, { code: 'B', message: 'second' }))
      .toEqual({ ok: false, reason: 'not_committed', actualStatus: 'refused' });
  });

  it('a refused proposal can never move to executed', async () => {
    const p = await stored({}, 'committed');
    await refuseProposalAtomic(p.id, { code: 'A', message: 'first' });
    expect(await executeProposalAtomic(p.id)).toEqual({ ok: false, reason: 'not_committed', actualStatus: 'refused' });
    expect((await getProposal(p.id))?.status).toBe('refused');
  });

  it('REFUSES an unknown id (not_found)', async () => {
    expect(await refuseProposalAtomic(uid('nope'), { code: 'X', message: 'x' })).toEqual({ ok: false, reason: 'not_found' });
  });

  it('parallel refuses on one committed proposal → exactly one ok', async () => {
    const p = await stored({}, 'committed');
    const rs = await Promise.all(
      Array.from({ length: 8 }, (_, i) => refuseProposalAtomic(p.id, { code: 'X', message: `attempt ${i}` })),
    );
    expect(rs.filter(r => r.ok)).toHaveLength(1);
    expect(rs.filter(r => !r.ok && r.reason === 'not_committed' && r.actualStatus === 'refused')).toHaveLength(7);
  });
});

// ─── Route level ──────────────────────────────────────────────────────────────

async function reviewGrant() {
  const alice = await newActor('alice');
  const profile = await newProfile(alice.user.id, {
    charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
  });
  const authorizationId = await grant(alice, profile, { bounds: { charge_daily_max: 10 }, commitmentMode: 'review' });
  return { alice, profile, authorizationId };
}

async function reviewProposal() {
  const g = await reviewGrant();
  const r = await propose(g.alice, g.authorizationId, g.profile);
  expect(r.status).toBe(201);
  return { ...g, proposalId: r.body.proposal.id as string };
}

const status = async (id: string) => (await getProposal(id))?.status;

describe('resolve route: domain commit / reject', () => {
  it('commit → committed', async () => {
    const { alice, proposalId } = await reviewProposal();
    const r = await resolve(alice, proposalId, 'commit');
    expect(r.status).toBe(200);
    expect(await status(proposalId)).toBe('committed');
  });

  it('REFUSES reject after commit; stays committed', async () => {
    const { alice, proposalId } = await reviewProposal();
    await resolve(alice, proposalId, 'commit');
    const r = await resolve(alice, proposalId, 'reject');
    expect(r.status).toBe(400);
    expect(await status(proposalId)).toBe('committed');
  });

  it('REFUSES commit after reject (approve-after-reject); stays rejected', async () => {
    const { alice, proposalId } = await reviewProposal();
    expect((await resolve(alice, proposalId, 'reject')).status).toBe(200);
    const r = await resolve(alice, proposalId, 'commit');
    expect(r.status).toBe(400);
    expect(await status(proposalId)).toBe('rejected');
  });

  it('REFUSES a double commit', async () => {
    const { alice, proposalId } = await reviewProposal();
    await resolve(alice, proposalId, 'commit');
    expect((await resolve(alice, proposalId, 'commit')).status).toBe(400);
  });

  it('REFUSES resolve on an expired proposal', async () => {
    const { alice, authorizationId, profile } = await reviewGrant();
    const p = await createProposal(draft({ authorizationId, profileId: profile.id, expiresAt: nowSec() - 1 }));
    const r = await resolve(alice, p.id, 'commit');
    expect(r.status).toBe(400);
    expect(await status(p.id)).toBe('expired');
  });

  it('REFUSES resolve on an executed proposal', async () => {
    const { alice, proposalId } = await reviewProposal();
    await resolve(alice, proposalId, 'commit');
    await executeProposalAtomic(proposalId);
    expect((await resolve(alice, proposalId, 'reject')).status).toBe(400);
    expect(await status(proposalId)).toBe('executed');
  });

  it('REFUSES the retired "executed" action', async () => {
    const { alice, proposalId } = await reviewProposal();
    expect((await resolve(alice, proposalId, 'executed')).status).toBe(400);
    expect(await status(proposalId)).toBe('pending');
  });

  it('REFUSES a stranger (not a member of the grant\'s group); stays pending', async () => {
    const { proposalId } = await reviewProposal();
    const mallory = await newActor('mallory');
    const r = await resolve(mallory, proposalId, 'commit');
    expect(r.status).toBe(403);
    expect(await status(proposalId)).toBe('pending');
  });

  it('REFUSES a domain that is not pending on the proposal', async () => {
    const { alice, proposalId } = await reviewProposal();
    expect((await resolve(alice, proposalId, 'commit', 'finance')).status).toBe(400);
    expect(await status(proposalId)).toBe('pending');
  });

  it('REFUSES an unknown proposal (404)', async () => {
    const { alice } = await reviewGrant();
    expect((await resolve(alice, uid('nope'), 'commit')).status).toBe(404);
  });
});

describe('receipt route consumes a committed proposal exactly once', () => {
  const body = (g: { authorizationId: string; profile: Awaited<ReturnType<typeof newProfile>> }, proposalId: string) => ({
    authorizationId: g.authorizationId,
    profile: g.profile,
    proposalId,
    idempotencyKey: null,
    toolArgs: { amount: 5 },
    executionContext: { amount: 5 },
  });

  it('REFUSES a ticket for a pending proposal (PROPOSAL_NOT_APPROVED)', async () => {
    const g = await reviewProposal();
    const r = await ticket(g.alice, body(g, g.proposalId));
    expect(code(r)).toBe('PROPOSAL_NOT_APPROVED');
    expect(await status(g.proposalId)).toBe('pending');
  });

  it('REFUSES a ticket for a rejected proposal (PROPOSAL_REJECTED)', async () => {
    const g = await reviewProposal();
    await resolve(g.alice, g.proposalId, 'reject');
    expect(code(await ticket(g.alice, body(g, g.proposalId)))).toBe('PROPOSAL_REJECTED');
  });

  it('REFUSES a ticket without a proposal on a review grant (PROPOSAL_REQUIRED)', async () => {
    const g = await reviewGrant();
    const r = await ticket(g.alice, { authorizationId: g.authorizationId, profile: g.profile });
    expect(code(r)).toBe('PROPOSAL_REQUIRED');
  });

  it('committed → one ticket; the proposal is executed; a replay returns the same ticket', async () => {
    const g = await reviewProposal();
    await resolve(g.alice, g.proposalId, 'commit');
    const first = await ticket(g.alice, body(g, g.proposalId));
    expect(first.status).toBe(201);
    expect(first.body.ticket.proposalId).toBe(g.proposalId);
    expect(await status(g.proposalId)).toBe('executed');
    const replay = await ticket(g.alice, body(g, g.proposalId));
    expect(replay.status).toBe(200);
    expect(replay.body.ticket.id).toBe(first.body.ticket.id);
    expect(await getAttestationReceipts(g.authorizationId)).toHaveLength(1);
  });

  it('parallel tickets on one committed proposal → exactly one ticket is ever issued', async () => {
    const g = await reviewProposal();
    await resolve(g.alice, g.proposalId, 'commit');
    const rs = await Promise.all(Array.from({ length: 6 }, () => ticket(g.alice, body(g, g.proposalId))));
    const fresh = rs.filter(r => r.status === 201);
    expect(fresh).toHaveLength(1);
    // Losers either replay the same ticket (200) or are hard-stopped (409);
    // none may carry a DIFFERENT ticket.
    for (const r of rs) {
      if (r.status === 200) expect(r.body.ticket.id).toBe(fresh[0].body.ticket.id);
      else if (r.status !== 201) expect(code(r)).toBe('PROPOSAL_ALREADY_EXECUTED');
    }
    expect(await getAttestationReceipts(g.authorizationId)).toHaveLength(1);
  });
});

// Live bug, demo gateway log 2026-10-12: "Auto-exec proposal 4a0de6460d47:
// SP rejected receipt — Cumulative daily count (3) exceeds
// setup_daily_max=2" — then check-pending-commitments told the agent the
// proposal "was approved and has already been EXECUTED ... the gateway did
// not retain its output", though NOTHING ran. Cause: the ticket route did
// the atomic committed→executed transition BEFORE the cumulative/bounds
// checks, so the proposal was left `executed` despite the ticket being
// refused. Fixed by moving the transition after those checks and adding a
// `refused` terminal status for exactly this case (see route.ts and
// refuseProposalAtomic above). RED against the pre-fix route (status reads
// 'executed', refusal is undefined); GREEN against the fix.
describe('receipt route: a bound refusal marks the proposal REFUSED, never EXECUTED (2026-10-12 fix)', () => {
  async function reviewGrantWithCap(cap: number) {
    const alice = await newActor('alice');
    const profile = await newProfile(alice.user.id, {
      charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
    });
    const authorizationId = await grant(alice, profile, { bounds: { charge_daily_max: cap }, commitmentMode: 'review' });
    return { alice, profile, authorizationId };
  }

  async function proposeCommitTicket(g: Awaited<ReturnType<typeof reviewGrantWithCap>>) {
    const r = await propose(g.alice, g.authorizationId, g.profile);
    expect(r.status).toBe(201);
    const proposalId = r.body.proposal.id as string;
    expect((await resolve(g.alice, proposalId, 'commit')).status).toBe(200);
    const t = await ticket(g.alice, {
      authorizationId: g.authorizationId,
      profile: g.profile,
      proposalId,
      idempotencyKey: null,
      toolArgs: { amount: 5 },
      executionContext: { amount: 5 },
    });
    return { proposalId, t };
  }

  it('setup_daily_max=2: a 3rd approved proposal is refused by the bound — status REFUSED (not executed); count stays at the cap', async () => {
    const g = await reviewGrantWithCap(2);
    const first = await proposeCommitTicket(g);
    expect(first.t.status).toBe(201);
    expect(await status(first.proposalId)).toBe('executed');
    const second = await proposeCommitTicket(g);
    expect(second.t.status).toBe(201);
    expect(await status(second.proposalId)).toBe('executed');

    const third = await proposeCommitTicket(g);
    expect(third.t.status).toBe(403);
    expect(code(third.t)).toBe('CUMULATIVE_LIMIT_EXCEEDED');

    // The bug: this used to read 'executed' here, though no ticket was ever issued.
    const p = await getProposal(third.proposalId);
    expect(p?.status).toBe('refused');
    expect(p?.status).not.toBe('executed');
    expect(p?.refusal).toMatchObject({ code: 'CUMULATIVE_LIMIT_EXCEEDED' });
    expect(p?.refusal?.message).toMatch(/charge_daily_max/);

    // The refused attempt consumed nothing — exactly 2 receipts, exactly 2 counted.
    expect((await getWindowedConsumption(g.alice.group.id, g.profile.id, 'charge')).daily.count).toBe(2);
    expect(await getAttestationReceipts(g.authorizationId)).toHaveLength(2);
  });

  it('a refused proposal can never be executed: a ticket request for it returns 409 PROPOSAL_REFUSED, unchanged', async () => {
    const g = await reviewGrantWithCap(1);
    const first = await proposeCommitTicket(g);
    expect(first.t.status).toBe(201);
    const second = await proposeCommitTicket(g);
    expect(second.t.status).toBe(403);
    expect(await status(second.proposalId)).toBe('refused');

    const retry = await ticket(g.alice, {
      authorizationId: g.authorizationId,
      profile: g.profile,
      proposalId: second.proposalId,
      idempotencyKey: null,
      toolArgs: { amount: 5 },
      executionContext: { amount: 5 },
    });
    expect(retry.status).toBe(409);
    expect(code(retry)).toBe('PROPOSAL_REFUSED');
    expect(await status(second.proposalId)).toBe('refused');
    expect(await getAttestationReceipts(g.authorizationId)).toHaveLength(1);
  });

  it('a refused proposal appears in neither the 7-day committed nor rejected list', async () => {
    const g = await reviewGrantWithCap(0);
    const r = await proposeCommitTicket(g);
    expect(r.t.status).toBe(403);
    expect(await status(r.proposalId)).toBe('refused');

    const committed = await listProposals(g.alice, 'status=committed');
    expect((committed.body.proposals as Array<{ id: string }>).some(p => p.id === r.proposalId)).toBe(false);
    const rejected = await listProposals(g.alice, 'status=rejected');
    expect((rejected.body.proposals as Array<{ id: string }>).some(p => p.id === r.proposalId)).toBe(false);
  });
});

describe('approve / reject routes: above-cap approver flow', () => {
  /**
   * TR5 (content/0.7/review.md "Group roles…", rule 4): alice is both the
   * proposer AND, legitimately, one of the team's configured approvers (she
   * may still clear bob's or carol's above-cap actions — only her OWN is
   * off-limits). `approvals: 2` on alice's own group/profile (the default
   * is 1 — see profile-config-store.ts) makes the set satisfiable only by
   * bob + carol together, since alice's own approve attempt always refuses
   * regardless of her being in `pendingApprovers`.
   */
  async function approverProposal() {
    const g = await reviewGrant();
    const bob = await newActor('bob');
    const carol = await newActor('carol');
    await setProfileConfig(g.alice.group.id, g.profile.id, {
      approvers: [g.alice.user.id, bob.user.id, carol.user.id],
      approvals: 2,
    });
    const r = await propose(g.alice, g.authorizationId, g.profile, {
      pending_approvers: [g.alice.user.id, bob.user.id, carol.user.id],
      created_by: g.alice.user.id,
    });
    return { ...g, bob, carol, proposalId: r.body.proposal.id as string };
  }

  it('first approval keeps it pending; the second (distinct, non-proposer) approval commits it', async () => {
    const { bob, carol, proposalId } = await approverProposal();
    const a = await approve(bob, proposalId);
    expect(a.status).toBe(200);
    expect(a.body.status).toBe('pending');
    const b = await approve(carol, proposalId);
    expect(b.status).toBe(200);
    expect(await status(proposalId)).toBe('committed');
    expect(Object.keys((await getProposal(proposalId))!.approvedBy!).sort()).toEqual([bob.user.id, carol.user.id].sort());
  });

  it('REFUSES a double approval by the same approver; the first approval is kept', async () => {
    const { bob, proposalId } = await approverProposal();
    const first = await approve(bob, proposalId);
    const second = await approve(bob, proposalId);
    expect(second.status).toBe(400);
    const p = await getProposal(proposalId);
    expect(p?.approvedBy?.[bob.user.id]?.receiptId).toBe(first.body.receipt.id);
    expect(p?.status).toBe('pending');
  });

  it('REFUSES an approval from someone not in pendingApprovers', async () => {
    const { proposalId } = await approverProposal();
    const mallory = await newActor('mallory');
    expect((await approve(mallory, proposalId)).status).toBe(403);
    expect((await getProposal(proposalId))?.approvedBy).toEqual({});
  });

  it('TR5: REFUSES the proposer approving their own above-cap action, even though they are in pendingApprovers', async () => {
    const { alice, proposalId } = await approverProposal();
    const r = await approve(alice, proposalId);
    expect(r.status).toBe(403);
    expect(code(r)).toBe('APPROVER_IS_PROPOSER');
    expect((await getProposal(proposalId))?.approvedBy ?? {}).toEqual({});
  });

  it('REFUSES approve after reject; stays rejected', async () => {
    const { bob, carol, proposalId } = await approverProposal();
    expect((await reject(bob, proposalId, 'no')).status).toBe(200);
    expect((await approve(carol, proposalId)).status).toBe(400);
    expect(await status(proposalId)).toBe('rejected');
  });

  it('REFUSES reject after commit; stays committed', async () => {
    const { bob, carol, proposalId } = await approverProposal();
    await approve(bob, proposalId);
    await approve(carol, proposalId);
    expect((await reject(bob, proposalId)).status).toBe(400);
    expect(await status(proposalId)).toBe('committed');
  });

  it('REFUSES a reject from someone not in pendingApprovers', async () => {
    const { proposalId } = await approverProposal();
    const mallory = await newActor('mallory');
    expect((await reject(mallory, proposalId)).status).toBe(403);
    expect(await status(proposalId)).toBe('pending');
  });

  it("the proposer MAY still reject their own proposal (TR5's 'never approve yourself' does not extend to reject)", async () => {
    const { alice, proposalId } = await approverProposal();
    expect((await reject(alice, proposalId)).status).toBe(200);
  });
});

// ─── Concurrent transitions: exactly one wins ─────────────────────────────────
//
// KNOWN VIOLATION today (see file header). These express the intended
// contract; `it.fails` keeps the suite green while recording that it is NOT
// met. Do not "fix" by weakening the assertion.

describe('concurrent transitions on one proposal → exactly one wins', () => {
  it('FIXED (C1–C4, Postgres): resolve commit ∥ resolve reject → exactly one 200', async () => {
    const { alice, proposalId } = await reviewProposal();
    const rs = await Promise.all([resolve(alice, proposalId, 'commit'), resolve(alice, proposalId, 'reject')]);
    expect(rs.filter(r => r.status === 200)).toHaveLength(1);
    const winner = rs.find(r => r.status === 200)!;
    expect(await status(proposalId)).toBe(winner.body.status);
  });

  it('FIXED (C1–C4, Postgres): approve ∥ reject on a single-approver proposal → exactly one 200', async () => {
    const g = await reviewGrant();
    const bob = await newActor('bob');
    // bob is the only approver: his approve commits, his reject rejects.
    const r = await propose(g.alice, g.authorizationId, g.profile, { pending_approvers: [bob.user.id] });
    const proposalId = r.body.proposal.id as string;
    const rs = await Promise.all([approve(bob, proposalId), reject(bob, proposalId)]);
    expect(rs.filter(x => x.status === 200)).toHaveLength(1);
  });

  it('FIXED (C1–C4, Postgres): the same approver approving twice in parallel → exactly one 200', async () => {
    const g = await reviewGrant();
    const bob = await newActor('bob');
    const r = await propose(g.alice, g.authorizationId, g.profile, {
      pending_approvers: [g.alice.user.id, bob.user.id],
    });
    const proposalId = r.body.proposal.id as string;
    const rs = await Promise.all([approve(bob, proposalId), approve(bob, proposalId)]);
    expect(rs.filter(x => x.status === 200)).toHaveLength(1);
  });
});
