/**
 * A v0.8 `review` mandate in a team carries the team's caps (content/0.8/protocol.md → Group roles, rule 7): a proposal above a cap
 * names the Mandate Owner's domain AND the above-cap approvers, and is committed only when both have decided, in either order.
 * Real Postgres, real store functions; nothing mocked. (temp/1.0/review-teamcap-stuck.md: the approver's decision alone committed it.)
 *
 * The route-level journey (two gateways, device keys, the pages) is suveren-e2e e2e/phone/team-approval-review-mode.spec.ts.
 */
import { describe, it, expect } from 'vitest';
import { randomBytes, randomUUID } from 'node:crypto';

const store = await import('../lib/proposal-store');
const { reviewNeedsAboveCapApprovers } = await import('../lib/review-above-cap');

async function newProposal(o: { pendingDomains: string[]; pendingApprovers?: string[] }) {
  const hash = 'sha256:' + randomBytes(32).toString('hex');
  return store.createProposal({
    authorizationId: 'authz_' + randomUUID(),
    profileId: 'p@1',
    path: 'p',
    pendingDomains: o.pendingDomains,
    tool: 'charge',
    toolArgs: {},
    content: null,
    contentHash: hash,
    executionContext: { action_type: 'charge', amount: 12 },
    expiresAt: Math.floor(Date.now() / 1000) + 3600,
    createdBy: 'anna',
    ...(o.pendingApprovers ? { pendingApprovers: o.pendingApprovers } : {}),
  } as never);
}

describe('review above the team cap: owner and approver both decide', () => {
  it('approver first: still pending; the owner\'s commit then commits it', async () => {
    const p = await newProposal({ pendingDomains: ['anna'], pendingApprovers: ['ben'] });
    const a = await store.casApprove(p.id, 'ben', 'r-1', 1);
    expect(a.ok).toBe(true);
    if (a.ok) expect(a.proposal.status).toBe('pending');
    const c = await store.casCommitDomain(p.id, 'anna', 'anna', undefined, undefined, 1);
    expect(c.ok).toBe(true);
    if (c.ok) expect(c.proposal.status).toBe('committed');
  });

  it('owner first: still pending (the approver can still approve); the approval then commits it', async () => {
    const p = await newProposal({ pendingDomains: ['anna'], pendingApprovers: ['ben'] });
    const c = await store.casCommitDomain(p.id, 'anna', 'anna', undefined, undefined, 1);
    expect(c.ok).toBe(true);
    if (c.ok) expect(c.proposal.status).toBe('pending');
    const a = await store.casApprove(p.id, 'ben', 'r-1', 1);
    expect(a.ok).toBe(true);
    if (a.ok) expect(a.proposal.status).toBe('committed');
  });

  it('two approvals required: the owner and one approver are not enough', async () => {
    const p = await newProposal({ pendingDomains: ['anna'], pendingApprovers: ['ben', 'cora'] });
    await store.casCommitDomain(p.id, 'anna', 'anna', undefined, undefined, 2);
    const one = await store.casApprove(p.id, 'ben', 'r-1', 2);
    if (one.ok) expect(one.proposal.status).toBe('pending');
    const two = await store.casApprove(p.id, 'cora', 'r-2', 2);
    if (two.ok) expect(two.proposal.status).toBe('committed');
  });

  it('the count defaults to 1: an owner commit never commits a proposal naming approvers that none approved', async () => {
    const p = await newProposal({ pendingDomains: ['anna'], pendingApprovers: ['ben'] });
    const c = await store.casCommitDomain(p.id, 'anna', 'anna');
    if (c.ok) expect(c.proposal.status).toBe('pending');
  });

  it('unchanged: a plain review proposal (no approvers) commits on the owner alone; an above-cap one (no domains) on the approvers', async () => {
    const plain = await newProposal({ pendingDomains: ['anna'] });
    const c = await store.casCommitDomain(plain.id, 'anna', 'anna');
    if (c.ok) expect(c.proposal.status).toBe('committed');
    const above = await newProposal({ pendingDomains: [], pendingApprovers: ['ben'] });
    const a = await store.casApprove(above.id, 'ben', 'r-1', 1);
    if (a.ok) expect(a.proposal.status).toBe('committed');
  });
});

describe('reviewNeedsAboveCapApprovers (read like the owner\'s gateway reads the signed caps)', () => {
  const profile = { boundsSchema: { fields: { amount_max: { boundType: { kind: 'per_transaction', of: 'amount' } }, amount_daily_max: { boundType: { kind: 'cumulative_sum', of: 'amount' } } } } };
  it('below every cap: no; above one: yes', () => {
    expect(reviewNeedsAboveCapApprovers({ amount_max: 5 }, { amount: 3 }, profile)).toBe(false);
    expect(reviewNeedsAboveCapApprovers({ amount_max: 5 }, { amount: 5 }, profile)).toBe(false);
    expect(reviewNeedsAboveCapApprovers({ amount_max: 5 }, { amount: 6 }, profile)).toBe(true);
  });
  it('a missing or non-numeric value, a cap it cannot read, or no profile: yes (the stricter reading)', () => {
    expect(reviewNeedsAboveCapApprovers({ amount_max: 5 }, {}, profile)).toBe(true);
    expect(reviewNeedsAboveCapApprovers({ amount_max: 5 }, { amount: '3' }, profile)).toBe(true);
    expect(reviewNeedsAboveCapApprovers({ amount_daily_max: 5 }, { amount: 1 }, profile)).toBe(true);
    expect(reviewNeedsAboveCapApprovers({ unknown_max: 5 }, { amount: 1 }, profile)).toBe(true);
    expect(reviewNeedsAboveCapApprovers({ amount_max: 5 }, { amount: 1 }, null)).toBe(true);
  });
  it('no caps signed: no', () => {
    expect(reviewNeedsAboveCapApprovers(undefined, { amount: 99 }, profile)).toBe(false);
    expect(reviewNeedsAboveCapApprovers({}, { amount: 99 }, profile)).toBe(false);
  });
});
