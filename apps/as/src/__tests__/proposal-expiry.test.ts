/**
 * Proposal approval window + retention — pins the deadline math and the
 * read-side expiry rollover.
 *
 * The 1-hour window punished any approver who wasn't at their desk when the
 * agent asked (evening / weekend requests silently died). The window is now
 * 72h, capped at the grant's earliest live attestation expiry — a proposal
 * must never outlive the grant it rides on.
 */
import { describe, it, expect, beforeEach } from 'vitest';
import {
  computeProposalExpiry,
  PROPOSAL_APPROVAL_WINDOW_SECONDS,
  PROPOSAL_RETENTION_SECONDS,
  createProposal,
  getProposal,
  getProposalsForApprover,
  resetProposalStore,
} from '../lib/proposal-store';

const NOW = 1_800_000_000;

describe('computeProposalExpiry', () => {
  it('defaults to the 72h approval window', () => {
    expect(PROPOSAL_APPROVAL_WINDOW_SECONDS).toBe(72 * 3600);
    expect(computeProposalExpiry(NOW, [])).toBe(NOW + 72 * 3600);
  });

  it('a Friday-evening proposal survives the weekend', () => {
    // Fri 20:00 + 72h = Mon 20:00 — still approvable Monday morning.
    const friday2000 = NOW;
    const mondayMorning = friday2000 + (2 * 24 + 13) * 3600; // Mon ~09:00
    expect(computeProposalExpiry(friday2000, [])).toBeGreaterThan(mondayMorning);
  });

  it('is capped at the earliest live attestation expiry (never outlives the grant)', () => {
    const grantExpiry = NOW + 3600; // grant dies in 1h
    expect(computeProposalExpiry(NOW, [grantExpiry, NOW + 999_999])).toBe(grantExpiry);
  });

  it('a long-lived grant does not extend the window past 72h', () => {
    expect(computeProposalExpiry(NOW, [NOW + 365 * 24 * 3600])).toBe(NOW + 72 * 3600);
  });

  it('retention keeps expired records readable for 7 days', () => {
    expect(PROPOSAL_RETENTION_SECONDS).toBe(7 * 24 * 3600);
  });
});

describe('expiry rollover (read-side)', () => {
  beforeEach(async () => await resetProposalStore());

  async function mkProposal(expiresAt: number, extra: Record<string, unknown> = {}) {
    return createProposal({
      authorizationId: 'authz_11111111-2222-3333-4444-555555555555',
      profileId: 'email@0.4',
      path: 'email',
      pendingDomains: ['owner'],
      tool: 'gmail__send_message',
      toolArgs: { to: 'x@example.com', body: 'hi' },
      executionContext: {},
      expiresAt,
      ...extra,
    } as Parameters<typeof createProposal>[0]);
  }

  it('a proposal past its deadline reads as expired — but the record still exists', async () => {
    const p = await mkProposal(Math.floor(Date.now() / 1000) - 10);
    const read = await getProposal(p.id);
    expect(read).not.toBeNull(); // retained, not vanished
    expect(read!.status).toBe('expired');
  });

  it('a live proposal reads as pending', async () => {
    const p = await mkProposal(Math.floor(Date.now() / 1000) + 3600);
    expect((await getProposal(p.id))!.status).toBe('pending');
  });

  it('an expired proposal never surfaces as approvable', async () => {
    await mkProposal(Math.floor(Date.now() / 1000) - 10, { pendingApprovers: ['approver-1'] });
    const approvable = await getProposalsForApprover('approver-1');
    expect(approvable).toHaveLength(0);
  });

  it('a live proposal DOES surface for its approver', async () => {
    await mkProposal(Math.floor(Date.now() / 1000) + 3600, { pendingApprovers: ['approver-1'] });
    const approvable = await getProposalsForApprover('approver-1');
    expect(approvable).toHaveLength(1);
  });
});
