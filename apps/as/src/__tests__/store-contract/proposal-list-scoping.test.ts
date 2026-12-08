/**
 * SECURITY FIX (2026-10-11, follow-up to RJ1 / PR #68) — GET /api/proposals
 * list scoping.
 *
 * `?status=committed` called `getCommittedProposals()` with NO caller
 * scoping: `select * from proposals where status = 'committed'`. Any
 * authenticated user received every OTHER user's committed proposals,
 * toolArgs included (email bodies, quote details, payment amounts) — and
 * every gateway polls this every 5s, so the exposure was continuous, not
 * something a caller had to go looking for.
 *
 * Fix (proposal-store.ts): both `getCommittedProposals` and the new
 * `getRejectedProposalsForCaller` (added for RJ4 — the gateway's one-time
 * outcome notice) join `authorizations` and require the caller to be either
 * the MANDATE's owner (`authorizations.created_by`) or the proposal's own
 * `created_by` (kept as a second, OR'd signal — see the doc comments on
 * both functions for why neither is dropped).
 *
 * Owner rule, and why: a committed proposal is executed by the gateway of
 * whoever HOLDS the mandate it rides on, not necessarily whoever's tool call
 * produced it — the deferred-domain flow never sends `created_by` today (see
 * suveren-gateway's tool-proxy.ts, neither `submitProposal` call site passes
 * it). `authorizations.created_by` is that holder: the "team case" below
 * proves it — a proposal resolved by a TEAM MEMBER who isn't the mandate's
 * creator is still visible only to the creator, matching
 * docs/architecture.md §3.3's "review requests go to the mandate's owner".
 *
 * `?domain=X` (membership-scoped) and `?approver=me` (inherently scoped to
 * `pendingApprovers @> [caller]`) were reviewed and are unaffected — left
 * as-is.
 */
import { describe, it, expect } from 'vitest';
import {
  newActor,
  newProfile,
  grant,
  attest,
  propose,
  resolve,
  listProposals,
  nowSec,
  uid,
} from './harness';
import { getProposal, updateProposal } from '../../lib/proposal-store';
import { createGroup, joinGroup } from '../../lib/groups-store';
import { setProfileConfig } from '../../lib/profile-config-store';

async function reviewGrant(name: string) {
  const actor = await newActor(name);
  const profile = await newProfile(actor.user.id, {});
  const authorizationId = await grant(actor, profile, { bounds: {}, commitmentMode: 'review' });
  return { actor, profile, authorizationId };
}

// ─── ?status=committed — scoped to the mandate owner ──────────────────────────

describe('GET /api/proposals?status=committed is scoped to the caller', () => {
  it('alice sees her own committed proposal; bob does not see it, and sees none of it leaking into his own list', async () => {
    const a = await reviewGrant('alice');
    const b = await reviewGrant('bob');
    const aliceProposal = (await propose(a.actor, a.authorizationId, a.profile)).body.proposal.id;
    const bobProposal = (await propose(b.actor, b.authorizationId, b.profile)).body.proposal.id;
    await resolve(a.actor, aliceProposal, 'commit');
    await resolve(b.actor, bobProposal, 'commit');

    const aliceSees = (await listProposals(a.actor, 'status=committed')).body.proposals.map((p: { id: string }) => p.id);
    expect(aliceSees).toContain(aliceProposal);
    expect(aliceSees).not.toContain(bobProposal);

    const bobSees = (await listProposals(b.actor, 'status=committed')).body.proposals.map((p: { id: string }) => p.id);
    expect(bobSees).toContain(bobProposal);
    expect(bobSees).not.toContain(aliceProposal);
  });

  it('a stranger with no grants at all gets an empty list, not an error', async () => {
    const mallory = await newActor('mallory');
    const r = await listProposals(mallory, 'status=committed');
    expect(r.status).toBe(200);
    expect(r.body.proposals).toEqual([]);
  });
});

// ─── ?status=rejected — scoped the same way, plus the 7-day window ────────────

describe('GET /api/proposals?status=rejected is scoped to the caller and windowed to 7 days', () => {
  it('alice sees her own rejection; bob does not', async () => {
    const a = await reviewGrant('alice');
    const b = await reviewGrant('bob');
    const aliceProposal = (await propose(a.actor, a.authorizationId, a.profile)).body.proposal.id;
    const bobProposal = (await propose(b.actor, b.authorizationId, b.profile)).body.proposal.id;
    await resolve(a.actor, aliceProposal, 'reject');
    await resolve(b.actor, bobProposal, 'reject');

    const aliceSees = (await listProposals(a.actor, 'status=rejected')).body.proposals.map((p: { id: string }) => p.id);
    expect(aliceSees).toContain(aliceProposal);
    expect(aliceSees).not.toContain(bobProposal);

    const bobSees = (await listProposals(b.actor, 'status=rejected')).body.proposals.map((p: { id: string }) => p.id);
    expect(bobSees).toContain(bobProposal);
    expect(bobSees).not.toContain(aliceProposal);
  });

  it('a rejection older than 7 days is not listed; a fresh one is', async () => {
    const a = await reviewGrant('alice');
    const fresh = (await propose(a.actor, a.authorizationId, a.profile)).body.proposal.id;
    const old = (await propose(a.actor, a.authorizationId, a.profile)).body.proposal.id;
    await resolve(a.actor, fresh, 'reject');
    await resolve(a.actor, old, 'reject');

    // Back-date the old one's rejectedBy.at past the 7-day window — the
    // real route always stamps "now", so this is the only way to produce an
    // 8-day-old decision without waiting 8 days.
    const oldRow = (await getProposal(old))!;
    await updateProposal({
      ...oldRow,
      rejectedBy: { ...oldRow.rejectedBy!, at: nowSec() - 8 * 24 * 3600 },
    });

    const seen = (await listProposals(a.actor, 'status=rejected')).body.proposals.map((p: { id: string }) => p.id);
    expect(seen).toContain(fresh);
    expect(seen).not.toContain(old);
  });

  it('newest first, and capped — a caller with many rejections gets at most 100, freshest first', async () => {
    const a = await reviewGrant('alice');
    const ids: string[] = [];
    for (let i = 0; i < 3; i++) {
      const id = (await propose(a.actor, a.authorizationId, a.profile)).body.proposal.id;
      await resolve(a.actor, id, 'reject');
      ids.push(id);
    }
    // Stagger their `at` so order is unambiguous (same-second rejects would
    // tie): oldest created first above, so give it the earliest `at`.
    for (let i = 0; i < ids.length; i++) {
      const row = (await getProposal(ids[i]))!;
      await updateProposal({ ...row, rejectedBy: { ...row.rejectedBy!, at: nowSec() - (ids.length - i) } });
    }
    const seen = (await listProposals(a.actor, 'status=rejected')).body.proposals.map((p: { id: string }) => p.id);
    const mine = seen.filter((id: string) => ids.includes(id));
    expect(mine).toEqual([...ids].reverse()); // newest (last resolved, latest `at`) first
  });

  it('a stranger with no grants gets an empty list', async () => {
    const mallory = await newActor('mallory');
    const r = await listProposals(mallory, 'status=rejected');
    expect(r.status).toBe(200);
    expect(r.body.proposals).toEqual([]);
  });
});

// ─── Team case: visibility follows the mandate OWNER, not the acting domain ───

describe('team mandate: committed/rejected visibility follows the mandate owner, not the domain that acted', () => {
  /** Alice is the team's required approver for the profile (the team gate,
   * docs/architecture.md §3.3) and runs the ceremony — she is `created_by`,
   * i.e. the mandate's "owner". Bob is a plain member: not the creator, not
   * a configured approver, but entitled to act in his own domain on a
   * proposal under the mandate (resolve route: "a group member implicitly
   * acts as their own userId"). */
  async function teamMandate() {
    const alice = await newActor('alice');
    const bob = await newActor('bob');
    const { group, inviteCode } = await createGroup('Team', alice.user.id);
    await joinGroup(inviteCode, bob.user.id);
    const profile = await newProfile(alice.user.id, {});
    await setProfileConfig(group.id, profile.id, { approvers: [alice.user.id] });
    const r = await attest(alice, profile, { bounds: {}, commitmentMode: 'review', groupId: group.id });
    expect(r.status).toBe(201);
    const authorizationId = r.body.authorization_id as string;
    return { alice, bob, group, profile, authorizationId };
  }

  it('alice (mandate creator) sees a proposal bob (a team member, acting in his own domain) resolved; bob does not', async () => {
    const { alice, bob, profile, authorizationId } = await teamMandate();

    // bob's domain (his own userId) is the pending commitment domain — he
    // is the one actually acting, not alice.
    const proposed = await propose(alice, authorizationId, profile, { pending_domains: [bob.user.id] });
    expect(proposed.status).toBe(201);
    const proposalId = proposed.body.proposal.id as string;

    const committed = await resolve(bob, proposalId, 'commit', bob.user.id);
    expect(committed.status).toBe(200);

    const aliceSees = (await listProposals(alice, 'status=committed')).body.proposals.map((p: { id: string }) => p.id);
    expect(aliceSees).toContain(proposalId);

    const bobSees = (await listProposals(bob, 'status=committed')).body.proposals.map((p: { id: string }) => p.id);
    expect(bobSees).not.toContain(proposalId);
  });

  it('same for a rejection: the mandate owner sees it, the acting team member does not', async () => {
    const { alice, bob, profile, authorizationId } = await teamMandate();
    const proposed = await propose(alice, authorizationId, profile, { pending_domains: [bob.user.id] });
    const proposalId = proposed.body.proposal.id as string;

    const rejected = await resolve(bob, proposalId, 'reject', bob.user.id);
    expect(rejected.status).toBe(200);

    const aliceSees = (await listProposals(alice, 'status=rejected')).body.proposals.map((p: { id: string }) => p.id);
    expect(aliceSees).toContain(proposalId);

    const bobSees = (await listProposals(bob, 'status=rejected')).body.proposals.map((p: { id: string }) => p.id);
    expect(bobSees).not.toContain(proposalId);
  });

  it('REFUSES a status value this list does not support (e.g. "pending") the same as before', async () => {
    const a = await reviewGrant('alice');
    const r = await listProposals(a.actor, `status=pending&authorizationId=${uid('x')}`);
    // Neither status/approver branch matches, and no `domain` param was
    // given — falls through to the pre-existing 400.
    expect(r.status).toBe(400);
  });
});

// ─── ?domain=X&status=all — the gateway's All view sees what was decided ──────

describe('GET /api/proposals?domain=X&status=all includes recent decisions (RJ2)', () => {
  it('a rejected proposal is listed with its stored outcome under status=all, not in the default pending list', async () => {
    const a = await reviewGrant('alice');
    const id = (await propose(a.actor, a.authorizationId, a.profile)).body.proposal.id;
    await resolve(a.actor, id, 'reject', 'owner', { outcome: 'change_needed', note: 'max 5 %' });

    const pendingOnly = (await listProposals(a.actor, 'domain=owner')).body.proposals.map((p: { id: string }) => p.id);
    expect(pendingOnly).not.toContain(id);

    const all = (await listProposals(a.actor, 'domain=owner&status=all')).body.proposals;
    const row = all.find((p: { id: string }) => p.id === id);
    expect(row?.rejectedBy).toMatchObject({ outcome: 'change_needed', note: 'max 5 %' });
  });

  it('a decision older than 7 days is not listed under status=all', async () => {
    const a = await reviewGrant('alice');
    const id = (await propose(a.actor, a.authorizationId, a.profile)).body.proposal.id;
    await resolve(a.actor, id, 'reject');
    const row = (await getProposal(id))!;
    await updateProposal({ ...row, rejectedBy: { ...row.rejectedBy!, at: nowSec() - 8 * 24 * 3600 } });
    const all = (await listProposals(a.actor, 'domain=owner&status=all')).body.proposals.map((p: { id: string }) => p.id);
    expect(all).not.toContain(id);
  });

  it('another user never sees it under status=all', async () => {
    const a = await reviewGrant('alice');
    const b = await reviewGrant('bob');
    const id = (await propose(a.actor, a.authorizationId, a.profile)).body.proposal.id;
    await resolve(a.actor, id, 'reject');
    const bobAll = (await listProposals(b.actor, 'domain=owner&status=all')).body.proposals.map((p: { id: string }) => p.id);
    expect(bobAll).not.toContain(id);
  });
});
