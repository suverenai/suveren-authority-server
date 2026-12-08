/**
 * AU10 phase B (doc/au10-request-context.md §8.4) — "a decision can bind
 * what was shown".
 *
 * Every proposal decision route (approve, resolve commit, resolve reject,
 * the above-cap reject route) accepts an optional `shown_hash`
 * (`sha256:<64 lowercase hex>`) — the fingerprint of exactly what the
 * approval card rendered, computed and kept locally by the gateway. The AS
 * never reads or compares what the hash stands for; it only stores it.
 *
 * Storage is a MAP (`shown_hashes`, migration 011), not a single column: a
 * multi-party proposal (resolve's pendingDomains, or review_above_cap's
 * pendingApprovers) can have several decisions before it reaches a terminal
 * state, each read at a different time and able to show different history
 * — a single column would let a later decider silently overwrite an
 * earlier one's evidence. Keyed the same way the proposal already records
 * who decided (`shownHashKey('domain'|'approver', id)` — see
 * proposal-store.ts), nullable (an older gateway sends none), returned on
 * `GET /api/proposals/:id` (see the ticket-export round trip in
 * `receipts-export-route.test.ts` for the export side).
 *
 * Covers:
 *   - round trip on each of the four decision routes
 *   - malformed shown_hash → 400 MALFORMED_SHOWN_HASH, no state change
 *   - absent shown_hash → decision still succeeds, nothing recorded (old
 *     gateway keeps working)
 *   - two approvers on different domains/keys each keep their OWN hash
 *   - a repeat decision under the SAME key never silently replaces an
 *     already-recorded hash (first write wins — decisions are final)
 *   - never present in the signed receipt/ticket payload
 */
import { describe, it, expect } from 'vitest';
import {
  newActor,
  newProfile,
  grant,
  propose,
  resolve,
  approve,
  reject,
  getProposalRoute,
  code,
} from './harness';
import { getProposal, shownHashKey } from '../../lib/proposal-store';
import { validateShownHash } from '../../lib/proposal-content';
import { setProfileConfig } from '../../lib/profile-config-store';

const SHOWN_HASH_A = 'sha256:' + 'a'.repeat(64);
const SHOWN_HASH_B = 'sha256:' + 'b'.repeat(64);

// ─── lib/proposal-content.ts — pure validation ────────────────────────────────

describe('validateShownHash', () => {
  it('undefined (field absent entirely) is ok, shownHash undefined', () => {
    const r = validateShownHash(undefined);
    expect(r.ok).toBe(true);
    expect(r.ok && r.shownHash).toBeUndefined();
  });

  it('a well-formed sha256 hash is ok and passed through verbatim', () => {
    const r = validateShownHash(SHOWN_HASH_A);
    expect(r.ok).toBe(true);
    expect(r.ok && r.shownHash).toBe(SHOWN_HASH_A);
  });

  it.each([
    ['null', null],
    ['a number', 123],
    ['an object', { hash: SHOWN_HASH_A }],
    ['empty string', ''],
    ['missing prefix', 'a'.repeat(64)],
    ['wrong prefix', 'sha1:' + 'a'.repeat(64)],
    ['too short', 'sha256:' + 'a'.repeat(63)],
    ['too long', 'sha256:' + 'a'.repeat(65)],
    ['uppercase hex', 'sha256:' + 'A'.repeat(64)],
    ['non-hex characters', 'sha256:' + 'z'.repeat(64)],
  ])('rejects %s', (_label, input) => {
    const r = validateShownHash(input);
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.error.code).toBe('MALFORMED_SHOWN_HASH');
      expect(r.error.field).toBe('shown_hash');
    }
  });
});

// ─── lib/proposal-store.ts — shownHashKey ─────────────────────────────────────

describe('shownHashKey', () => {
  it('prefixes by kind so a domain and an approver never collide in one map', () => {
    expect(shownHashKey('domain', 'owner')).toBe('domain:owner');
    expect(shownHashKey('approver', 'owner')).toBe('approver:owner');
    expect(shownHashKey('domain', 'owner')).not.toBe(shownHashKey('approver', 'owner'));
  });
});

// ─── Route-level ───────────────────────────────────────────────────────────────

async function reviewGrant() {
  const alice = await newActor('alice');
  const profile = await newProfile(alice.user.id, {});
  const authorizationId = await grant(alice, profile, { bounds: {}, commitmentMode: 'review' });
  return { alice, profile, authorizationId };
}

/**
 * TR5 (content/0.7/review.md "Group roles…", rule 4): the proposer must
 * never be one of their own action's approvers, so `pendingApprovers` here
 * is bob + carol — NEITHER of whom is `created_by` (alice). See the
 * dedicated "the proposer can never approve their own action" test below
 * for alice's own, separate, refusal case.
 */
/**
 * TR5 (content/0.7/review.md "Group roles…", rule 4): alice is both the
 * proposer AND, legitimately, one of the team's configured approvers (the
 * mockup's "Tom" case — a member who approves OTHERS' above-cap actions can
 * still have one of their own) — `pendingApprovers` names all three.
 * `approvals: 2` makes the set satisfiable ONLY by bob + carol, since
 * alice's own approve attempt is always refused regardless of membership.
 */
async function approverGrantAndProposal() {
  const g = await reviewGrant();
  const bob = await newActor('bob');
  const carol = await newActor('carol');
  // `approvals` defaults to 1 with no team config at all — that would
  // commit after one approval, short-circuiting the "two approvers" tests
  // below. Set an explicit requirement of 2 on alice's own (personal)
  // group/profile, same as the pre-TR5 "every pendingApprover" behaviour
  // these tests were written against.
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

describe('resolve commit — shown_hash', () => {
  it('round-trips: sent on commit, returned under its domain key on GET /api/proposals/:id', async () => {
    const g = await reviewGrant();
    const created = await propose(g.alice, g.authorizationId, g.profile);
    const r = await resolve(g.alice, created.body.proposal.id, 'commit', 'owner', { shown_hash: SHOWN_HASH_A });
    expect(r.status).toBe(200);

    const key = shownHashKey('domain', 'owner');
    const stored = await getProposal(created.body.proposal.id);
    expect(stored?.shownHashes?.[key]).toMatchObject({ hash: SHOWN_HASH_A, by: g.alice.user.id });

    const fetched = await getProposalRoute(g.alice, created.body.proposal.id);
    expect(fetched.status).toBe(200);
    expect(fetched.body.proposal.shownHashes[key]).toMatchObject({ hash: SHOWN_HASH_A, by: g.alice.user.id });
  });

  it('absent shown_hash: commit still succeeds, nothing recorded (older gateway)', async () => {
    const g = await reviewGrant();
    const created = await propose(g.alice, g.authorizationId, g.profile);
    const r = await resolve(g.alice, created.body.proposal.id, 'commit', 'owner');
    expect(r.status).toBe(200);

    const stored = await getProposal(created.body.proposal.id);
    expect(stored?.shownHashes ?? {}).toEqual({});
  });

  it('malformed shown_hash: 400 MALFORMED_SHOWN_HASH, proposal stays pending', async () => {
    const g = await reviewGrant();
    const created = await propose(g.alice, g.authorizationId, g.profile);
    const r = await resolve(g.alice, created.body.proposal.id, 'commit', 'owner', { shown_hash: 'not-a-hash' });
    expect(r.status).toBe(400);
    expect(code(r)).toBe('MALFORMED_SHOWN_HASH');

    const stored = await getProposal(created.body.proposal.id);
    expect(stored?.status).toBe('pending');
    expect(stored?.shownHashes ?? {}).toEqual({});
  });

  it('rejects a well-formed-looking but wrong-length hex (63 chars)', async () => {
    const g = await reviewGrant();
    const created = await propose(g.alice, g.authorizationId, g.profile);
    const r = await resolve(g.alice, created.body.proposal.id, 'commit', 'owner', {
      shown_hash: 'sha256:' + 'a'.repeat(63),
    });
    expect(r.status).toBe(400);
    expect(code(r)).toBe('MALFORMED_SHOWN_HASH');
  });

  it('two domains on the same proposal each keep their OWN shown_hash', async () => {
    // A personal workspace member may resolve as the group's named domain
    // ('owner') or as their own userId (the "personal-assignment model" the
    // resolve route already implements) — using both here is what lets a
    // single actor legitimately decide under two DIFFERENT keys, which is
    // the mechanism this test is about: does the map keep them apart?
    const g = await reviewGrant();
    const created = await propose(g.alice, g.authorizationId, g.profile, {
      pending_domains: ['owner', g.alice.user.id],
    });

    const r1 = await resolve(g.alice, created.body.proposal.id, 'commit', 'owner', { shown_hash: SHOWN_HASH_A });
    expect(r1.status).toBe(200);
    const r2 = await resolve(g.alice, created.body.proposal.id, 'commit', g.alice.user.id, { shown_hash: SHOWN_HASH_B });
    expect(r2.status).toBe(200);
    expect(r2.body.status).toBe('committed');

    const stored = await getProposal(created.body.proposal.id);
    expect(stored?.shownHashes?.[shownHashKey('domain', 'owner')]).toMatchObject({ hash: SHOWN_HASH_A });
    expect(stored?.shownHashes?.[shownHashKey('domain', g.alice.user.id)]).toMatchObject({ hash: SHOWN_HASH_B });
  });

  it('a repeat commit on the SAME domain does not silently replace its shown_hash (first write wins)', async () => {
    const g = await reviewGrant();
    const created = await propose(g.alice, g.authorizationId, g.profile, {
      pending_domains: ['owner', g.alice.user.id], // two domains so the first commit doesn't finish the proposal
    });

    const first = await resolve(g.alice, created.body.proposal.id, 'commit', 'owner', { shown_hash: SHOWN_HASH_A });
    expect(first.status).toBe(200);
    // Same domain decides again (still pending — the other domain hasn't committed) with a DIFFERENT hash.
    const again = await resolve(g.alice, created.body.proposal.id, 'commit', 'owner', { shown_hash: SHOWN_HASH_B });
    expect(again.status).toBe(200);
    expect(again.body.status).toBe('pending');

    const stored = await getProposal(created.body.proposal.id);
    // The FIRST hash survives — a later decision under the same key never overwrites it.
    expect(stored?.shownHashes?.[shownHashKey('domain', 'owner')]).toMatchObject({ hash: SHOWN_HASH_A });
  });
});

describe('resolve reject — shown_hash', () => {
  it('round-trips on a plain reject, keyed by domain', async () => {
    const g = await reviewGrant();
    const created = await propose(g.alice, g.authorizationId, g.profile);
    const r = await resolve(g.alice, created.body.proposal.id, 'reject', 'owner', { shown_hash: SHOWN_HASH_A });
    expect(r.status).toBe(200);

    const stored = await getProposal(created.body.proposal.id);
    expect(stored?.shownHashes?.[shownHashKey('domain', 'owner')]).toMatchObject({ hash: SHOWN_HASH_A });
    expect(stored?.status).toBe('rejected');
  });

  it('round-trips alongside a change_needed outcome + note', async () => {
    const g = await reviewGrant();
    const created = await propose(g.alice, g.authorizationId, g.profile);
    const r = await resolve(g.alice, created.body.proposal.id, 'reject', 'owner', {
      outcome: 'change_needed',
      note: 'wrong amount',
      shown_hash: SHOWN_HASH_A,
    });
    expect(r.status).toBe(200);
    expect(r.body.outcome).toBe('change_needed');

    const stored = await getProposal(created.body.proposal.id);
    expect(stored?.shownHashes?.[shownHashKey('domain', 'owner')]).toMatchObject({ hash: SHOWN_HASH_A });
  });

  it('malformed shown_hash on reject: 400, proposal stays pending', async () => {
    const g = await reviewGrant();
    const created = await propose(g.alice, g.authorizationId, g.profile);
    const r = await resolve(g.alice, created.body.proposal.id, 'reject', 'owner', { shown_hash: 'sha256:xyz' });
    expect(r.status).toBe(400);
    expect(code(r)).toBe('MALFORMED_SHOWN_HASH');

    const stored = await getProposal(created.body.proposal.id);
    expect(stored?.status).toBe('pending');
  });
});

describe('approve (above-cap) — shown_hash', () => {
  it('round-trips: first approver sends it, visible via GET before the second approves', async () => {
    const g = await approverGrantAndProposal();
    const r = await approve(g.bob, g.proposalId, { shown_hash: SHOWN_HASH_A });
    expect(r.status).toBe(200);

    const key = shownHashKey('approver', g.bob.user.id);
    const fetched = await getProposalRoute(g.alice, g.proposalId);
    expect(fetched.status).toBe(200);
    expect(fetched.body.proposal.shownHashes[key]).toMatchObject({ hash: SHOWN_HASH_A, by: g.bob.user.id });
    expect(fetched.body.proposal.status).toBe('pending'); // carol hasn't approved yet (approvals: 2)
  });

  it('two approvers each keep their OWN shown_hash', async () => {
    const g = await approverGrantAndProposal();
    const r1 = await approve(g.bob, g.proposalId, { shown_hash: SHOWN_HASH_A });
    expect(r1.status).toBe(200);
    const r2 = await approve(g.carol, g.proposalId, { shown_hash: SHOWN_HASH_B });
    expect(r2.status).toBe(200);
    expect(r2.body.status).toBe('committed');

    const stored = await getProposal(g.proposalId);
    expect(stored?.shownHashes?.[shownHashKey('approver', g.bob.user.id)]).toMatchObject({ hash: SHOWN_HASH_A });
    expect(stored?.shownHashes?.[shownHashKey('approver', g.carol.user.id)]).toMatchObject({ hash: SHOWN_HASH_B });
  });

  it("a second approver who sends none does not clear the first approver's shown_hash", async () => {
    const g = await approverGrantAndProposal();
    await approve(g.bob, g.proposalId, { shown_hash: SHOWN_HASH_A });
    const r = await approve(g.carol, g.proposalId); // no shown_hash
    expect(r.status).toBe(200);
    expect(r.body.status).toBe('committed');

    const stored = await getProposal(g.proposalId);
    expect(stored?.shownHashes?.[shownHashKey('approver', g.bob.user.id)]).toMatchObject({ hash: SHOWN_HASH_A });
    expect(stored?.shownHashes?.[shownHashKey('approver', g.carol.user.id)]).toBeUndefined();
  });

  it('a repeat approval attempt by the SAME user is refused outright (400) — the route-level guard, not the hash map, is what makes this unreachable', async () => {
    const g = await approverGrantAndProposal();
    await approve(g.bob, g.proposalId, { shown_hash: SHOWN_HASH_A });
    const r = await approve(g.bob, g.proposalId, { shown_hash: SHOWN_HASH_B });
    expect(r.status).toBe(400);

    const stored = await getProposal(g.proposalId);
    expect(stored?.shownHashes?.[shownHashKey('approver', g.bob.user.id)]).toMatchObject({ hash: SHOWN_HASH_A });
  });

  it('malformed shown_hash: 400 MALFORMED_SHOWN_HASH, no approval recorded', async () => {
    const g = await approverGrantAndProposal();
    const r = await approve(g.bob, g.proposalId, { shown_hash: 'sha256:' + 'g'.repeat(64) });
    expect(r.status).toBe(400);
    expect(code(r)).toBe('MALFORMED_SHOWN_HASH');

    const stored = await getProposal(g.proposalId);
    expect(stored?.approvedBy ?? {}).toEqual({});
    expect(stored?.shownHashes ?? {}).toEqual({});
  });

  it('absent shown_hash: approval still succeeds (older gateway)', async () => {
    const g = await approverGrantAndProposal();
    const r = await approve(g.bob, g.proposalId);
    expect(r.status).toBe(200);
    const stored = await getProposal(g.proposalId);
    expect(stored?.shownHashes ?? {}).toEqual({});
  });

  it('TR5: the proposer can never approve their own above-cap action, even with a valid shown_hash', async () => {
    const g = await approverGrantAndProposal();
    const r = await approve(g.alice, g.proposalId, { shown_hash: SHOWN_HASH_A });
    expect(r.status).toBe(403);
    expect(code(r)).toBe('APPROVER_IS_PROPOSER');
  });
});

describe('reject (above-cap route) — shown_hash', () => {
  it('round-trips on the above-cap reject route, keyed by approver', async () => {
    const g = await approverGrantAndProposal();
    const r = await reject(g.bob, g.proposalId, undefined, { shown_hash: SHOWN_HASH_A });
    expect(r.status).toBe(200);

    const stored = await getProposal(g.proposalId);
    expect(stored?.shownHashes?.[shownHashKey('approver', g.bob.user.id)]).toMatchObject({ hash: SHOWN_HASH_A });
    expect(stored?.status).toBe('rejected');
  });

  it('round-trips with the legacy { reason } body shape', async () => {
    const g = await approverGrantAndProposal();
    const r = await reject(g.bob, g.proposalId, 'wrong price', { shown_hash: SHOWN_HASH_A });
    expect(r.status).toBe(200);

    const stored = await getProposal(g.proposalId);
    expect(stored?.shownHashes?.[shownHashKey('approver', g.bob.user.id)]).toMatchObject({ hash: SHOWN_HASH_A });
    expect(stored?.approverRejectedBy?.reason).toBe('wrong price');
  });

  it('malformed shown_hash: 400, proposal stays pending', async () => {
    const g = await approverGrantAndProposal();
    const r = await reject(g.bob, g.proposalId, undefined, { shown_hash: 'sha256:short' });
    expect(r.status).toBe(400);
    expect(code(r)).toBe('MALFORMED_SHOWN_HASH');

    const stored = await getProposal(g.proposalId);
    expect(stored?.status).toBe('pending');
  });

  it("the proposer MAY still reject their own proposal (TR5's 'never approve yourself' does not extend to reject)", async () => {
    const g = await approverGrantAndProposal();
    const r = await reject(g.alice, g.proposalId, undefined, { shown_hash: SHOWN_HASH_A });
    expect(r.status).toBe(200);
  });
});

describe('shown_hashes never travels in the signed receipt/ticket payload', () => {
  it('an approve receipt (action-approval) carries no shown_hash field', async () => {
    const g = await approverGrantAndProposal();
    const r = await approve(g.bob, g.proposalId, { shown_hash: SHOWN_HASH_A });
    expect(r.status).toBe(200);
    expect(JSON.stringify(r.body.receipt)).not.toContain('shown_hash');
    expect(JSON.stringify(r.body.receipt)).not.toContain(SHOWN_HASH_A);
  });

  it('a reject receipt (action-rejection) carries no shown_hash field', async () => {
    const g = await approverGrantAndProposal();
    const r = await reject(g.bob, g.proposalId, undefined, { shown_hash: SHOWN_HASH_A });
    expect(r.status).toBe(200);
    expect(JSON.stringify(r.body.receipt)).not.toContain('shown_hash');
    expect(JSON.stringify(r.body.receipt)).not.toContain(SHOWN_HASH_A);
  });
});
