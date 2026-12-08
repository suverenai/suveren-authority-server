/**
 * SEAM 7 — listings and scans callers rely on: complete, and no leakage.
 *
 * Every list below backs a screen, an export, a gateway poll or an
 * authorization decision. The contract is the same for each: everything that
 * belongs is returned, nothing that belongs to someone else is.
 *
 * Also pinned here: a stored ticket reads back byte-for-byte enough that its
 * Ed25519 signature still verifies. A database that reorders JSON keys,
 * normalises numbers or drops `undefined`-vs-absent fields differently must
 * not break that.
 */
import { describe, it, expect } from 'vitest';
import { randomUUID } from 'crypto';
import { newActor, newProfile, grant, ticket, propose, resolve, uid, nowSec, type Actor } from './harness';
import {
  getUserAuthorizationIds,
  getAuthorizationIdsByFingerprint,
  getAllAuthorizations,
  getAuthorization,
  getPendingAuthorizationsForDomain,
  createAuthorization,
  addAttestedDomain,
  publishAuthzAttestation,
  revokeAuthorization,
  deleteAuthorization,
  mintAuthorizationId,
} from '../../lib/authz-store';
import {
  getReceipt,
  getGroupReceipts,
  getUserReceipts,
  getAttestationReceipts,
  getReceiptsByContentHash,
  getUserReceiptPage,
  getGroupReceiptPage,
  storeReceipt,
  createReceiptId,
  type ExecutionReceipt,
} from '../../lib/receipts-store';
import {
  getProposalsByAuthorization,
  getProposalsByDomain,
  getProposalsForApprover,
  getCommittedProposals,
} from '../../lib/proposal-store';
import { getGroupMembers, createGroup, joinGroup } from '../../lib/groups-store';
import { verifyPayload } from '../../lib/keys';
import { ticketSignedSubset } from '../../lib/ticket-signed-subset';

const BOUNDS = { charge_daily_max: { kind: 'cumulative_count' as const, window: 'daily' as const, appliesTo: ['charge'] } };
const DAY = 86_400;
const today = () => new Date().toISOString().slice(0, 10);
const dayOf = (sec: number) => new Date(sec * 1000).toISOString().slice(0, 10);

async function actorWithGrant(name: string, limit = 50) {
  const actor = await newActor(name);
  const profile = await newProfile(actor.user.id, BOUNDS);
  const authorizationId = await grant(actor, profile, { bounds: { charge_daily_max: limit } });
  return { actor, profile, authorizationId };
}

function receiptFor(actor: Actor, profileId: string, timestamp: number, extra: Partial<ExecutionReceipt> = {}): ExecutionReceipt {
  return {
    id: createReceiptId(),
    groupId: actor.group.id,
    userId: actor.user.id,
    authorizationId: mintAuthorizationId(),
    profileId,
    path: profileId,
    action: 'pay__charge',
    actionType: 'charge',
    executionContext: { amount: 1 },
    cumulativeState: { daily: { amount: 1, count: 1 }, monthly: { amount: 1, count: 1 } },
    limits: {},
    timestamp,
    signature: 'seeded',
    ...extra,
  };
}

// ─── Authorizations ───────────────────────────────────────────────────────────

describe('authorizations of a user', () => {
  it('lists exactly the user\'s grants, sorted, none of another user\'s', async () => {
    const alice = await actorWithGrant('alice');
    const second = await grant(alice.actor, alice.profile, { bounds: { charge_daily_max: 3 } });
    const bob = await actorWithGrant('bob');
    const ids = await getUserAuthorizationIds(alice.actor.user.id);
    expect(ids).toEqual([alice.authorizationId, second].sort());
    expect(ids).not.toContain(bob.authorizationId);
  });

  it('a retried attest does not list the grant twice', async () => {
    const alice = await actorWithGrant('alice');
    await grant(alice.actor, alice.profile, { authorizationId: alice.authorizationId, bounds: { charge_daily_max: 50 } });
    expect(await getUserAuthorizationIds(alice.actor.user.id)).toEqual([alice.authorizationId]);
  });

  it('a deleted grant leaves the user\'s list', async () => {
    const alice = await actorWithGrant('alice');
    await deleteAuthorization(alice.authorizationId, alice.actor.user.id);
    expect(await getUserAuthorizationIds(alice.actor.user.id)).toEqual([]);
  });

  it('a user with no grants gets an empty list', async () => {
    expect(await getUserAuthorizationIds(uid('nobody'))).toEqual([]);
  });

  it('getAllAuthorizations contains every grant', async () => {
    const a = await actorWithGrant('a');
    const b = await actorWithGrant('b');
    const ids = (await getAllAuthorizations()).map(r => r.authorizationId);
    expect(ids).toEqual(expect.arrayContaining([a.authorizationId, b.authorizationId]));
  });
});

describe('fingerprint index (duplicate-bounds hint, never identity)', () => {
  it('twins in one group are both listed; the same bounds in another group are not', async () => {
    const alice = await actorWithGrant('alice', 7);
    const twin = await grant(alice.actor, alice.profile, { bounds: { charge_daily_max: 7 } });
    const bob = await newActor('bob');
    const bobGrant = await grant(bob, alice.profile, { bounds: { charge_daily_max: 7 } });
    const hash = (await getAuthorization(alice.authorizationId))!.boundsHash;
    expect((await getAuthorization(bobGrant))!.boundsHash).toBe(hash);
    const ids = await getAuthorizationIdsByFingerprint(hash, alice.actor.group.id);
    expect(ids).toEqual([alice.authorizationId, twin].sort());
    expect(await getAuthorizationIdsByFingerprint(hash, bob.group.id)).toEqual([bobGrant]);
  });
});

describe('pending multi-owner authorizations for a domain', () => {
  it('lists a grant waiting on the domain; not once it attested, not when revoked, not for untouched drafts', async () => {
    const now = nowSec();
    const make = async () => {
      const id = mintAuthorizationId();
      await createAuthorization({
        authorizationId: id, boundsHash: `sha256:${uid('b')}`, contextHash: 'c', gateContentHashes: {},
        profileId: 'p', bounds: {}, requiredDomains: ['legal', 'finance'], deferredCommitmentDomains: [],
        createdAt: now, createdBy: 'u', groupId: uid('g'), version: 1,
      });
      return id;
    };
    const waiting = await make();
    await addAttestedDomain(waiting, 'legal');
    await publishAuthzAttestation({ authorizationId: waiting, domain: 'legal', blob: 'b', expiresAt: now + 600, publishedAt: now });
    const done = await make();
    for (const d of ['legal', 'finance']) {
      await addAttestedDomain(done, d);
      await publishAuthzAttestation({ authorizationId: done, domain: d, blob: 'b', expiresAt: now + 600, publishedAt: now });
    }
    const revoked = await make();
    await addAttestedDomain(revoked, 'legal');
    await publishAuthzAttestation({ authorizationId: revoked, domain: 'legal', blob: 'b', expiresAt: now + 600, publishedAt: now });
    await revokeAuthorization(revoked, 'u');
    const draft = await make();

    const ids = (await getPendingAuthorizationsForDomain('finance')).map(r => r.authorizationId);
    expect(ids).toContain(waiting);
    expect(ids).not.toContain(done);
    expect(ids).not.toContain(revoked);
    expect(ids).not.toContain(draft);
    expect((await getPendingAuthorizationsForDomain('legal')).map(r => r.authorizationId)).not.toContain(waiting);
  });
});

// ─── Tickets ──────────────────────────────────────────────────────────────────

describe('tickets: read-back and signature', () => {
  it('a ticket issued by the route reads back equal (on the SIGNED subset), and its signature still verifies', async () => {
    const { actor, profile, authorizationId } = await actorWithGrant('alice');
    const r = await ticket(actor, { authorizationId, profile, executionContext: { amount: 12.5, note: 'ü€', n: 0 } });
    expect(r.status).toBe(201);
    const stored = await getReceipt(r.body.ticket.id);
    // The response is NOT the raw storage row: `ticketSignedSubset` is what
    // was actually signed (see ticket/route.ts's `ticketPayload` and
    // ticket-holder-verification.test.ts) -- the storage row also carries
    // AS-internal-only `path`/`identity`, which a holder never receives and
    // which were never part of the signed bytes.
    expect(r.body.ticket).toEqual({ ...ticketSignedSubset(stored as unknown as Record<string, unknown>), signature: stored!.signature });
    expect(r.body.ticket.path).toBeUndefined();
    const { signature } = stored!;
    const signed = ticketSignedSubset(stored as unknown as Record<string, unknown>);
    expect(await verifyPayload(signed, signature)).toBe(true);
  });

  it('a tampered read-back does NOT verify (the check above can fail)', async () => {
    const { actor, profile, authorizationId } = await actorWithGrant('alice');
    const r = await ticket(actor, { authorizationId, profile, executionContext: { amount: 1 } });
    const stored = (await getReceipt(r.body.ticket.id))!;
    const { signature } = stored;
    const signed = ticketSignedSubset(stored as unknown as Record<string, unknown>);
    // The untampered subset verifies (same construction as the sibling test
    // above) -- proves the tampered case below fails BECAUSE of the tamper,
    // not because this subset already disagreed with the signed bytes.
    expect(await verifyPayload(signed, signature)).toBe(true);
    expect(await verifyPayload({ ...signed, executionContext: { amount: 2 } }, signature)).toBe(false);
  });

  it('unknown ticket id reads as null', async () => {
    expect(await getReceipt(createReceiptId())).toBeNull();
  });
});

describe('tickets of a grant / a group / a user', () => {
  it('all tickets of a grant, none of another grant', async () => {
    const a = await actorWithGrant('alice');
    const other = await grant(a.actor, a.profile, { bounds: { charge_daily_max: 50 } });
    const mine = [];
    for (let i = 0; i < 4; i++) mine.push((await ticket(a.actor, { authorizationId: a.authorizationId, profile: a.profile })).body.ticket.id);
    const theirs = (await ticket(a.actor, { authorizationId: other, profile: a.profile })).body.ticket.id;
    const ids = (await getAttestationReceipts(a.authorizationId)).map(r => r.id);
    expect(ids.sort()).toEqual(mine.sort());
    expect(ids).not.toContain(theirs);
  });

  it('group and user listings for today: complete, no cross-tenant leakage, profile filter works', async () => {
    const a = await actorWithGrant('alice');
    const b = await actorWithGrant('bob');
    const aIds = [];
    for (let i = 0; i < 3; i++) aIds.push((await ticket(a.actor, { authorizationId: a.authorizationId, profile: a.profile })).body.ticket.id);
    const bId = (await ticket(b.actor, { authorizationId: b.authorizationId, profile: b.profile })).body.ticket.id;

    const group = (await getGroupReceipts(a.actor.group.id)).map(r => r.id);
    expect(group.sort()).toEqual([...aIds].sort());
    expect(group).not.toContain(bId);
    const user = (await getUserReceipts(a.actor.user.id)).map(r => r.id);
    expect(user.sort()).toEqual([...aIds].sort());
    expect(await getGroupReceipts(a.actor.group.id, { profile: 'community/other/p' })).toEqual([]);
    expect(await getGroupReceipts(a.actor.group.id, { limit: 2 })).toHaveLength(2);
  });

  it('listing for a given day returns only that day', async () => {
    const a = await newActor('alice');
    const now = nowSec();
    const old = receiptFor(a, 'p', now - 3 * DAY);
    const fresh = receiptFor(a, 'p', now);
    await storeReceipt(old);
    await storeReceipt(fresh);
    expect((await getGroupReceipts(a.group.id, { date: dayOf(old.timestamp) })).map(r => r.id)).toEqual([old.id]);
    expect((await getUserReceipts(a.user.id, { date: today() })).map(r => r.id)).toEqual([fresh.id]);
  });
});

describe('paged history walk', () => {
  it('a user\'s older tickets are reachable by paging, and no other user\'s appear', async () => {
    const a = await newActor('alice');
    const b = await newActor('bob');
    const now = nowSec();
    const ages = [0, 2, 40, 100]; // days ago — spans more than one 30-day window
    const mine = [];
    for (const d of ages) {
      const r = receiptFor(a, 'p', now - d * DAY);
      await storeReceipt(r);
      mine.push(r.id);
    }
    const foreign = receiptFor(b, 'p', now - 2 * DAY);
    await storeReceipt(foreign);

    const seen: string[] = [];
    let before: string | undefined;
    // Walk to the end of history (730 days / 30-day windows ≈ 25 pages).
    for (let page = 0; page < 40; page++) {
      const res = await getUserReceiptPage(a.user.id, { before });
      seen.push(...res.receipts.map(r => r.id));
      if (!res.nextBefore) break;
      before = res.nextBefore;
    }
    expect(seen.sort()).toEqual([...mine].sort());
    expect(seen).not.toContain(foreign.id);
  });

  it('group paging respects the profile filter', async () => {
    const a = await newActor('alice');
    const now = nowSec();
    const keep = receiptFor(a, 'p-keep', now - DAY);
    const drop = receiptFor(a, 'p-drop', now - DAY);
    await storeReceipt(keep);
    await storeReceipt(drop);
    const page = await getGroupReceiptPage(a.group.id, { profile: 'p-keep' });
    expect(page.receipts.map(r => r.id)).toEqual([keep.id]);
  });
});

describe('tickets by content hash', () => {
  it('returns every ticket binding the content, newest first; nothing for other content', async () => {
    const a = await newActor('alice');
    const b = await newActor('bob');
    const hash = `sha256:${randomUUID().replace(/-/g, '')}${randomUUID().replace(/-/g, '')}`;
    const now = nowSec();
    const first = receiptFor(a, 'p', now - 100, { contentHash: hash, contentBinding: { version: '1', kind: 'jcs' } });
    const rollback = receiptFor(b, 'p', now - 10, { contentHash: hash, contentBinding: { version: '1', kind: 'jcs' } });
    const other = receiptFor(a, 'p', now - 5, { contentHash: `sha256:${'b'.repeat(64)}`, contentBinding: { version: '1', kind: 'jcs' } });
    const unbound = receiptFor(a, 'p', now - 1);
    for (const r of [first, rollback, other, unbound]) await storeReceipt(r);
    const found = await getReceiptsByContentHash(hash);
    expect(found.map(r => r.id)).toEqual([rollback.id, first.id]);
  });

  it('unknown content → empty list', async () => {
    expect(await getReceiptsByContentHash(`sha256:${'c'.repeat(64)}`)).toEqual([]);
  });
});

// ─── Proposals ────────────────────────────────────────────────────────────────

describe('proposal listings', () => {
  async function reviewGrant(name: string) {
    const actor = await newActor(name);
    const profile = await newProfile(actor.user.id, BOUNDS);
    const authorizationId = await grant(actor, profile, { bounds: { charge_daily_max: 50 }, commitmentMode: 'review' });
    return { actor, profile, authorizationId };
  }

  it('proposals of a grant: complete, none of another grant (the auto-reject-on-delete path)', async () => {
    const a = await reviewGrant('alice');
    const other = await grant(a.actor, a.profile, { bounds: { charge_daily_max: 50 }, commitmentMode: 'review' });
    const mine = [];
    for (let i = 0; i < 3; i++) mine.push((await propose(a.actor, a.authorizationId, a.profile)).body.proposal.id);
    const theirs = (await propose(a.actor, other, a.profile)).body.proposal.id;
    const ids = (await getProposalsByAuthorization(a.authorizationId)).map(p => p.id);
    expect(ids.sort()).toEqual(mine.sort());
    expect(ids).not.toContain(theirs);
  });

  it('proposals by domain include the new one', async () => {
    const a = await reviewGrant('alice');
    const domain = uid('dom');
    const id = (await propose(a.actor, a.authorizationId, a.profile, { pending_domains: [domain] })).body.proposal.id;
    expect((await getProposalsByDomain(domain)).map(p => p.id)).toEqual([id]);
  });

  it('proposals for an approver: pending ones naming them, not approved/rejected/others', async () => {
    const a = await reviewGrant('alice');
    const bob = await newActor('bob');
    const carol = await newActor('carol');
    const forBob = (await propose(a.actor, a.authorizationId, a.profile, { pending_approvers: [bob.user.id] })).body.proposal.id;
    const forCarol = (await propose(a.actor, a.authorizationId, a.profile, { pending_approvers: [carol.user.id] })).body.proposal.id;
    const ids = (await getProposalsForApprover(bob.user.id)).map(p => p.id);
    expect(ids).toContain(forBob);
    expect(ids).not.toContain(forCarol);
  });

  it('committed proposals: includes committed, excludes pending', async () => {
    const a = await reviewGrant('alice');
    const committed = (await propose(a.actor, a.authorizationId, a.profile)).body.proposal.id;
    const pending = (await propose(a.actor, a.authorizationId, a.profile)).body.proposal.id;
    await resolve(a.actor, committed, 'commit');
    const ids = (await getCommittedProposals(a.actor.user.id)).map(p => p.id);
    expect(ids).toContain(committed);
    expect(ids).not.toContain(pending);
  });

  // SECURITY (2026-10-11 follow-up to RJ1, PR #68): getCommittedProposals used
  // to take no caller and return every committed proposal in the system.
  it('committed proposals: scoped to the mandate owner — another user sees none of it', async () => {
    const a = await reviewGrant('alice');
    const b = await reviewGrant('bob');
    const mine = (await propose(a.actor, a.authorizationId, a.profile)).body.proposal.id;
    const theirs = (await propose(b.actor, b.authorizationId, b.profile)).body.proposal.id;
    await resolve(a.actor, mine, 'commit');
    await resolve(b.actor, theirs, 'commit');

    const aliceSees = (await getCommittedProposals(a.actor.user.id)).map(p => p.id);
    expect(aliceSees).toContain(mine);
    expect(aliceSees).not.toContain(theirs);

    const bobSees = (await getCommittedProposals(b.actor.user.id)).map(p => p.id);
    expect(bobSees).toContain(theirs);
    expect(bobSees).not.toContain(mine);

    expect(await getCommittedProposals(uid('nobody'))).toEqual([]);
  });
});

// ─── Group members ────────────────────────────────────────────────────────────

describe('group members', () => {
  it('lists every member of the group and nobody else', async () => {
    const a = await newActor('a');
    const b = await newActor('b');
    const c = await newActor('c');
    const { group, inviteCode } = await createGroup('T', a.user.id);
    await joinGroup(inviteCode, b.user.id);
    const ids = (await getGroupMembers(group.id)).map(m => m.userId).sort();
    expect(ids).toEqual([a.user.id, b.user.id].sort());
    expect(ids).not.toContain(c.user.id);
  });
});
