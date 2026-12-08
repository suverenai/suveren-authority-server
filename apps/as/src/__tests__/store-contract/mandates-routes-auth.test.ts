/**
 * SECURITY FIX (2026-10-11) — `GET /api/mandates?authorization_id=` and
 * `GET /api/mandates/pending?domain=` had NO `requireAuth` at all, and
 * answered ANY caller (authenticated or not) with any other account's
 * bounds, mandate blobs, revocation state and domains:
 *
 *   - `/api/mandates?authorization_id=<any id>` returned the full record for
 *     ANY id, to anyone.
 *   - `/api/mandates/pending?domain=<any string>` scanned every account's
 *     authorizations (`getAllAuthorizations()` on every call — unbounded
 *     work besides the leak) for ANY domain string and returned every
 *     matching ceremony, profile_id/bounds/domains included.
 *
 * Fix: both routes require authentication, and are scoped —
 *   - `/api/mandates`: the caller created the record, OR appears in the
 *     per-ceremony user index (`authorization_user_index` — everyone who
 *     has ever attested a domain on this id), OR is a currently ACTIVE
 *     member of the record's group (`getAuthorizationForCaller`,
 *     authz-store.ts). An id the caller may not see answers with the exact
 *     same shape as an id that does not exist at all — existence is never
 *     revealed.
 *   - `/api/mandates/pending`: only ceremonies whose group the caller is an
 *     ACTIVE member of, and where the caller actually holds the requested
 *     domain (`member.domains` includes it, or the domain IS the caller's
 *     own userId — the same personal-assignment fallback the proposals
 *     resolve route uses) — `getPendingAuthorizationsForDomainAndCaller`.
 */
import { describe, it, expect } from 'vitest';
import {
  newActor,
  newProfile,
  grant,
  getMandate,
  getMandateUnauth,
  getPendingMandates,
  getPendingMandatesUnauth,
  nowSec,
} from './harness';
import {
  mintAuthorizationId,
  createAuthorization,
  addAttestedDomain,
  publishAuthzAttestation,
  indexUserAuthorization,
} from '../../lib/authz-store';
import { createGroup, joinGroup, setMemberDomains, disableMember, removeMember } from '../../lib/groups-store';

// ─── Unauthenticated ───────────────────────────────────────────────────────

describe('unauthenticated callers get 401, not data', () => {
  it('GET /api/mandates?authorization_id= requires auth', async () => {
    const r = await getMandateUnauth(mintAuthorizationId());
    expect(r.status).toBe(401);
  });

  it('GET /api/mandates/pending?domain= requires auth', async () => {
    const r = await getPendingMandatesUnauth('owner');
    expect(r.status).toBe(401);
  });
});

// ─── GET /api/mandates?authorization_id= ────────────────────────────────────

describe('GET /api/mandates?authorization_id= is scoped to the caller', () => {
  it('the creator sees her own mandate in full (unchanged from before the fix)', async () => {
    const alice = await newActor('alice');
    const profile = await newProfile(alice.user.id, {});
    const authorizationId = await grant(alice, profile, { bounds: {} });

    const r = await getMandate(alice, authorizationId);
    expect(r.status).toBe(200);
    expect(r.body.authorization_id).toBe(authorizationId);
    expect(r.body.mandates.length).toBeGreaterThan(0);
    expect(r.body.complete).toBe(true);
  });

  it("an unrelated account gets the SAME empty shape as a genuinely unknown id — existence is not revealed", async () => {
    const alice = await newActor('alice');
    const profile = await newProfile(alice.user.id, {});
    const authorizationId = await grant(alice, profile, { bounds: {} });

    const mallory = await newActor('mallory');
    const malloryResult = await getMandate(mallory, authorizationId);
    expect(malloryResult.status).toBe(200);
    expect(malloryResult.body.mandates).toEqual([]);
    expect(malloryResult.body.complete).toBe(false);

    const unknownId = mintAuthorizationId();
    const unknownResult = await getMandate(mallory, unknownId);
    // Same shape, modulo the id itself.
    const { authorization_id: _a, ...malloryRest } = malloryResult.body;
    const { authorization_id: _b, ...unknownRest } = unknownResult.body;
    expect(malloryRest).toEqual(unknownRest);
  });

  it('an ACTIVE member of the mandate\'s group sees it, even if they never attested it themselves', async () => {
    const alice = await newActor('alice');
    const bob = await newActor('bob');
    const { group, inviteCode } = await createGroup('Team', alice.user.id);
    await joinGroup(inviteCode, bob.user.id);

    const id = await seedTeamAuthz(alice.user.id, group.id);

    const bobSees = await getMandate(bob, id);
    expect(bobSees.status).toBe(200);
    expect(bobSees.body.mandates.length).toBeGreaterThan(0);
  });

  it('a DISABLED member of the mandate\'s group no longer sees it', async () => {
    const alice = await newActor('alice');
    const bob = await newActor('bob');
    const { group, inviteCode } = await createGroup('Team', alice.user.id);
    await joinGroup(inviteCode, bob.user.id);
    const id = await seedTeamAuthz(alice.user.id, group.id);

    expect((await getMandate(bob, id)).body.mandates.length).toBeGreaterThan(0);

    await disableMember(group.id, bob.user.id, alice.user.id);
    const afterDisable = await getMandate(bob, id);
    expect(afterDisable.body.mandates).toEqual([]);
  });

  it('a co-approver indexed on the ceremony still sees it after leaving the group (user-index path, independent of membership)', async () => {
    const alice = await newActor('alice');
    const carol = await newActor('carol');
    const { group, inviteCode } = await createGroup('Team', alice.user.id);
    await joinGroup(inviteCode, carol.user.id);
    const id = await seedTeamAuthz(alice.user.id, group.id);

    // Carol co-attested a domain on this ceremony (same call the real mandate
    // route makes for every attester, creator included).
    await indexUserAuthorization(carol.user.id, id);

    await removeMember(group.id, carol.user.id);
    const stillSees = await getMandate(carol, id);
    expect(stillSees.body.mandates.length).toBeGreaterThan(0);
  });
});

// ─── GET /api/mandates/pending?domain= ──────────────────────────────────────

/** A team with alice as admin, bob holding the 'finance' domain explicitly,
 * and carol holding only her own userId (joinGroup's default) — plus a
 * pending multi-owner ceremony requiring ['finance', 'legal'], 'legal'
 * already attested. */
async function teamAwaitingFinance() {
  const alice = await newActor('alice');
  const bob = await newActor('bob');
  const carol = await newActor('carol');
  const { group, inviteCode } = await createGroup('Team', alice.user.id);
  await joinGroup(inviteCode, bob.user.id);
  await joinGroup(inviteCode, carol.user.id);
  await setMemberDomains(group.id, bob.user.id, ['finance']);

  const now = nowSec();
  const id = mintAuthorizationId();
  await createAuthorization({
    authorizationId: id,
    boundsHash: 'sha256:' + id,
    contextHash: 'ctx',
    gateContentHashes: {},
    profileId: 'p',
    bounds: {},
    requiredDomains: ['finance', 'legal'],
    deferredCommitmentDomains: [],
    createdAt: now,
    createdBy: alice.user.id,
    groupId: group.id,
    version: 1,
  });
  await addAttestedDomain(id, 'legal');
  await publishAuthzAttestation({ authorizationId: id, domain: 'legal', blob: 'b', expiresAt: now + 3600, publishedAt: now });
  await indexUserAuthorization(alice.user.id, id);

  return { alice, bob, carol, group, authorizationId: id };
}

describe('GET /api/mandates/pending?domain= is scoped to the caller and the domain they hold', () => {
  it('bob, who holds the "finance" domain, sees the pending ceremony', async () => {
    const { bob, authorizationId } = await teamAwaitingFinance();
    const r = await getPendingMandates(bob, 'finance');
    expect(r.status).toBe(200);
    expect(r.body.pending.map((p: { authorization_id: string }) => p.authorization_id)).toContain(authorizationId);
  });

  it('carol, a team member WITHOUT the "finance" domain, does not see it', async () => {
    const { carol, authorizationId } = await teamAwaitingFinance();
    const r = await getPendingMandates(carol, 'finance');
    expect(r.body.pending.map((p: { authorization_id: string }) => p.authorization_id)).not.toContain(authorizationId);
  });

  it("alice, the team admin, does not see it either — admin standing is not domain-holding", async () => {
    const { alice, authorizationId } = await teamAwaitingFinance();
    const r = await getPendingMandates(alice, 'finance');
    expect(r.body.pending.map((p: { authorization_id: string }) => p.authorization_id)).not.toContain(authorizationId);
  });

  it('a DISABLED bob no longer sees it, even though he holds the domain', async () => {
    const { alice, bob, group, authorizationId } = await teamAwaitingFinance();
    expect(
      (await getPendingMandates(bob, 'finance')).body.pending.map((p: { authorization_id: string }) => p.authorization_id),
    ).toContain(authorizationId);

    await disableMember(group.id, bob.user.id, alice.user.id);
    const r = await getPendingMandates(bob, 'finance');
    expect(r.body.pending.map((p: { authorization_id: string }) => p.authorization_id)).not.toContain(authorizationId);
  });

  it('a stranger with no membership at all gets an empty list, not an error', async () => {
    await teamAwaitingFinance();
    const mallory = await newActor('mallory');
    const r = await getPendingMandates(mallory, 'finance');
    expect(r.status).toBe(200);
    expect(r.body.pending).toEqual([]);
  });
});

// ─── Helpers ─────────────────────────────────────────────────────────────────

/** A single-domain ('owner') team authorization, fully attested — used by the
 * /api/mandates (not /pending) membership tests above. */
async function seedTeamAuthz(creatorUserId: string, groupId: string): Promise<string> {
  const now = nowSec();
  const id = mintAuthorizationId();
  await createAuthorization({
    authorizationId: id,
    boundsHash: 'sha256:' + id,
    contextHash: 'ctx',
    gateContentHashes: {},
    profileId: 'p',
    bounds: {},
    requiredDomains: ['owner'],
    deferredCommitmentDomains: [],
    createdAt: now,
    createdBy: creatorUserId,
    groupId,
    version: 1,
  });
  await addAttestedDomain(id, 'owner');
  await publishAuthzAttestation({ authorizationId: id, domain: 'owner', blob: 'b', expiresAt: now + 3600, publishedAt: now });
  await indexUserAuthorization(creatorUserId, id);
  return id;
}
