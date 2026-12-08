/**
 * SEAM 1 — a mandate (authorization) is written once; revocation is permanent.
 *
 * Contract (work-plan step 3, "Must keep: NX mandate create/revoke"):
 *   - createAuthorization is first-write-wins: a second create with the same id
 *     reports 'exists' and NEVER overwrites any field of the stored record.
 *   - revokeAuthorization is first-write-wins: a second revoke returns the
 *     ORIGINAL entry unchanged; there is no un-revoke.
 *   - A revoked authorization can never be attested or renewed again — not even
 *     after its record is deleted (the revocation is a tombstone).
 *   - Renew is content-locked: the same id with changed content is refused.
 *
 * Store level uses only authz-store exports; route level uses the real attest,
 * revoke and receipt handlers on top of real stores.
 *
 * Concurrency: the in-memory fallback runs each create/revoke synchronously, so
 * the parallel cases below pass trivially today. They are written for Postgres,
 * where each call is a separate round-trip and only a real uniqueness guarantee
 * (INSERT … ON CONFLICT DO NOTHING / a unique key) makes exactly one win.
 */
import { describe, it, expect } from 'vitest';
import { newActor, newProfile, attest, grant, ticket, revoke, code, uid, nowSec } from './harness';
import {
  mintAuthorizationId,
  createAuthorization,
  getAuthorization,
  bumpAuthorizationVersion,
  revokeAuthorization,
  getAuthzRevocation,
  deleteAuthorization,
  addAttestedDomain,
  getAttestedDomains,
  publishAuthzAttestation,
  getAuthzAttestations,
  getRetainedAuthzAttestations,
  type AuthorizationRecord,
} from '../../lib/authz-store';
import * as authzStore from '../../lib/authz-store';

function record(overrides: Partial<AuthorizationRecord> = {}): AuthorizationRecord {
  return {
    authorizationId: mintAuthorizationId(),
    boundsHash: `sha256:${uid('b')}`,
    contextHash: 'sha256:ctx',
    gateContentHashes: { intent: 'sha256:intent' },
    profileId: 'community/u/p',
    bounds: { charge_daily_max: 5 },
    requiredDomains: ['owner'],
    deferredCommitmentDomains: [],
    createdAt: nowSec(),
    createdBy: uid('user'),
    groupId: uid('grp'),
    commitmentMode: 'automatic',
    version: 1,
    ...overrides,
  };
}

// ─── Store level ──────────────────────────────────────────────────────────────

describe('authz-store: create is write-once', () => {
  it('first create succeeds and the record reads back field-for-field', async () => {
    const r = record({ title: 'Pay suppliers', replaces: mintAuthorizationId(), aboveCap: true });
    expect(await createAuthorization(r)).toBe('created');
    expect(await getAuthorization(r.authorizationId)).toEqual(r);
  });

  it('REFUSES a second create with the same id: reports exists, keeps every original field', async () => {
    const original = record();
    await createAuthorization(original);
    const intruder = record({
      authorizationId: original.authorizationId,
      boundsHash: 'sha256:other',
      bounds: { charge_daily_max: 999 },
      createdBy: 'mallory',
      groupId: 'grp-mallory',
      commitmentMode: 'review',
      version: 7,
    });
    expect(await createAuthorization(intruder)).toBe('exists');
    expect(await getAuthorization(original.authorizationId)).toEqual(original);
  });

  it('REFUSES an identical re-create too (exists, not created twice)', async () => {
    const r = record();
    expect(await createAuthorization(r)).toBe('created');
    expect(await createAuthorization({ ...r })).toBe('exists');
  });

  it('parallel creates with one id → exactly one created; the stored record is the winner', async () => {
    const id = mintAuthorizationId();
    const candidates = Array.from({ length: 8 }, (_, i) =>
      record({ authorizationId: id, createdBy: `user-${i}`, bounds: { charge_daily_max: i } }),
    );
    const results = await Promise.all(candidates.map(c => createAuthorization(c)));
    expect(results.filter(r => r === 'created')).toHaveLength(1);
    expect(results.filter(r => r === 'exists')).toHaveLength(7);
    const winner = candidates[results.indexOf('created')];
    expect(await getAuthorization(id)).toEqual(winner);
  });

  it('unknown id reads as null (not an empty record)', async () => {
    expect(await getAuthorization(mintAuthorizationId())).toBeNull();
  });

  it('bumpAuthorizationVersion moves only the version counter', async () => {
    const r = record();
    await createAuthorization(r);
    await bumpAuthorizationVersion(r.authorizationId);
    await bumpAuthorizationVersion(r.authorizationId);
    expect(await getAuthorization(r.authorizationId)).toEqual({ ...r, version: 3 });
  });

  it('REFUSES to create a record by bumping an unknown id', async () => {
    const id = mintAuthorizationId();
    await bumpAuthorizationVersion(id);
    expect(await getAuthorization(id)).toBeNull();
  });
});

describe('authz-store: revocation is write-once and permanent', () => {
  it('first revoke returns the entry and it reads back', async () => {
    const id = mintAuthorizationId();
    const before = nowSec();
    const entry = await revokeAuthorization(id, 'alice', 'compromised');
    expect(entry).toMatchObject({ authorizationId: id, revokedBy: 'alice', reason: 'compromised' });
    expect(entry.revokedAt).toBeGreaterThanOrEqual(before);
    expect(await getAuthzRevocation(id)).toEqual(entry);
  });

  it('REFUSES to overwrite: a second revoke returns the ORIGINAL entry unchanged', async () => {
    const id = mintAuthorizationId();
    const first = await revokeAuthorization(id, 'alice', 'first');
    const second = await revokeAuthorization(id, 'mallory', 'rewrite history');
    expect(second).toEqual(first);
    expect(await getAuthzRevocation(id)).toEqual(first);
  });

  it('REFUSES to add a reason later: revoke without reason, then with one → still no reason', async () => {
    const id = mintAuthorizationId();
    const first = await revokeAuthorization(id, 'alice');
    await revokeAuthorization(id, 'alice', 'added later');
    expect(await getAuthzRevocation(id)).toEqual(first);
    expect((await getAuthzRevocation(id))?.reason).toBeUndefined();
  });

  it('parallel revokes → every caller sees the same single entry', async () => {
    const id = mintAuthorizationId();
    const entries = await Promise.all(
      Array.from({ length: 6 }, (_, i) => revokeAuthorization(id, `user-${i}`, `reason-${i}`)),
    );
    const stored = await getAuthzRevocation(id);
    expect(stored).not.toBeNull();
    for (const e of entries) expect(e).toEqual(stored);
  });

  it('the store exports no way to clear a revocation', () => {
    const names = Object.keys(authzStore);
    for (const n of names) {
      expect(n).not.toMatch(/unrevoke|clearRevocation|deleteRevocation|removeRevocation/i);
    }
  });

  it('REFUSES to forget: deleting the authorization keeps the revocation tombstone', async () => {
    const r = record();
    await createAuthorization(r);
    const rev = await revokeAuthorization(r.authorizationId, 'alice');
    await deleteAuthorization(r.authorizationId, r.createdBy);
    expect(await getAuthorization(r.authorizationId)).toBeNull();
    expect(await getAuthzRevocation(r.authorizationId)).toEqual(rev);
  });

  it('an unrevoked id reads as null', async () => {
    expect(await getAuthzRevocation(mintAuthorizationId())).toBeNull();
  });
});

describe('authz-store: attested domains and retained attestations', () => {
  it('attested domains are a set: idempotent, sorted', async () => {
    const id = mintAuthorizationId();
    await Promise.all([addAttestedDomain(id, 'b'), addAttestedDomain(id, 'a'), addAttestedDomain(id, 'b')]);
    expect(await getAttestedDomains(id)).toEqual(['a', 'b']);
    expect(await getAttestedDomains(mintAuthorizationId())).toEqual([]);
  });

  it('re-attest replaces per (id, domain); a lapsed blob is retained but never live', async () => {
    const id = mintAuthorizationId();
    const now = nowSec();
    await publishAuthzAttestation({ authorizationId: id, domain: 'owner', blob: 'blob-1', expiresAt: now + 60, publishedAt: now });
    await publishAuthzAttestation({ authorizationId: id, domain: 'owner', blob: 'blob-2', expiresAt: now - 1, publishedAt: now });
    const retained = await getRetainedAuthzAttestations(id);
    expect(retained).toHaveLength(1);
    expect(retained[0].blob).toBe('blob-2');
    expect(await getAuthzAttestations(id)).toEqual([]);
  });

  it('attestations never leak across ids that share a prefix', async () => {
    const id = mintAuthorizationId();
    const other = mintAuthorizationId();
    const now = nowSec();
    await publishAuthzAttestation({ authorizationId: other, domain: 'owner', blob: 'x', expiresAt: now + 60, publishedAt: now });
    expect(await getRetainedAuthzAttestations(id)).toEqual([]);
  });

  it('deleteAuthorization removes the record and its attestation blobs', async () => {
    const r = record();
    const now = nowSec();
    await createAuthorization(r);
    await publishAuthzAttestation({ authorizationId: r.authorizationId, domain: 'owner', blob: 'b', expiresAt: now + 60, publishedAt: now });
    await deleteAuthorization(r.authorizationId, r.createdBy);
    expect(await getAuthorization(r.authorizationId)).toBeNull();
    expect(await getRetainedAuthzAttestations(r.authorizationId)).toEqual([]);
  });
});

// ─── Route level (real attest / revoke / receipt handlers, real stores) ──────

async function setup() {
  const alice = await newActor('alice');
  const profile = await newProfile(alice.user.id, {
    charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
  });
  return { alice, profile };
}

describe('attest route: an id names exactly one decision', () => {
  it('first attest creates the grant', async () => {
    const { alice, profile } = await setup();
    const r = await attest(alice, profile, { bounds: { charge_daily_max: 5 } });
    expect(r.status).toBe(201);
    const stored = await getAuthorization(r.body.authorization_id);
    expect(stored).toMatchObject({ createdBy: alice.user.id, groupId: alice.group.id, bounds: { charge_daily_max: 5 }, version: 1 });
  });

  it('REFUSES same id + different bounds (409 AUTHZ_MISMATCH), stored grant untouched', async () => {
    const { alice, profile } = await setup();
    const id = await grant(alice, profile, { bounds: { charge_daily_max: 5 } });
    const before = await getAuthorization(id);
    const r = await attest(alice, profile, { authorizationId: id, bounds: { charge_daily_max: 500 } });
    expect(r.status).toBe(409);
    expect(code(r)).toBe('AUTHZ_MISMATCH');
    expect(await getAuthorization(id)).toEqual(before);
  });

  it('REFUSES same id + different intent (409 AUTHZ_MISMATCH)', async () => {
    const { alice, profile } = await setup();
    const id = await grant(alice, profile, { bounds: { charge_daily_max: 5 } });
    const r = await attest(alice, profile, { authorizationId: id, bounds: { charge_daily_max: 5 }, intentHash: 'sha256:other-intent' });
    expect(r.status).toBe(409);
    expect(code(r)).toBe('AUTHZ_MISMATCH');
  });

  it('REFUSES same id + different commitment mode (409 AUTHZ_MISMATCH)', async () => {
    const { alice, profile } = await setup();
    const id = await grant(alice, profile, { bounds: { charge_daily_max: 5 } });
    const r = await attest(alice, profile, { authorizationId: id, bounds: { charge_daily_max: 5 }, commitmentMode: 'review' });
    expect(r.status).toBe(409);
    expect((await getAuthorization(id))?.commitmentMode).toBe('automatic');
  });

  it('REFUSES a renew with changed content; the version does not move', async () => {
    const { alice, profile } = await setup();
    const id = await grant(alice, profile, { bounds: { charge_daily_max: 5 } });
    const r = await attest(alice, profile, { authorizationId: id, bounds: { charge_daily_max: 6 }, renew: true });
    expect(r.status).toBe(409);
    expect(code(r)).toBe('AUTHZ_MISMATCH');
    expect((await getAuthorization(id))?.version).toBe(1);
  });

  it('renew with identical content bumps the version and keeps the content', async () => {
    const { alice, profile } = await setup();
    const id = await grant(alice, profile, { bounds: { charge_daily_max: 5 } });
    const before = await getAuthorization(id);
    const r = await attest(alice, profile, { authorizationId: id, bounds: { charge_daily_max: 5 }, renew: true });
    expect(r.status).toBe(201);
    expect(await getAuthorization(id)).toEqual({ ...before, version: 2 });
  });

  it('parallel attests with one id and different bounds → exactly one 201, the rest 409; stored = winner', async () => {
    const { alice, profile } = await setup();
    const id = mintAuthorizationId();
    const limits = [1, 2, 3, 4, 5];
    const rs = await Promise.all(limits.map(n => attest(alice, profile, { authorizationId: id, bounds: { charge_daily_max: n } })));
    const winners = rs.filter(r => r.status === 201);
    expect(winners).toHaveLength(1);
    expect(rs.filter(r => r.status === 409)).toHaveLength(4);
    const winnerLimit = limits[rs.indexOf(winners[0])];
    // bounds.profile is always present (Mandate rule 6) -- the harness's
    // attest() sends { profile: profile.id, ...o.bounds }.
    expect((await getAuthorization(id))?.bounds).toEqual({ profile: profile.id, charge_daily_max: winnerLimit });
  });
});

describe('revocation through the routes is permanent', () => {
  it('revoke → 201; a second revoke → 409 with the ORIGINAL entry', async () => {
    const { alice, profile } = await setup();
    const id = await grant(alice, profile, { bounds: { charge_daily_max: 5 } });
    const first = await revoke(alice, id, 'first');
    expect(first.status).toBe(201);
    const second = await revoke(alice, id, 'second');
    expect(second.status).toBe(409);
    expect(second.body.revocation).toEqual(first.body.revocation);
  });

  it('REFUSES a revoke by someone who is neither creator nor group admin', async () => {
    const { alice, profile } = await setup();
    const mallory = await newActor('mallory');
    const id = await grant(alice, profile, { bounds: { charge_daily_max: 5 } });
    const r = await revoke(mallory, id);
    expect(r.status).toBe(403);
    expect(await getAuthzRevocation(id)).toBeNull();
  });

  it('REFUSES to renew a revoked authorization (409 AUTHZ_REVOKED), version unchanged', async () => {
    const { alice, profile } = await setup();
    const id = await grant(alice, profile, { bounds: { charge_daily_max: 5 } });
    await revoke(alice, id);
    const r = await attest(alice, profile, { authorizationId: id, bounds: { charge_daily_max: 5 }, renew: true });
    expect(r.status).toBe(409);
    expect(code(r)).toBe('AUTHZ_REVOKED');
    expect((await getAuthorization(id))?.version).toBe(1);
  });

  it('REFUSES to re-attest a revoked id even after its record was deleted', async () => {
    const { alice, profile } = await setup();
    const id = await grant(alice, profile, { bounds: { charge_daily_max: 5 } });
    await revoke(alice, id);
    await deleteAuthorization(id, alice.user.id);
    const r = await attest(alice, profile, { authorizationId: id, bounds: { charge_daily_max: 5 } });
    expect(r.status).toBe(409);
    expect(code(r)).toBe('AUTHZ_REVOKED');
    expect(await getAuthorization(id)).toBeNull();
  });

  it('REFUSES a ticket under a revoked authorization (403 MANDATE_REVOKED)', async () => {
    const { alice, profile } = await setup();
    const id = await grant(alice, profile, { bounds: { charge_daily_max: 5 } });
    expect((await ticket(alice, { authorizationId: id, profile })).status).toBe(201);
    await revoke(alice, id);
    const r = await ticket(alice, { authorizationId: id, profile });
    expect(r.status).toBe(403);
    expect(code(r)).toBe('MANDATE_REVOKED');
  });
});
