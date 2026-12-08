/**
 * authz-store — per-ceremony identity conformance (in-memory path).
 *
 * Pins the store-level guarantees from doc/authorization-identity-design.md:
 * NX create (first-write-wins), content-hash idempotency matching, twins with
 * identical bounds coexisting as distinct records, live-only attestation
 * reads, and PERMANENT revocation (second revoke returns the original entry;
 * the module exports no clear function).
 */
import { describe, it, expect, beforeEach } from 'vitest';
import {
  mintAuthorizationId,
  isValidAuthorizationId,
  contentMatches,
  createAuthorization,
  getAuthorization,
  bumpAuthorizationVersion,
  addAttestedDomain,
  getAttestedDomains,
  publishAuthzAttestation,
  getAuthzAttestations,
  getRetainedAuthzAttestations,
  revokeAuthorization,
  getAuthzRevocation,
  indexUserAuthorization,
  getUserAuthorizationIds,
  indexFingerprint,
  getAuthorizationIdsByFingerprint,
  resetAuthzStore,
  type AuthorizationRecord,
} from '../lib/authz-store';

const NOW = () => Math.floor(Date.now() / 1000);

function record(overrides: Partial<AuthorizationRecord> = {}): AuthorizationRecord {
  return {
    authorizationId: mintAuthorizationId(),
    boundsHash: 'sha256:bounds-a',
    contextHash: 'sha256:context-a',
    gateContentHashes: { intent: 'sha256:intent-a' },
    profileId: 'github.com/humanagencyprotocol/hap-profiles/email@0.4',
    bounds: { recipient_max: 5 },
    requiredDomains: ['owner'],
    deferredCommitmentDomains: [],
    createdAt: NOW(),
    createdBy: 'user-1',
    groupId: 'group-1',
    version: 1,
    ...overrides,
  };
}

beforeEach(async () => await resetAuthzStore());

describe('identity', () => {
  it('mints valid, unique ids', () => {
    const a = mintAuthorizationId();
    const b = mintAuthorizationId();
    expect(isValidAuthorizationId(a)).toBe(true);
    expect(a).not.toBe(b);
  });

  it('rejects malformed ids', () => {
    for (const bad of ['authz_', 'authz_not-a-uuid', 'frame:abc', 'sha256:x:y', '']) {
      expect(isValidAuthorizationId(bad)).toBe(false);
    }
  });
});

describe('createAuthorization — NX first-write-wins', () => {
  it('creates once, reports exists on the second write, never overwrites', async () => {
    const rec = record({ title: 'original' });
    expect(await createAuthorization(rec)).toBe('created');
    expect(await createAuthorization({ ...rec, title: 'usurper' })).toBe('exists');
    expect((await getAuthorization(rec.authorizationId))?.title).toBe('original');
  });
});

describe('contentMatches — idempotency identity of the ceremony content', () => {
  const base = record();

  it('identical hashes match (retry / additional approver / renew)', () => {
    expect(contentMatches(base, {
      boundsHash: base.boundsHash,
      contextHash: base.contextHash,
      gateContentHashes: { intent: 'sha256:intent-a' },
    })).toBe(true);
  });

  it('any differing hash is a different decision', () => {
    expect(contentMatches(base, { boundsHash: 'sha256:other', contextHash: base.contextHash, gateContentHashes: base.gateContentHashes })).toBe(false);
    expect(contentMatches(base, { boundsHash: base.boundsHash, contextHash: 'sha256:other', gateContentHashes: base.gateContentHashes })).toBe(false);
    expect(contentMatches(base, { boundsHash: base.boundsHash, contextHash: base.contextHash, gateContentHashes: { intent: 'sha256:other' } })).toBe(false);
    expect(contentMatches(base, { boundsHash: base.boundsHash, contextHash: base.contextHash, gateContentHashes: {} })).toBe(false);
  });
});

describe('TWINS — identical bounds coexist as distinct records (F1)', () => {
  it('two same-bounds records live side by side, each with its own content', async () => {
    const twinA = record({ contextHash: 'sha256:ctx-gmail', gateContentHashes: { intent: 'sha256:template' } });
    const twinB = record({ contextHash: 'sha256:ctx-couple', gateContentHashes: { intent: 'sha256:couple' } });
    expect(await createAuthorization(twinA)).toBe('created');
    expect(await createAuthorization(twinB)).toBe('created');

    await indexFingerprint(twinA.boundsHash, twinA.groupId, twinA.authorizationId);
    await indexFingerprint(twinB.boundsHash, twinB.groupId, twinB.authorizationId);

    // Both retrievable independently — no merge, no content swap.
    expect((await getAuthorization(twinA.authorizationId))?.gateContentHashes.intent).toBe('sha256:template');
    expect((await getAuthorization(twinB.authorizationId))?.gateContentHashes.intent).toBe('sha256:couple');

    // The fingerprint index sees both (duplicate warning), but is not identity.
    const ids = await getAuthorizationIdsByFingerprint(twinA.boundsHash, twinA.groupId);
    expect(ids).toHaveLength(2);
    expect(ids).toContain(twinA.authorizationId);
    expect(ids).toContain(twinB.authorizationId);
  });
});

describe('attestations — retained past expiry, live-only reads', () => {
  it('stores live attestations, replaces per (id, domain), filters lapsed', async () => {
    const rec = record();
    await createAuthorization(rec);
    const id = rec.authorizationId;

    await publishAuthzAttestation({ authorizationId: id, domain: 'owner', blob: 'v1', expiresAt: NOW() + 3600, publishedAt: NOW() });
    await publishAuthzAttestation({ authorizationId: id, domain: 'owner', blob: 'v2', expiresAt: NOW() + 7200, publishedAt: NOW() });
    const live = await getAuthzAttestations(id);
    expect(live).toHaveLength(1); // per-domain replace
    expect(live[0].blob).toBe('v2');
  });

  /**
   * BEHAVIOUR CHANGE (AS-4). This test was 'never stores an already-lapsed
   * attestation': publish dropped the write when the TTL was <= 0, and Redis
   * evicted live rows at expiry. The signed artifact must instead be RETAINED
   * (profiles require retention_minimum = 90 days past expiry, and tickets
   * outlive mandates), so a lapsed blob is stored and stays readable — it
   * simply is not live.
   */
  it('retains a lapsed attestation but never reports it as live', async () => {
    const rec = record();
    await createAuthorization(rec);
    await publishAuthzAttestation({ authorizationId: rec.authorizationId, domain: 'owner', blob: 'x', expiresAt: NOW() - 10, publishedAt: NOW() });

    // Not live...
    expect(await getAuthzAttestations(rec.authorizationId)).toHaveLength(0);
    // ...but still there, and still the same artifact.
    const retained = await getRetainedAuthzAttestations(rec.authorizationId);
    expect(retained).toHaveLength(1);
    expect(retained[0].blob).toBe('x');
  });

  it('retains the replaced-then-lapsed blob for the domain (audit does not depend on liveness)', async () => {
    const rec = record();
    await createAuthorization(rec);
    const id = rec.authorizationId;

    // Re-attest replaces per (id, domain); let the surviving row lapse.
    await publishAuthzAttestation({ authorizationId: id, domain: 'owner', blob: 'v1', expiresAt: NOW() + 3600, publishedAt: NOW() });
    await publishAuthzAttestation({ authorizationId: id, domain: 'owner', blob: 'v2', expiresAt: NOW() - 1, publishedAt: NOW() });

    expect(await getAuthzAttestations(id)).toHaveLength(0);
    const retained = await getRetainedAuthzAttestations(id);
    expect(retained).toHaveLength(1);
    expect(retained[0].blob).toBe('v2');
  });
});

describe('attested domains — atomic set, no read-modify-write', () => {
  it('is idempotent and sorted', async () => {
    const rec = record();
    await addAttestedDomain(rec.authorizationId, 'owner');
    await addAttestedDomain(rec.authorizationId, 'owner');
    await addAttestedDomain(rec.authorizationId, 'finance');
    expect(await getAttestedDomains(rec.authorizationId)).toEqual(['finance', 'owner']);
  });
});

describe('revocation — PERMANENT (F3)', () => {
  it('revokes once; a second revoke returns the ORIGINAL entry unchanged', async () => {
    const rec = record();
    await createAuthorization(rec);
    const first = await revokeAuthorization(rec.authorizationId, 'user-1', 'no longer needed');
    const second = await revokeAuthorization(rec.authorizationId, 'user-2', 'usurper reason');
    expect(second.revokedBy).toBe('user-1');
    expect(second.reason).toBe('no longer needed');
    expect(second.revokedAt).toBe(first.revokedAt);
    expect((await getAuthzRevocation(rec.authorizationId))?.revokedBy).toBe('user-1');
  });

  it('exports no clear/un-revoke function', async () => {
    const mod = await import('../lib/authz-store');
    const clearish = Object.keys(mod).filter(k => /clear|unrevoke|deleteRev/i.test(k));
    expect(clearish).toEqual([]);
  });
});

describe('indexes', () => {
  it('user index dedupes and sorts', async () => {
    await indexUserAuthorization('user-1', 'authz_b');
    await indexUserAuthorization('user-1', 'authz_a');
    await indexUserAuthorization('user-1', 'authz_a');
    expect(await getUserAuthorizationIds('user-1')).toEqual(['authz_a', 'authz_b']);
    expect(await getUserAuthorizationIds('stranger')).toEqual([]);
  });
});

describe('renew', () => {
  it('bumps only the version counter', async () => {
    const rec = record();
    await createAuthorization(rec);
    await bumpAuthorizationVersion(rec.authorizationId);
    const after = await getAuthorization(rec.authorizationId);
    expect(after?.version).toBe(2);
    expect(after?.boundsHash).toBe(rec.boundsHash);
    expect(after?.contextHash).toBe(rec.contextHash);
  });
});
