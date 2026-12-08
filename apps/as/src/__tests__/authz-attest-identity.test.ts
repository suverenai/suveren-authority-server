/**
 * Authorization identity — route-level conformance for POST /api/as/attest.
 *
 * Pins the four AS-side guarantees from doc/authorization-identity-design.md:
 *   1. TWINS: two ceremonies with identical bounds are distinct grants (F1).
 *   2. Idempotent retry: same id + same content = same grant, no duplicate.
 *   3. AUTHZ_MISMATCH: same id + different content is rejected (never grafts).
 *   4. Foreign group: an id can never be attached from another group (403).
 *
 * (Resurrection/revocation permanence is pinned in cross-user-attest.test.ts;
 * store-level NX semantics in authz-store.test.ts.)
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { POST as mandatePOST } from '../app/api/as/mandate/route';
import { GET as listMineGET } from '../app/api/mandates/mine/route';
import { NextRequest } from 'next/server';
import { computeProfileHash } from '@humanagencyp/hap-core';
import { resetStore } from '../lib/store';
import { mintAuthorizationId, resetAuthzStore } from '../lib/authz-store';

import * as authModule from '../lib/auth';
import * as groupsModule from '../lib/groups-store';
import * as profilesModule from '../lib/profiles-store';
import * as pathDomainsModule from '../lib/path-domains-store';
import * as profileConfigModule from '../lib/profile-config-store';

const EMAIL_PROFILE = {
  id: 'email@0.4',
  version: '0.4',
  name: 'Email',
  description: 'Email profile',
  requiredGates: ['intent'],
  boundsSchema: {
    fields: {
      profile: { type: 'string', required: true },
      recipient_max: { type: 'number', required: false, boundType: { kind: 'per_transaction', of: 'recipient_max' } },
      send_daily_max: { type: 'number', required: false, boundType: { kind: 'per_transaction', of: 'send_daily_max' } },
    },
    keyOrder: ['profile', 'recipient_max', 'send_daily_max'],
  },
  scopeSchema: { fields: {}, keyOrder: [] },
  ttl: { default: 3600, max: 86400 },
};

const BODY = {
  profile_id: 'email@0.4',
  profile_hash: computeProfileHash(EMAIL_PROFILE),
  supported_versions: ['0.7'],
  group_id: 'grp-1',
  bounds: { profile: 'email@0.4', recipient_max: 5, send_daily_max: 20 },
  // No bounds_hash: the AS computes it from `bounds` (AS-2). Supplying a
  // decorative hash here would now be a BOUNDS_HASH_MISMATCH, which is the point.
  scope_hash: 'sha256:ctx-gmail',
  domain: 'owner',
  did: 'did:test:alice',
  gate_content_hashes: { intent: 'sha256:intent-template' },
  execution_context_hash: 'sha256:ec',
  ttl: 3600,
  commitment_mode: 'review',
};

function makeRequest(url: string, body?: unknown): NextRequest {
  return new NextRequest(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': 'test-api-key' },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
}

function mockInfra(userId = 'alice', groupId = 'grp-1') {
  vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
    userId,
    user: { id: userId, name: userId, email: `${userId}@test.com`, apiKeyHash: 'x', did: `did:test:${userId}` },
    did: `did:test:${userId}`,
    authMode: 'apikey',
  });
  vi.spyOn(groupsModule, 'getGroup').mockImplementation(async (id: string) => ({
    id,
    name: id,
    createdBy: userId,
    createdAt: 0,
    inviteCode: 'inv',
    inviteExpiresAt: null,
    isPersonal: true,
    allowLazyEnable: true,
  }));
  vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue({
    groupId,
    userId,
    domains: ['owner'],
    joinedAt: 0,
    status: 'active',
  });
  vi.spyOn(groupsModule, 'memberStatus').mockReturnValue('active');
  // WS2 (ws-brief): GET /api/mandates/mine now scopes to the caller's active
  // workspace (lib/active-workspace.ts), which falls back to getPersonalGroup
  // when there's no active team. This suite's ceremonies run under a Personal
  // group (isPersonal: true above), so mock both calls that decide that,
  // matching the group fixture exactly.
  vi.spyOn(groupsModule, 'getActiveTeamMembership').mockResolvedValue(null);
  vi.spyOn(groupsModule, 'getPersonalGroup').mockResolvedValue({
    id: groupId,
    name: groupId,
    createdBy: userId,
    createdAt: 0,
    inviteCode: 'inv',
    inviteExpiresAt: null,
    isPersonal: true,
    allowLazyEnable: true,
  });
  vi.spyOn(pathDomainsModule, 'getProfileDomains').mockResolvedValue(['owner']);
  vi.spyOn(pathDomainsModule, 'getGroupPathDomains').mockResolvedValue({});
  vi.spyOn(pathDomainsModule, 'setGroupPathDomains').mockResolvedValue(undefined);
  vi.spyOn(profilesModule, 'resolveProfile').mockResolvedValue(EMAIL_PROFILE as never);
  vi.spyOn(profileConfigModule, 'getProfileConfig').mockResolvedValue(null);
  // Mandates sign via hap-core's real signMandate now -- no signPayload mock.
}

const attest = (body: unknown) => mandatePOST(makeRequest('http://localhost/api/as/mandate', body));

beforeEach(async () => {
  await resetStore();
  await resetAuthzStore();
  vi.restoreAllMocks();
  mockInfra();
});

describe('mandate — per-ceremony identity', () => {
  it('requires a well-formed authorization_id', async () => {
    const missing = await attest({ ...BODY });
    expect(missing.status).toBe(400);
    const missingBody = await missing.json();
    expect(missingBody.errors[0].code).toBe('MALFORMED_MANDATE');
    expect(missingBody.errors[0].message).toContain('authorization_id');

    const malformed = await attest({ authorization_id: 'not-an-id', ...BODY });
    expect(malformed.status).toBe(400);
    const malformedBody = await malformed.json();
    expect(malformedBody.errors[0].code).toBe('MALFORMED_MANDATE');
    expect(malformedBody.errors[0].message).toContain('authz_<uuid>');
  });

  it('TWINS: identical bounds, two ceremonies → two distinct grants, each with its own content', async () => {
    const idTemplate = mintAuthorizationId();
    const idCouple = mintAuthorizationId();

    // The 2026-07-02 incident, replayed: same bounds, different scope+intent.
    const r1 = await attest({ authorization_id: idTemplate, ...BODY });
    const r2 = await attest({
      authorization_id: idCouple,
      ...BODY,
      scope_hash: 'sha256:ctx-couple',
      gate_content_hashes: { intent: 'sha256:intent-couple' },
      title: 'Couple email',
    });
    expect(r1.status).toBe(201);
    expect(r2.status).toBe(201);

    const list = await listMineGET(makeRequest('http://localhost/api/mandates/mine'));
    const items = (await list.json()).mandates;
    expect(items).toHaveLength(2); // never merged
    const byId = Object.fromEntries(items.map((i: { authorization_id: string; scopeHash: string }) => [i.authorization_id, i.scopeHash]));
    expect(byId[idTemplate]).toBe('sha256:ctx-gmail');   // no content swap
    expect(byId[idCouple]).toBe('sha256:ctx-couple');
  });

  it('EDIT lineage: `replaces` is stored as provenance and echoed in the summary', async () => {
    const oldId = mintAuthorizationId();
    const newId = mintAuthorizationId();

    expect((await attest({ authorization_id: oldId, ...BODY })).status).toBe(201);
    const edited = await attest({
      authorization_id: newId,
      replaces: oldId,
      ...BODY,
      gate_content_hashes: { intent: 'sha256:intent-optimized' },
    });
    expect(edited.status).toBe(201);

    const { getAuthorization } = await import('../lib/authz-store');
    expect((await getAuthorization(newId))!.replaces).toBe(oldId);
    // Provenance only — the replaced grant is untouched by the attest itself
    // (the gateway revokes it separately, after the new grant is delivered).
    expect((await getAuthorization(oldId))!.replaces).toBeUndefined();

    const malformed = await attest({ authorization_id: mintAuthorizationId(), replaces: 'sha256:nope', ...BODY });
    expect(malformed.status).toBe(400);
  });

  it('idempotent retry: same id + identical content → accepted, still one grant', async () => {
    const id = mintAuthorizationId();
    const first = await attest({ authorization_id: id, ...BODY });
    const retry = await attest({ authorization_id: id, ...BODY });
    expect(first.status).toBe(201);
    expect(retry.status).toBe(201);
    expect((await retry.json()).authorization_id).toBe(id);

    const list = await listMineGET(makeRequest('http://localhost/api/mandates/mine'));
    expect((await list.json()).mandates).toHaveLength(1);
  });

  it('AUTHZ_MISMATCH: same id + different content → 409, existing grant untouched', async () => {
    const id = mintAuthorizationId();
    await attest({ authorization_id: id, ...BODY });

    const graft = await attest({
      authorization_id: id,
      ...BODY,
      scope_hash: 'sha256:ctx-attacker',
    });
    expect(graft.status).toBe(409);
    expect((await graft.json()).errors[0].code).toBe('AUTHZ_MISMATCH');

    const list = await listMineGET(makeRequest('http://localhost/api/mandates/mine'));
    const items = (await list.json()).mandates;
    expect(items).toHaveLength(1);
    expect(items[0].scopeHash).toBe('sha256:ctx-gmail'); // original content intact
  });

  it('a different commitment_mode is a different decision → 409', async () => {
    const id = mintAuthorizationId();
    await attest({ authorization_id: id, ...BODY }); // review
    const flipped = await attest({ authorization_id: id, ...BODY, commitment_mode: 'automatic' });
    expect(flipped.status).toBe(409);
    expect((await flipped.json()).errors[0].code).toBe('AUTHZ_MISMATCH');
  });

  it('foreign group: an existing id cannot be attached from another group → 403', async () => {
    const id = mintAuthorizationId();
    await attest({ authorization_id: id, ...BODY }); // created under grp-1

    // Same user, but claiming a different group for the same id.
    const foreign = await attest({ authorization_id: id, ...BODY, group_id: 'grp-2' });
    expect(foreign.status).toBe(403);
  });

  it('renew: same id + same content + renew flag → version bumps, content locked', async () => {
    const id = mintAuthorizationId();
    const first = await attest({ authorization_id: id, ...BODY });
    expect((await first.json()).version).toBe(1);

    const renewed = await attest({ authorization_id: id, ...BODY, renew: true });
    expect(renewed.status).toBe(201);
    expect((await renewed.json()).version).toBe(2);

    // Renew with changed content is still a mismatch — content is locked.
    const badRenew = await attest({ authorization_id: id, ...BODY, renew: true, scope_hash: 'sha256:changed' });
    expect(badRenew.status).toBe(409);
  });
});
