/**
 * Tests for E2EE intent fields on the attest endpoint.
 *
 * Covers:
 *   - Attest with valid intent fields stores them on FrameMetadata
 *   - Attest without intent fields works normally (backward compat)
 *   - Partial intent fields → 400 invalid_encrypted_intent
 *   - approvers_frozen userId missing from encrypted_keys → 400
 *   - GET /attestations/[frameHash]/intent — authorized approver gets the data
 *   - GET /attestations/[frameHash]/intent — 403 for non-approver
 *   - GET /attestations/[frameHash]/intent — 404 when no intent stored
 */

import { describe, it, expect, beforeEach } from 'vitest';
import { POST as mandatePOST } from '../app/api/as/mandate/route';
import { GET as intentGET } from '../app/api/authorizations/[id]/intent/route';
import { NextRequest } from 'next/server';
import { computeProfileHash, type AgentProfile } from '@humanagencyp/hap-core';
import { resetStore } from '../lib/store';
import { mintAuthorizationId, resetAuthzStore } from '../lib/authz-store';

// ─── Test fixtures ────────────────────────────────────────────────────────────

// Shared by setupMocks() and setupTeamMocks() below -- identical profile in
// both, so one constant for both the resolveProfile mock and profile_hash.
const PROFILE = {
  id: 'publish@0.4',
  version: '0.4',
  name: 'Publish',
  description: 'Publishing profile',
  requiredGates: ['intent'],
  boundsSchema: {
    fields: {
      profile: { type: 'string', required: true },
      post_daily_max: { type: 'number', required: false, boundType: { kind: 'per_transaction', of: 'post_daily_max' } },
    },
    keyOrder: ['profile', 'post_daily_max'],
  },
  scopeSchema: { fields: {}, keyOrder: [] },
  ttl: { default: 3600, max: 86400 },
} as unknown as AgentProfile;

// Minimal required mandate body (v0.7).
const BASE_BODY = {
  profile_id: 'publish@0.4',
  profile_hash: computeProfileHash(PROFILE),
  supported_versions: ['0.7'],
  group_id: 'grp-test',
  bounds: { profile: 'publish@0.4', post_daily_max: 3 },
  // No bounds_hash: mandate computes it from `bounds` and refuses a
  // caller-supplied hash that disagrees (AS-2).
  scope_hash: 'sha256:bbbb',
  domain: 'owner',
  did: 'did:test:alice',
  gate_content_hashes: { intent: 'sha256:cccc' },
  execution_context_hash: 'sha256:dddd',
  ttl: 3600,
  commitment_mode: 'automatic',
  title: 'Test auth',
};

const INTENT_FIELDS = {
  intent_ciphertext: 'base64encodedciphertext==',
  encrypted_keys: {
    'approver-1': { ct: 'ct1base64==', enc: 'enc1base64==' },
    'approver-2': { ct: 'ct2base64==', enc: 'enc2base64==' },
  },
  approvers_frozen: ['approver-1', 'approver-2'],
};

/** Build a NextRequest with optional API key and body. */
function makeRequest(
  url: string,
  method: string,
  body?: unknown,
  apiKey = 'test-api-key',
): NextRequest {
  // Every mandate ceremony carries its own per-ceremony identity (see
  // authz-store). Mint a fresh one per call unless the test supplies its own —
  // mirrors real gateway behavior (one id per wizard run).
  if (url.includes('/api/as/mandate') && body && typeof body === 'object' && !('authorization_id' in (body as object))) {
    body = { authorization_id: mintAuthorizationId(), ...(body as object) };
  }
  const req = new NextRequest(url, {
    method,
    headers: {
      'Content-Type': 'application/json',
      'X-API-Key': apiKey,
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  return req;
}

// ─── Shared module mocks (auth + groups + profiles + keys) ────────────────────
// We stub the heavy SP infrastructure to isolate intent field logic.

import * as authModule from '../lib/auth';
import * as groupsModule from '../lib/groups-store';
import * as profilesModule from '../lib/profiles-store';
import * as pathDomainsModule from '../lib/path-domains-store';
import * as profileConfigModule from '../lib/profile-config-store';
import { vi } from 'vitest';

function setupMocks(userId = 'alice') {
  vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
    userId,
    user: { id: userId, name: 'Alice', email: 'a@test.com', apiKeyHash: 'x', did: 'did:test:' + userId },
    did: 'did:test:' + userId,
    authMode: 'apikey',
  });

  // A personal workspace: isPersonal AND allowLazyEnable, as
  // createPersonalWorkspace() writes it. isPersonal was false here, which the
  // route now reads as a team — and a team needs configured approvers (AS-3).
  vi.spyOn(groupsModule, 'getGroup').mockResolvedValue({
    id: 'grp-test',
    name: 'Test Group',
    createdBy: userId,
    createdAt: 0,
    inviteCode: 'inv',
    inviteExpiresAt: null,
    isPersonal: true,
    allowLazyEnable: true,
  });

  vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue({
    groupId: 'grp-test',
    userId,
    domains: ['owner'],
    joinedAt: 0,
    status: 'active',
  });

  vi.spyOn(groupsModule, 'memberStatus').mockReturnValue('active');

  vi.spyOn(pathDomainsModule, 'getProfileDomains').mockResolvedValue(['owner']);
  vi.spyOn(pathDomainsModule, 'getGroupPathDomains').mockResolvedValue({});
  vi.spyOn(pathDomainsModule, 'setGroupPathDomains').mockResolvedValue(undefined);

  vi.spyOn(profilesModule, 'resolveProfile').mockResolvedValue(PROFILE);

  vi.spyOn(profileConfigModule, 'getProfileConfig').mockResolvedValue(null);

  // Mandates sign via hap-core's real signMandate now -- no signPayload mock.
}

/**
 * Team-mode mock: no allowLazyEnable, isPersonal false.
 * profile-config may be set to exercise cap enforcement.
 */
function setupTeamMocks(
  userId = 'alice',
  // Default: the caller is a configured approver for the profile. A team
  // profile with no approvers is not grantable at all (AS-3), so `null` here
  // would test the refusal path rather than team attestation.
  profileConfig: import('../lib/profile-config-store').ProfileConfig | null = { approvers: [userId] },
) {
  vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
    userId,
    user: { id: userId, name: 'Alice', email: 'a@test.com', apiKeyHash: 'x', did: 'did:test:' + userId },
    did: 'did:test:' + userId,
    authMode: 'apikey',
  });

  vi.spyOn(groupsModule, 'getGroup').mockResolvedValue({
    id: 'grp-team',
    name: 'Team Group',
    createdBy: userId,
    createdAt: 0,
    inviteCode: 'inv',
    inviteExpiresAt: null,
    isPersonal: false,
    allowLazyEnable: false,
  });

  vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue({
    groupId: 'grp-team',
    userId,
    domains: [userId],
    joinedAt: 0,
    status: 'active',
  });

  vi.spyOn(groupsModule, 'memberStatus').mockReturnValue('active');

  // path-domains store should NOT be consulted for team groups (lazy-enable path skipped).
  vi.spyOn(pathDomainsModule, 'getProfileDomains').mockResolvedValue(null);
  vi.spyOn(pathDomainsModule, 'getGroupPathDomains').mockResolvedValue({});
  vi.spyOn(pathDomainsModule, 'setGroupPathDomains').mockResolvedValue(undefined);

  vi.spyOn(profilesModule, 'resolveProfile').mockResolvedValue(PROFILE);

  // checkCaps/findOmittedHardCapField run for real now (pure functions over
  // the mocked profileConfig + PROFILE's real boundsSchema) — no need to
  // mock their result separately.
  vi.spyOn(profileConfigModule, 'getProfileConfig').mockResolvedValue(profileConfig);

  // Mandates sign via hap-core's real signMandate now -- no signPayload mock.
}

const TEAM_BODY = {
  ...BASE_BODY,
  group_id: 'grp-team',
  domain: 'alice', // ignored for team groups — resolvedDomain = auth.userId
};

// ─── attest with intent fields ────────────────────────────────────────────────

describe('POST /api/as/mandate — E2EE intent fields', () => {
  beforeEach(async () => {
    await resetStore();
    await resetAuthzStore();
    vi.restoreAllMocks();
  });

  it('stores intent fields when all three are provided and valid', async () => {
    setupMocks();
    const req = makeRequest(
      'http://localhost/api/as/mandate',
      'POST',
      { ...BASE_BODY, ...INTENT_FIELDS },
    );

    const res = await mandatePOST(req);
    expect(res.status).toBe(201);

    const data = await res.json();
    expect(data.bounds_hash).toBeDefined();

    // Verify the authorization record stored the intent fields.
    const { getAuthorization } = await import('../lib/authz-store');
    const meta = await getAuthorization(data.authorization_id);
    expect(meta).not.toBeNull();
    expect(meta!.intentCiphertext).toBe(INTENT_FIELDS.intent_ciphertext);
    expect(meta!.encryptedKeys).toEqual(INTENT_FIELDS.encrypted_keys);
    expect(meta!.approversFrozen).toEqual(INTENT_FIELDS.approvers_frozen);
  });

  it('works normally without intent fields (backward compat)', async () => {
    setupMocks();
    const req = makeRequest('http://localhost/api/as/mandate', 'POST', BASE_BODY);

    const res = await mandatePOST(req);
    expect(res.status).toBe(201);

    const data = await res.json();
    const { getAuthorization } = await import('../lib/authz-store');
    const meta = await getAuthorization(data.authorization_id);
    expect(meta).not.toBeNull();
    expect(meta!.intentCiphertext).toBeUndefined();
    expect(meta!.encryptedKeys).toBeUndefined();
    expect(meta!.approversFrozen).toBeUndefined();
  });

  it('rejects 422 ttl_exceeds_max when the requested TTL is above the profile max (no silent clamp)', async () => {
    setupMocks();
    // Mocked profile: ttl { default: 3600, max: 86400 }. The route used to
    // clamp with Math.min — signing an expiry the human never chose. It now
    // rejects (A4, spec: attestation validation rules).
    const req = makeRequest('http://localhost/api/as/mandate', 'POST', { ...BASE_BODY, ttl: 90000 });

    const res = await mandatePOST(req);
    expect(res.status).toBe(422);
    const data = await res.json();
    expect(data.errors[0].code).toBe('ttl_exceeds_max');
    expect(data.errors[0].requested).toBe(90000);
    expect(data.errors[0].max).toBe(86400);
  });

  it('accepts a TTL exactly at the profile max', async () => {
    setupMocks();
    const req = makeRequest('http://localhost/api/as/mandate', 'POST', { ...BASE_BODY, ttl: 86400 });

    const res = await mandatePOST(req);
    expect(res.status).toBe(201);
  });

  it('rejects 400 when only intent_ciphertext is present (partial)', async () => {
    setupMocks();
    const req = makeRequest('http://localhost/api/as/mandate', 'POST', {
      ...BASE_BODY,
      intent_ciphertext: 'somevalue==',
    });

    const res = await mandatePOST(req);
    expect(res.status).toBe(400);
    const data = await res.json();
    expect(data.errors[0].code).toBe('invalid_encrypted_intent');
  });

  it('rejects 400 when intent_ciphertext is empty string', async () => {
    setupMocks();
    const req = makeRequest('http://localhost/api/as/mandate', 'POST', {
      ...BASE_BODY,
      intent_ciphertext: '',
      encrypted_keys: { 'u1': { ct: 'ct', enc: 'enc' } },
      approvers_frozen: ['u1'],
    });

    const res = await mandatePOST(req);
    expect(res.status).toBe(400);
    const data = await res.json();
    expect(data.errors[0].code).toBe('invalid_encrypted_intent');
  });

  it('rejects 400 when encrypted_keys is empty object', async () => {
    setupMocks();
    const req = makeRequest('http://localhost/api/as/mandate', 'POST', {
      ...BASE_BODY,
      intent_ciphertext: 'ct==',
      encrypted_keys: {},
      approvers_frozen: ['u1'],
    });

    const res = await mandatePOST(req);
    expect(res.status).toBe(400);
    const data = await res.json();
    expect(data.errors[0].code).toBe('invalid_encrypted_intent');
  });

  it('rejects 400 when approvers_frozen has userId not in encrypted_keys', async () => {
    setupMocks();
    const req = makeRequest('http://localhost/api/as/mandate', 'POST', {
      ...BASE_BODY,
      intent_ciphertext: 'ct==',
      encrypted_keys: { 'u1': { ct: 'ct1', enc: 'enc1' } },
      approvers_frozen: ['u1', 'u2-missing'],
    });

    const res = await mandatePOST(req);
    expect(res.status).toBe(400);
    const data = await res.json();
    expect(data.errors[0].code).toBe('invalid_encrypted_intent');
    expect(data.errors[0].message).toContain('u2-missing');
  });

  // ── Companion spec intent-disclosure@0.1 — C2 binding ──────────────────────

  it('binds intent_disclosure_hash into the SIGNED attestation payload', async () => {
    setupMocks();
    const { computeIntentDisclosureHash, decodeMandateBlob } = await import('@humanagencyp/hap-core');
    const req = makeRequest('http://localhost/api/as/mandate', 'POST', { ...BASE_BODY, ...INTENT_FIELDS });

    const res = await mandatePOST(req);
    expect(res.status).toBe(201);
    const data = await res.json();

    const { getAuthzAttestations } = await import('../lib/authz-store');
    const stored = await getAuthzAttestations(data.authorization_id);
    expect(stored.length).toBeGreaterThan(0);
    const payload = decodeMandateBlob(stored[0].blob).payload;
    const expected = computeIntentDisclosureHash(
      INTENT_FIELDS.intent_ciphertext,
      INTENT_FIELDS.approvers_frozen,
    );
    expect(payload.intent_disclosure_hash).toBe(expected);
  });

  it('rejects 400 when a supplied intent_disclosure_hash does not match (tamper)', async () => {
    setupMocks();
    const req = makeRequest('http://localhost/api/as/mandate', 'POST', {
      ...BASE_BODY,
      ...INTENT_FIELDS,
      intent_disclosure_hash: 'sha256:deadbeef',
    });

    const res = await mandatePOST(req);
    expect(res.status).toBe(400);
    const data = await res.json();
    expect(data.errors[0].code).toBe('invalid_encrypted_intent');
    expect(data.errors[0].message).toContain('intent_disclosure_hash');
  });

  it('rejects 400 when encrypted_keys has an extra recipient not in approvers_frozen', async () => {
    setupMocks();
    const req = makeRequest('http://localhost/api/as/mandate', 'POST', {
      ...BASE_BODY,
      intent_ciphertext: 'ct==',
      encrypted_keys: { u1: { ct: 'ct1', enc: 'enc1' }, 'u2-extra': { ct: 'ct2', enc: 'enc2' } },
      approvers_frozen: ['u1'],
    });

    const res = await mandatePOST(req);
    expect(res.status).toBe(400);
    const data = await res.json();
    expect(data.errors[0].code).toBe('invalid_encrypted_intent');
    expect(data.errors[0].message).toContain('u2-extra');
  });
});

// ─── GET /attestations/[frameHash]/intent ─────────────────────────────────────

describe('GET /api/authorizations/[id]/intent', () => {
  beforeEach(async () => {
    await resetStore();
    await resetAuthzStore();
    vi.restoreAllMocks();
  });

  /** Helper: create an attested frame with intent fields and return the
   *  authorization_id (the per-ceremony identity the intent endpoint expects). */
  async function createAttestationWithIntent(userId = 'alice'): Promise<string> {
    setupMocks(userId);
    const req = makeRequest(
      'http://localhost/api/as/mandate',
      'POST',
      { ...BASE_BODY, ...INTENT_FIELDS },
    );
    const res = await mandatePOST(req);
    const data = await res.json();
    return data.authorization_id as string;
  }

  it('returns intent data to an authorized approver', async () => {
    const boundsHash = await createAttestationWithIntent();

    vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
      userId: 'approver-1',
      user: { id: 'approver-1', name: 'Approver', email: 'ap@test.com', apiKeyHash: 'x', did: 'did:test:ap1' },
      did: 'did:test:ap1',
      authMode: 'apikey',
    });

    const req = makeRequest(`http://localhost/api/authorizations//intent`, 'GET');
    const res = await intentGET(req, { params: Promise.resolve({ id: boundsHash }) });

    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.intentCiphertext).toBe(INTENT_FIELDS.intent_ciphertext);
    expect(data.encryptedKey).toEqual(INTENT_FIELDS.encrypted_keys['approver-1']);
    expect(data.approversFrozen).toEqual(INTENT_FIELDS.approvers_frozen);
  });

  it('returns 403 when caller is not in approversFrozen', async () => {
    const boundsHash = await createAttestationWithIntent();

    vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
      userId: 'mallory',
      user: { id: 'mallory', name: 'Mallory', email: 'm@test.com', apiKeyHash: 'x', did: 'did:test:mallory' },
      did: 'did:test:mallory',
      authMode: 'apikey',
    });

    const req = makeRequest(`http://localhost/api/authorizations//intent`, 'GET');
    const res = await intentGET(req, { params: Promise.resolve({ id: boundsHash }) });

    expect(res.status).toBe(403);
  });

  it('returns 404 when the authorization has no intent stored', async () => {
    // Create attestation WITHOUT intent fields.
    setupMocks('alice');
    const attestReq = makeRequest('http://localhost/api/as/mandate', 'POST', BASE_BODY);
    const attestRes = await mandatePOST(attestReq);
    const { authorization_id } = await attestRes.json();

    vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
      userId: 'alice',
      user: { id: 'alice', name: 'Alice', email: 'a@test.com', apiKeyHash: 'x', did: 'did:test:alice' },
      did: 'did:test:alice',
      authMode: 'apikey',
    });

    const req = makeRequest(`http://localhost/api/authorizations/${authorization_id}/intent`, 'GET');
    const res = await intentGET(req, { params: Promise.resolve({ id: authorization_id }) });

    expect(res.status).toBe(404);
  });

  it('returns 404 when the authorization does not exist', async () => {
    vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
      userId: 'alice',
      user: { id: 'alice', name: 'Alice', email: 'a@test.com', apiKeyHash: 'x', did: 'did:test:alice' },
      did: 'did:test:alice',
      authMode: 'apikey',
    });

    const ghost = 'authz_00000000-0000-4000-8000-00000000dead';
    const req = makeRequest(`http://localhost/api/authorizations/${ghost}/intent`, 'GET');
    const res = await intentGET(req, { params: Promise.resolve({ id: ghost }) });

    expect(res.status).toBe(404);
  });
});

// ─── P4.6: team group without path-domains config ─────────────────────────────

describe('POST /api/as/mandate — P4.6 team group (no path-domains required)', () => {
  beforeEach(async () => {
    await resetStore();
    await resetAuthzStore();
    vi.restoreAllMocks();
  });

  it('team member with profile-config can attest without path-domains', async () => {
    setupTeamMocks('alice'); // default config: alice is a configured approver
    const req = makeRequest('http://localhost/api/as/mandate', 'POST', TEAM_BODY);
    const res = await mandatePOST(req);

    expect(res.status).toBe(201);
    const data = await res.json();
    // domain in response should be the caller's userId, not the request body domain
    expect(data.domain).toBe('alice');
    expect(data.above_cap).toBe(false);
    // path-domains store must NOT have been written for team group
    expect(pathDomainsModule.setGroupPathDomains).not.toHaveBeenCalled();
  });

  it('team member with above-cap authority gets aboveCap flag in response', async () => {
    setupTeamMocks('alice', {
      approvers: ['alice', 'bob'],
      caps: { post_daily_max: { value: 2, kind: 'approval' } },
    });
    const req = makeRequest('http://localhost/api/as/mandate', 'POST', {
      ...TEAM_BODY,
      bounds: { profile: 'publish@0.4', post_daily_max: 10 },
    });
    const res = await mandatePOST(req);

    expect(res.status).toBe(201);
    const data = await res.json();
    expect(data.above_cap).toBe(true);
    expect(data.domain).toBe('alice');
  });
});

// ── v0.6 Identity Assurance — subject stamping ────────────────────────────────

describe('POST /api/as/mandate — identity subjects', () => {
  beforeEach(async () => {
    await resetStore();
    await resetAuthzStore();
    vi.restoreAllMocks();
  });

  const verifiedAuth = (userId = 'alice', discloseIdentityAlways = false) => {
    vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
      userId,
      user: {
        id: userId, name: 'Alice', email: 'a@test.com', apiKeyHash: 'x', did: 'did:test:' + userId,
        identity: {
          verified_name: 'Alex Example', method: 'as_vouched', trust_root: 'as',
          verifier: 'did:web:suveren.ai', verified_at: 1,
        },
        discloseIdentityAlways,
      },
      did: 'did:test:' + userId,
      authMode: 'apikey',
    } as Awaited<ReturnType<typeof authModule.requireAuth>>);
  };

  async function storedPayload(authorizationId: string) {
    const { decodeMandateBlob } = await import('@humanagencyp/hap-core');
    const { getAuthzAttestations } = await import('../lib/authz-store');
    const stored = await getAuthzAttestations(authorizationId);
    return decodeMandateBlob(stored[0].blob).payload;
  }

  it('stamps a signed high/as_vouched subject when disclose_identity is set', async () => {
    setupMocks();
    verifiedAuth();
    const req = makeRequest('http://localhost/api/as/mandate', 'POST', { ...BASE_BODY, disclose_identity: true });
    const res = await mandatePOST(req);
    expect(res.status).toBe(201);
    const payload = await storedPayload((await res.json()).authorization_id);
    expect(payload.subjects).toHaveLength(1);
    expect(payload.subjects![0]).toMatchObject({
      assurance: 'high', method: 'as_vouched', trust_root: 'as', disclose: { name: 'Alex Example' },
    });
  });

  it('omits subjects when disclose_identity is not set (verified but not disclosing)', async () => {
    setupMocks();
    verifiedAuth();
    const res = await mandatePOST(makeRequest('http://localhost/api/as/mandate', 'POST', BASE_BODY));
    expect(res.status).toBe(201);
    expect((await storedPayload((await res.json()).authorization_id)).subjects).toBeUndefined();
  });

  it('the owner\'s standing choice stamps the subject without a request flag — and a request cannot opt out', async () => {
    for (const body of [BASE_BODY, { ...BASE_BODY, disclose_identity: false }]) {
      setupMocks();
      verifiedAuth('alice', true);
      const res = await mandatePOST(makeRequest('http://localhost/api/as/mandate', 'POST', body));
      expect(res.status).toBe(201);
      const payload = await storedPayload((await res.json()).authorization_id);
      expect(payload.subjects?.[0]).toMatchObject({ assurance: 'high', disclose: { name: 'Alex Example' } });
    }
  });

  it('omits subjects for an unverified (low) account even with disclose_identity', async () => {
    setupMocks(); // default mock user has no identity
    const res = await mandatePOST(makeRequest('http://localhost/api/as/mandate', 'POST', { ...BASE_BODY, disclose_identity: true }));
    expect(res.status).toBe(201);
    expect((await storedPayload((await res.json()).authorization_id)).subjects).toBeUndefined();
  });
});
