/**
 * Build C+B — the mandate route's team approver gate wired to
 * resolveProfileConfig() (profile-config-inherit.ts).
 *
 * Team settings are stored per EXACT profile version id. These tests prove
 * the route itself — not just the pure resolver — carries settings forward
 * from an older version when that's safe, and refuses with an actionable
 * message naming the blocking fields when it isn't. `getProfileConfig` is
 * NOT mocked here (unlike attest-team-approver-gate.test.ts): config rows
 * are written for real via setProfileConfig, so the resolver's own exact-
 * match + carry-over lookups run against the real store, exercising the
 * full route → resolver → store path.
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { POST as mandatePOST } from '../app/api/as/mandate/route';
import { computeProfileHash, type AgentProfile } from '@humanagencyp/hap-core';
import { resetStore } from '../lib/store';
import * as authzModule from '../lib/authz-store';
import { mintAuthorizationId, resetAuthzStore, getAuthzRevocation } from '../lib/authz-store';
import { switchOffArea } from '../lib/member-side-effects';
import { areaIsOn, resetProfileConfigStore, setProfileConfig } from '../lib/profile-config-store';
import { settingsInUse } from '../lib/profile-config-inherit';

import * as authModule from '../lib/auth';
import * as groupsModule from '../lib/groups-store';
import * as profilesModule from '../lib/profiles-store';
import * as pathDomainsModule from '../lib/path-domains-store';

const TEAM_ID = 'grp-carry-over';
const TEAM_NAME = 'Sales Vienna';

function profile(id: string, extraFields: Record<string, unknown> = {}): AgentProfile {
  return {
    id,
    version: id.split('@')[1] ?? '0.0',
    name: 'Customer Management',
    description: 'test profile',
    requiredGates: ['intent'],
    boundsSchema: {
      fields: {
        profile: { type: 'string', required: true },
        post_daily_max: {
          type: 'number',
          required: false,
          boundType: { kind: 'per_transaction', of: 'post_daily_max' },
        },
        ...extraFields,
      },
      keyOrder: ['profile', 'post_daily_max', ...Object.keys(extraFields)],
    },
    scopeSchema: { fields: {}, keyOrder: [] },
    ttl: { default: 3600, max: 86400 },
  } as unknown as AgentProfile;
}

function mockInfra(
  userId: string,
  profilesById: Record<string, AgentProfile>,
  memberIds: string[],
) {
  vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
    userId,
    user: { id: userId, name: userId, email: `${userId}@test.com`, apiKeyHash: 'x', did: `did:test:${userId}` },
    did: `did:test:${userId}`,
    authMode: 'apikey',
  });
  vi.spyOn(groupsModule, 'getGroup').mockResolvedValue({
    id: TEAM_ID,
    name: TEAM_NAME,
    createdBy: 'admin',
    createdAt: 0,
    inviteCode: 'inv',
    inviteExpiresAt: null,
    isPersonal: false,
    allowLazyEnable: false,
  });
  vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue({
    groupId: TEAM_ID,
    userId,
    domains: [userId],
    joinedAt: 0,
    status: 'active',
  });
  vi.spyOn(groupsModule, 'memberStatus').mockReturnValue('active');
  vi.spyOn(groupsModule, 'getGroupMembers').mockResolvedValue(
    memberIds.map((id) => ({ groupId: TEAM_ID, userId: id, domains: [id], joinedAt: 0, status: 'active' as const })),
  );
  vi.spyOn(pathDomainsModule, 'getProfileDomains').mockResolvedValue(null);
  vi.spyOn(pathDomainsModule, 'getGroupPathDomains').mockResolvedValue({});
  vi.spyOn(pathDomainsModule, 'setGroupPathDomains').mockResolvedValue(undefined);
  vi.spyOn(profilesModule, 'resolveProfile').mockImplementation(async (id: string) => profilesById[id]);
}

function attestAs(userId: string, profileId: string, profileDef: AgentProfile, overrides: Record<string, unknown> = {}) {
  const req = new NextRequest('http://localhost/api/as/mandate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': 'test-api-key' },
    body: JSON.stringify({
      authorization_id: mintAuthorizationId(),
      profile_id: profileId,
      profile_hash: computeProfileHash(profileDef),
      supported_versions: ['0.7'],
      group_id: TEAM_ID,
      bounds: { profile: profileId, post_daily_max: 3 },
      scope_hash: 'sha256:ctx',
      domain: 'ignored-for-teams',
      gate_content_hashes: { intent: 'sha256:intent' },
      execution_context_hash: 'sha256:ec',
      ttl: 3600,
      commitment_mode: 'automatic',
      title: 'Carry-over test',
      did: `did:test:${userId}`,
      ...overrides,
    }),
  });
  return mandatePOST(req);
}

describe('POST /api/as/mandate — profile config carry-over (Build C+B)', () => {
  beforeEach(async () => {
    await resetStore();
    await resetAuthzStore();
    await resetProfileConfigStore();
    vi.restoreAllMocks();
  });

  it('accepts a grant under a new version when settings carry over from the nearest older configured version', async () => {
    const PROFILE_9 = profile('customers@0.9');
    const PROFILE_10 = profile('customers@0.10'); // same fields — nothing new
    await setProfileConfig(TEAM_ID, 'customers@0.9', { approvers: ['alice', 'bob'] });
    mockInfra('alice', { 'customers@0.9': PROFILE_9, 'customers@0.10': PROFILE_10 }, ['alice', 'bob']);

    const res = await attestAs('alice', 'customers@0.10', PROFILE_10);

    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.domain).toBe('alice');
  });

  it('refuses with an actionable message when carry-over is blocked by a new field, naming the field and the team', async () => {
    const PROFILE_9 = profile('customers@0.9');
    // 0.10 adds a bound field the 0.9 config never had an opinion on.
    const PROFILE_10 = profile('customers@0.10', {
      discount_max: { type: 'number', required: false, boundType: { kind: 'per_transaction', of: 'discount_max' } },
    });
    await setProfileConfig(TEAM_ID, 'customers@0.9', { approvers: ['alice'] });
    mockInfra('alice', { 'customers@0.9': PROFILE_9, 'customers@0.10': PROFILE_10 }, ['alice']);

    const res = await attestAs('alice', 'customers@0.10', PROFILE_10, {
      bounds: { profile: 'customers@0.10', post_daily_max: 3, discount_max: 5 },
    });

    expect(res.status).toBe(403);
    const body = await res.json();
    expect(body.approved).toBe(false);
    const err = body.errors[0];
    expect(err.code).toBe('PROFILE_NOT_ENABLED_FOR_GROUP');
    expect(err.newFields).toEqual(['discount_max']);
    expect(err.carriedOverFrom).toBe('customers@0.9');
    // Actionable: names the team to ask and the profile to enable.
    expect(err.message).toContain(TEAM_NAME);
    expect(err.message).toContain('Ask an admin of');
    expect(err.message).toContain('discount_max');
  });

  it('refuses as today when no version of the profile has ever been configured for the group', async () => {
    const PROFILE_10 = profile('customers@0.10');
    mockInfra('alice', { 'customers@0.10': PROFILE_10 }, ['alice']);

    const res = await attestAs('alice', 'customers@0.10', PROFILE_10);

    expect(res.status).toBe(403);
    const body = await res.json();
    expect(body.errors[0].code).toBe('PROFILE_NOT_ENABLED_FOR_GROUP');
    expect(body.errors[0].newFields).toBeUndefined();
    expect(body.errors[0].message).toContain('Ask an admin of');
    expect(body.errors[0].message).toContain(TEAM_NAME);
  });

  it('drops a departed approver during carry-over, refusing a non-approver who was on the old list', async () => {
    const PROFILE_9 = profile('customers@0.9');
    const PROFILE_10 = profile('customers@0.10');
    await setProfileConfig(TEAM_ID, 'customers@0.9', { approvers: ['alice', 'bob'] });
    // bob has left the team.
    mockInfra('bob', { 'customers@0.9': PROFILE_9, 'customers@0.10': PROFILE_10 }, ['alice']);

    const res = await attestAs('bob', 'customers@0.10', PROFILE_10);

    expect(res.status).toBe(403);
    expect((await res.json()).errors[0].code).toBe('OWNER_NOT_APPROVER');
  });

  it('a person only the settings of 0.5 named cannot give under 0.7 once 0.6 named somebody else', async () => {
    const P = Object.fromEntries(['0.5', '0.6', '0.7'].map((v) => [`customers@${v}`, profile(`customers@${v}`)]));
    await setProfileConfig(TEAM_ID, 'customers@0.5', { approvers: ['old'] });
    await setProfileConfig(TEAM_ID, 'customers@0.6', { approvers: [], grantors: ['admin'] });
    mockInfra('old', P, ['admin', 'old']);

    const res = await attestAs('old', 'customers@0.7', P['customers@0.7']);

    expect(res.status).toBe(403);
    expect((await res.json()).errors[0].code).toBe('OWNER_NOT_APPROVER');
  });

  it('a version that allows more is refused, naming what it adds and the button the admin presses', async () => {
    const PROFILE_9 = profile('customers@0.9');
    const PROFILE_10 = { ...profile('customers@0.10', { discount_max: { type: 'number', displayName: 'Highest discount', required: false, boundType: { kind: 'per_transaction', of: 'discount_max' } } }), ttl: { default: 3600, max: 86400 * 365 } } as AgentProfile;
    await setProfileConfig(TEAM_ID, 'customers@0.9', { approvers: [], grantors: 'all' });
    mockInfra('alice', { 'customers@0.9': PROFILE_9, 'customers@0.10': PROFILE_10 }, ['alice']);

    const res = await attestAs('alice', 'customers@0.10', PROFILE_10);

    expect(res.status).toBe(403);
    const err = (await res.json()).errors[0];
    expect(err).toMatchObject({ code: 'PROFILE_NOT_ENABLED_FOR_GROUP', field: 'profile_id', carriedOverFrom: 'customers@0.9', newFields: ['discount_max'], additions: [{ kind: 'duration', from: 86400, to: 86400 * 365 }] });
    expect(err.message).toBe(
      '"Sales Vienna" has not enabled Customer Management 0.10 yet. It adds to 0.9: a mandate can last up to 365 days (1 day in 0.9); a new limit: "Highest discount". ' +
      'An admin of "Sales Vienna" opens the team\'s settings, presses "Copy settings from 0.9" and saves.',
    );
    // The version the team has settings for works as before.
    expect((await attestAs('alice', 'customers@0.9', PROFILE_9)).status).toBe(201);
  });

  it('the refusal names the newest version the team can give under, as the dashboard button does, not the one last saved', async () => {
    const P: Record<string, AgentProfile> = { 'customers@0.5': profile('customers@0.5'), 'customers@0.6': profile('customers@0.6'), 'customers@0.7': { ...profile('customers@0.7'), ttl: { default: 3600, max: 86400 * 365 } } as AgentProfile };
    await setProfileConfig(TEAM_ID, 'customers@0.5', { approvers: ['alice'] });
    mockInfra('alice', P, ['alice']);
    vi.spyOn(profilesModule, 'listAllProfiles').mockResolvedValue(Object.values(P));

    const err = (await (await attestAs('alice', 'customers@0.7', P['customers@0.7'])).json()).errors[0];

    expect(err.carriedOverFrom).toBe('customers@0.6');
    expect(err.message).toContain('It adds to 0.6: a mandate can last up to 365 days (1 day in 0.6).');
    expect(err.message).toContain('"Copy settings from 0.6"');
    expect(err.message).not.toContain('0.5');
  });

  it('a person the newest settings took out gets no mandate under an older version whose own settings still name them; the others do', async () => {
    const P = Object.fromEntries(['0.5', '0.6', '0.7'].map((v) => [`customers@${v}`, profile(`customers@${v}`)]));
    await setProfileConfig(TEAM_ID, 'customers@0.5', { approvers: ['old', 'bob'] });
    await setProfileConfig(TEAM_ID, 'customers@0.7', { approvers: ['admin'], grantors: ['admin', 'bob'] });
    for (const v of ['0.5', '0.6', '0.7']) { // its own row, carried over, the newest row
      mockInfra('old', P, ['admin', 'bob', 'old']);
      const res = await attestAs('old', `customers@${v}`, P[`customers@${v}`]);
      expect(res.status, v).toBe(403);
      expect((await res.json()).errors[0].code, v).toBe('OWNER_NOT_APPROVER');
      mockInfra('bob', P, ['admin', 'bob', 'old']);
      expect((await attestAs('bob', `customers@${v}`, P[`customers@${v}`])).status, v).toBe(201);
    }
  });

  it('the newest settings leave nobody for an older version: the person is refused, with the version that decides', async () => {
    const P = Object.fromEntries(['0.5', '0.7'].map((v) => [`customers@${v}`, profile(`customers@${v}`)]));
    await setProfileConfig(TEAM_ID, 'customers@0.5', { approvers: ['old'] });
    await setProfileConfig(TEAM_ID, 'customers@0.7', { approvers: ['admin'] });
    mockInfra('old', P, ['admin', 'old']);
    const err = (await (await attestAs('old', 'customers@0.5', P['customers@0.5'])).json()).errors[0];
    expect(err.code).toBe('OWNER_NOT_APPROVER');
    expect(err.message).toContain("The team's newest settings (0.7) decide who may give, for older versions too.");
  });

  it.each([
    ['the older version does not have the limit', {}],
    ['the older version counts it over another period', { week_max: { type: 'number', required: false, displayName: 'Per week', boundType: { kind: 'cumulative_count', window: 'monthly' }, appliesTo: ['write'] } }],
  ])('a cap of the newest settings the older version cannot keep: refused, with the reason and the way (%s)', async (_w, olderFields) => {
    const P: Record<string, AgentProfile> = {
      'customers@0.10': profile('customers@0.10', olderFields),
      'customers@0.11': profile('customers@0.11', { week_max: { type: 'number', required: false, displayName: 'Per week', boundType: { kind: 'cumulative_count', window: 'weekly' }, appliesTo: ['write'] } }),
    };
    for (const p of Object.values(P)) (p.boundsSchema as { actionTypes?: string[] }).actionTypes = ['write'];
    await setProfileConfig(TEAM_ID, 'customers@0.10', { approvers: ['alice'] });
    await setProfileConfig(TEAM_ID, 'customers@0.11', { approvers: ['alice'], caps: { week_max: { value: 3, kind: 'hard' } } });
    mockInfra('alice', P, ['alice']);

    const res = await attestAs('alice', 'customers@0.10', P['customers@0.10']);

    expect(res.status).toBe(403);
    const err = (await res.json()).errors[0];
    expect(err.code).toBe('PROFILE_NOT_ENABLED_FOR_GROUP');
    expect(err.message).toBe(
      '"Sales Vienna" has a limit for "Per week" that Customer Management 0.10 cannot keep. Nothing was given. ' +
      'Give the mandate under 0.11 instead. If your gateway does not offer 0.11, update the gateway.',
    );
  });

  it('a renewal under a version that waits for the admin is refused, and the mandate itself goes on until it ends', async () => {
    const same = profile('customers@0.10');
    const more = { ...same, ttl: { default: 3600, max: 86400 * 365 } } as AgentProfile;
    const id = mintAuthorizationId();
    await setProfileConfig(TEAM_ID, 'customers@0.9', { approvers: ['alice'] });
    mockInfra('alice', { 'customers@0.9': profile('customers@0.9'), 'customers@0.10': same }, ['alice']);
    expect((await attestAs('alice', 'customers@0.10', same, { authorization_id: id })).status).toBe(201);
    expect((await attestAs('alice', 'customers@0.10', same, { authorization_id: id, renew: true })).status).toBe(201);

    mockInfra('alice', { 'customers@0.9': profile('customers@0.9'), 'customers@0.10': more }, ['alice']);
    const res = await attestAs('alice', 'customers@0.10', more, { authorization_id: id, renew: true });

    expect(res.status).toBe(403);
    expect((await res.json()).errors[0]).toMatchObject({ code: 'PROFILE_NOT_ENABLED_FOR_GROUP', carriedOverFrom: 'customers@0.9' });
    expect(await getAuthzRevocation(id)).toBeNull();
    expect(areaIsOn(await settingsInUse(TEAM_ID, 'customers@0.10'))).toBe(true);
  });

  describe('the area is looked at again after the grant is stored', () => {
    it('a switch-off that lands between the first check and the store ends the new authorization (403, revoked)', async () => {
      const PROFILE_9 = profile('customers@0.9');
      await setProfileConfig(TEAM_ID, 'customers@0.9', { approvers: ['alice'] });
      mockInfra('alice', { 'customers@0.9': PROFILE_9 }, ['alice']);
      const real = authzModule.createAuthorization;
      let stored = '';
      vi.spyOn(authzModule, 'createAuthorization').mockImplementation(async (record) => {
        await switchOffArea(TEAM_ID, 'customers@0.9', 'admin');   // the admin switches the area off now: nothing of this request exists yet
        stored = record.authorizationId;
        return real(record);
      });
      const res = await attestAs('alice', 'customers@0.9', PROFILE_9);
      expect(res.status).toBe(403);
      expect((await res.json()).errors[0].code).toBe('PROFILE_NOT_ENABLED_FOR_GROUP');
      expect(await getAuthzRevocation(stored)).not.toBeNull();
    });

    it('a profile source that cannot be read at that moment is 503 and revokes nothing', async () => {
      const PROFILE_9 = profile('customers@0.9');
      const PROFILE_10 = profile('customers@0.10');
      await setProfileConfig(TEAM_ID, 'customers@0.9', { approvers: ['alice'] });
      const profiles: Record<string, AgentProfile> = { 'customers@0.9': PROFILE_9, 'customers@0.10': PROFILE_10 };
      mockInfra('alice', profiles, ['alice']);
      const real = authzModule.createAuthorization;
      let stored = '';
      vi.spyOn(authzModule, 'createAuthorization').mockImplementation(async (record) => {
        delete profiles['customers@0.9'];                         // the source fails: the carry-over cannot be worked out
        stored = record.authorizationId;
        return real(record);
      });
      const res = await attestAs('alice', 'customers@0.10', PROFILE_10);
      expect(res.status).toBe(503);
      expect((await res.json()).errors[0].code).toBe('PROFILE_UNAVAILABLE');
      expect(await getAuthzRevocation(stored)).toBeNull();
    });
  });
});
