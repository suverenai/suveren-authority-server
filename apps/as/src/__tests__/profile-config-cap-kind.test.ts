/**
 * PUT /api/groups/:id/profile-config/:profileId refuses kind "approval" on a
 * cumulative bound (v0.8, Commitment Modes rule 7: a cap on a cumulative
 * bound is a hard group cap). Per-transaction approval caps stay allowed.
 */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { GET, PUT } from '../app/api/groups/[id]/profile-config/[profileId]/route';
import type { AgentProfile } from '@humanagencyp/hap-core';
import { resetProfileConfigStore, getProfileConfig, setProfileConfig } from '../lib/profile-config-store';

import * as authModule from '../lib/auth';
import * as groupsModule from '../lib/groups-store';
import * as profilesModule from '../lib/profiles-store';

const GROUP_ID = 'grp-capkind';
const PROFILE_ID = 'sales@0.8';
const PROFILE = {
  id: PROFILE_ID,
  version: '0.8',
  name: 'Sales',
  description: 'test',
  boundsSchema: {
    fields: {
      profile: { type: 'string' },
      send_daily_max: { type: 'number', boundType: { kind: 'cumulative_count', window: 'daily' } },
      amount_max: { type: 'number', boundType: { kind: 'per_transaction', of: 'amount' } },
    },
    keyOrder: ['profile', 'send_daily_max', 'amount_max'],
  },
  scopeSchema: { fields: {}, keyOrder: [] },
  ttl: { default: 3600, max: 86400 },
} as unknown as AgentProfile;

function put(caps: unknown): NextRequest {
  return new NextRequest(`http://localhost/api/groups/${GROUP_ID}/profile-config/${PROFILE_ID}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': 'k' },
    body: JSON.stringify({ approvers: ['bob'], caps }),
  });
}

const params = { params: { id: GROUP_ID, profileId: PROFILE_ID } };

describe('PUT profile-config — cap kind on cumulative bounds', () => {
  beforeEach(async () => {
    await resetProfileConfigStore();
    vi.restoreAllMocks();
    vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
      userId: 'alice',
      user: { id: 'alice', name: 'alice', email: 'a@test.com', apiKeyHash: 'x', did: 'did:test:alice' },
      did: 'did:test:alice',
      authMode: 'apikey',
    });
    vi.spyOn(groupsModule, 'getGroup').mockResolvedValue({
      id: GROUP_ID, name: 'Team', createdBy: 'alice', createdAt: 0, inviteCode: 'inv',
      inviteExpiresAt: null, isPersonal: false, allowLazyEnable: false,
    });
    vi.spyOn(profilesModule, 'resolveProfile').mockResolvedValue(PROFILE);
  });

  it('refuses approval on a cumulative bound with 400 CAP_KIND_NOT_SUPPORTED and stores nothing', async () => {
    const res = await PUT(put({ send_daily_max: { value: 50, kind: 'approval' } }), params);
    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.code).toBe('CAP_KIND_NOT_SUPPORTED');
    expect(body.field).toBe('send_daily_max');
    expect(body.error).toContain('can only be a hard limit');
    expect(await getProfileConfig(GROUP_ID, PROFILE_ID)).toBeNull();
  });

  it('accepts hard on a cumulative bound', async () => {
    const res = await PUT(put({ send_daily_max: { value: 50, kind: 'hard' } }), params);
    expect(res.status).toBe(200);
  });

  it('still accepts approval on a per_transaction bound', async () => {
    const res = await PUT(put({ amount_max: { value: 100, kind: 'approval' } }), params);
    expect(res.status).toBe(200);
    expect((await getProfileConfig(GROUP_ID, PROFILE_ID))!.caps!.amount_max.kind).toBe('approval');
  });

  it('stores a bare value on a cumulative bound as hard, a bare value on per_transaction as approval', async () => {
    const res = await PUT(put({ send_daily_max: 50, amount_max: 100 }), params);
    expect(res.status).toBe(200);
    const cfg = (await getProfileConfig(GROUP_ID, PROFILE_ID))!;
    expect(cfg.caps!.send_daily_max).toEqual({ value: 50, kind: 'hard' });
    expect(cfg.caps!.amount_max).toEqual({ value: 100, kind: 'approval' });
    expect((await res.json()).config.capKinds).toEqual({ send_daily_max: 'hard', amount_max: 'approval' });
  });

  it('refuses a PUT with caps when the profile cannot be loaded (503), stores nothing', async () => {
    vi.spyOn(profilesModule, 'resolveProfile').mockResolvedValue(undefined);
    const res = await PUT(put({ send_daily_max: 50 }), params);
    expect(res.status).toBe(503);
    expect((await res.json()).code).toBe('PROFILE_UNAVAILABLE');
    expect(await getProfileConfig(GROUP_ID, PROFILE_ID)).toBeNull();
  });

  it('still accepts a PUT without caps when the profile cannot be loaded', async () => {
    vi.spyOn(profilesModule, 'resolveProfile').mockResolvedValue(undefined);
    const res = await PUT(
      new NextRequest(`http://localhost/api/groups/${GROUP_ID}/profile-config/${PROFILE_ID}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': 'k' },
        body: JSON.stringify({ approvers: ['bob'] }),
      }),
      params,
    );
    expect(res.status).toBe(200);
  });

  describe('GET reports the enforced kind', () => {
    it('reports hard for a stored approval on a cumulative bound, approval on per_transaction; stored rows stay as they are', async () => {
      vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue({
        groupId: GROUP_ID, userId: 'alice', domains: ['alice'], joinedAt: 0, status: 'active',
      });
      vi.spyOn(groupsModule, 'getActiveGroupMember').mockResolvedValue({
        groupId: GROUP_ID, userId: 'alice', domains: ['alice'], joinedAt: 0, status: 'active',
      }); // the routes ask for an ACTIVE membership (item 72)
      await setProfileConfig(GROUP_ID, PROFILE_ID, {
        approvers: ['bob'],
        caps: { send_daily_max: { value: 50, kind: 'approval' }, amount_max: { value: 100, kind: 'approval' } },
      });
      const res = await GET(
        new NextRequest(`http://localhost/api/groups/${GROUP_ID}/profile-config/${PROFILE_ID}`, { headers: { 'X-API-Key': 'k' } }),
        params,
      );
      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body.config.capKinds).toEqual({ send_daily_max: 'hard', amount_max: 'approval' });
      expect((await getProfileConfig(GROUP_ID, PROFILE_ID))!.caps!.send_daily_max.kind).toBe('approval');
    });

    it('answers 200 with the stored kinds when the profile cannot be loaded (never 503)', async () => {
      vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue({
        groupId: GROUP_ID, userId: 'alice', domains: ['alice'], joinedAt: 0, status: 'active',
      });
      vi.spyOn(groupsModule, 'getActiveGroupMember').mockResolvedValue({
        groupId: GROUP_ID, userId: 'alice', domains: ['alice'], joinedAt: 0, status: 'active',
      }); // the routes ask for an ACTIVE membership (item 72)
      await setProfileConfig(GROUP_ID, PROFILE_ID, {
        approvers: ['bob'],
        caps: { send_daily_max: { value: 50, kind: 'approval' } },
      });
      vi.spyOn(profilesModule, 'resolveProfile').mockResolvedValue(undefined);
      const res = await GET(
        new NextRequest(`http://localhost/api/groups/${GROUP_ID}/profile-config/${PROFILE_ID}`, { headers: { 'X-API-Key': 'k' } }),
        params,
      );
      expect(res.status).toBe(200);
      expect((await res.json()).config.capKinds).toEqual({ send_daily_max: 'approval' });
    });
  });
});
