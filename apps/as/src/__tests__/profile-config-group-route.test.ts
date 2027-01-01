/**
 * Build C — GET /api/groups/:id/profile-config/:profileId returns the
 * EFFECTIVE config (explicit or carried over), with `inheritedFrom`.
 *
 * This is the data the dashboard's ProfileConfigTab.tsx reads to show
 * "Settings carried over from X" instead of "Not enabled" — there is no
 * component-render test harness in this repo (no .test.tsx files, no
 * @testing-library dependency), so this route test is the automated
 * boundary for that UI behaviour: it proves the exact payload the
 * component consumes is correct. The component's own rendering of that
 * payload is not covered by an automated test.
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { GET } from '../app/api/groups/[id]/profile-config/[profileId]/route';
import type { AgentProfile } from '@humanagencyp/hap-core';
import { resetProfileConfigStore, setProfileConfig } from '../lib/profile-config-store';

import * as authModule from '../lib/auth';
import * as groupsModule from '../lib/groups-store';
import * as profilesModule from '../lib/profiles-store';

const GROUP_ID = 'grp-dashboard-test';

function profile(id: string, extraFields: Record<string, unknown> = {}): AgentProfile {
  return {
    id,
    version: id.split('@')[1] ?? '0.0',
    name: 'Customers',
    description: 'test',
    boundsSchema: {
      fields: { profile: { type: 'string' }, ...extraFields },
      keyOrder: ['profile', ...Object.keys(extraFields)],
    },
    scopeSchema: { fields: {}, keyOrder: [] },
    ttl: { default: 3600, max: 86400 },
  } as unknown as AgentProfile;
}

function mockInfra(profilesById: Record<string, AgentProfile>, memberIds: string[]) {
  vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
    userId: 'alice',
    user: { id: 'alice', name: 'alice', email: 'alice@test.com', apiKeyHash: 'x', did: 'did:test:alice' },
    did: 'did:test:alice',
    authMode: 'apikey',
  });
  vi.spyOn(groupsModule, 'getGroup').mockResolvedValue({
    id: GROUP_ID,
    name: 'Team',
    createdBy: 'admin',
    createdAt: 0,
    inviteCode: 'inv',
    inviteExpiresAt: null,
    isPersonal: false,
    allowLazyEnable: false,
  });
  vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue({
    groupId: GROUP_ID,
    userId: 'alice',
    domains: ['alice'],
    joinedAt: 0,
    status: 'active',
  });
  vi.spyOn(groupsModule, 'getActiveGroupMember').mockResolvedValue({
    groupId: GROUP_ID,
    userId: 'alice',
    domains: ['alice'],
    joinedAt: 0,
    status: 'active',
  }); // the routes ask for an ACTIVE membership (item 72)
  vi.spyOn(groupsModule, 'getGroupMembers').mockResolvedValue(
    memberIds.map((id) => ({ groupId: GROUP_ID, userId: id, domains: [id], joinedAt: 0, status: 'active' as const })),
  );
  vi.spyOn(profilesModule, 'resolveProfile').mockImplementation(async (id: string) => profilesById[id]);
}

function getRequest() {
  return new NextRequest('http://localhost/api/groups/x/profile-config/y', {
    headers: { 'X-API-Key': 'test-api-key' },
  });
}

describe('GET /api/groups/:id/profile-config/:profileId', () => {
  beforeEach(async () => {
    await resetProfileConfigStore();
    vi.restoreAllMocks();
  });

  it('returns the explicit config with inheritedFrom: null when one exists for the exact version', async () => {
    await setProfileConfig(GROUP_ID, 'customers@0.10', { approvers: ['alice'] });
    mockInfra({ 'customers@0.10': profile('customers@0.10') }, ['alice']);

    const res = await GET(getRequest(), { params: { id: GROUP_ID, profileId: 'customers@0.10' } });

    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.config).toEqual({ approvers: ['alice'], approvals: 1 });
    expect(body.inheritedFrom).toBeNull();
  });

  it('returns the carried-over config with inheritedFrom set to the older version, so the dashboard can show it', async () => {
    await setProfileConfig(GROUP_ID, 'customers@0.9', { approvers: ['alice'], caps: { discount_max: 10 } });
    mockInfra(
      {
        'customers@0.9': profile('customers@0.9', { discount_max: { type: 'number' } }),
        'customers@0.10': profile('customers@0.10', { discount_max: { type: 'number' } }),
      },
      ['alice'],
    );

    const res = await GET(getRequest(), { params: { id: GROUP_ID, profileId: 'customers@0.10' } });

    expect(res.status).toBe(200);
    const body = await res.json();
    // Production compat fix (#86 follow-up): `caps` on the wire stays the
    // pre-#86 bare-value shape every installed gateway expects; `kind`
    // travels in the additive `capKinds` field — see
    // profile-config-store.ts's `toClientProfileConfig`.
    expect(body.config).toEqual({
      approvers: ['alice'],
      grantors: ['alice'],
      approvals: 1,
      caps: { discount_max: 10 },
      capKinds: { discount_max: 'approval' },
    });
    expect(body.inheritedFrom).toBe('customers@0.9');
  });

  it('returns 404 when neither an explicit nor a carry-over config exists', async () => {
    mockInfra({ 'customers@0.10': profile('customers@0.10') }, ['alice']);

    const res = await GET(getRequest(), { params: { id: GROUP_ID, profileId: 'customers@0.10' } });

    expect(res.status).toBe(404);
  });
});
