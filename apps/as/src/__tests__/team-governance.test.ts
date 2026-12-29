/**
 * Tests for Team governance endpoints.
 *
 * P7.1 covers:
 *   - GET /api/groups/:id/mandates — admin gets team-wide attestations
 *   - GET /api/groups/:id/mandates — non-admin gets 403
 *   - GET /api/groups/:id/tickets    — admin gets all group receipts
 *   - GET /api/groups/:id/tickets    — non-admin gets only their own receipts
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { GET as teamMandatesGET } from '../app/api/groups/[id]/mandates/route';
import { GET as groupTicketsGET } from '../app/api/groups/[id]/tickets/route';
import * as authModule from '../lib/auth';
import * as groupsModule from '../lib/groups-store';
import * as usersModule from '../lib/users';
import * as receiptsModule from '../lib/receipts-store';
import {
  createAuthorization,
  addAttestedDomain,
  publishAuthzAttestation,
  indexUserAuthorization,
  resetAuthzStore,
} from '../lib/authz-store';

/** Seed a REAL authorization (record + live attestation + user index). */
async function seedAuthz(id: string, userId: string, groupId: string) {
  const now = Math.floor(Date.now() / 1000);
  await createAuthorization({
    authorizationId: id,
    boundsHash: 'sha256:' + id,
    contextHash: 'ctx-' + id,
    gateContentHashes: { intent: 'sha256:intent' },
    profileId: 'publish@0.4',
    bounds: { post_daily_max: 3 },
    requiredDomains: ['owner'],
    deferredCommitmentDomains: [],
    createdAt: 1000,
    createdBy: userId,
    groupId,
    commitmentMode: 'automatic',
    title: 'Test auth',
    version: 1,
  });
  await addAttestedDomain(id, 'owner');
  await publishAuthzAttestation({
    authorizationId: id,
    domain: 'owner',
    blob: 'blob',
    expiresAt: now + 3600,
    publishedAt: 1000,
  });
  await indexUserAuthorization(userId, id);
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

function makeRequest(url: string, apiKey = 'test-key'): NextRequest {
  return new NextRequest(url, {
    method: 'GET',
    headers: { 'X-API-Key': apiKey },
  });
}

function mockUser(userId: string, name: string) {
  return {
    id: userId,
    name,
    email: `${userId}@test.com`,
    apiKeyHash: 'x',
    did: `did:test:${userId}`,
    status: 'active' as const,
  };
}

function mockGroup(adminId = 'admin-1', groupId = 'grp-team-1') {
  return {
    id: groupId,
    name: 'Test Team',
    createdBy: adminId,
    inviteCode: 'inv123',
    inviteExpiresAt: null,
    createdAt: 1000,
    isPersonal: false,
  };
}

// A minimal ExecutionReceipt stub
function mockReceipt(id: string, userId: string, groupId: string) {
  return {
    id,
    groupId,
    userId,
    attestationHash: 'hash-' + id,
    profileId: 'publish@0.4',
    path: 'linkedin',
    action: 'create_post',
    executionContext: {},
    cumulativeState: {
      daily: { amount: 0, count: 1 },
      monthly: { amount: 0, count: 1 },
    },
    limits: {},
    timestamp: 1000,
    signature: 'sig-' + id,
  };
}

// ─── P7.1 — Team attestations endpoint ───────────────────────────────────────

describe('GET /api/groups/:id/mandates', () => {
  const ADMIN_ID = 'admin-1';
  const MEMBER_ID = 'member-1';
  const GROUP_ID = 'grp-team-1';

  beforeEach(async () => {
    vi.clearAllMocks();
    await resetAuthzStore();

    vi.spyOn(groupsModule, 'getGroup').mockResolvedValue(mockGroup(ADMIN_ID, GROUP_ID));
    vi.spyOn(usersModule, 'getUserById').mockImplementation(async (id) => {
      if (id === ADMIN_ID) return mockUser(ADMIN_ID, 'Admin User');
      if (id === MEMBER_ID) return mockUser(MEMBER_ID, 'Member User');
      return undefined;
    });
  });

  it('admin gets all team attestations', async () => {
    vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
      userId: ADMIN_ID,
      user: mockUser(ADMIN_ID, 'Admin User'),
      did: 'did:test:admin-1',
      authMode: 'apikey',
    });

    vi.spyOn(groupsModule, 'getGroupMembers').mockResolvedValue([
      { groupId: GROUP_ID, userId: ADMIN_ID, domains: ['owner'], joinedAt: 0, status: 'active' },
      { groupId: GROUP_ID, userId: MEMBER_ID, domains: [MEMBER_ID], joinedAt: 0, status: 'active' },
    ]);

    await seedAuthz('authz-admin', ADMIN_ID, GROUP_ID);
    await seedAuthz('authz-member', MEMBER_ID, GROUP_ID);

    const req = makeRequest(`http://localhost/api/groups/${GROUP_ID}/mandates`);
    const res = await teamMandatesGET(req, { params: { id: GROUP_ID } });
    const body = await res.json();

    expect(res.status).toBe(200);
    expect(body.mandates).toHaveLength(2);

    // Each row must have an owner field
    const ids = body.mandates.map((a: { authorization_id: string }) => a.authorization_id);
    expect(ids).toContain('authz-admin');
    expect(ids).toContain('authz-member');

    const adminRow = body.mandates.find((a: { authorization_id: string }) => a.authorization_id === 'authz-admin');
    expect(adminRow.owner.userId).toBe(ADMIN_ID);
    expect(adminRow.owner.name).toBe('Admin User');

    const memberRow = body.mandates.find((a: { authorization_id: string }) => a.authorization_id === 'authz-member');
    expect(memberRow.owner.userId).toBe(MEMBER_ID);
    expect(memberRow.owner.name).toBe('Member User');
  });

  it('non-admin gets 403', async () => {
    vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
      userId: MEMBER_ID,
      user: mockUser(MEMBER_ID, 'Member User'),
      did: 'did:test:member-1',
      authMode: 'apikey',
    });

    const req = makeRequest(`http://localhost/api/groups/${GROUP_ID}/mandates`);
    const res = await teamMandatesGET(req, { params: { id: GROUP_ID } });

    expect(res.status).toBe(403);
  });

  it('filters to only group-scoped frames', async () => {
    vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
      userId: ADMIN_ID,
      user: mockUser(ADMIN_ID, 'Admin User'),
      did: 'did:test:admin-1',
      authMode: 'apikey',
    });

    vi.spyOn(groupsModule, 'getGroupMembers').mockResolvedValue([
      { groupId: GROUP_ID, userId: MEMBER_ID, domains: [MEMBER_ID], joinedAt: 0, status: 'active' },
    ]);

    // Member has two authorizations: one in this group, one in a different group
    await seedAuthz('authz-in-group', MEMBER_ID, GROUP_ID);
    await seedAuthz('authz-other-group', MEMBER_ID, 'grp-other');

    const req = makeRequest(`http://localhost/api/groups/${GROUP_ID}/mandates`);
    const res = await teamMandatesGET(req, { params: { id: GROUP_ID } });
    const body = await res.json();

    expect(res.status).toBe(200);
    // Only the authorization belonging to this group should be returned
    expect(body.mandates).toHaveLength(1);
    expect(body.mandates[0].authorization_id).toBe('authz-in-group');
  });

  it('returns 404 when group does not exist', async () => {
    vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
      userId: ADMIN_ID,
      user: mockUser(ADMIN_ID, 'Admin User'),
      did: 'did:test:admin-1',
      authMode: 'apikey',
    });
    vi.spyOn(groupsModule, 'getGroup').mockResolvedValue(null);

    const req = makeRequest('http://localhost/api/groups/nonexistent/mandates');
    const res = await teamMandatesGET(req, { params: { id: 'nonexistent' } });

    expect(res.status).toBe(404);
  });
});

// ─── P7.1 — Team receipts endpoint admin/non-admin scope ─────────────────────

describe('GET /api/groups/:id/tickets — admin vs non-admin scope', () => {
  const ADMIN_ID = 'admin-1';
  const MEMBER_ID = 'member-1';
  const GROUP_ID = 'grp-team-1';

  beforeEach(() => {
    vi.clearAllMocks();
    vi.spyOn(groupsModule, 'getGroup').mockResolvedValue(mockGroup(ADMIN_ID, GROUP_ID));
  });

  it('admin receives all group receipts', async () => {
    vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
      userId: ADMIN_ID,
      user: mockUser(ADMIN_ID, 'Admin User'),
      did: 'did:test:admin-1',
      authMode: 'apikey',
    });
    vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue({
      groupId: GROUP_ID,
      userId: ADMIN_ID,
      domains: ['owner'],
      joinedAt: 0,
      status: 'active',
    });
    vi.spyOn(groupsModule, 'getActiveGroupMember').mockResolvedValue({
      groupId: GROUP_ID,
      userId: ADMIN_ID,
      domains: ['owner'],
      joinedAt: 0,
      status: 'active',
    }); // the routes ask for an ACTIVE membership (item 72)

    const allGroupReceipts = [
      mockReceipt('r1', ADMIN_ID, GROUP_ID),
      mockReceipt('r2', MEMBER_ID, GROUP_ID),
    ];
    vi.spyOn(receiptsModule, 'getGroupReceiptPage').mockResolvedValue({ receipts: allGroupReceipts, nextBefore: null });

    const req = makeRequest(`http://localhost/api/groups/${GROUP_ID}/tickets`);
    const res = await groupTicketsGET(req, { params: { id: GROUP_ID } });
    const body = await res.json();

    expect(res.status).toBe(200);
    expect(body.tickets).toHaveLength(2);
    const ids = body.tickets.map((r: { id: string }) => r.id);
    expect(ids).toContain('r1');
    expect(ids).toContain('r2');
  });

  it('non-admin receives only their own receipts', async () => {
    vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
      userId: MEMBER_ID,
      user: mockUser(MEMBER_ID, 'Member User'),
      did: 'did:test:member-1',
      authMode: 'apikey',
    });
    vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue({
      groupId: GROUP_ID,
      userId: MEMBER_ID,
      domains: [MEMBER_ID],
      joinedAt: 0,
      status: 'active',
    });
    vi.spyOn(groupsModule, 'getActiveGroupMember').mockResolvedValue({
      groupId: GROUP_ID,
      userId: MEMBER_ID,
      domains: [MEMBER_ID],
      joinedAt: 0,
      status: 'active',
    }); // the routes ask for an ACTIVE membership (item 72)

    // getUserReceiptPage returns only the member's own receipts
    vi.spyOn(receiptsModule, 'getUserReceiptPage').mockResolvedValue({
      receipts: [mockReceipt('r2', MEMBER_ID, GROUP_ID)],
      nextBefore: null,
    });

    const req = makeRequest(`http://localhost/api/groups/${GROUP_ID}/tickets`);
    const res = await groupTicketsGET(req, { params: { id: GROUP_ID } });
    const body = await res.json();

    expect(res.status).toBe(200);
    expect(body.tickets).toHaveLength(1);
    expect(body.tickets[0].id).toBe('r2');
    expect(body.tickets[0].userId).toBe(MEMBER_ID);
  });

  it('non-admin receipts are filtered to this group only', async () => {
    vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
      userId: MEMBER_ID,
      user: mockUser(MEMBER_ID, 'Member User'),
      did: 'did:test:member-1',
      authMode: 'apikey',
    });
    vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue({
      groupId: GROUP_ID,
      userId: MEMBER_ID,
      domains: [MEMBER_ID],
      joinedAt: 0,
      status: 'active',
    });
    vi.spyOn(groupsModule, 'getActiveGroupMember').mockResolvedValue({
      groupId: GROUP_ID,
      userId: MEMBER_ID,
      domains: [MEMBER_ID],
      joinedAt: 0,
      status: 'active',
    }); // the routes ask for an ACTIVE membership (item 72)

    // getUserReceiptPage returns receipts from multiple groups; the route scopes.
    vi.spyOn(receiptsModule, 'getUserReceiptPage').mockResolvedValue({
      receipts: [
        mockReceipt('r-this-group', MEMBER_ID, GROUP_ID),
        mockReceipt('r-other-group', MEMBER_ID, 'grp-other'),
      ],
      nextBefore: null,
    });

    const req = makeRequest(`http://localhost/api/groups/${GROUP_ID}/tickets`);
    const res = await groupTicketsGET(req, { params: { id: GROUP_ID } });
    const body = await res.json();

    expect(res.status).toBe(200);
    expect(body.tickets).toHaveLength(1);
    expect(body.tickets[0].id).toBe('r-this-group');
  });

  it('non-member gets 403', async () => {
    vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
      userId: 'stranger',
      user: mockUser('stranger', 'Stranger'),
      did: 'did:test:stranger',
      authMode: 'apikey',
    });
    vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue(null);
    vi.spyOn(groupsModule, 'getActiveGroupMember').mockResolvedValue(null); // the routes ask for an ACTIVE membership (item 72)

    const req = makeRequest(`http://localhost/api/groups/${GROUP_ID}/tickets`);
    const res = await groupTicketsGET(req, { params: { id: GROUP_ID } });

    expect(res.status).toBe(403);
  });
});
