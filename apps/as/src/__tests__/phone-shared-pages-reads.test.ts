/**
 * The shared pages on the phone (2026-12-01): a phone session may READ its own tickets and one of its own authorizations' summary —
 * nothing more.
 */
import { describe, it, expect } from 'vitest';
import { approveAppMayCall } from '../lib/auth';

describe('phone session: the shared pages read only their own data', () => {
  it('allows the two reads', () => {
    expect(approveAppMayCall('GET', '/api/tickets/mine')).toBe(true);
    expect(approveAppMayCall('GET', '/api/authorizations/authz_1')).toBe(true);
  });
  it('still refuses the sub-routes, other users, other tickets and every write', () => {
    expect(approveAppMayCall('GET', '/api/authorizations/authz_1/intent')).toBe(false);
    expect(approveAppMayCall('GET', '/api/authorizations/authz_1/status')).toBe(false);
    expect(approveAppMayCall('POST', '/api/authorizations/authz_1/revoke')).toBe(false);
    expect(approveAppMayCall('GET', '/api/users')).toBe(false);
    expect(approveAppMayCall('GET', '/api/users/u2/pubkey')).toBe(false);
    expect(approveAppMayCall('PUT', '/api/users/me/pubkey')).toBe(false);
    expect(approveAppMayCall('GET', '/api/tickets/t1')).toBe(false);
    expect(approveAppMayCall('GET', '/api/tickets/export')).toBe(false);
    expect(approveAppMayCall('POST', '/api/tickets/mine')).toBe(false);
  });
});

describe('GET /api/authorizations/:id for a phone session', () => {
  it('answers 404 to a phone that is neither the creator nor an active member of the group', async () => {
    const { vi } = await import('vitest');
    const authModule = await import('../lib/auth');
    const authzModule = await import('../lib/authz-store');
    const groupsModule = await import('../lib/groups-store');
    const initModule = await import('../lib/init');
    const { NextRequest } = await import('next/server');
    const { GET } = await import('../app/api/authorizations/[id]/route');
    const id = 'authz_00000000-0000-4000-8000-000000000001';
    vi.spyOn(initModule, 'ensureInit').mockResolvedValue(undefined as never);
    vi.spyOn(authzModule, 'getAuthorization').mockResolvedValue({ authorizationId: id, createdBy: 'owner', groupId: 'g1', boundsHash: 'h', profileId: 'p', version: 1 } as never);
    const call = async (userId: string, member: unknown) => {
      vi.spyOn(authModule, 'requireAuth').mockResolvedValue({ userId, authMode: 'device', deviceKind: 'approve-app' } as never);
      vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue(member as never);
      return (await GET(new NextRequest(`http://localhost/api/authorizations/${id}`), { params: Promise.resolve({ id }) })).status;
    };
    expect(await call('stranger', null)).toBe(404);
    expect(await call('disabled', { userId: 'disabled', status: 'disabled' })).toBe(404);
    expect(await call('owner', null)).toBe(200);
    vi.restoreAllMocks();
  });
});
