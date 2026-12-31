/**
 * DELETE /api/groups/[id]: the confirmation phrase is the one the form shows
 * ("Delete team <name>"). The route was checking "Delete group <name>", so a
 * team could never be deleted. The real route runs; only auth and the store are stubbed.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { NextRequest } from 'next/server';

const deleteGroup = vi.fn(async () => true);
vi.mock('@/lib/init', () => ({ ensureInit: async () => {} }));
vi.mock('@/lib/auth', () => ({
  requireAuth: async () => ({ userId: 'u1' }),
  AuthError: class AuthError extends Error {},
  forbiddenResponse: () => new Response(null, { status: 403 }),
  authErrorOr401: () => new Response(null, { status: 401 }),
}));
vi.mock('@/lib/groups-store', () => ({
  getGroup: async () => ({ id: 'g1', name: 'Muster AG', createdBy: 'u1', isPersonal: false }),
  getGroupMembers: async () => [],
  getGroupMember: async () => null,
  deleteGroup: (...a: unknown[]) => deleteGroup(...(a as [])),
}));
vi.mock('@/lib/users', () => ({ getUserById: async () => null }));

import { DELETE } from '@/app/api/groups/[id]/route';

const call = (confirmation?: string) =>
  DELETE(
    new NextRequest('http://localhost/api/groups/g1', { method: 'DELETE', body: JSON.stringify({ confirmation }) }),
    { params: Promise.resolve({ id: 'g1' }) },
  );

describe('group delete confirmation', () => {
  beforeEach(() => deleteGroup.mockClear());

  it('accepts the phrase the form shows', async () => {
    const res = await call('Delete team Muster AG');
    expect(res.status).toBe(200);
    expect(deleteGroup).toHaveBeenCalledWith('g1', 'u1');
  });

  it('refuses the old phrase and a wrong name, and says what is expected', async () => {
    for (const c of ['Delete group Muster AG', 'Delete team Other', undefined]) {
      const res = await call(c);
      expect(res.status).toBe(400);
      expect((await res.json()).expected).toBe('Delete team Muster AG');
    }
    expect(deleteGroup).not.toHaveBeenCalled();
  });
});
