/**
 * GET /api/users answers only signed-in callers, with only the caller and the members of the caller's groups. It used to list
 * every account (name, email, DID) to anyone (found 2026-12-01).
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { NextRequest } from 'next/server';
import * as authModule from '../lib/auth';
import * as groupsModule from '../lib/groups-store';
import * as usersModule from '../lib/users';
import * as initModule from '../lib/init';
import { GET as usersGET } from '../app/api/users/route';

const { AuthError } = authModule;

describe('GET /api/users', () => {
  const user = (id: string) => ({ id, name: `Name ${id}`, email: `${id}@example.test`, did: `did:key:${id}` });
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(initModule, 'ensureInit').mockResolvedValue(undefined as never);
    vi.spyOn(usersModule, 'getUsersByIds').mockImplementation(async (ids) => ids.map(user) as never);
  });

  it('answers 401 without a sign-in (it used to list every account to anyone)', async () => {
    vi.spyOn(authModule, 'requireAuth').mockRejectedValue(new AuthError('Authentication required'));
    const res = await usersGET(new NextRequest('http://localhost/api/users'));
    expect(res.status).toBe(401);
  });

  it('lists only the caller and the members of the caller\'s groups', async () => {
    vi.spyOn(authModule, 'requireAuth').mockResolvedValue({ userId: 'me' } as never);
    vi.spyOn(groupsModule, 'getUserGroups').mockResolvedValue([{ id: 'g1' }] as never);
    vi.spyOn(groupsModule, 'getGroupMembers').mockResolvedValue([{ userId: 'me' }, { userId: 'colleague' }] as never);
    const res = await usersGET(new NextRequest('http://localhost/api/users'));
    expect(res.status).toBe(200);
    const ids = ((await res.json()) as { users: Array<{ id: string }> }).users.map((u) => u.id).sort();
    expect(ids).toEqual(['colleague', 'me']);
    expect(usersModule.getUsersByIds).toHaveBeenCalledWith(expect.not.arrayContaining(['stranger']));
  });

  it('a caller in no group sees only themselves', async () => {
    vi.spyOn(authModule, 'requireAuth').mockResolvedValue({ userId: 'solo' } as never);
    vi.spyOn(groupsModule, 'getUserGroups').mockResolvedValue([] as never);
    const res = await usersGET(new NextRequest('http://localhost/api/users'));
    expect(((await res.json()) as { users: Array<{ id: string }> }).users.map((u) => u.id)).toEqual(['solo']);
  });

  it('a disabled member of a group does not get that group\'s people', async () => {
    vi.spyOn(authModule, 'requireAuth').mockResolvedValue({ userId: 'me' } as never);
    vi.spyOn(groupsModule, 'getUserGroups').mockResolvedValue([{ id: 'g1' }] as never);
    vi.spyOn(groupsModule, 'getGroupMembers').mockResolvedValue([{ userId: 'me', status: 'disabled' }, { userId: 'colleague' }] as never);
    const res = await usersGET(new NextRequest('http://localhost/api/users'));
    expect(((await res.json()) as { users: Array<{ id: string }> }).users.map((u) => u.id)).toEqual(['me']);
  });
});
