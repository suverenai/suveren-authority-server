/**
 * Team approval S2, the review's probe: a signed removal must not be undone without a signature.
 *  - in a team with a signed member list the legacy reactivate route is refused (a removed person is re-admitted only by a list);
 *  - eligible approvers are active members only (a person who left or was removed is no approver, so new mandates are not blocked and never name them);
 *  - the left-group check applies to v0.7 decisions too.
 * Real Postgres; the list is a stored row (what the Authority Server carries), the route handlers are the real ones.
 */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { sql } from 'kysely';
import { createGroup, joinGroup, disableMember, removeMember, resetGroupStore, getGroupMember, memberStatus } from '../lib/groups-store';
import { eligibleApproverIds, approversWithoutActiveMembership } from '../lib/device-keys/approver-confirmation';
import * as authModule from '../lib/auth';
import { getDb } from '../lib/db';

process.env.SUVEREN_DEVICE_KEYS = 'on';
const { POST: reactivatePOST } = await import('../app/api/groups/[id]/members/[userId]/reactivate/route');

function mockAuth(userId: string) {
  vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
    userId, user: { id: userId, name: userId, email: `${userId}@t.com`, apiKeyHash: 'x', did: `did:test:${userId}` }, did: `did:test:${userId}`, authMode: 'apikey',
  } as never);
}
const req = () => new NextRequest('http://localhost/x', { method: 'POST' });

async function storeListRow(teamId: string) {
  await sql`
    insert into team_member_lists (team_id, version, list_hash, list, sigs, stored_by, stored_at)
    values (${teamId}, 1, 'sha256:x', '{"members":[]}'::jsonb, '[]'::jsonb, 'alice', 1)
  `.execute(getDb());
}

describe('a signed removal stays removed', () => {
  beforeEach(async () => { await resetGroupStore(); await sql`delete from team_member_lists`.execute(getDb()); vi.restoreAllMocks(); });

  it('reactivate is refused (LIST_REQUIRED) in a team that has a list, even for a person the list no longer names', async () => {
    const { group, inviteCode } = await createGroup('Acme', 'alice');
    await joinGroup(inviteCode, 'bob');
    await disableMember(group.id, 'bob', 'alice');          // what a signed removal does at the Authority Server
    await storeListRow(group.id);
    mockAuth('alice');
    const res = await reactivatePOST(req(), { params: Promise.resolve({ id: group.id, userId: 'bob' }) });
    expect(res.status).toBe(409);
    expect((await res.json()).code).toBe('LIST_REQUIRED');
    expect(memberStatus((await getGroupMember(group.id, 'bob'))!), 'still removed').toBe('disabled');
  });

  it('a team without a list keeps the old reactivate', async () => {
    const { group, inviteCode } = await createGroup('Acme', 'alice');
    await joinGroup(inviteCode, 'bob');
    await disableMember(group.id, 'bob', 'alice');
    mockAuth('alice');
    expect((await reactivatePOST(req(), { params: Promise.resolve({ id: group.id, userId: 'bob' }) })).status).toBe(200);
  });
});

describe('eligible approvers are active members', () => {
  beforeEach(async () => { await resetGroupStore(); });
  it('leaves out a member who left, was removed or disabled; keeps the order', async () => {
    const { group, inviteCode } = await createGroup('Acme', 'alice');
    for (const u of ['bob', 'cora', 'dan']) await joinGroup(inviteCode, u);
    await disableMember(group.id, 'bob', 'alice');
    expect(await eligibleApproverIds(group.id, ['bob', 'cora', 'alice'])).toEqual(['cora', 'alice']);
  });
});

describe('a team with a signed list: only active members can be approvers', () => {
  beforeEach(async () => { await resetGroupStore(); await sql`delete from team_member_lists`.execute(getDb()); });

  it('a hard-removed person (no row) is no approver and cannot be named; without a list the old rule stays', async () => {
    const { group, inviteCode } = await createGroup('Acme', 'alice');
    for (const u of ['bob', 'dan']) await joinGroup(inviteCode, u);
    await removeMember(group.id, 'dan');
    expect(await eligibleApproverIds(group.id, ['bob', 'dan']), 'no list: unchanged').toEqual(['bob', 'dan']);
    expect(await approversWithoutActiveMembership(group.id, ['bob', 'dan'])).toEqual([]);
    await storeListRow(group.id);
    expect(await eligibleApproverIds(group.id, ['bob', 'dan'])).toEqual(['bob']);
    expect(await approversWithoutActiveMembership(group.id, ['bob', 'dan'])).toEqual(['dan']);
  });

  it('the create-admin repair of an account without a workspace is refused once the company team has a list', async () => {
    const { repairRefusal } = await import('../lib/company-team');
    const { group } = await createGroup('Company', 'alice');
    expect(await repairRefusal(), 'no list yet').toBeNull();
    await storeListRow(group.id);
    expect(await repairRefusal()).toMatch(/only through the admin's signed list/);
  });
});
