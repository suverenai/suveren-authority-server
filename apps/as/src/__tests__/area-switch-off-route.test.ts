/**
 * Switching an area off for a team, through the REAL routes (real auth by API key, real groups, real Postgres; nothing mocked):
 * DELETE and an empty PUT take the same path and, in one step, remove the settings of every version and end every mandate of the
 * area for good. Settings without a grantor are "off" for the ticket route too.
 */
import { describe, it, expect } from 'vitest';
import { NextRequest } from 'next/server';
import { DELETE, PUT } from '../app/api/groups/[id]/profile-config/[profileId]/route';
import { newActor } from './store-contract/harness';
import { createGroup } from '../lib/groups-store';
import { createAuthorization, mintAuthorizationId, getAuthzRevocation } from '../lib/authz-store';
import { setProfileConfig, getProfileConfigsForGroup, areaIsOn } from '../lib/profile-config-store';
import { switchOffArea } from '../lib/member-side-effects';
import { profileKeyOf } from '../lib/profile-versions';

async function team() {
  const admin = await newActor('admin');
  const other = await newActor('other');
  const { group } = await createGroup('Team', admin.user.id);
  return { admin, other, groupId: group.id };
}

async function mandate(groupId: string, createdBy: string, profileId: string): Promise<string> {
  const id = mintAuthorizationId();
  await createAuthorization({
    authorizationId: id, boundsHash: 'h', contextHash: 'c', gateContentHashes: {}, profileId, bounds: {} as never,
    requiredDomains: [createdBy], deferredCommitmentDomains: [], createdAt: Math.floor(Date.now() / 1000), createdBy, groupId, version: 1,
  });
  return id;
}

const req = (apiKey: string, method: string, body?: unknown) =>
  new NextRequest('http://localhost/api/groups/x/profile-config/y', { method, headers: { 'X-API-Key': apiKey, 'Content-Type': 'application/json' }, ...(body ? { body: JSON.stringify(body) } : {}) });
const on = { approvers: [], grantors: 'all' as const, approvals: 1 };

describe('area switch-off through the routes', () => {
  it('DELETE on one version removes every version, ends every mandate of the area (any creator, any version), leaves other areas, and counts them', async () => {
    const { admin, other, groupId } = await team();
    await setProfileConfig(groupId, 'records@0.5', on);
    await setProfileConfig(groupId, 'records@0.6', on);
    await setProfileConfig(groupId, 'sales@0.1', on);
    const m5 = await mandate(groupId, admin.user.id, 'records@0.5');
    const m6 = await mandate(groupId, other.user.id, 'records@0.6');
    const sales = await mandate(groupId, other.user.id, 'sales@0.1');
    const res = await DELETE(req(admin.apiKey, 'DELETE'), { params: Promise.resolve({ id: groupId, profileId: 'records@0.6' }) });
    expect(res.status).toBe(200);
    expect((await res.json()).ended).toEqual({ mandates: 2, proposals: 0 });
    expect(await getAuthzRevocation(m5)).not.toBeNull();
    expect(await getAuthzRevocation(m6)).not.toBeNull();
    expect(await getAuthzRevocation(sales)).toBeNull();
    expect(Object.keys(await getProfileConfigsForGroup(groupId))).toEqual(['sales@0.1']);
  });

  it('a PUT that names no grantor is refused (400 NO_GRANTOR) and changes nothing: DELETE is the only way off', async () => {
    const { admin, other, groupId } = await team();
    await setProfileConfig(groupId, 'records@0.5', on);
    const m = await mandate(groupId, other.user.id, 'records@0.5');
    for (const body of [{ approvers: [], grantors: [] }, { approvers: [], caps: { amount_max: 50 } }]) {
      const res = await PUT(req(admin.apiKey, 'PUT', body), { params: Promise.resolve({ id: groupId, profileId: 'records@0.5' }) });
      expect(res.status).toBe(400);
      expect((await res.json()).code).toBe('NO_GRANTOR');
    }
    expect(await getAuthzRevocation(m)).toBeNull();
    expect(Object.keys(await getProfileConfigsForGroup(groupId))).toEqual(['records@0.5']);
  });

  it('a PUT that names a grantor is stored as before, with the same answer shape', async () => {
    const { admin, groupId } = await team();
    const res = await PUT(req(admin.apiKey, 'PUT', { approvers: [], grantors: 'all', approvals: 1 }), { params: Promise.resolve({ id: groupId, profileId: 'records@0.5' }) });
    expect(res.status).toBe(200);
    expect(Object.keys(await res.json()).sort()).toEqual(['config', 'profileId']);
    expect(Object.keys(await getProfileConfigsForGroup(groupId))).toEqual(['records@0.5']);
  });

  it('only the team admin may switch off; a member is refused and nothing ends', async () => {
    const { other, groupId, admin } = await team();
    await setProfileConfig(groupId, 'records@0.5', on);
    const m = await mandate(groupId, admin.user.id, 'records@0.5');
    const res = await DELETE(req(other.apiKey, 'DELETE'), { params: Promise.resolve({ id: groupId, profileId: 'records@0.5' }) });
    expect(res.status).toBe(403);
    expect(await getAuthzRevocation(m)).toBeNull();
    expect(Object.keys(await getProfileConfigsForGroup(groupId))).toEqual(['records@0.5']);
  });

  it('a personal workspace has nothing to switch off: DELETE is refused', async () => {
    const a = await newActor('solo');
    const res = await DELETE(req(a.apiKey, 'DELETE'), { params: Promise.resolve({ id: a.group.id, profileId: 'records@0.5' }) });
    expect(res.status).toBe(400);
  });

  it('settings without a grantor are off; "all" or a named grantor is on', () => {
    expect(areaIsOn(null)).toBe(false);
    expect(areaIsOn({ approvers: [], grantors: [] })).toBe(false);
    expect(areaIsOn({ approvers: [] })).toBe(false);          // grantors default to the approvers
    expect(areaIsOn({ approvers: ['a'] })).toBe(true);
    expect(areaIsOn({ approvers: [], grantors: 'all' })).toBe(true);
  });

  it('the area is the id up to the LAST @, here and in the carry-over: an id with two @ does not touch another area', async () => {
    expect(profileKeyOf('gh@org/records@0.6')).toBe('gh@org/records');
    const { admin, groupId } = await team();
    await setProfileConfig(groupId, 'gh@org/records@0.6', on);
    await setProfileConfig(groupId, 'gh@org/sales@0.1', on);
    const a = await mandate(groupId, admin.user.id, 'gh@org/records@0.6');
    const b = await mandate(groupId, admin.user.id, 'gh@org/sales@0.1');
    await switchOffArea(groupId, 'gh@org/records@0.6', admin.user.id);
    expect(await getAuthzRevocation(a)).not.toBeNull();
    expect(await getAuthzRevocation(b)).toBeNull();
    expect(Object.keys(await getProfileConfigsForGroup(groupId))).toEqual(['gh@org/sales@0.1']);
  });
});
