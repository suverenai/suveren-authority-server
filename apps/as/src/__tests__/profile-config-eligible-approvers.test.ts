/**
 * GET /api/groups/:id/profile-config/:profileId lists `eligible_approvers` ([{ user_id, did }]) only while
 * SUVEREN_DEVICE_KEYS=on. Real routes, real Postgres. did = the approver's verified device-chain root DID,
 * null for an approver with no chain.
 */
import { describe, it, expect, afterEach } from 'vitest';
import { newRoot, newDevice, genesisEntry, req } from './helpers/device-chain';
import { newActor, newProfile } from './store-contract/harness';

const chainRoute = await import('../app/api/devices/chain/route');
const enrolRoute = await import('../app/api/enrolment-codes/route');
const configRoute = await import('../app/api/groups/[id]/profile-config/[profileId]/route');
const { createSession } = await import('../lib/session');
const { createGroup, addMemberDirect } = await import('../lib/groups-store');
const { setProfileConfig } = await import('../lib/profile-config-store');

afterEach(() => { process.env.SUVEREN_DEVICE_KEYS = 'on'; });

async function withChain(name: string) {
  const actor = await newActor(name);
  const root = await newRoot();
  const first = await newDevice();
  const g = await genesisEntry(root, first);
  const code = await (await enrolRoute.POST(req('/api/enrolment-codes', { headers: { cookie: `hap-session=${await createSession(actor.user.id, 'email-link')}` } }))).json();
  const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry: g, enrolment_code: code.code } }));
  expect(res.status).toBe(201);
  return { actor, root };
}

describe('profile-config GET: eligible_approvers', () => {
  it('flag off: the answer has no such field; flag on: lists them with DIDs, null without a chain', async () => {
    const admin = await newActor('ea-admin');
    const withDid = await withChain('ea-chain');
    const legacy = await newActor('ea-legacy');
    const profile = await newProfile(admin.user.id, {});
    const { group } = await createGroup(`EA ${Math.random().toString(36).slice(2, 6)}`, admin.user.id);
    await addMemberDirect(group.id, withDid.actor.user.id);
    await addMemberDirect(group.id, legacy.user.id);
    await setProfileConfig(group.id, profile.id, { approvers: [withDid.actor.user.id, legacy.user.id] });
    const get = async () => {
      const cookie = `hap-session=${await createSession(admin.user.id, 'email-link')}`;
      const res = await configRoute.GET(req(`/api/groups/${group.id}/profile-config/${profile.id}`, { method: 'GET', headers: { cookie } }), { params: Promise.resolve({ id: group.id, profileId: profile.id }) });
      expect(res.status).toBe(200);
      return res.json();
    };

    process.env.SUVEREN_DEVICE_KEYS = 'off';
    const off = await get();
    expect(Object.keys(off).sort()).toEqual(['config', 'inheritedFrom', 'profileId']);

    process.env.SUVEREN_DEVICE_KEYS = 'on';
    const on = await get();
    const { eligible_approvers, ...rest } = on;
    expect(rest).toEqual(off);
    expect(eligible_approvers).toEqual([
      { user_id: withDid.actor.user.id, did: withDid.root.did },
      { user_id: legacy.user.id, did: null },
    ]);
  });
});
