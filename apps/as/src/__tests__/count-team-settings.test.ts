/** scripts/count-team-settings.ts: each count finds its case, and nothing can be written. */
import { beforeEach, expect, it, vi } from 'vitest';
import { sql } from 'kysely';
import { getDb } from '../lib/db';
import { resetStore } from '../lib/store';
import { resetAuthzStore } from '../lib/authz-store';
import { resetProfileConfigStore, setProfileConfig } from '../lib/profile-config-store';
import * as profilesModule from '../lib/profiles-store';
import { countTeamSettings } from '../../scripts/count-team-settings';

const mandate = async (id: string, team: string, profile: string, by: string, expires = 4_000_000_000) => {
  await sql`insert into authorizations (authorization_id, bounds_hash, context_hash, profile_id, created_at, created_by, group_id) values (${id}, 'b', 'c', ${profile}, 1, ${by}, ${team})`.execute(getDb());
  await sql`insert into authorization_attestations (authorization_id, domain, blob, expires_at, published_at) values (${id}, ${by}, 'x', ${expires}, 1)`.execute(getDb());
};

beforeEach(async () => {
  await resetStore(); await resetAuthzStore(); await resetProfileConfigStore();
  await sql`delete from groups where id like 'cts-%'`.execute(getDb());
  for (const t of ['cts-a', 'cts-b', 'cts-d', 'cts-me']) {
    await sql`insert into groups (id, name, created_by, invite_code, created_at, is_personal) values (${t}, ${t}, 'x', ${t}, 1, ${t === 'cts-me'})`.execute(getDb());
  }
});

it('A to E', async () => {
  vi.spyOn(profilesModule, 'listAllProfiles').mockResolvedValue(['0.9', '0.10'].map((v) => ({ id: `x/garden@${v}`, boundsSchema: { fields: v === '0.9' ? { size_max: {}, day_max: {} } : { day_max: {} } } })) as never);
  await setProfileConfig('cts-a', 'x/garden@0.9', { approvers: ['old'] });
  await setProfileConfig('cts-a', 'x/garden@0.10', { approvers: [], grantors: ['admin'] });
  await mandate('m1', 'cts-a', 'x/garden@0.11', 'old');
  await mandate('m2', 'cts-a', 'x/garden@0.11', 'admin');
  await mandate('m3', 'cts-a', 'x/garden@0.11', 'old', 5); // expired
  await setProfileConfig('cts-b', 'x/garden@0.9', { approvers: ['old'] });
  await setProfileConfig('cts-b', 'x/garden@0.10', { approvers: [], grantors: [] });
  await setProfileConfig('cts-d', 'x/garden@0.9', { approvers: ['a'], caps: { size_max: 3, day_max: 4 } });
  await mandate('m4', 'cts-me', 'x/garden@0.11', 'old');

  const r = await countTeamSettings();
  expect(r.A).toEqual([{ group_id: 'cts-a', newest_settings: 'x/garden@0.10', mandates_in_use_above: 2 }]);
  expect(r.B).toEqual([{ group_id: 'cts-b', off_at: 'x/garden@0.10', mandates_in_use_above: 0 }]);
  expect(r.C).toEqual([{ mandate_version: 'x/garden@0.11', rests_on: 'x/garden@0.10', mandates_in_use: 2, teams: 1 }]);
  expect(r.D).toEqual([{ group_id: 'cts-d', profile_id: 'x/garden@0.9', cap: 'size_max', gone_in: '0.10' }]);
  expect(r.E).toEqual([{ group_id: 'cts-a', mandate_version: 'x/garden@0.11', newest_settings: 'x/garden@0.10', mandates_in_use: 1 }]);
});
