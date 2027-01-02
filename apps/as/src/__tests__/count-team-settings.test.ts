/** scripts/count-team-settings.ts: each count finds its case, and nothing can be written. */
import { beforeEach, expect, it, vi } from 'vitest';
import { sql } from 'kysely';
import { getDb } from '../lib/db';
import { resetStore } from '../lib/store';
import { resetAuthzStore } from '../lib/authz-store';
import { resetProfileConfigStore, setProfileConfig } from '../lib/profile-config-store';
import * as profilesModule from '../lib/profiles-store';
import { countTeamSettings, readOnly } from '../../scripts/count-team-settings';

const mandate = async (id: string, team: string, profile: string, by: string, expires = 4_000_000_000) => {
  await sql`insert into authorizations (authorization_id, bounds_hash, context_hash, profile_id, created_at, created_by, group_id) values (${id}, 'b', 'c', ${profile}, 1, ${by}, ${team})`.execute(getDb());
  await sql`insert into authorization_attestations (authorization_id, domain, blob, expires_at, published_at) values (${id}, ${by}, 'x', ${expires}, 1)`.execute(getDb());
};

beforeEach(async () => {
  vi.restoreAllMocks();
  await sql`delete from group_members where group_id like 'cts-%'`.execute(getDb());
  await resetStore(); await resetAuthzStore(); await resetProfileConfigStore();
  await sql`delete from groups where id like 'cts-%'`.execute(getDb());
  for (const t of ['cts-a', 'cts-b', 'cts-d', 'cts-me']) {
    await sql`insert into groups (id, name, created_by, invite_code, created_at, is_personal) values (${t}, ${t}, 'x', ${t}, 1, ${t === 'cts-me'})`.execute(getDb());
  }
});

it('A to E', async () => {
  vi.spyOn(profilesModule, 'listAllProfiles').mockResolvedValue(['0.9', '0.10'].map((v) => ({ id: `x/garden@${v}`, ttl: { max: 1 }, boundsSchema: { fields: v === '0.9' ? { size_max: {}, day_max: {} } : { day_max: {} } } })) as never);
  await setProfileConfig('cts-a', 'x/garden@0.9', { approvers: ['old'] });
  await setProfileConfig('cts-a', 'x/garden@0.10', { approvers: [], grantors: ['admin'] });
  await mandate('m1', 'cts-a', 'x/garden@0.11', 'old');
  await mandate('m2', 'cts-a', 'x/garden@0.11', 'admin');
  await mandate('m3', 'cts-a', 'x/garden@0.11', 'old', 5); // expired
  await setProfileConfig('cts-b', 'x/garden@0.9', { approvers: ['old'] });
  await setProfileConfig('cts-b', 'x/garden@0.10', { approvers: [], grantors: [] });
  await setProfileConfig('cts-d', 'x/garden@0.9', { approvers: ['a'], caps: { size_max: 3, day_max: 4 } });
  await mandate('m4', 'cts-me', 'x/garden@0.11', 'old');

  const { database, counts: r } = await countTeamSettings();
  const { rows: [own] } = await sql<{ n: number }>`select count(*)::int as n from groups where not is_personal`.execute(getDb()); // other test files leave teams behind
  expect(database).toMatchObject({ teams: own.n, settings: 5, profiles: 2 });
  expect(database.name).toMatch(/^suveren_as_test_/);
  expect(JSON.stringify(database)).not.toMatch(/suveren_test|postgres:/); // no user, no password
  expect(r.A).toEqual([{ group_id: 'cts-a', newest_settings: 'x/garden@0.10', mandates_in_use_above: 2 }]);
  expect(r.B).toEqual([{ group_id: 'cts-b', off_at: 'x/garden@0.10', mandates_in_use_above: 0 }]);
  expect(r.C).toEqual([{ mandate_version: 'x/garden@0.11', rests_on: 'x/garden@0.10', mandates_in_use: 2, teams: 1 }]);
  expect(r.D).toEqual([{ group_id: 'cts-d', profile_id: 'x/garden@0.9', cap: 'size_max', gone_in: '0.10' }]);
  expect(r.E).toEqual([{ group_id: 'cts-a', mandate_version: 'x/garden@0.11', newest_settings: 'x/garden@0.10', mandates_in_use: 1 }]);
});

it('F: teams that give under the newest version today and wait after the deploy, and only those', async () => {
  const p = (area: string, v: string, max: number, limits: string[] = ['day_max']) => ({ id: `x/${area}@${v}`, ttl: { max }, boundsSchema: { fields: Object.fromEntries(limits.map((f) => [f, { type: 'number' }])) } });
  vi.spyOn(profilesModule, 'listAllProfiles').mockResolvedValue([
    p('longer', '0.1', 1), p('longer', '0.2', 2), p('same', '0.1', 1), p('same', '0.2', 1), p('added', '0.1', 1), p('added', '0.2', 1, ['day_max', 'new_max']),
  ] as never);
  await sql`insert into group_members (group_id, user_id, joined_at) values ('cts-a', 'u', 1), ('cts-b', 'u', 1)`.execute(getDb());
  for (const area of ['longer', 'same', 'added']) await setProfileConfig('cts-a', `x/${area}@0.1`, { approvers: ['u'] });
  await setProfileConfig('cts-b', 'x/longer@0.1', { approvers: [], grantors: 'all' }); // never carried over before
  await setProfileConfig('cts-d', 'x/longer@0.1', { approvers: ['left'] });            // nobody of them is left: no giver before either
  const { counts } = await countTeamSettings();
  expect(counts.F).toEqual([{ group_id: 'cts-a', newest_saved: 'x/longer@0.1', newest_published: 'x/longer@0.2', waits_for: 'duration' }]);
});

it('stops when no profile was loaded: the counts would say "none" without having looked', async () => {
  vi.spyOn(profilesModule, 'listAllProfiles').mockResolvedValue([]);
  await expect(countTeamSettings()).rejects.toThrow(/No profile could be loaded/);
});

it('a write inside it fails', async () => {
  await expect(readOnly((trx) => sql`delete from groups`.execute(trx))).rejects.toThrow(/read-only transaction/);
  await expect(readOnly((trx) => sql`select 1`.execute(trx))).resolves.toBeTruthy();
});
