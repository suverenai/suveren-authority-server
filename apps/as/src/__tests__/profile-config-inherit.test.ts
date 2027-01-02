/**
 * Build C — profile-config-inherit.ts's resolveProfileConfig().
 *
 * Team settings are stored per EXACT profile version id, so a new version
 * normally starts unconfigured. These tests cover the carry-over this
 * module computes at read time: an explicit config always wins, a
 * carried-over config drops departed approvers and removed-field caps, and
 * a new bound field blocks the carry-over with an actionable gap.
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import type { AgentProfile } from '@humanagencyp/hap-core';
import { resolveProfileConfig, settingsInUse, type ResolvedProfileConfig } from '../lib/profile-config-inherit';
import { areaIsOn, setProfileConfig, resetProfileConfigStore, type ProfileConfig } from '../lib/profile-config-store';
import * as profilesModule from '../lib/profiles-store';
import * as groupsModule from '../lib/groups-store';

/** Narrow the resolver's union to the "found a config" branch for assertions. */
function expectResolved(
  result: ResolvedProfileConfig,
): Extract<ResolvedProfileConfig, { inheritedFrom: string | null }> {
  if (result.config === null) throw new Error(`expected a config, got gap: ${JSON.stringify(result.gap)}`);
  return result;
}

/** Narrow the resolver's union to the "no config" branch for assertions. */
function expectGap(result: ResolvedProfileConfig) {
  if (result.config !== null) throw new Error('expected no config, got one');
  return result.gap;
}

const GROUP_ID = 'grp-inherit-test';

function profile(id: string, fields: Record<string, { type?: string }>): AgentProfile {
  return {
    id,
    version: id.split('@')[1] ?? '0.0',
    name: 'Customers',
    description: 'test profile',
    boundsSchema: {
      fields: { profile: { type: 'string', required: true }, ...fields },
      keyOrder: ['profile', ...Object.keys(fields)],
    },
    scopeSchema: { fields: {}, keyOrder: [] },
    ttl: { default: 3600, max: 86400 },
  } as unknown as AgentProfile;
}

function mockProfiles(byId: Record<string, AgentProfile | undefined>) {
  vi.spyOn(profilesModule, 'resolveProfile').mockImplementation(async (id: string) => byId[id]);
}

function mockMembers(userIds: string[]) {
  vi.spyOn(groupsModule, 'getGroupMembers').mockResolvedValue(
    userIds.map((userId) => ({ groupId: GROUP_ID, userId, domains: [userId], joinedAt: 0 })),
  );
}

describe('resolveProfileConfig', () => {
  beforeEach(async () => {
    await resetProfileConfigStore();
    vi.restoreAllMocks();
  });

  it('returns no_older_config when nothing has ever been configured', async () => {
    mockMembers(['alice', 'bob']);
    mockProfiles({});

    const result = await resolveProfileConfig(GROUP_ID, 'customers@0.10');

    expect(expectGap(result).reason).toBe('no_older_config');
  });

  it('an explicit config for the exact version always wins over an older one', async () => {
    await setProfileConfig(GROUP_ID, 'customers@0.9', { approvers: ['alice'] });
    await setProfileConfig(GROUP_ID, 'customers@0.10', { approvers: ['bob'] });
    mockMembers(['alice', 'bob']);
    mockProfiles({
      'customers@0.9': profile('customers@0.9', { discount_max: { type: 'number' } }),
      'customers@0.10': profile('customers@0.10', { discount_max: { type: 'number' } }),
    });

    const result = expectResolved(await resolveProfileConfig(GROUP_ID, 'customers@0.10'));

    expect(result.config).toEqual({ approvers: ['bob'], approvals: 1 });
    expect(result.inheritedFrom).toBeNull();
  });

  it('carries over approvers and caps from the nearest older configured version', async () => {
    await setProfileConfig(GROUP_ID, 'customers@0.9', {
      approvers: ['alice', 'bob'],
      caps: { discount_max: 10 },
    });
    mockMembers(['alice', 'bob']);
    mockProfiles({
      'customers@0.9': profile('customers@0.9', { discount_max: { type: 'number' } }),
      'customers@0.10': profile('customers@0.10', { discount_max: { type: 'number' } }),
    });

    const result = expectResolved(await resolveProfileConfig(GROUP_ID, 'customers@0.10'));

    expect(result.config).toEqual({ approvers: ['alice', 'bob'], grantors: ['alice', 'bob'], approvals: 1, caps: { discount_max: { value: 10, kind: 'approval' } } });
    expect(result.inheritedFrom).toBe('customers@0.9');
  });

  it('picks the NEWEST older configured version when more than one exists', async () => {
    await setProfileConfig(GROUP_ID, 'customers@0.8', { approvers: ['carol'] });
    await setProfileConfig(GROUP_ID, 'customers@0.9', { approvers: ['alice', 'bob'] });
    mockMembers(['alice', 'bob', 'carol']);
    mockProfiles({
      'customers@0.8': profile('customers@0.8', {}),
      'customers@0.9': profile('customers@0.9', {}),
      'customers@0.10': profile('customers@0.10', {}),
    });

    const result = expectResolved(await resolveProfileConfig(GROUP_ID, 'customers@0.10'));

    expect(result.inheritedFrom).toBe('customers@0.9');
    expect(result.config).toEqual({ approvers: ['alice', 'bob'], grantors: ['alice', 'bob'], approvals: 1 });
  });

  it('settings older than the newest saved ones never come back, whoever the newest ones name', async () => {
    mockMembers(['admin', 'old']);
    mockProfiles(Object.fromEntries(['0.5', '0.6', '0.7'].map((v) => [`customers@${v}`, profile(`customers@${v}`, {})])));
    for (const newest of [
      { approvers: [], grantors: ['admin'] },
      { approvers: [], grantors: 'all' as const },
      { approvers: ['admin'], grantors: [] },
      { approvers: ['admin'], grantors: ['admin'] },
    ]) {
      await resetProfileConfigStore();
      await setProfileConfig(GROUP_ID, 'customers@0.5', { approvers: ['old'] });
      await setProfileConfig(GROUP_ID, 'customers@0.6', newest);

      const result = await resolveProfileConfig(GROUP_ID, 'customers@0.7');

      // 0.5 made 'old' the one who may give and approve. 0.6 replaced that.
      expect(result.config?.approvers ?? [], JSON.stringify(newest)).not.toContain('old');
      expect(result.config?.grantors ?? [], JSON.stringify(newest)).not.toContain('old');
      if (result.config) expect(result.inheritedFrom).toBe('customers@0.6');
    }
  });

  it('settings that name only who may give are carried over like any others', async () => {
    mockMembers(['admin', 'bob']);
    mockProfiles(Object.fromEntries(['0.6', '0.7'].map((v) => [`customers@${v}`, profile(`customers@${v}`, {})])));
    await setProfileConfig(GROUP_ID, 'customers@0.6', { approvers: [], grantors: 'all' });

    const result = expectResolved(await resolveProfileConfig(GROUP_ID, 'customers@0.7'));

    expect(result).toEqual({ config: { approvers: [], grantors: 'all', approvals: 1 }, inheritedFrom: 'customers@0.6' });
  });

  it('a version that allows more is not carried over, with or without approvers, also past a version in between', async () => {
    mockMembers(['alice']);
    const longer = (id: string) => ({ ...profile(id, {}), ttl: { default: 3600, max: 86400 * 365 } }) as AgentProfile;
    mockProfiles({ 'customers@0.6': profile('customers@0.6', {}), 'customers@0.7': longer('customers@0.7'), 'customers@0.8': longer('customers@0.8') });
    for (const config of [{ approvers: ['alice'] }, { approvers: [], grantors: 'all' as const }]) {
      await resetProfileConfigStore();
      await setProfileConfig(GROUP_ID, 'customers@0.6', config);
      for (const target of ['customers@0.7', 'customers@0.8']) {
        expect(expectGap(await resolveProfileConfig(GROUP_ID, target))).toEqual({
          reason: 'allows_more', sourceId: 'customers@0.6', additions: [{ kind: 'duration', from: 86400, to: 86400 * 365 }],
        });
      }
      // The admin confirms 0.7 with one save: 0.7 and everything that allows no more than 0.7 is enabled; 0.6 stays as it was.
      await setProfileConfig(GROUP_ID, 'customers@0.7', config);
      expect(expectResolved(await resolveProfileConfig(GROUP_ID, 'customers@0.7')).inheritedFrom).toBeNull();
      expect(expectResolved(await resolveProfileConfig(GROUP_ID, 'customers@0.8')).inheritedFrom).toBe('customers@0.7');
      expect(expectResolved(await resolveProfileConfig(GROUP_ID, 'customers@0.6')).inheritedFrom).toBeNull();
    }
  });

  it('drops an approver who has since left the team', async () => {
    await setProfileConfig(GROUP_ID, 'customers@0.9', { approvers: ['alice', 'bob'] });
    // bob is no longer a member.
    mockMembers(['alice']);
    mockProfiles({
      'customers@0.9': profile('customers@0.9', {}),
      'customers@0.10': profile('customers@0.10', {}),
    });

    const result = expectResolved(await resolveProfileConfig(GROUP_ID, 'customers@0.10'));

    expect(result.config).toEqual({ approvers: ['alice'], grantors: ['alice'], approvals: 1 });
    expect(result.inheritedFrom).toBe('customers@0.9');
  });

  it('treats "every approver departed" as no older config, not an empty carried-over config', async () => {
    await setProfileConfig(GROUP_ID, 'customers@0.9', { approvers: ['alice'] });
    mockMembers([]); // alice is no longer on the team at all
    mockProfiles({
      'customers@0.9': profile('customers@0.9', {}),
      'customers@0.10': profile('customers@0.10', {}),
    });

    const result = await resolveProfileConfig(GROUP_ID, 'customers@0.10');

    expect(expectGap(result).reason).toBe('no_older_config');
  });

  it('a cap the team set on a limit the new version dropped waits for the admin, also when that limit was declared not enforced; a mandate in use goes on', async () => {
    mockMembers(['alice']);
    mockProfiles({
      'customers@0.9': profile('customers@0.9', { discount_max: { type: 'number' }, legacy_max: { type: 'number', displayName: 'Legacy', enforced: false } as never }),
      'customers@0.10': profile('customers@0.10', { discount_max: { type: 'number' } }),
    });
    await setProfileConfig(GROUP_ID, 'customers@0.9', { approvers: ['alice'], caps: { discount_max: 10, legacy_max: 99 } });
    expect(expectGap(await resolveProfileConfig(GROUP_ID, 'customers@0.10'))).toEqual({
      reason: 'allows_more', sourceId: 'customers@0.9', additions: [{ kind: 'limit_gone', field: 'legacy_max', label: 'Legacy' }],
    });
    expect(await settingsInUse(GROUP_ID, 'customers@0.10')).toMatchObject({ approvers: ['alice'], approvals: 1 });

    // Without a cap on it nothing the admin decided is lost.
    await setProfileConfig(GROUP_ID, 'customers@0.9', { approvers: ['alice'], caps: { discount_max: 10 } });
    expect(expectResolved(await resolveProfileConfig(GROUP_ID, 'customers@0.10')).config.caps).toEqual({ discount_max: { value: 10, kind: 'approval' } });
  });

  it('refuses to carry over automatically when the new version adds a field needing a value', async () => {
    await setProfileConfig(GROUP_ID, 'customers@0.9', { approvers: ['alice'] });
    mockMembers(['alice']);
    mockProfiles({
      'customers@0.9': profile('customers@0.9', {}),
      // 0.10 adds a brand-new bound field the 0.9 config has no opinion on.
      'customers@0.10': profile('customers@0.10', { discount_max: { type: 'number' } }),
    });

    const gap = expectGap(await resolveProfileConfig(GROUP_ID, 'customers@0.10'));

    expect(gap.reason).toBe('new_fields_need_values');
    expect(gap.sourceId).toBe('customers@0.9');
    expect(gap.newFields).toEqual(['discount_max']);
  });

  it('settings that name nobody are the word "off": nothing older comes back, for giving, for use, and in older versions', async () => {
    mockMembers(['old']);
    mockProfiles(Object.fromEntries(['0.5', '0.6', '0.7'].map((v) => [`customers@${v}`, profile(`customers@${v}`, {})])));
    await setProfileConfig(GROUP_ID, 'customers@0.5', { approvers: ['old'] });
    await setProfileConfig(GROUP_ID, 'customers@0.6', { approvers: [], grantors: [] });
    expect(expectGap(await resolveProfileConfig(GROUP_ID, 'customers@0.7'))).toEqual({ reason: 'no_older_config' });
    expect(areaIsOn(await settingsInUse(GROUP_ID, 'customers@0.7'))).toBe(false);
    expect(areaIsOn(expectResolved(await resolveProfileConfig(GROUP_ID, 'customers@0.5')).config)).toBe(false);
    // A mandate given under 0.5 while it was on is in use: 0.5 itself was never switched off.
    expect(areaIsOn(await settingsInUse(GROUP_ID, 'customers@0.5'))).toBe(true);
  });

  it('an older version is never more than the newest settings allow: people, approvers, count and caps; and never more than its own', async () => {
    const count = { type: 'number', unit: 'count', boundType: { kind: 'cumulative_count', window: 'daily' } } as never;
    const other = { type: 'number', unit: 'EUR', boundType: { kind: 'cumulative_sum', window: 'daily' } } as never;
    const access = { type: 'string', boundType: { kind: 'enum', values: ['all', 'some', 'none'] } } as never;
    mockMembers(['a', 'b', 'c', 'd']);
    mockProfiles({
      'customers@0.5': profile('customers@0.5', { x_max: count, y_max: count, z_max: count, access }),
      'customers@0.7': profile('customers@0.7', { x_max: count, y_max: count, z_max: other, access }),
    });
    await setProfileConfig(GROUP_ID, 'customers@0.5', { approvers: ['a', 'd'], grantors: ['a', 'b'], caps: { x_max: { value: 100, kind: 'hard' }, access: { value: 'some', kind: 'hard' }, z_max: { value: 7, kind: 'hard' } } });
    await setProfileConfig(GROUP_ID, 'customers@0.7', { approvers: ['c'], grantors: ['b', 'c'], approvals: 1, caps: { x_max: { value: 50, kind: 'hard' }, y_max: { value: 5, kind: 'hard' }, access: { value: 'all', kind: 'hard' } } });

    const r = expectResolved(await resolveProfileConfig(GROUP_ID, 'customers@0.5'));
    expect(r).toEqual({
      inheritedFrom: null, limitedBy: 'customers@0.7',
      config: {
        grantors: ['b'], approvers: ['c'], approvals: 1,
        caps: { x_max: { value: 50, kind: 'hard' }, y_max: { value: 5, kind: 'hard' }, access: { value: 'some', kind: 'hard' }, z_max: { value: 7, kind: 'hard' } },
      },
    });
    // The newest version itself and everything above it are not limited by anything.
    expect(expectResolved(await resolveProfileConfig(GROUP_ID, 'customers@0.7')).limitedBy).toBeUndefined();
    // "Everyone" on one side leaves the list of the other.
    await setProfileConfig(GROUP_ID, 'customers@0.7', { approvers: [], grantors: 'all' });
    expect(expectResolved(await resolveProfileConfig(GROUP_ID, 'customers@0.5')).config.grantors).toEqual(['a', 'b']);
  });

  it('a cap of the newest settings that an older version cannot keep: nothing is given under that version', async () => {
    const weekly = { type: 'number', unit: 'count', displayName: 'Per week', boundType: { kind: 'cumulative_count', window: 'weekly' } } as never;
    const monthly = { type: 'number', unit: 'count', displayName: 'Per week', boundType: { kind: 'cumulative_count', window: 'monthly' } } as never;
    const access = { type: 'string', boundType: { kind: 'enum', values: ['all', 'none'] } } as never;
    mockMembers(['a']);
    mockProfiles({
      'customers@0.5': profile('customers@0.5', {}),
      'customers@0.6': profile('customers@0.6', { week_max: monthly }),
      'customers@0.7': profile('customers@0.7', { week_max: weekly, access }),
    });
    for (const v of ['0.5', '0.6']) await setProfileConfig(GROUP_ID, `customers@${v}`, { approvers: ['a'] });
    await setProfileConfig(GROUP_ID, 'customers@0.7', { approvers: ['a'], caps: { week_max: { value: 3, kind: 'hard' } } });
    for (const v of ['0.5', '0.6']) { // the limit is missing there; it counts another window there
      expect(expectGap(await resolveProfileConfig(GROUP_ID, `customers@${v}`)), v).toEqual({ reason: 'cap_not_kept', newestId: 'customers@0.7', capLabels: ['Per week'] });
      expect(areaIsOn(await settingsInUse(GROUP_ID, `customers@${v}`)), v).toBe(true); // a mandate in use goes on
    }
    // A cap that allows everything takes nothing away, so there is nothing to keep.
    await setProfileConfig(GROUP_ID, 'customers@0.7', { approvers: ['a'], caps: { access: { value: 'all', kind: 'hard' } } });
    expect(expectResolved(await resolveProfileConfig(GROUP_ID, 'customers@0.5')).limitedBy).toBe('customers@0.7');
  });

  it('does not block on a field that already has a cap carried over from the source', async () => {
    await setProfileConfig(GROUP_ID, 'customers@0.9', {
      approvers: ['alice'],
      caps: { discount_max: 10 },
    });
    mockMembers(['alice']);
    mockProfiles({
      'customers@0.9': profile('customers@0.9', { discount_max: { type: 'number' } }),
      'customers@0.10': profile('customers@0.10', { discount_max: { type: 'number' } }),
    });

    const result = expectResolved(await resolveProfileConfig(GROUP_ID, 'customers@0.10'));

    expect(result.config).toEqual({ approvers: ['alice'], grantors: ['alice'], approvals: 1, caps: { discount_max: { value: 10, kind: 'approval' } } });
    expect(result.inheritedFrom).toBe('customers@0.9');
  });
});
