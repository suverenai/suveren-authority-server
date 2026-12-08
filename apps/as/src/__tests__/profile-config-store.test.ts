/**
 * Tests for profile-config-store:
 *   - getProfileConfig / setProfileConfig / deleteProfileConfig
 *   - deleteAllProfileConfigsForGroup
 *   - checkCaps / findOmittedHardCapField / effectiveCapKind / enumExceedsCap
 *     / isGrantor (TR5/TR6)
 */

import { describe, it, expect, beforeEach } from 'vitest';
import {
  getProfileConfig,
  setProfileConfig,
  deleteProfileConfig,
  deleteAllProfileConfigsForGroup,
  checkCaps,
  findOmittedHardCapField,
  effectiveCapKind,
  enumExceedsCap,
  isGrantor,
  resetProfileConfigStore,
  type ProfileConfig,
  type CapFieldShape,
} from '../lib/profile-config-store';

const NUM_FIELD: CapFieldShape = {};
const GATEKEEPER_FIELD: CapFieldShape = { enforcedBy: 'gatekeeper' };
const ENUM_FIELD: CapFieldShape = { boundType: { kind: 'enum', values: ['unlimited', 'none'] } };

beforeEach(async () => {
  await resetProfileConfigStore();
});

// ─── getProfileConfig / setProfileConfig ──────────────────────────────────────

describe('getProfileConfig', () => {
  it('returns null when no config is set', async () => {
    const result = await getProfileConfig('grp1', 'publish@0.4');
    expect(result).toBeNull();
  });

  it('returns the config after it is set, normalized (approvals defaults to 1, a bare cap number to kind "approval"; grantors stays unset)', async () => {
    await setProfileConfig('grp1', 'publish@0.4', { approvers: ['alice', 'bob'], caps: { post_daily_max: 5 } });
    const result = await getProfileConfig('grp1', 'publish@0.4');
    expect(result).toEqual({
      approvers: ['alice', 'bob'],
      approvals: 1,
      caps: { post_daily_max: { value: 5, kind: 'approval' } },
    });
  });

  it('replaces config on second set', async () => {
    await setProfileConfig('grp1', 'publish@0.4', { approvers: ['alice'] });
    await setProfileConfig('grp1', 'publish@0.4', { approvers: ['bob'], caps: { post_daily_max: 10 } });
    const result = await getProfileConfig('grp1', 'publish@0.4');
    expect(result!.approvers).toEqual(['bob']);
    expect(result!.caps).toEqual({ post_daily_max: { value: 10, kind: 'approval' } });
  });

  it('stores explicit grantors/approvals distinct from approvers (TR5)', async () => {
    await setProfileConfig('grp1', 'publish@0.4', {
      approvers: ['bob'],
      grantors: ['alice', 'bob', 'carol'],
      approvals: 2,
    });
    const result = await getProfileConfig('grp1', 'publish@0.4');
    expect(result).toEqual({ approvers: ['bob'], grantors: ['alice', 'bob', 'carol'], approvals: 2 });
  });

  it('grantors "all" round-trips', async () => {
    await setProfileConfig('grp1', 'publish@0.4', { approvers: ['bob'], grantors: 'all' });
    const result = await getProfileConfig('grp1', 'publish@0.4');
    expect(result!.grantors).toBe('all');
  });

  it('keeps configs for different profiles independent', async () => {
    await setProfileConfig('grp1', 'publish@0.4', { approvers: ['alice'] });
    await setProfileConfig('grp1', 'charge@0.4', { approvers: ['bob'] });
    const publish = await getProfileConfig('grp1', 'publish@0.4');
    const charge = await getProfileConfig('grp1', 'charge@0.4');
    expect(publish!.approvers).toEqual(['alice']);
    expect(charge!.approvers).toEqual(['bob']);
  });

  it('keeps configs for different groups independent', async () => {
    await setProfileConfig('grp1', 'publish@0.4', { approvers: ['alice'] });
    await setProfileConfig('grp2', 'publish@0.4', { approvers: ['bob'] });
    const g1 = await getProfileConfig('grp1', 'publish@0.4');
    const g2 = await getProfileConfig('grp2', 'publish@0.4');
    expect(g1!.approvers).toEqual(['alice']);
    expect(g2!.approvers).toEqual(['bob']);
  });
});

// ─── deleteProfileConfig ──────────────────────────────────────────────────────

describe('deleteProfileConfig', () => {
  it('removes a config', async () => {
    await setProfileConfig('grp1', 'publish@0.4', { approvers: ['alice'] });
    await deleteProfileConfig('grp1', 'publish@0.4');
    const result = await getProfileConfig('grp1', 'publish@0.4');
    expect(result).toBeNull();
  });

  it('is a no-op when config does not exist', async () => {
    // Should not throw
    await expect(deleteProfileConfig('grp1', 'nonexistent@0.4')).resolves.toBeUndefined();
  });
});

// ─── deleteAllProfileConfigsForGroup ─────────────────────────────────────────

describe('deleteAllProfileConfigsForGroup', () => {
  it('removes all configs for the specified group', async () => {
    await setProfileConfig('grp1', 'publish@0.4', { approvers: ['alice'] });
    await setProfileConfig('grp1', 'charge@0.4', { approvers: ['bob'] });
    await setProfileConfig('grp2', 'publish@0.4', { approvers: ['carol'] });

    await deleteAllProfileConfigsForGroup('grp1');

    expect(await getProfileConfig('grp1', 'publish@0.4')).toBeNull();
    expect(await getProfileConfig('grp1', 'charge@0.4')).toBeNull();
    // grp2 config must survive
    expect(await getProfileConfig('grp2', 'publish@0.4')).not.toBeNull();
  });
});

// ─── isGrantor (TR5) ───────────────────────────────────────────────────────────

describe('isGrantor', () => {
  it('"all" admits every userId', () => {
    const config: ProfileConfig = { approvers: [], grantors: 'all' };
    expect(isGrantor(config, 'anyone')).toBe(true);
  });

  it('an explicit list admits only its members', () => {
    const config: ProfileConfig = { approvers: [], grantors: ['alice'] };
    expect(isGrantor(config, 'alice')).toBe(true);
    expect(isGrantor(config, 'bob')).toBe(false);
  });

  it('falls back to approvers when grantors is absent (pre-TR5 data)', () => {
    const config: ProfileConfig = { approvers: ['alice'] };
    expect(isGrantor(config, 'alice')).toBe(true);
    expect(isGrantor(config, 'bob')).toBe(false);
  });
});

// ─── effectiveCapKind (TR5/TR6 forcing rules) ─────────────────────────────────

describe('effectiveCapKind', () => {
  const withApprovers: ProfileConfig = { approvers: ['alice'] };
  const noApprovers: ProfileConfig = { approvers: [] };

  it('honours the stored kind on an ordinary AS-enforced field', () => {
    expect(effectiveCapKind(withApprovers, NUM_FIELD, 'approval')).toBe('approval');
    expect(effectiveCapKind(withApprovers, NUM_FIELD, 'hard')).toBe('hard');
  });

  it('forces hard on a gatekeeper-enforced field regardless of the stored choice', () => {
    expect(effectiveCapKind(withApprovers, GATEKEEPER_FIELD, 'approval')).toBe('hard');
  });

  it('forces hard on an enum (capability switch) field regardless of the stored choice', () => {
    expect(effectiveCapKind(withApprovers, ENUM_FIELD, 'approval')).toBe('hard');
  });

  it('forces hard on every field when the config has no approvers', () => {
    expect(effectiveCapKind(noApprovers, NUM_FIELD, 'approval')).toBe('hard');
  });

  describe('v0.8: a cap on a cumulative bound is hard (protocol.md, Commitment Modes rule 7)', () => {
    const COUNT_FIELD: CapFieldShape = { boundType: { kind: 'cumulative_count', window: 'daily' } as never };
    const SUM_FIELD: CapFieldShape = { boundType: { kind: 'cumulative_sum', window: 'daily' } as never };
    const PER_TX_FIELD: CapFieldShape = { boundType: { kind: 'per_transaction', of: 'amount' } as never };

    it('forces hard on cumulative_count and cumulative_sum under v0.8', () => {
      expect(effectiveCapKind(withApprovers, COUNT_FIELD, 'approval', { v08: true })).toBe('hard');
      expect(effectiveCapKind(withApprovers, SUM_FIELD, 'approval', { v08: true })).toBe('hard');
    });

    it('keeps the stored kind on a per_transaction bound under v0.8', () => {
      expect(effectiveCapKind(withApprovers, PER_TX_FIELD, 'approval', { v08: true })).toBe('approval');
    });

    it('is unchanged for v0.7 (no option): cumulative approval caps still promote', () => {
      expect(effectiveCapKind(withApprovers, COUNT_FIELD, 'approval')).toBe('approval');
      expect(effectiveCapKind(withApprovers, SUM_FIELD, 'approval', { v08: false })).toBe('approval');
    });
  });
});

// ─── enumExceedsCap ────────────────────────────────────────────────────────────

describe('enumExceedsCap', () => {
  // Every shipped profile orders enum `values` permissive-first, restrictive
  // last (see this function's doc comment in profile-config-store.ts for the
  // full finding) — these tests pin THAT convention, not review.md's text.
  const values = ['unlimited', 'none'];

  it('a more permissive requested value exceeds a stricter cap', () => {
    expect(enumExceedsCap(values, 'none', 'unlimited')).toBe(true);
  });

  it('a value at or below the cap does not exceed it', () => {
    expect(enumExceedsCap(values, 'none', 'none')).toBe(false);
    expect(enumExceedsCap(values, 'unlimited', 'none')).toBe(false);
    expect(enumExceedsCap(values, 'unlimited', 'unlimited')).toBe(false);
  });

  it('an unknown value never exceeds (not this function\'s job to validate)', () => {
    expect(enumExceedsCap(values, 'none', 'bogus')).toBe(false);
    expect(enumExceedsCap(values, 'bogus', 'none')).toBe(false);
  });
});

// ─── checkCaps ─────────────────────────────────────────────────────────────────

describe('checkCaps', () => {
  it('returns no violations when config has no caps', () => {
    const config: ProfileConfig = { approvers: ['alice'] };
    expect(checkCaps(config, { post_daily_max: 100 }, {})).toEqual([]);
  });

  it('returns no violation when the bound is within (or equal to) the cap', () => {
    const config: ProfileConfig = { approvers: ['alice'], caps: { post_daily_max: { value: 10, kind: 'approval' } } };
    expect(checkCaps(config, { post_daily_max: 5 }, { post_daily_max: NUM_FIELD })).toEqual([]);
    expect(checkCaps(config, { post_daily_max: 10 }, { post_daily_max: NUM_FIELD })).toEqual([]);
  });

  it('flags a numeric violation with its EFFECTIVE kind (admin chose approval, no forcing rule applies)', () => {
    const config: ProfileConfig = { approvers: ['alice'], caps: { post_daily_max: { value: 5, kind: 'approval' } } };
    const result = checkCaps(config, { post_daily_max: 8 }, { post_daily_max: NUM_FIELD });
    expect(result).toEqual([{ field: 'post_daily_max', cap: 5, requested: 8, kind: 'approval' }]);
  });

  it('flags every violation, independently, across several fields', () => {
    const config: ProfileConfig = {
      approvers: ['alice'],
      caps: {
        post_daily_max: { value: 5, kind: 'approval' },
        post_monthly_max: { value: 20, kind: 'approval' },
      },
    };
    const result = checkCaps(
      config,
      { post_daily_max: 4, post_monthly_max: 25 },
      { post_daily_max: NUM_FIELD, post_monthly_max: NUM_FIELD },
    );
    expect(result).toEqual([{ field: 'post_monthly_max', cap: 20, requested: 25, kind: 'approval' }]);
  });

  it('ignores caps for bounds not present in requestedBounds (the "omitted" case is a different function)', () => {
    const config: ProfileConfig = { approvers: ['alice'], caps: { post_daily_max: { value: 5, kind: 'approval' } } };
    expect(checkCaps(config, { other_field: 999 }, { post_daily_max: NUM_FIELD })).toEqual([]);
  });

  it('an admin-chosen "approval" kind is overridden to "hard" on a gatekeeper-enforced field', () => {
    const config: ProfileConfig = { approvers: ['alice'], caps: { read_max_age_days: { value: 30, kind: 'approval' } } };
    const result = checkCaps(config, { read_max_age_days: 60 }, { read_max_age_days: GATEKEEPER_FIELD });
    expect(result).toEqual([{ field: 'read_max_age_days', cap: 30, requested: 60, kind: 'hard' }]);
  });

  it('an enum cap is always hard, and exceeded by a more permissive requested value', () => {
    const config: ProfileConfig = { approvers: ['alice'], caps: { read_access: { value: 'none', kind: 'approval' } } };
    const result = checkCaps(config, { read_access: 'unlimited' }, { read_access: ENUM_FIELD });
    expect(result).toEqual([{ field: 'read_access', cap: 'none', requested: 'unlimited', kind: 'hard' }]);
  });

  it('with no approvers at all, every cap is hard', () => {
    const config: ProfileConfig = { approvers: [], caps: { post_daily_max: { value: 5, kind: 'approval' } } };
    const result = checkCaps(config, { post_daily_max: 8 }, { post_daily_max: NUM_FIELD });
    expect(result).toEqual([{ field: 'post_daily_max', cap: 5, requested: 8, kind: 'hard' }]);
  });
});

// ─── findOmittedHardCapField ───────────────────────────────────────────────────

describe('findOmittedHardCapField', () => {
  it('flags a gatekeeper-enforced capped field the request does not mention at all', () => {
    const config: ProfileConfig = { approvers: ['alice'], caps: { read_max_age_days: { value: 30, kind: 'approval' } } };
    const result = findOmittedHardCapField(config, {}, { read_max_age_days: GATEKEEPER_FIELD });
    expect(result).toEqual({ field: 'read_max_age_days', cap: 30 });
  });

  it('does not flag it once the request sets it explicitly (checkCaps takes over from there)', () => {
    const config: ProfileConfig = { approvers: ['alice'], caps: { read_max_age_days: { value: 30, kind: 'approval' } } };
    const result = findOmittedHardCapField(config, { read_max_age_days: 10 }, { read_max_age_days: GATEKEEPER_FIELD });
    expect(result).toBeNull();
  });

  it('does not flag an omitted ORDINARY (non-gatekeeper) capped field — that is just unbounded, not a gap', () => {
    const config: ProfileConfig = { approvers: ['alice'], caps: { post_daily_max: { value: 5, kind: 'approval' } } };
    const result = findOmittedHardCapField(config, {}, { post_daily_max: NUM_FIELD });
    expect(result).toBeNull();
  });
});
