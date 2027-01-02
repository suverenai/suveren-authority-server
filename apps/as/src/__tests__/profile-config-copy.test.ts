import { describe, it, expect } from 'vitest';
import { pickCopySource, planCopy } from '@/lib/profile-config-copy';

const D = 'github.com/a/deploy';
const cfg = (approvers: string[], caps?: Record<string, number>) => ({
  approvers,
  ...(caps ? { caps: Object.fromEntries(Object.entries(caps).map(([k, v]) => [k, { value: v, kind: 'approval' as const }])) } : {}),
});

describe('pickCopySource', () => {
  it('picks the nearest older configured version, skipping unconfigured ones', () => {
    const configs = {
      [`${D}@0.6`]: cfg(['u1']),
      [`${D}@0.7`]: cfg(['u2']),
      [`${D}@0.8`]: null,
      [`${D}@0.9`]: null,
      [`${D}@0.10`]: null,
    };
    expect(pickCopySource(`${D}@0.10`, configs)).toBe(`${D}@0.7`);
  });

  it('settings that name nobody are the word "off": nothing older is offered past them', () => {
    const configs = { [`${D}@0.5`]: cfg(['u1']), [`${D}@0.6`]: { approvers: [], grantors: [] }, [`${D}@0.7`]: null };
    expect(pickCopySource(`${D}@0.7`, configs)).toBeNull();
  });

  it('compares numerically: 0.9 is older than 0.10, never the other way round', () => {
    const configs = { [`${D}@0.9`]: cfg(['u1']), [`${D}@0.10`]: null };
    expect(pickCopySource(`${D}@0.10`, configs)).toBe(`${D}@0.9`);
    const reversed = { [`${D}@0.9`]: null, [`${D}@0.10`]: cfg(['u1']) };
    expect(pickCopySource(`${D}@0.9`, reversed)).toBeNull(); // 0.10 is newer, not a source
  });

  it('no older config → no button', () => {
    expect(pickCopySource(`${D}@0.10`, { [`${D}@0.9`]: null, [`${D}@0.10`]: null })).toBeNull();
    expect(pickCopySource(`${D}@0.10`, { [`${D}@0.10`]: null })).toBeNull();
  });

  it('no button when the target already has approvers', () => {
    expect(pickCopySource(`${D}@0.10`, { [`${D}@0.9`]: cfg(['u1']), [`${D}@0.10`]: cfg(['u2']) })).toBeNull();
  });

  it('the newest settings are the source, also when they name only who may give and no approver', () => {
    const older = cfg(['u1']);
    for (const newest of [{ approvers: [], grantors: ['u2'] }, { approvers: [], grantors: 'all' as const }]) {
      expect(pickCopySource(`${D}@0.7`, { [`${D}@0.5`]: older, [`${D}@0.6`]: newest })).toBe(`${D}@0.6`);
      expect(pickCopySource(`${D}@0.7`, { [`${D}@0.6`]: older, [`${D}@0.7`]: newest })).toBeNull(); // the target has settings of its own
    }
    // Names an approver but an empty list of people who may give: still the newest settings, nothing older replaces them.
    expect(pickCopySource(`${D}@0.7`, { [`${D}@0.5`]: older, [`${D}@0.6`]: { approvers: ['u2'], grantors: [] } })).toBe(`${D}@0.6`);
  });

  it('button when the target has caps but no approvers', () => {
    const configs = { [`${D}@0.9`]: cfg(['u1']), [`${D}@0.10`]: cfg([], { x: 1 }) };
    expect(pickCopySource(`${D}@0.10`, configs)).toBe(`${D}@0.9`);
  });

  it('never crosses profiles: same name in another repo is a different profile', () => {
    const configs = { 'github.com/b/deploy@0.9': cfg(['u1']), [`${D}@0.10`]: null };
    expect(pickCopySource(`${D}@0.10`, configs)).toBeNull();
  });
});

describe('planCopy', () => {
  const num = { type: 'number' };
  const str = { type: 'string' };

  it('copies caps for fields that still exist; lists dropped and new cap fields', () => {
    const plan = planCopy(
      cfg(['u1', 'u2'], { deploy_daily_max: 5, keep_max: 3 }),
      { deploy_daily_max: num, keep_max: num, rollback_allowed: str },
      { release_daily_max: num, keep_max: num, rollback_allowed: str },
      ['u1', 'u2'],
    );
    expect(plan.approvers).toEqual(['u1', 'u2']);
    expect(plan.caps).toEqual({ keep_max: { value: 3, kind: 'approval' } });
    expect(plan.droppedCaps).toEqual([{ field: 'deploy_daily_max', value: 5, reason: 'missing' }]);
    expect(plan.newFields).toEqual(['release_daily_max']); // string fields are not cap fields
  });

  it('drops a cap whose field is no longer a number', () => {
    const plan = planCopy(cfg(['u1'], { limit: 7 }), { limit: num }, { limit: str }, ['u1']);
    expect(plan.caps).toEqual({});
    expect(plan.droppedCaps).toEqual([{ field: 'limit', value: 7, reason: 'type_mismatch' }]);
  });

  it('copies approvers as-is but leaves out people who left the team', () => {
    const plan = planCopy(cfg(['u1', 'gone', 'u3']), {}, {}, ['u1', 'u3']);
    expect(plan.approvers).toEqual(['u1', 'u3']);
    expect(plan.droppedApprovers).toEqual(['gone']);
  });
});
