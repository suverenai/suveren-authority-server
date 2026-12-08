import { describe, it, expect } from 'vitest';
import { compareVersionsDesc, latestVersionPerProfile } from '@/lib/profile-versions';

const ids = (xs: { id: string }[]) => xs.map((x) => x.id);

describe('latestVersionPerProfile', () => {
  it('compares versions numerically: 0.10 beats 0.9', () => {
    expect(compareVersionsDesc('0.10', '0.9')).toBeLessThan(0);
    const out = latestVersionPerProfile([
      { id: 'github.com/a/deploy@0.9' },
      { id: 'github.com/a/deploy@0.10' },
      { id: 'github.com/a/deploy@0.2' },
    ]);
    expect(ids(out)).toEqual(['github.com/a/deploy@0.10']);
  });

  it('keeps a profile with a single version', () => {
    const out = latestVersionPerProfile([{ id: 'github.com/a/email@0.4' }]);
    expect(ids(out)).toEqual(['github.com/a/email@0.4']);
  });

  it('keeps the same name in different repos separate', () => {
    const out = latestVersionPerProfile([
      { id: 'github.com/a/deploy@0.3' },
      { id: 'github.com/b/deploy@0.1' },
      { id: 'github.com/a/deploy@0.4' },
    ]);
    expect(ids(out)).toEqual(['github.com/b/deploy@0.1', 'github.com/a/deploy@0.4']);
  });

  it('preserves input order and handles empty input', () => {
    expect(latestVersionPerProfile([])).toEqual([]);
    const out = latestVersionPerProfile([
      { id: 'r/z@1.0' },
      { id: 'r/a@0.1' },
      { id: 'r/a@0.2' },
    ]);
    expect(ids(out)).toEqual(['r/z@1.0', 'r/a@0.2']);
  });
});
