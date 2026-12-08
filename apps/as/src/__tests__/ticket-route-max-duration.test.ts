/**
 * The ticket route may read a profile's history from GitHub (15 s overall) before it checks anything. On the platform the
 * default function limit is shorter than that, so the route must raise its own, as proposals/route.ts does. Next reads
 * this constant from the source text, so the source text is what is checked.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const limit = (rel: string): number | null => {
  const src = readFileSync(join(__dirname, '..', 'app', 'api', rel, 'route.ts'), 'utf8');
  const m = /^export const maxDuration = (\d+);/m.exec(src);
  return m ? Number(m[1]) : null;
};

describe('function time limit', () => {
  it('the ticket route allows 30 s, like the proposals route', () => {
    expect(limit('as/ticket')).toBe(30);
    expect(limit('proposals')).toBe(30);
  });
});
