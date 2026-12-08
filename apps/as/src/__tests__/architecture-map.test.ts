/**
 * The architecture map must match reality.
 *
 * `docs/architecture.md` exists so a session navigates to the actual code
 * instead of reasoning from memory. A map that drifts is worse than none: it
 * becomes a confident source of wrong assumptions, which is the exact failure
 * it was written to prevent.
 *
 * Runs the validator as part of the suite so drift fails a build rather than
 * misleading someone months later. Sibling repos are separate checkouts — in CI
 * only this one is present, so references into the gateway or hap-core are
 * skipped rather than failed.
 */
import { describe, it, expect } from 'vitest';
import { execFileSync } from 'node:child_process';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
// apps/as/src/__tests__ → apps/as → apps → suveren-as → docs (workspace shell, split-plan Commit B)
const CHECKER = join(HERE, '..', '..', '..', '..', 'docs', 'check-architecture.mjs');

describe('docs/architecture.md', () => {
  it('names only files and symbols that still exist', () => {
    let output = '';
    expect(() => {
      output = execFileSync(process.execPath, [CHECKER], { encoding: 'utf8' });
    }, 'architecture.md is out of date — fix the map, the code is right').not.toThrow();

    expect(output).toContain('checks out');
  });
});
