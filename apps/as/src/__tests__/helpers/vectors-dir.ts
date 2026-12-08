/**
 * Locates the HAP spec checkout the conformance vectors live in — same
 * resolution the architecture checker uses (docs/check-architecture.mjs):
 * this repo's own root is found from THIS file's location, and the sibling
 * spec checkout resolves under `HAP_WORKSPACE_ROOT` (env var, defaults to
 * this repo root's parent — correct for a normal sibling checkout
 * `HAP/suveren-as` + `HAP/content`; overridable when this repo is checked
 * out somewhere that default does not reach siblings from, e.g. a worktree
 * under `HAP/temp/<name>`).
 *
 * Mirrors hap-core's own `test/vectors/_spec-dir.ts` on purpose — the vector
 * file is normative data neither package may hold a second copy of
 * (vectors/README.md -> Provenance), so both packages locate the same
 * checkout the same way.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join, dirname } from 'node:path';

// This file's directory: apps/as/src/__tests__/helpers. Repo root is 5 hops
// up (helpers -> __tests__ -> src -> as -> apps -> repo root) — same walk
// architecture-map.test.ts uses from one level higher (__tests__, 4 hops).
const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', '..', '..');
const WORKSPACE_ROOT = process.env.HAP_WORKSPACE_ROOT || join(REPO_ROOT, '..');

// HAP_SPEC_DIR names the spec's content/ folder directly (CI checks the spec
// repo out on its own; same variable hap-core's tests use).
export const VECTORS_DIR = join(process.env.HAP_SPEC_DIR || join(WORKSPACE_ROOT, 'content'), '0.7', 'vectors');
export const REQUIRED_REFUSALS_PATH = join(VECTORS_DIR, 'required-refusals.json');

export const haveVectors = existsSync(REQUIRED_REFUSALS_PATH);

/**
 * In CI, a missing spec checkout is a setup bug, not "nothing to test
 * here" — fail loudly rather than silently passing on zero rows. Locally,
 * warn and let the caller decide (this repo's CI always has the checkout;
 * a worktree without HAP_WORKSPACE_ROOT set is the one case this warns
 * about rather than failing, same as the architecture checker treats an
 * absent sibling as "skipped" rather than "wrong").
 */
export function requireVectors(): void {
  if (haveVectors) return;
  if (process.env.CI) {
    throw new Error(
      `CONFORMANCE VECTORS NOT FOUND at ${REQUIRED_REFUSALS_PATH} — in CI this is a setup failure, not a skip.`,
    );
  }
  // eslint-disable-next-line no-console
  console.warn(
    `\n${'='.repeat(78)}\n!! CONFORMANCE VECTORS NOT FOUND at ${REQUIRED_REFUSALS_PATH} — these tests are SKIPPED.\n` +
      '!! Set HAP_SPEC_DIR (the spec\'s content/ folder) or HAP_WORKSPACE_ROOT, or restore the sibling content/ checkout.\n' +
      `${'='.repeat(78)}\n`,
  );
}
