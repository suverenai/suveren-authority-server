/**
 * The start-up checks, run as a BUILD step on Vercel (scripts/check-settings-at-build.mjs): a Vercel build has the
 * target environment's settings, so a deployment that lacks one fails at build and the deployment before it keeps
 * serving, instead of being promoted and refusing every request at start.
 *
 * Production (VERCEL_ENV=production):
 *  1. every production setting check (lib/config.ts productionConfigProblems), the database setting included;
 *  2. the company-mode fail-safe (lib/company-mode-guard.ts) against the database. A database that cannot be reached
 *     from the build is reported and not counted: the running server checks again.
 * Any other Vercel build (a preview) has no database of its own: the same setting checks without the database
 * setting, and no fail-safe; one line says so.
 */
import { logEditionDeprecationOnce } from '../lib/settings';
import { productionConfigProblems } from '../lib/config';
import { assertCompanyModeMatchesData, CompanyModeMismatchError } from '../lib/company-mode-guard';
import { closeDb, getDb } from '../lib/db';

const REFUSAL = '[AS] Refusing to start — invalid configuration:\n';

export async function checkSettingsAtBuild(vercelEnv: string | undefined): Promise<{ ok: boolean; lines: string[] }> {
  const production = vercelEnv === 'production';
  logEditionDeprecationOnce();
  const problems = productionConfigProblems({ database: production });
  if (problems.length > 0) return { ok: false, lines: [REFUSAL + problems.map((p) => `  - ${p}`).join('\n')] };
  if (!production) {
    return { ok: true, lines: [`[AS] Not a production build (VERCEL_ENV=${vercelEnv ?? 'unset'}): settings checked without the database; the company-mode check against the database runs for production builds only.`] };
  }
  const lines: string[] = [];
  try {
    await assertCompanyModeMatchesData(getDb());
  } catch (err) {
    if (err instanceof CompanyModeMismatchError) return { ok: false, lines: [err.message] };
    lines.push(`[AS] The build could not reach the database to check the company mode (the server checks it at start): ${(err as Error).message}`);
  } finally {
    await closeDb().catch(() => undefined);
  }
  return { ok: true, lines };
}
