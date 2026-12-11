/**
 * The start-up checks, run as a BUILD step on Vercel (scripts/check-settings-at-build.mjs): a Vercel build has the
 * target environment's settings, so a deployment that lacks one fails at build and the deployment before it keeps
 * serving, instead of being promoted and refusing every request at start.
 *
 *  1. lib/config.ts validateConfig, as in production;
 *  2. the company-mode fail-safe (lib/company-mode-guard.ts) against the database, when SUVEREN_DB_URL is set. A
 *     database that cannot be reached from the build is reported and not counted: the running server checks again.
 */
import { validateConfig } from '../lib/config';
import { assertCompanyModeMatchesData, CompanyModeMismatchError } from '../lib/company-mode-guard';
import { closeDb, getDb } from '../lib/db';

export async function checkSettingsAtBuild(): Promise<{ ok: boolean; lines: string[] }> {
  const lines: string[] = [];
  try {
    validateConfig();
  } catch (err) {
    return { ok: false, lines: [(err as Error).message] };
  }
  if (process.env.SUVEREN_DB_URL) {
    try {
      await assertCompanyModeMatchesData(getDb());
    } catch (err) {
      if (err instanceof CompanyModeMismatchError) return { ok: false, lines: [err.message] };
      lines.push(`[AS] The build could not reach the database to check the company mode (the server checks it at start): ${(err as Error).message}`);
    } finally {
      await closeDb().catch(() => undefined);
    }
  }
  return { ok: true, lines };
}
