/**
 * The fail-safe for the default switch: a server that runs as ONE company (SUVEREN_MULTI_COMPANY off, the default)
 * refuses to start on a database that holds Personal workspaces. Only a server with several companies ever makes
 * one (lib/company-team.ts provisionWorkspace), so such a database belongs to a multi-company server that lost its
 * setting — serving it as one company would silently change how every existing account behaves (no Personal
 * workspace, no own teams, no sign-up). Refusing makes the missing setting visible instead.
 *
 * A fresh install has no groups at all and starts. A database without the `groups` table yet (before the first
 * migration) counts as empty. Any other database error is passed on: the caller decides (see callers).
 *
 * Called at start: src/instrumentation.ts register() (next start, next dev, Vercel cold start) and
 * src/selfhost/boot.ts migrateAtStart() (the image, after migrations).
 */
import { sql } from 'kysely';
import { getDb, type Executor } from './db';
import { multiCompanyNow } from './settings';

export const MULTI_COMPANY_DATA_MESSAGE = (n: number): string =>
  `[AS] Refusing to start: this database holds ${n} Personal workspace${n === 1 ? '' : 's'}, which only a server ` +
  'with several companies makes, but SUVEREN_MULTI_COMPANY is off (the default is one company). ' +
  'If this server hosts several companies, set SUVEREN_MULTI_COMPANY=on. Nothing was changed.';

/** The refusal, so a caller can tell it from a database error. */
export class CompanyModeMismatchError extends Error {}

/** Throws CompanyModeMismatchError when one-company mode meets Personal workspaces; resolves otherwise. */
export async function assertCompanyModeMatchesData(db: Executor): Promise<void> {
  if (multiCompanyNow()) return;
  let n: number;
  try {
    const { rows } = await sql<{ n: number }>`select count(*)::int as n from groups where is_personal = true`.execute(db);
    n = rows[0]?.n ?? 0;
  } catch (err) {
    // 42P01 undefined_table: no schema yet, so no data either.
    if ((err as { code?: string }).code === '42P01') return;
    throw err;
  }
  if (n > 0) throw new CompanyModeMismatchError(MULTI_COMPANY_DATA_MESSAGE(n));
}

/**
 * At process start (src/instrumentation.ts register()): a mismatch exits like a configuration error. Skipped without
 * a database setting and during a build. A database that cannot be reached here is logged and left to the requests,
 * which fail on it visibly anyway: this check is about a missing setting, not about an outage.
 */
export async function checkCompanyModeAtStart(): Promise<void> {
  if (!process.env.SUVEREN_DB_URL || process.env.NEXT_PHASE === 'phase-production-build') return;
  try {
    await assertCompanyModeMatchesData(getDb());
  } catch (err) {
    const msg = (err as Error).message;
    if (err instanceof CompanyModeMismatchError) {
      console.error(msg);
      process.exit(1);
      return;
    }
    console.error(`[AS] Could not check the company mode against the database at start: ${msg}`);
  }
}
