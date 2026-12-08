/**
 * Backfill for API key retirement (temp/api-key-retire-plan.md, 2d). Marks `users.api_key_retired_at` for every
 * account that has a device chain AND a dashboard passkey and is not marked yet. Run once after deploy, once the
 * switch SUVEREN_API_KEY_RETIRE is on. Never touches `api_key_hash`; to undo one account, set the column to null.
 *
 * DRY-RUN BY DEFAULT: it only counts. `--apply` writes the mark and ends the browser and gateway sessions the key
 * opened (the same two steps approveRegistration takes for a new passkey).
 *
 * Prints COUNTS ONLY: never an email, a name, an id or a key. Connects via SUVEREN_DB_URL; point it at the database
 * you mean to change, and read the counts before `--apply`.
 *
 *   npx tsx scripts/backfill-api-key-retire.ts            # dry-run
 *   npx tsx scripts/backfill-api-key-retire.ts --apply
 */
import { sql } from 'kysely';
import { getDb, closeDb } from '../src/lib/db';

export interface BackfillCounts { eligible: number; alreadyMarked: number; marked: number; sessionsEnded: number }

export async function backfillApiKeyRetire(apply: boolean, now: number = Math.floor(Date.now() / 1000)): Promise<BackfillCounts> {
  const db = getDb();
  const eligibleSql = sql`
    select u.id from users u
    where u.api_key_retired_at is null
      and exists (select 1 from device_chain_entries c where c.user_id = u.id)
      and exists (select 1 from passkeys p where p.user_id = u.id and p.kind = 'dashboard')
  `;
  const { rows: marked } = await sql<{ n: string }>`select count(*)::text as n from users where api_key_retired_at is not null`.execute(db);
  const { rows: eligible } = await sql<{ n: string }>`select count(*)::text as n from (${eligibleSql}) e`.execute(db);
  const counts: BackfillCounts = { eligible: Number(eligible[0].n), alreadyMarked: Number(marked[0].n), marked: 0, sessionsEnded: 0 };
  if (!apply) return counts;
  await db.transaction().execute(async (trx) => {
    const ended = await sql`
      delete from sessions where kind in ('browser', 'gateway') and (opened_by = 'apikey' or opened_by is null)
        and user_id in (${eligibleSql}) returning token
    `.execute(trx);
    counts.sessionsEnded = ended.rows.length;
    const set = await sql`update users set api_key_retired_at = ${now} where id in (${eligibleSql}) returning id`.execute(trx);
    counts.marked = set.rows.length;
  });
  return counts;
}

function isDirectInvocation(): boolean {
  return (process.argv[1] ?? '').split('/').pop() === 'backfill-api-key-retire.ts';
}

async function cli() {
  const { loadEnvConfig } = await import('@next/env');
  loadEnvConfig(process.cwd());
  const apply = process.argv.includes('--apply');
  const c = await backfillApiKeyRetire(apply);
  console.log(apply ? 'APPLIED' : 'DRY-RUN (nothing written; pass --apply to write)');
  console.log(`accounts with a chain and a dashboard passkey, not marked yet: ${c.eligible}`);
  console.log(`accounts already marked: ${c.alreadyMarked}`);
  if (apply) console.log(`marked now: ${c.marked}; browser/gateway sessions ended: ${c.sessionsEnded}`);
}

if (isDirectInvocation()) {
  cli().then(() => closeDb()).catch((e) => { console.error(e instanceof Error ? e.message : 'failed'); process.exit(1); });
}
