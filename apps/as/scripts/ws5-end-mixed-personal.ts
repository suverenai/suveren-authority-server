/**
 * WS5 — end every mixed account's Personal mandates/proposals at rollout.
 *
 * Work-plan "Added 2026-10-11 — an account is Personal OR in one team",
 * step WS5: "for every account in an active team, revoke its Personal
 * mandates and reject its Personal pending proposals, via the same code
 * path as 3 [applyMemberSideEffects]."
 *
 * WHEN TO RUN: right after the AS deploy that carries WS0–WS2 (decisions
 * 1–7), per the brief's ordering — this closes the gap for accounts that
 * were already active in a team BEFORE Personal-pause existed, so their
 * Personal mandates/proposals never got ended by the join/create routes
 * (which only apply decision 3 going forward, at the moment of joining or
 * creating). Not run by the implementing agent — the operator runs it.
 *
 * WHAT IT REPORTS (dry run, the default): one line per mixed account —
 * userId only, never an email — with how many live Personal mandates and
 * pending Personal proposals it has, then totals.
 *
 * WHAT IT WRITES (--apply): for each mixed account, calls
 * `applyMemberSideEffects(personalGroup.id, userId, reason)` — the exact
 * mechanism decision 3 and the join/create routes already use. Idempotent:
 * revocation is first-write-wins and a rejected proposal cannot be rejected
 * again, so a second run finds nothing left to do and reports zero writes.
 *
 * Usage:
 *
 *   # First time: pull Vercel Postgres credentials into .env.local
 *   vercel env pull .env.local
 *
 *   # Dry run (prints counts, changes nothing) — exit 0
 *   npx tsx scripts/ws5-end-mixed-personal.ts
 *
 *   # Apply — exit 0 only if every write succeeded
 *   npx tsx scripts/ws5-end-mixed-personal.ts --apply
 */

import { getAllGroups, getGroupMembers, getPersonalGroup, memberStatus } from '../src/lib/groups-store';
import { summarizePersonalEnding } from '../src/lib/active-workspace';
import { applyMemberSideEffects } from '../src/lib/member-side-effects';

export interface AccountReport {
  userId: string;
  teamGroupId: string;
  teamGroupName: string;
  personalMandates: number;
  pendingPersonalProposals: number;
  /** Set on --apply: what was actually revoked/rejected (may be less than
   * the counts above if something changed between the scan and the write,
   * or 0/0 on a re-run — idempotent). */
  applied?: { mandatesRevoked: number; proposalsRejected: number };
}

export interface MigrationResult {
  teamGroupsScanned: number;
  accountsScanned: number;
  mixedAccounts: AccountReport[];
  totalPersonalMandates: number;
  totalPendingProposals: number;
}

export interface MigrationOptions {
  apply: boolean;
  log?: (line: string) => void;
}

/**
 * Every userId with an ACTIVE membership in a non-personal group, paired
 * with that group. Decision 1's singleton-team invariant means this is at
 * most one team per user, so no de-duplication is needed beyond "active".
 */
async function findActiveTeamAccounts(): Promise<Array<{ userId: string; groupId: string; groupName: string }>> {
  const groups = await getAllGroups();
  const result: Array<{ userId: string; groupId: string; groupName: string }> = [];
  for (const group of groups) {
    if (group.isPersonal) continue;
    const members = await getGroupMembers(group.id);
    for (const m of members) {
      if (memberStatus(m) !== 'active') continue;
      result.push({ userId: m.userId, groupId: group.id, groupName: group.name });
    }
  }
  return result;
}

export async function runMigration(opts: MigrationOptions): Promise<MigrationResult> {
  const log = opts.log ?? ((line: string) => console.log(line));

  const accounts = await findActiveTeamAccounts();
  log(`Scanned ${accounts.length} active team membership(s).`);
  log('');
  log('─'.repeat(78));

  const mixedAccounts: AccountReport[] = [];
  let totalPersonalMandates = 0;
  let totalPendingProposals = 0;

  for (const acct of accounts) {
    const { personalMandates, pendingPersonalProposals } = await summarizePersonalEnding(acct.userId);
    if (personalMandates.length === 0 && pendingPersonalProposals === 0) continue;

    const report: AccountReport = {
      userId: acct.userId,
      teamGroupId: acct.groupId,
      teamGroupName: acct.groupName,
      personalMandates: personalMandates.length,
      pendingPersonalProposals,
    };

    log(
      `[MIXED] ${acct.userId}  (team: "${acct.groupName}")  ` +
        `personalMandates=${report.personalMandates}  pendingPersonalProposals=${report.pendingPersonalProposals}`,
    );

    if (opts.apply) {
      const personal = await getPersonalGroup(acct.userId);
      if (personal) {
        const counts = await applyMemberSideEffects(
          personal.id,
          acct.userId,
          `WS5 migration: account is active in team "${acct.groupName}"`,
        );
        report.applied = { mandatesRevoked: counts.mandatesRevoked, proposalsRejected: counts.proposalsRejected };
        log(`        ended: mandates=${counts.mandatesRevoked}  proposals=${counts.proposalsRejected}`);
      }
    }

    mixedAccounts.push(report);
    totalPersonalMandates += report.personalMandates;
    totalPendingProposals += report.pendingPersonalProposals;
  }

  log('─'.repeat(78));
  log(`  accounts scanned      : ${accounts.length}`);
  log(`  mixed accounts        : ${mixedAccounts.length}`);
  log(`  total Personal mandates to end  : ${totalPersonalMandates}`);
  log(`  total pending Personal proposals : ${totalPendingProposals}`);
  log('');

  return {
    teamGroupsScanned: new Set(accounts.map((a) => a.groupId)).size,
    accountsScanned: accounts.length,
    mixedAccounts,
    totalPersonalMandates,
    totalPendingProposals,
  };
}

// ─── CLI shim ──────────────────────────────────────────────────────────────

function isDirectInvocation(): boolean {
  if (!process.argv[1]) return false;
  const basename = process.argv[1].split('/').pop() ?? '';
  return basename === 'ws5-end-mixed-personal.ts';
}

async function cli() {
  const { loadEnvConfig } = await import('@next/env');
  loadEnvConfig(process.cwd());

  const apply = process.argv.slice(2).includes('--apply');

  console.log('━'.repeat(78));
  console.log('  suveren-as WS5 — end mixed accounts\' Personal mandates/proposals');
  console.log('━'.repeat(78));
  console.log(
    apply
      ? '  Mode: APPLY — every mixed account\'s Personal mandates are revoked, proposals rejected'
      : '  Mode: DRY RUN — no changes will be made\n  Pass --apply to write.',
  );

  const url = process.env.SUVEREN_DB_URL;
  if (url) {
    try {
      console.log(`  Target: ${new URL(url).host}`);
    } catch {
      console.log(`  Target: ${url}`);
    }
  }
  console.log('');

  const { pingStore } = await import('../src/lib/db');
  if (!(await pingStore())) {
    console.error('  ERROR: No Postgres configured or reachable.');
    console.error('  Set SUVEREN_DB_URL, or: vercel env pull .env.local');
    process.exit(1);
    return;
  }

  await runMigration({ apply });

  console.log('━'.repeat(78));
  console.log(apply ? '  Migration complete.' : '  Dry run complete. Re-run with --apply to write.');
  console.log('━'.repeat(78));

  process.exit(0);
}

if (isDirectInvocation()) {
  cli().catch((err) => {
    console.error('Migration script failed:', err);
    process.exit(1);
  });
}
