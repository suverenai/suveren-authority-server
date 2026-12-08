/**
 * PE8 — strip legacy plaintext from terminal proposals.
 *
 * temp/briefs/pe1-encryption-brief.md, decision 9 (release order): AS accepts
 * both forms -> gateway encrypts -> AS requires encryption
 * (`SUVEREN_PROPOSALS_REQUIRE_ENCRYPTED=1`) -> **this script**. Run it last,
 * once production has been on the encrypted flow for a while: everything
 * created after the flip already stores `content_ciphertext`/`content_keys`
 * instead of readable `tool_args`, but rows created BEFORE the flip (and any
 * row a legacy gateway still wrote) still carry readable plaintext. Once such
 * a row reaches a terminal state (`executed` or `rejected`) that plaintext is
 * no longer operationally needed on this server — the gateway's own local
 * execution-log/archive is the source of truth for "what was done" display
 * (docs/architecture.md §3.4), and `content_hash` already lets anyone holding
 * the original content verify it independently.
 *
 * WHAT IT TOUCHES: only legacy plaintext columns — `tool_args`, and the
 * plaintext `note` key inside `rejected_by`/`approver_rejected_by`. An
 * encrypted row's `content_ciphertext`/`content_keys`/`note_encrypted` are
 * already opaque to this server and are never touched by this script.
 * `content_hash` is never touched either — stripping it would make the row
 * impossible to match by fingerprint ever again.
 *
 * WHAT IT REPORTS (dry run, the default): a single count — how many
 * proposals currently have readable plaintext in a terminal state. No
 * per-row listing: a tool_args value is exactly the content PE1 exists to
 * keep this server from reading, so this script does not print it, print its
 * id in a way that invites looking it up, or print anything per-row at all.
 *
 * WHAT IT WRITES (--apply): nulls `tool_args` and strips the `note` key from
 * `rejected_by`/`approver_rejected_by` for every matching row, in one bulk
 * UPDATE. Idempotent: a second run matches nothing (tool_args is already
 * null, neither note key is present) and reports zero.
 *
 * Usage:
 *
 *   # First time: pull Vercel Postgres credentials into .env.local
 *   vercel env pull .env.local
 *
 *   # Dry run (prints the count, changes nothing) — exit 0
 *   npx tsx scripts/pe8-strip-proposal-plaintext.ts
 *
 *   # Apply — exit 0 only if the write succeeded
 *   npx tsx scripts/pe8-strip-proposal-plaintext.ts --apply
 */

import { countLegacyPlaintextProposals, stripLegacyPlaintext } from '../src/lib/proposal-store';

export interface Pe8Result {
  eligible: number;
  stripped?: number;
}

export interface Pe8Options {
  apply: boolean;
  log?: (line: string) => void;
}

export async function runPe8Cleanup(opts: Pe8Options): Promise<Pe8Result> {
  const log = opts.log ?? ((line: string) => console.log(line));

  const eligible = await countLegacyPlaintextProposals();
  log(`Proposals with readable plaintext remaining in a terminal state (executed|rejected): ${eligible}`);

  if (!opts.apply) {
    return { eligible };
  }

  const stripped = await stripLegacyPlaintext();
  log(`Stripped: ${stripped}`);
  return { eligible, stripped };
}

// ─── CLI shim ──────────────────────────────────────────────────────────────

function isDirectInvocation(): boolean {
  if (!process.argv[1]) return false;
  const basename = process.argv[1].split('/').pop() ?? '';
  return basename === 'pe8-strip-proposal-plaintext.ts';
}

async function cli() {
  const { loadEnvConfig } = await import('@next/env');
  loadEnvConfig(process.cwd());

  const apply = process.argv.slice(2).includes('--apply');

  console.log('━'.repeat(78));
  console.log('  suveren-as PE8 — strip legacy plaintext from terminal proposals');
  console.log('━'.repeat(78));
  console.log(
    apply
      ? '  Mode: APPLY — readable tool_args/note on executed|rejected proposals will be nulled'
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

  await runPe8Cleanup({ apply });

  console.log('━'.repeat(78));
  console.log(apply ? '  Done.' : '  Dry run complete. Re-run with --apply to write.');
  console.log('━'.repeat(78));

  process.exit(0);
}

if (isDirectInvocation()) {
  cli().catch((err) => {
    console.error('PE8 cleanup script failed:', err);
    process.exit(1);
  });
}
