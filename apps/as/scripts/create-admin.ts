/**
 * First-admin bootstrap (a step of a self-hosted install).
 *
 * Admins are `ADMIN_USER_IDS` — an env var this AS already reads (auth.ts
 * `requireAdmin`). There is no separate admin-role storage to create (the
 * Postgres-migration lane owns the store modules; this script only calls
 * their existing exported functions — the same ones POST /api/auth/register
 * and POST /api/auth/generate-key already use, so a bootstrapped admin is
 * indistinguishable from one who registered normally and then had its id
 * added to ADMIN_USER_IDS by hand).
 *
 * This script:
 *   1. creates a user via registerUser() (the same function the register
 *      route calls),
 *   2. generates its API key via generateApiKey() (the same function
 *      POST /api/auth/generate-key calls),
 *   3. prints the user id and the plain API key ONCE — it is hashed before
 *      storage and unrecoverable after this, exactly like every other
 *      account's key,
 *   4. tells the operator to add the id to ADMIN_USER_IDS and restart.
 *
 * Usage:
 *   npx tsx scripts/create-admin.ts --name "Ops" --email ops@example.com
 *
 * Refuses (exit 1) if the email is already registered — rerunning this is
 * not how you get a fresh key for an existing account; use the admin UI's
 * "Send Login" (POST /api/admin/users/:id/send-login) instead once at least
 * one admin exists.
 */

import { MEMBER_CLI } from '../src/lib/member-texts';
import type { getUserByEmail as GetUserByEmail, registerUser as RegisterUser, generateApiKey as GenerateApiKey } from '../src/lib/users';

export function parseArgs(argv: string[]): { name?: string; email?: string } {
  const out: { name?: string; email?: string } = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--name') out.name = argv[++i];
    else if (argv[i] === '--email') out.email = argv[++i];
  }
  return out;
}

export interface CreateAdminDeps {
  getUserByEmail: typeof GetUserByEmail;
  registerUser: typeof RegisterUser;
  generateApiKey: typeof GenerateApiKey;
  /**
   * Self-hosted only (accounts are team only, lib/company-team.ts): put the account into the company team, creating
   * the team with this account as its team admin when there is none. Absent (master): no workspace is touched here,
   * exactly as before.
   */
  placeAccount?: (userId: string) => Promise<{ group: { name: string }; created: boolean }>;
  /** Self-hosted only, with `placeAccount`: does an EXISTING account already belong to a group? */
  hasAnyWorkspace?: (userId: string) => Promise<boolean>;
  /** Self-hosted: a reason (text) why an EXISTING account without a workspace may not be put back into the team, or null. */
  repairRefusal?: () => Promise<string | null>;
}

export interface CreateAdminResult {
  ok: boolean;
  userId?: string;
  apiKey?: string;
  message: string;
  /** Self-hosted: the company team the account is in, and whether this run created it. */
  team?: { name: string; created: boolean };
  /** Self-hosted: an existing account with no workspace (made by an older image) was added to the team; no key made. */
  repaired?: boolean;
}

// Self-hosted team lines (approved 2026-12-10).
export function teamLine(team: { name: string; created: boolean }): string {
  return team.created
    ? `Team: ${team.name}. This account is its team admin.`
    : `Team: ${team.name}. This account is a member.`;
}
export function repairedLine(email: string, team: string): string {
  return `${email} already exists and has been added to ${team}. Its API key is unchanged.`;
}

/**
 * The testable core — no process.exit, no console output, just the decision
 * and the result. `deps` defaults to the real store functions; tests inject
 * fakes instead of relying on a fresh in-memory store per process (which
 * doesn't persist across two separate `npx tsx` invocations the way it
 * doesn't persist across two separate `next dev` requests either — same
 * globalThis-per-process caveat as everywhere else in this codebase).
 */
export async function createAdmin(
  name: string,
  email: string,
  deps: CreateAdminDeps,
  /**
   * `admin: false` (`suveren-as create-user` without `--admin`): a team member. No API key is made (the member
   * connects with the Connect sign-in) and nothing is said about ADMIN_USER_IDS. Default true: unchanged.
   */
  opts: { admin?: boolean } = {},
): Promise<CreateAdminResult> {
  const admin = opts.admin ?? true;
  const normalizedEmail = email.toLowerCase().trim();
  const existing = await deps.getUserByEmail(normalizedEmail);
  if (existing && deps.placeAccount && deps.hasAnyWorkspace && !(await deps.hasAnyWorkspace(existing.id))) {
    // With a signed member list a person is admitted only by a list the team admin signs: nothing is put back here.
    const refusal = deps.repairRefusal ? await deps.repairRefusal() : null;
    if (refusal) return { ok: false, message: refusal };
    // An account an older self-hosted image made without any workspace: put it into the team, make no key.
    const placed = await deps.placeAccount(existing.id);
    return {
      ok: true,
      userId: existing.id,
      repaired: true,
      team: { name: placed.group.name, created: placed.created },
      message: repairedLine(normalizedEmail, placed.group.name),
    };
  }
  if (existing && !admin) return { ok: false, message: MEMBER_CLI.memberExists(normalizedEmail, existing.id) };
  if (existing) {
    return {
      ok: false,
      message:
        `Refusing: ${normalizedEmail} is already registered (id ${existing.id}). ` +
        'Add that id to ADMIN_USER_IDS directly, or use the admin UI to send it a login link.',
    };
  }

  const { user } = await deps.registerUser(name, normalizedEmail);
  const placed = deps.placeAccount ? await deps.placeAccount(user.id) : null;
  const apiKey = admin ? await deps.generateApiKey(user.id) : undefined;

  return {
    ok: true,
    userId: user.id,
    apiKey,
    message: admin ? `Add "${user.id}" to ADMIN_USER_IDS and restart the server.` : MEMBER_CLI.member,
    ...(placed ? { team: { name: placed.group.name, created: placed.created } } : {}),
  };
}

// ─── CLI shim ────────────────────────────────────────────────────────────────

function isDirectInvocation(): boolean {
  if (!process.argv[1]) return false;
  const basename = process.argv[1].split('/').pop() ?? '';
  return basename === 'create-admin.ts';
}

async function cli() {
  // Same convention as the other scripts/*.ts (audit-data.ts, purge-*.ts):
  // pull .env.local (e.g. after `vercel env pull`) rather than requiring
  // every var on the command line.
  const { loadEnvConfig } = await import('@next/env');
  loadEnvConfig(process.cwd());

  const { name, email } = parseArgs(process.argv.slice(2));
  if (!name || !email) {
    console.error('Usage: npx tsx scripts/create-admin.ts --name "Ops" --email ops@example.com');
    process.exit(1);
    return;
  }

  const { getUserByEmail, registerUser, generateApiKey } = await import('../src/lib/users');
  const { isOneCompany } = await import('../src/lib/config');
  const teamDeps = isOneCompany ? await import('../src/lib/company-team') : null;
  const result = await createAdmin(name, email, {
    getUserByEmail, registerUser, generateApiKey,
    ...(teamDeps ? { placeAccount: (id: string) => teamDeps.joinCompanyTeam(id), hasAnyWorkspace: (id: string) => teamDeps.hasAnyWorkspace(id), repairRefusal: () => teamDeps.repairRefusal() } : {}),
  });

  if (!result.ok) {
    console.error(result.message);
    process.exit(1);
    return;
  }
  if (result.repaired) {
    console.log(result.message);
    return;
  }

  console.log('─'.repeat(72));
  console.log('Admin account created.');
  console.log('');
  console.log(`  User id:  ${result.userId}`);
  console.log(`  API key:  ${result.apiKey}`);
  if (result.team) console.log(`  ${teamLine(result.team)}`);
  console.log('');
  console.log('This key is shown ONCE — it is hashed before storage and cannot be');
  console.log("recovered later (same as every account's key). Store it now.");
  console.log('');
  console.log(`Next: ${result.message}`);
  console.log('─'.repeat(72));
}

if (isDirectInvocation()) {
  cli().catch((err) => {
    console.error('create-admin failed:', err);
    process.exit(1);
  });
}
