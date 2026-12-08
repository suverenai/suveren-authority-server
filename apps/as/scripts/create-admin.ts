/**
 * First-admin bootstrap (doc/self-hosted-as.md §6, install step 4).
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
}

export interface CreateAdminResult {
  ok: boolean;
  userId?: string;
  apiKey?: string;
  message: string;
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
): Promise<CreateAdminResult> {
  const normalizedEmail = email.toLowerCase().trim();
  const existing = await deps.getUserByEmail(normalizedEmail);
  if (existing) {
    return {
      ok: false,
      message:
        `Refusing: ${normalizedEmail} is already registered (id ${existing.id}). ` +
        'Add that id to ADMIN_USER_IDS directly, or use the admin UI to send it a login link.',
    };
  }

  const { user } = await deps.registerUser(name, normalizedEmail);
  const apiKey = await deps.generateApiKey(user.id);

  return {
    ok: true,
    userId: user.id,
    apiKey,
    message: `Add "${user.id}" to ADMIN_USER_IDS and restart the server.`,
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
  const result = await createAdmin(name, email, { getUserByEmail, registerUser, generateApiKey });

  if (!result.ok) {
    console.error(result.message);
    process.exit(1);
    return;
  }

  console.log('─'.repeat(72));
  console.log('Admin account created.');
  console.log('');
  console.log(`  User id:  ${result.userId}`);
  console.log(`  API key:  ${result.apiKey}`);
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
