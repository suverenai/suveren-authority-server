/**
 * `suveren-as <command>` inside the self-hosted image (`docker exec <container> suveren-as <command>`).
 *
 * Plain node (the image has no tsx): scripts/build-runtime.mjs bundles this file into dist-runtime/cli.js.
 * The container's own environment applies (SUVEREN_DB_URL, SUVEREN_SIGNING_KEY_FILE, ...), so a command sees
 * exactly what the running server sees. Secret key material is never printed: key commands print the public key
 * and its fingerprint only. The secrets shown, once each: a new admin's API key (as scripts/create-admin.ts does) and a new
 * member's one-time sign-in code (create-user), an administrator's new API key (rotate-admin-key), and a one-time recovery code (recovery-code).
 *
 * `runCli` returns the exit code and writes through `io`, so tests run it without a child process.
 */
import { createHash, createECDH, generateKeyPairSync } from 'node:crypto';
import { closeSync, existsSync, openSync, statSync, writeSync } from 'node:fs';
import { dirname } from 'node:path';
import { applyMigrationsListed, closeDb, getDb } from '../lib/db';
import { validateConfig } from '../lib/config';
import { applySecretFiles } from '../lib/secret-files';
import { assertNoUnknownMigrations, readSchemaState } from '../lib/schema-guard';
import { getPublicKeyHex } from '../lib/keys';
import { vapidKeys } from '../lib/device-keys/web-push';
import { pushFetch, selectProxyUrl } from '../lib/device-keys/push-dispatch';
import { createAdmin, teamLine } from '../../scripts/create-admin';
import { changeText, RECOVERY_CODE_CLI, spacedCode } from '../lib/device-keys/recovery-code-texts';
import { ADMIN_CLI, ADMIN_KEY_CLI, ADMIN_PASSKEY_CLI, MEMBER_CLI } from '../lib/member-texts';

export interface CliIo {
  out: (line: string) => void;
  err: (line: string) => void;
  /** Standard input, read whole (admin-key-status). Default: the process's stdin. */
  stdin?: () => Promise<string>;
}

async function readProcessStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of process.stdin) chunks.push(Buffer.from(c));
  return Buffer.concat(chunks).toString('utf8');
}

const USAGE = `Usage: suveren-as <command>

  migrate                       apply pending database migrations and print what was applied
  schema-status                 read-only: how many migrations the database has recorded, and how many this image ships
  create-user --email <email> [--name <name>] [--admin]
                                add a person to the team and print a one-time sign-in code for them;
                                --admin: an administrator instead (prints its API key and the ADMIN_USER_IDS line, no code)
  create-admin --email <email> [--name <name>]
                                the same as create-user --admin
  reset-admin-passkey --email <email>
                                break-glass: remove an administrator's passkeys; they then sign in once with
                                their API key and register a new passkey
  rotate-admin-key --email <email>
                                a new API key for an administrator, printed once; the old key stops working at once
  recovery-code --email <email>
                                only on a server without email: a one-time code for the change that person just started
                                with their master code (recovery, new master code, letting a computer give mandates)
  admin-key-status              read an API key on stdin; print 'passkey: yes', 'passkey: no' or 'key: unknown'
                                (install.sh removes the key file once its administrator has a passkey)
  key-fingerprint               fingerprint of the signing public key (what a gateway shows when it pairs)
  generate-signing-key <path>   write a new signing key file (mode 0400); refuses to overwrite
  generate-vapid-key <path>     write a new push (VAPID) key file (mode 0400); refuses to overwrite
  push-check                    test that the push services are reachable through the configured proxy
  backup <file> | restore <file>   not in this image: use the database's own tools (see the message it prints)`;

/** Same format as the gateway's pairing screen: SHA-256 of the raw 32-byte public key, upper-case hex in groups of four. */
export function signingKeyFingerprint(publicKeyHex: string): string {
  const digest = createHash('sha256').update(Buffer.from(publicKeyHex, 'hex')).digest('hex').toUpperCase();
  return digest.match(/.{1,4}/g)!.join(':');
}

/** Creates `path` (mode 0400) with `content`; refuses when it exists or its folder does not. Never overwrites. */
export function writeNewSecretFile(path: string, content: string): void {
  if (!existsSync(dirname(path)) || !statSync(dirname(path)).isDirectory()) throw new Error(`the folder ${dirname(path)} does not exist`);
  let fd: number;
  try {
    fd = openSync(path, 'wx', 0o400);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'EEXIST') throw new Error(`${path} already exists; refusing to overwrite a key file (move it away first if you really mean to replace it)`);
    throw new Error(`cannot create ${path}: ${(e as NodeJS.ErrnoException).code ?? 'error'}`);
  }
  try {
    writeSync(fd, content);
  } finally {
    closeSync(fd);
  }
}

function flag(args: string[], name: string): string | undefined {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
}

async function cmdMigrate(io: CliIo): Promise<number> {
  validateConfig();
  const db = getDb();
  await assertNoUnknownMigrations(db);
  const applied = await applyMigrationsListed(db);
  const state = await readSchemaState(db);
  if (applied.length === 0) io.out(`Nothing to apply: all ${state.expected.length} migrations are already applied.`);
  else {
    io.out(`Applied ${applied.length} migration${applied.length === 1 ? '' : 's'}:`);
    for (const f of applied) io.out(`  ${f}`);
    io.out(`The database is now at ${state.expected.length} of ${state.expected.length}.`);
  }
  return 0;
}

/** Read-only. Changes nothing, needs no signing key. The last line is for scripts: `applied=<n> expected=<n>`. */
async function cmdSchemaStatus(io: CliIo): Promise<number> {
  validateDbOnly();
  const state = await readSchemaState(getDb());
  io.out(`Migrations recorded in the database: ${state.applied.length}`);
  io.out(`Migrations in this image: ${state.expected.length}`);
  if (state.unknown.length > 0) io.out(`The database holds ${state.unknown.length} migration${state.unknown.length === 1 ? '' : 's'} this image does not know: this image is older than the database.`);
  io.out(`applied=${state.applied.length} expected=${state.expected.length}`);
  return 0;
}

function validateDbOnly(): void {
  if (!process.env.SUVEREN_DB_URL) throw new Error('SUVEREN_DB_URL (or SUVEREN_DB_URL_FILE) is not set');
}

/** UTC, to the minute: the server's clock, whatever the admin's time zone. */
function utcMinute(sec: number): string {
  return new Date(sec * 1000).toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
}

/**
 * `create-user` (a team member, default) and `create-user --admin` / `create-admin` (an administrator).
 * Lines install.sh reads, kept exactly: "  User id:  ", "  API key:  " and "  ADMIN_USER_IDS=" (admin only).
 * A member gets a one-time sign-in code (self-hosted with device keys on), never an API key.
 */
async function cmdCreateUser(args: string[], io: CliIo, admin: boolean): Promise<number> {
  const email = flag(args, '--email');
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    io.err(admin
      ? 'Usage: suveren-as create-admin --email <email> [--name <name>]'
      : 'Usage: suveren-as create-user --email <email> [--name <name>] [--admin]');
    return 2;
  }
  const name = flag(args, '--name') || email.split('@')[0];
  const state = await assertNoUnknownMigrations(getDb());
  if (state.pending.length > 0) {
    io.err(`The database is not migrated (${state.pending.length} pending). Run: suveren-as migrate`);
    return 1;
  }
  const { getUserByEmail, registerUser, generateApiKey } = await import('../lib/users');
  const { isOneCompany } = await import('../lib/config');
  // Self-hosted: accounts are team only — every account goes into the company team (lib/company-team.ts).
  const team = isOneCompany ? await import('../lib/company-team') : null;
  const r = await createAdmin(name, email, {
    getUserByEmail, registerUser, generateApiKey,
    ...(team ? { placeAccount: (id: string) => team.joinCompanyTeam(id), hasAnyWorkspace: (id: string) => team.hasAnyWorkspace(id), repairRefusal: () => team.repairRefusal() } : {}),
  }, { admin });
  if (!r.ok) {
    io.err(r.message);
    return 1;
  }
  if (r.repaired) {
    io.out(r.message);
    return 0;
  }
  io.out(MEMBER_CLI.created(email.trim().toLowerCase()));
  io.out(`  User id:  ${r.userId}`);
  if (admin) io.out(`  API key:  ${r.apiKey}`);
  if (r.team) io.out(`  ${teamLine(r.team)}`);
  if (!admin) {
    const { deviceKeysEnabled } = await import('../lib/device-keys/flag');
    if (isOneCompany && deviceKeysEnabled()) {
      const { issueMemberSigninCode } = await import('../lib/member-signin-code');
      const { code, expiresAt } = await issueMemberSigninCode(r.userId!, null);
      io.out(MEMBER_CLI.codeLine(code));
      io.out(MEMBER_CLI.codeRules(utcMinute(expiresAt)));
      io.out(MEMBER_CLI.codeHowTo);
    } else if (isOneCompany) {
      io.out(MEMBER_CLI.noCodeDeviceKeysOff);
    }
    io.out(MEMBER_CLI.member);
    return 0;
  }
  const current = (process.env.ADMIN_USER_IDS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  const next = [...current, r.userId!].join(',');
  io.out('The API key is shown once and cannot be recovered; store it now.');
  if (isOneCompany) {
    // Self-hosted: the role is stored in the database (lib/server-admins.ts). The ADMIN_USER_IDS line stays, as the
    // optional emergency route; install.sh reads it ("  ADMIN_USER_IDS=") and puts it into .env.
    const { grantServerAdmin } = await import('../lib/server-admins');
    await grantServerAdmin(r.userId!, null);
    io.out(ADMIN_CLI.isAdmin);
    io.out(ADMIN_CLI.emergency);
    io.out(`  ADMIN_USER_IDS=${next}`);
    io.out(MEMBER_CLI.adminCodeLater);
    return 0;
  }
  io.out(MEMBER_CLI.notAdminYet);
  io.out('Admin rights are not stored in the database: this server reads the list of admins from the environment variable ADMIN_USER_IDS.');
  io.out('Set it in the container environment (for example in the Compose file), then recreate the container:');
  io.out(`  ADMIN_USER_IDS=${next}`);
  io.out(MEMBER_CLI.adminCodeLater);
  return 0;
}

/**
 * Break-glass (lib/admin-passkey.ts): when no administrator who can sign in with a passkey is left, the server's own
 * command removes an administrator's sign-in passkeys. It needs access to the server itself, which an API key does not
 * give. Logged as the command.
 */
async function cmdResetAdminPasskey(args: string[], io: CliIo): Promise<number> {
  const email = flag(args, '--email')?.trim().toLowerCase();
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    io.err(ADMIN_PASSKEY_CLI.usage);
    return 2;
  }
  const state = await assertNoUnknownMigrations(getDb());
  if (state.pending.length > 0) {
    io.err(`The database is not migrated (${state.pending.length} pending). Run: suveren-as migrate`);
    return 1;
  }
  const { getUserByEmailCaseInsensitive } = await import('../lib/users');
  const { resetAdminPasskeys } = await import('../lib/admin-passkey');
  const user = await getUserByEmailCaseInsensitive(email);
  if (!user) { io.err(ADMIN_PASSKEY_CLI.notFound(email)); return 1; }
  const r = await resetAdminPasskeys(user.id, null);
  if (!r.ok) {
    io.err(r.refusal === 'NOT_ADMIN' ? ADMIN_PASSKEY_CLI.notAdmin(email) : ADMIN_PASSKEY_CLI.notFound(email));
    return 1;
  }
  io.out(ADMIN_PASSKEY_CLI.done(email, r.removed));
  io.out(ADMIN_PASSKEY_CLI.next);
  return 0;
}

/** A new API key for an administrator (lib/admin-key.ts), printed once with the line install.sh's format uses ("  API key:  "). Logged as the command. */
async function cmdRotateAdminKey(args: string[], io: CliIo): Promise<number> {
  const email = flag(args, '--email')?.trim().toLowerCase();
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    io.err(ADMIN_KEY_CLI.usage);
    return 2;
  }
  const state = await assertNoUnknownMigrations(getDb());
  if (state.pending.length > 0) {
    io.err(`The database is not migrated (${state.pending.length} pending). Run: suveren-as migrate`);
    return 1;
  }
  const { getUserByEmailCaseInsensitive } = await import('../lib/users');
  const { rotateAdminKey } = await import('../lib/admin-key');
  const user = await getUserByEmailCaseInsensitive(email);
  if (!user) { io.err(ADMIN_PASSKEY_CLI.notFound(email)); return 1; }
  const r = await rotateAdminKey(user.id, null);
  if (!r.ok) {
    io.err(r.refusal === 'NOT_ADMIN' ? ADMIN_PASSKEY_CLI.notAdmin(email) : r.refusal === 'KEY_RETIRED' ? ADMIN_KEY_CLI.retired(email) : ADMIN_PASSKEY_CLI.notFound(email));
    return 1;
  }
  io.out(ADMIN_KEY_CLI.newKey(user.email));
  io.out(`  API key:  ${r.apiKey}`);
  io.out(ADMIN_KEY_CLI.ended(r.endedSessions));
  io.out(ADMIN_KEY_CLI.gateways);
  return 0;
}

/**
 * A server without email: the one-time code for the change `--email` just started with the master code, for an administrator who
 * lost their devices and cannot open the dashboard (lib/device-keys/recovery-admin-code.ts). It trusts whoever can run a command
 * in this container, as create-admin does: they can read the signing key and the database anyway. The code alone does nothing:
 * the entry was signed with the master code, and only the page the person's own gateway opened takes it. Logged as the command.
 */
async function cmdRecoveryCode(args: string[], io: CliIo): Promise<number> {
  const email = flag(args, '--email')?.trim().toLowerCase();
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    io.err(RECOVERY_CODE_CLI.usage);
    return 2;
  }
  const state = await assertNoUnknownMigrations(getDb());
  if (state.pending.length > 0) {
    io.err(`The database is not migrated (${state.pending.length} pending). Run: suveren-as migrate`);
    return 1;
  }
  const { deviceKeysEnabled } = await import('../lib/device-keys/flag');
  const { recoveryByAdminCode, waitingRecoveries, issueRecoveryCode } = await import('../lib/device-keys/recovery-admin-code');
  const { confirmCodeOf } = await import('../lib/device-keys/recovery');
  if (!deviceKeysEnabled()) { io.err(RECOVERY_CODE_CLI.deviceKeysOff); return 1; }
  if (!recoveryByAdminCode()) { io.err(RECOVERY_CODE_CLI.hasEmail); return 1; }
  const { getUserByEmailCaseInsensitive } = await import('../lib/users');
  const user = await getUserByEmailCaseInsensitive(email);
  if (!user) { io.err(ADMIN_PASSKEY_CLI.notFound(email)); return 1; }
  const [waiting] = await waitingRecoveries(user.id); // at most one open hand-off per account
  const made = waiting ? await issueRecoveryCode(user.id, waiting.entryHash, null) : null;
  if (!waiting || !made) { io.err(RECOVERY_CODE_CLI.none(email)); return 1; }
  io.out(RECOVERY_CODE_CLI.request(user.email));
  io.out(RECOVERY_CODE_CLI.asked(utcMinute(waiting.startedAt)));
  io.out(RECOVERY_CODE_CLI.number(confirmCodeOf(waiting.entryHash)));
  io.out(RECOVERY_CODE_CLI.change(changeText(waiting.kind, waiting.givesMandates)));
  if (waiting.replacedAnother) io.out(RECOVERY_CODE_CLI.again);
  io.out(RECOVERY_CODE_CLI.code(spacedCode(made.code)));
  io.out(RECOVERY_CODE_CLI.rules(utcMinute(made.expiresAt)));
  io.out(RECOVERY_CODE_CLI.care);
  return 0;
}

/** For install.sh: an API key on stdin; one line, never the key: 'passkey: yes', 'passkey: no' or 'key: unknown'. */
async function cmdAdminKeyStatus(io: CliIo): Promise<number> {
  const key = (await (io.stdin ?? readProcessStdin)()).trim();
  if (!key) { io.err(ADMIN_KEY_CLI.statusUsage); return 2; }
  const { adminKeyStatus } = await import('../lib/admin-key');
  const s = await adminKeyStatus(key);
  io.out(s === 'unknown' ? 'key: unknown' : s === 'passkey' ? 'passkey: yes' : 'passkey: no');
  return 0;
}

async function cmdKeyFingerprint(io: CliIo): Promise<number> {
  const pub = await getPublicKeyHex();
  io.out(`Signing public key: ${pub}`);
  io.out(`Fingerprint (SHA-256): ${signingKeyFingerprint(pub)}`);
  io.out('A gateway shows this same fingerprint when it pairs; compare them over a second channel.');
  io.out('Note: the gateway option --expect-fingerprint takes the fingerprint of the TLS certificate, a different value.');
  return 0;
}

function cmdGenerateSigningKey(args: string[], io: CliIo): number {
  const path = args[0];
  if (!path) { io.err('Usage: suveren-as generate-signing-key <path>'); return 2; }
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const seed = Buffer.from(privateKey.export({ type: 'pkcs8', format: 'der' })).subarray(-32).toString('hex');
  const pub = Buffer.from(publicKey.export({ type: 'spki', format: 'der' })).subarray(-32).toString('hex');
  writeNewSecretFile(path, seed + '\n');
  io.out(`Wrote a new signing key to ${path} (mode 0400). Back it up separately from the database; without it nothing already signed can be verified.`);
  io.out(`Signing public key: ${pub}`);
  io.out(`Fingerprint (SHA-256): ${signingKeyFingerprint(pub)}`);
  io.out(`Point SUVEREN_SIGNING_KEY_FILE at ${path}.`);
  return 0;
}

function cmdGenerateVapidKey(args: string[], io: CliIo): number {
  const path = args[0];
  if (!path) { io.err('Usage: suveren-as generate-vapid-key <path>'); return 2; }
  const ecdh = createECDH('prime256v1');
  ecdh.generateKeys();
  const priv = Buffer.concat([Buffer.alloc(32), ecdh.getPrivateKey()]).subarray(-32).toString('base64url');
  const check = vapidKeys({ SUVEREN_VAPID_PRIVATE_KEY: priv });
  if (!check) throw new Error('the generated push key did not load; nothing was written');
  writeNewSecretFile(path, priv + '\n');
  io.out(`Wrote a new push (VAPID) key to ${path} (mode 0400).`);
  io.out(`Push public key: ${check.publicKey}`);
  io.out(`Point SUVEREN_VAPID_PRIVATE_KEY_FILE at ${path}, and set SUVEREN_VAPID_SUBJECT to a contact the push services can reach (mailto:<address> or an https:// address).`);
  return 0;
}

/** What the push services get asked: a POST with no body to the service's root. Any HTTP answer shows the way is open. */
export const PUSH_CHECK_TARGETS = [
  'https://fcm.googleapis.com/',
  'https://web.push.apple.com/',
  'https://updates.push.services.mozilla.com/',
];

function hostOnly(proxy: string): string {
  try { const u = new URL(proxy); return `${u.protocol}//${u.host}`; } catch { return 'the configured proxy'; }
}

function errorCode(e: unknown): string {
  const err = e as { cause?: { code?: string; message?: string }; code?: string; name?: string; message?: string };
  if (err?.name === 'TimeoutError' || err?.name === 'AbortError') return 'timed out';
  return err?.cause?.code || err?.code || err?.cause?.message || err?.message || 'failed';
}

export async function checkPush(io: CliIo, targets: string[] = PUSH_CHECK_TARGETS, timeoutMs = 8000): Promise<number> {
  const results = await Promise.all(targets.map(async (url) => {
    const host = new URL(url).host;
    const proxy = selectProxyUrl(url);
    const via = proxy ? `via proxy ${hostOnly(proxy)}` : 'direct';
    const t0 = Date.now();
    try {
      const res = await pushFetch(url, { method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(timeoutMs) });
      await res.arrayBuffer().catch(() => {});
      const server = res.headers.get('server');
      io.out(`reachable    ${host}  HTTP ${res.status}${server ? ` (server: ${server})` : ''}  ${via}  ${Date.now() - t0} ms`);
      return true;
    } catch (e) {
      io.out(`UNREACHABLE  ${host}  ${errorCode(e)}  ${via}`);
      return false;
    }
  }));
  const ok = results.filter(Boolean).length;
  io.out(`${ok} of ${results.length} push services reachable.`);
  io.out('This shows that name lookup, the proxy (CONNECT), the TLS certificate chain and the service itself answer from this container. It does not show that a notification is delivered: that needs a real phone subscription and the push key.');
  return ok === results.length ? 0 : 1;
}

const BACKUP_MESSAGE =
  'This image has no pg_dump or pg_restore, on purpose: the dump tool must match the database server\'s version, so it comes from the database\'s own container ' +
  '(for example: docker exec <database-container> pg_dump -U <user> -Fc <database> > backup.dump), or from the backup of a managed database. ' +
  'The signing key file is backed up separately from the database.';

export async function runCli(argv: string[], io: CliIo): Promise<number> {
  const [cmd, ...args] = argv;
  try {
    applySecretFiles();
    switch (cmd) {
      case 'migrate': return await cmdMigrate(io);
      case 'schema-status': return await cmdSchemaStatus(io);
      case 'create-user': return await cmdCreateUser(args.filter((a) => a !== '--admin'), io, args.includes('--admin'));
      case 'create-admin': return await cmdCreateUser(args, io, true);
      case 'reset-admin-passkey': return await cmdResetAdminPasskey(args, io);
      case 'rotate-admin-key': return await cmdRotateAdminKey(args, io);
      case 'recovery-code': return await cmdRecoveryCode(args, io);
      case 'admin-key-status': return await cmdAdminKeyStatus(io);
      case 'key-fingerprint': return await cmdKeyFingerprint(io);
      case 'generate-signing-key': return cmdGenerateSigningKey(args, io);
      case 'generate-vapid-key': return cmdGenerateVapidKey(args, io);
      case 'push-check': return await checkPush(io);
      case 'backup':
      case 'restore':
        io.err(`suveren-as ${cmd}: ${BACKUP_MESSAGE}`);
        return 2;
      case undefined:
      case 'help':
      case '--help':
      case '-h':
        io.out(USAGE);
        return cmd === undefined ? 2 : 0;
      default:
        io.err(`Unknown command: ${cmd}\n${USAGE}`);
        return 2;
    }
  } catch (e) {
    const why = e instanceof Error ? (e.message || (e as NodeJS.ErrnoException).code || 'failed') : String(e);
    io.err(`suveren-as ${cmd}: ${why.replace(/^\[AS\] /, '')}`);
    return 1;
  } finally {
    await closeDb().catch(() => {});
  }
}

