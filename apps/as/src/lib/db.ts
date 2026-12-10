/**
 * Postgres connection — single source of truth for the Authority Server's
 * storage (work-plan, "Added 2026-09-29", step 3: Redis → Postgres).
 *
 * One setting: SUVEREN_DB_URL (a postgres:// connection string). There is no
 * in-memory fallback — the AS requires a real Postgres to run, in dev, in
 * tests, and in production alike. (The unrelated SUVEREN_ALLOW_EPHEMERAL
 * guard in keys.ts, for the Ed25519 SIGNING key, is untouched by this file.)
 *
 * TLS: `sslmode=require` in a connection string does NOT verify the server
 * certificate — the `pg` driver docs call this out explicitly. For any
 * non-local host we strip `sslmode` from the URL and pass `ssl: {
 * rejectUnauthorized: true }` explicitly, which is verify-full semantics
 * (Node's TLS stack verifies the certificate chain and hostname; there is no
 * separate CA-pinning step needed for typical managed Postgres providers,
 * whose certs chain to a public root). Local connections (docker-compose,
 * `localhost`) run without TLS.
 */

import { Pool, type PoolConfig, types as pgTypes } from 'pg';
import { Kysely, PostgresDialect, sql, type Transaction } from 'kysely';
import fs from 'fs';
import { isIP } from 'net';
import path from 'path';

// bigint (OID 20) columns in this schema are all unix timestamps (seconds or
// milliseconds) — well within Number.MAX_SAFE_INTEGER for centuries to come.
// The pg driver's default of returning bigint as a string would silently
// break every numeric comparison against them (expiresAt > now, etc).
pgTypes.setTypeParser(20, (v: string) => Number(v));

export interface Database {
  schema_migrations: { version: string; applied_at: Date };
}

function isLocalHost(hostname: string): boolean {
  // host.docker.internal is Docker Desktop's DNS alias for "the machine this
  // container is running on" — the same trust boundary as localhost, just
  // from inside a container reaching a service on its host (e.g. a local
  // Postgres for testing the image). Not a real production hostname.
  // Hosted only: self-hosted uses isLoopbackOrSocket below.
  return (
    hostname === 'localhost' ||
    hostname === '127.0.0.1' ||
    hostname === '::1' ||
    hostname === 'host.docker.internal'
  );
}

/**
 * Self-hosted: the only connections that run without TLS under `verify` are
 * the ones that never leave this machine (or container): a loopback address
 * or a Unix socket. Postgres refuses TLS on a Unix socket, so asking for it
 * there could never work. host.docker.internal is NOT on this list: it is
 * another machine's (or the Docker host's) network address, and an operator
 * can point it anywhere (`extra_hosts`), so `verify` means TLS there too.
 */
function isLoopbackOrSocket(url: URL): boolean {
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (host === 'localhost' || host === '127.0.0.1' || host === '::1') return true;
  // postgres://u@%2Fvar%2Frun%2Fpostgresql/db or postgres://u@/db?host=/var/run/postgresql
  const socketHost = url.searchParams.get('host') ?? decodeURIComponent(host);
  return host === '' || socketHost.startsWith('/');
}

/**
 * The host name the certificate must be checked against. `pg` passes the host
 * to TLS as `servername` only when it is a NAME (pg/lib/connection.js,
 * upgradeToSSL); for an IP address it passes nothing, and Node then checks the
 * certificate against "localhost" — so a certificate for the IP (an IP SAN)
 * was always refused. Passing `host` makes Node check it against the IP. For a
 * name nothing is added: the object stays exactly as before.
 */
function ipIdentity(url: URL): { host: string } | Record<string, never> {
  const host = url.hostname.replace(/^\[|\]$/g, '');
  return isIP(host) !== 0 ? { host } : {};
}

/**
 * SUVEREN_DB_TLS: `verify` (default) or `off`. `verify` is the behaviour the
 * hosted deployment has always had: a local host runs without TLS, every
 * other host must present a certificate that verifies. Self-hosted, `verify`
 * means TLS with a verified certificate for every host except loopback and a
 * Unix socket (isLoopbackOrSocket) — against the CA file if one is given,
 * otherwise against the system's CA roots. `off` is for a
 * Postgres on a private network the operator controls (e.g. a Compose
 * service named `db`): no TLS at all. Anything else is a start-up error.
 *
 * SUVEREN_DB_CA_FILE: path to a PEM file (a company CA); the server
 * certificate is verified against it. Only valid with `verify`.
 */
export type DbTlsMode = 'verify' | 'off';

function dbTlsSettings(): { mode: DbTlsMode; caFile?: string } {
  const raw = process.env.SUVEREN_DB_TLS;
  const mode = raw === undefined || raw === '' ? 'verify' : raw;
  if (mode !== 'verify' && mode !== 'off') {
    throw new Error(`[AS] SUVEREN_DB_TLS must be "verify" or "off" (got "${mode}").`);
  }
  const caFile = process.env.SUVEREN_DB_CA_FILE || undefined;
  if (caFile && mode === 'off') {
    throw new Error('[AS] SUVEREN_DB_CA_FILE cannot be combined with SUVEREN_DB_TLS=off.');
  }
  return { mode, caFile };
}

/** The CA file's text. Unreadable, empty or without a PEM certificate is an error: an empty `ca` would silently mean "system roots". */
function readCaFile(caFile: string): string {
  let text: string;
  try {
    text = fs.readFileSync(caFile, 'utf8');
  } catch (err) {
    throw new Error(`[AS] Could not read SUVEREN_DB_CA_FILE (${caFile}): ${(err as Error).message}`);
  }
  if (!text.includes('-----BEGIN CERTIFICATE-----')) {
    throw new Error(`[AS] SUVEREN_DB_CA_FILE (${caFile}) is empty or holds no PEM certificate.`);
  }
  return text;
}

/** Exported for start-up validation (config.ts) and tests. Throws on a bad setting. */
export function validateDbTlsSettings(): void {
  const { caFile } = dbTlsSettings();
  if (caFile) readCaFile(caFile);
}

/** Exported for the migration-lock regression test, which builds its own Pools against a throwaway database. */
export function buildPoolConfig(connectionString: string): PoolConfig {
  const url = new URL(connectionString);
  const { mode, caFile } = dbTlsSettings();
  const selfHosted = process.env.SUVEREN_EDITION === 'self-hosted';
  // Hosted keeps its rule unchanged. Self-hosted: `verify` means TLS for everything but loopback / a socket.
  const local = selfHosted ? isLoopbackOrSocket(url) : isLocalHost(url.hostname);
  url.searchParams.delete('sslmode');
  // pg lets URL parameters override the `ssl` object below, so a self-hosted operator's `ssl=...`,
  // `sslrootcert=...` etc. would silently replace the TLS rules this function sets (SUVEREN_DB_TLS /
  // SUVEREN_DB_CA_FILE are the only way to choose them). Hosted keeps exactly its old behaviour:
  // only `sslmode` is removed (production's URL is ours, and `channel_binding` is never touched).
  if (selfHosted) {
    for (const p of ['ssl', 'sslrootcert', 'sslcert', 'sslkey', 'sslnegotiation']) url.searchParams.delete(p);
  }
  let ssl: PoolConfig['ssl'];
  if (mode === 'off') {
    ssl = undefined;
  } else if (caFile) {
    // A company CA is an explicit request to verify, also for a local host.
    ssl = { rejectUnauthorized: true, ca: readCaFile(caFile), ...ipIdentity(url) };
  } else {
    // No CA file: the system's CA roots (Node's default trust store).
    ssl = local ? undefined : { rejectUnauthorized: true, ...ipIdentity(url) };
  }
  return {
    connectionString: url.toString(),
    ssl,
    // Bound every wait so a stuck query or a dead socket (Neon suspends idle
    // computes and drops connections) surfaces as a normal 5xx instead of
    // hanging the request forever.
    //   - connectionTimeoutMillis: max wait to check out/open a pooled
    //     connection. The `pg` default is 0 = wait forever.
    //   - idleTimeoutMillis: recycle idle clients so we don't keep serving
    //     requests off a connection the server (or PgBouncer) already closed.
    //   - keepAlive: detect a dead TCP socket instead of hanging on it.
    //   - NO query_timeout: it is a client-side timer only — when it fires
    //     the server keeps running the statement and the connection stays
    //     busy/inside its transaction, so it goes back to the pool poisoned
    //     (later queries and even ROLLBACK on it time out). Unsafe for
    //     withTransaction (receipt issuance). Deliberately also NOT using
    //     `statement_timeout`/`lock_timeout`/`options`: `pg` sends those as
    //     Postgres startup-packet parameters (see getStartupConf in
    //     pg/lib/client.js), which PgBouncer in transaction-pooling mode does
    //     not support reliably. A server-side timeout, when needed, must be
    //     `SET LOCAL` inside a transaction (see applyMigrations below).
    connectionTimeoutMillis: 10_000,
    idleTimeoutMillis: 10_000,
    keepAlive: true,
    // Serverless: many function instances, each with its own pool, against
    // Neon's (PgBouncer's) shared limit — keep it small, but Fluid Compute
    // serves many concurrent requests per instance (a dashboard tab fires
    // ~50), so not so small that checkouts queue into connectionTimeoutMillis.
    max: 10,
  };
}

function connectionStringFromEnv(): string {
  const url = process.env.SUVEREN_DB_URL;
  if (!url) {
    throw new Error(
      '[AS] SUVEREN_DB_URL is not set. The Authority Server requires Postgres — ' +
        'there is no in-memory fallback. Set SUVEREN_DB_URL to a postgres:// connection string ' +
        '(e.g. postgres://user:pass@localhost:5432/suveren_as).',
    );
  }
  return url;
}

// globalThis-anchored singletons: Next.js dev compiles route bundles
// separately, and HMR reloads modules — a plain module-level `let` would
// give each bundle its own pool. One process, one pool.
const poolKey = Symbol.for('suveren-as-pg-pool');
const dbKey = Symbol.for('suveren-as-kysely');

export function getPool(): Pool {
  const g = globalThis as Record<symbol, Pool | undefined>;
  if (!g[poolKey]) {
    g[poolKey] = new Pool(buildPoolConfig(connectionStringFromEnv()));
  }
  return g[poolKey]!;
}

export function getDb(): Kysely<Database> {
  const g = globalThis as Record<symbol, Kysely<Database> | undefined>;
  if (!g[dbKey]) {
    g[dbKey] = new Kysely<Database>({ dialect: new PostgresDialect({ pool: getPool() }) });
  }
  return g[dbKey]!;
}

/** Either the top-level Kysely instance or an open transaction — every store function accepts this. */
export type Executor = Kysely<Database> | Transaction<Database>;

export async function withTransaction<T>(fn: (trx: Transaction<Database>) => Promise<T>): Promise<T> {
  return getDb().transaction().execute(fn);
}

/** Health check. Named `pingStore` deliberately — lane A (self-host basics) wires this into `/api/health`. */
export async function pingStore(): Promise<boolean> {
  try {
    await sql`select 1`.execute(getDb());
    return true;
  } catch {
    return false;
  }
}

export async function closeDb(): Promise<void> {
  const g = globalThis as Record<symbol, Kysely<Database> | undefined>;
  const pg = globalThis as Record<symbol, Pool | undefined>;
  if (g[dbKey]) {
    await g[dbKey]!.destroy();
    delete g[dbKey];
  }
  if (pg[poolKey]) {
    delete pg[poolKey];
  }
}

// ─── Migrations ──────────────────────────────────────────────────────────────
//
// Plain SQL files under apps/as/migrations/, forward-only, applied in
// filename order. Tracked in schema_migrations.
//
// Lock choice: `pg_advisory_xact_lock`, held for exactly the one transaction
// that applies pending migrations, NOT `pg_advisory_lock`/`pg_advisory_unlock`
// (session-level). The session-level pair is unsafe here: `db` is the
// pool-backed Kysely instance, so each statement not inside an explicit
// transaction can be served by a DIFFERENT pooled connection. The old code
// took the lock on whichever connection happened to be checked out for the
// `pg_advisory_lock` call, then released it with a SEPARATE query that could
// land on a different connection — `pg_advisory_unlock` on the wrong
// connection returns false and the lock stays held on the first connection,
// which then goes back into the pool still holding it. Every later cold
// start blocks in `pg_advisory_lock` forever. Under PgBouncer transaction
// pooling this is worse: a "session" barely exists at all between
// statements. `pg_advisory_xact_lock` ties the lock to the transaction, not
// the session — it is released automatically on commit or rollback,
// regardless of which pooled connection served it, which is exactly the
// guarantee transaction pooling preserves.

function migrationsDir(): string {
  return path.join(process.cwd(), 'migrations');
}

// Arbitrary fixed key, stable across deploys and processes — the whole point
// is that every instance computes the SAME lock id.
const MIGRATION_LOCK_KEY = 5_390_212_004_552_202n;

const migratedKey = Symbol.for('suveren-as-migrated');

function migrationFiles(): string[] {
  const dir = migrationsDir();
  const files = fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => f.endsWith('.sql')).sort() : [];
  // A missing or empty folder would start the server on an empty database
  // without a word. In production that is an image/build mistake: refuse.
  // (Vercel is exempt and behaves exactly as before: it traces the folder into the deployment, so the
  // check is not needed there, and there is no other migration step.)
  if (files.length === 0 && process.env.NODE_ENV === 'production' && !process.env.VERCEL) {
    throw new Error(`[AS] No migration files found in ${dir}. The image or working directory is wrong; refusing to start on an empty database.`);
  }
  return files;
}

/** True if every file in `files` already has a row in schema_migrations. Treats a missing table (fresh DB) as "not applied". */
async function allMigrationsApplied(db: Kysely<Database>, files: string[]): Promise<boolean> {
  if (files.length === 0) return true;
  try {
    const { rows: applied } = await sql<{ version: string }>`select version from schema_migrations`.execute(db);
    const appliedSet = new Set(applied.map((r) => r.version));
    return files.every((f) => appliedSet.has(f));
  } catch {
    // schema_migrations doesn't exist yet, or the check itself failed —
    // either way, don't assume we're done; fall through to the slow path.
    return false;
  }
}

/**
 * The actual migration algorithm, against an explicit `db`. Factored out of
 * `runMigrations()` so a test can exercise it against several independent
 * Kysely/Pool instances (simulating several cold-start processes that each
 * have their own connection pool and no shared in-process cache) without the
 * `migratedKey` globalThis short-circuit masking whether the DB-level
 * locking is actually safe.
 */
export async function applyMigrationsListed(db: Kysely<Database>): Promise<string[]> {
  const files = migrationFiles();

  // Fast path: no lock taken at all. Once the schema has settled, this is
  // what every cold start hits — a single read-only query on whatever
  // pooled connection is free, no lock contention, no session-level
  // semantics to get wrong under PgBouncer.
  if (await allMigrationsApplied(db, files)) {
    return [];
  }

  // Slow path: everything — the lock, re-checking what's applied, and
  // applying pending files — happens inside ONE transaction on ONE pooled
  // connection. `lock_timeout` is `SET LOCAL` (transaction-scoped, not a
  // startup parameter, so PgBouncer transaction pooling accepts it) so a
  // cold start that can't get the migration lock in time fails loudly
  // instead of hanging the request forever.
  const newlyApplied: string[] = [];
  await db.transaction().execute(async (trx) => {
    await sql`set local lock_timeout = '15s'`.execute(trx);
    await sql`select pg_advisory_xact_lock(${MIGRATION_LOCK_KEY})`.execute(trx);

    await sql`
      create table if not exists schema_migrations (
        version text primary key,
        applied_at timestamptz not null default now()
      )
    `.execute(trx);

    // Re-read inside the lock: another instance may have finished applying
    // everything between our fast-path check above and acquiring the lock.
    const { rows: applied } = await sql<{ version: string }>`select version from schema_migrations`.execute(trx);
    const appliedSet = new Set(applied.map((r) => r.version));

    for (const file of files) {
      if (appliedSet.has(file)) continue;
      const contents = fs.readFileSync(path.join(migrationsDir(), file), 'utf-8');
      await sql.raw(contents).execute(trx);
      await sql`insert into schema_migrations (version) values (${file})`.execute(trx);
      console.log(`[AS] Applied migration ${file}`);
      newlyApplied.push(file);
    }
    // No explicit unlock: pg_advisory_xact_lock releases on commit/rollback
    // of this transaction, on whichever connection served it.
  });
  return newlyApplied;
}

/** Same as {@link applyMigrationsListed}, for the callers that only need the schema brought up to date (they get nothing back). */
export async function applyMigrations(db: Kysely<Database>): Promise<void> {
  await applyMigrationsListed(db);
}

/** The migration files this build ships, in the order they are applied (the schema guard and /api/health compare the database with it). */
export function expectedMigrationFiles(): string[] {
  return migrationFiles();
}

export async function runMigrations(): Promise<void> {
  const g = globalThis as Record<symbol, boolean | undefined>;
  if (g[migratedKey]) return;

  await applyMigrations(getDb());

  g[migratedKey] = true;
}
