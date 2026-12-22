/**
 * User Store — Postgres (`users` table). See docs/data-model.md.
 *
 * API keys are hashed (SHA-256) before storage. The plain key is returned
 * once at registration and never stored or retrievable again.
 *
 * Retired with the Redis → Postgres move: the legacy plain-key API-key
 * lookup fallback (pre-user-scoped rows). Not carried forward — see
 * store-contract/README.md, "Not testable here".
 */

import { randomUUID, createHash, randomBytes } from 'crypto';
import { sql } from 'kysely';
import * as ed from '@noble/ed25519';
import { encodeDidKey, isKeyBearingDid } from '@humanagencyp/hap-core';
import { getDb, type Executor } from './db';
import { revokeGatewaySessions } from './session';

/**
 * v0.6 Identity Assurance — the verified-identity record attached to an account.
 * Absent ⇒ `low` (pseudonymous, no name). Set once by a verification flow; each
 * attestation stamps its `subjects` block from this record at issuance.
 */
export interface IdentityRecord {
  verified_name: string;
  method: 'self_declared' | 'as_vouched' | 'eudi';
  trust_root: 'self' | 'as' | 'external';
  verifier: string; // this AS operator's id (as_vouched) or eID scheme (eudi)
  verified_at: number;
}

export interface User {
  id: string;
  name: string;
  email: string;
  apiKeyHash: string;
  did: string;
  status?: 'active' | 'suspended';
  createdAt?: number;
  /** v0.6 — verified identity; absent ⇒ low/unverified. */
  identity?: IdentityRecord;
  /**
   * The owner's standing choice to attach their verified name to every mandate
   * they give, whatever the request says (review.md → "The owner's disclosure
   * choice can be standing"). Set only by the owner; default off.
   */
  discloseIdentityAlways?: boolean;
  /**
   * v0.8: the synthetic `did:key:<8 hex>` this account carried before it was
   * given a key-bearing did:key (ensureKeyBearingDid). Kept only so a gateway
   * that still holds the old DID gets a "sign in again" answer instead of a
   * bare DID_MISMATCH.
   */
  previousDid?: string;
  /**
   * Epoch seconds when the account's API key was retired (device chain + dashboard passkey; migration 037). Present
   * only when set. Enforced only with SUVEREN_API_KEY_RETIRE=on (lib/auth.ts, api/auth/session, lib/session.ts).
   */
  apiKeyRetiredAt?: number;
}

export function hashApiKey(apiKey: string): string {
  return createHash('sha256').update(apiKey).digest('hex');
}

// ─── Seed users (dev/test only — real installs use scripts/create-admin.ts) ──
//
// `local-admin` / api key `local-dev-key` is a well-known dev credential —
// seeding it unconditionally would be a hardcoded backdoor in a real
// deployment. Deliberately its OWN flag, SUVEREN_SEED_DEV_USERS, tied to
// nothing else: Postgres is durable, so a seeded row would outlive whatever
// setting allowed it. config.ts's validateConfig() refuses to start with
// SUVEREN_SEED_DEV_USERS=1 on a one-company server — master/prod
// never sets this var. hap-e2e's ProcessManager sets it when spawning the
// AS, and its authority-hardening.test.ts / identity-assurance.test.ts
// (ADMIN_USER_IDS pointed at this id) depend on the account existing.

export const SEED_USER_IDS = new Set<string>();

const SEED_DEV_USERS_ENABLED = process.env.SUVEREN_SEED_DEV_USERS === '1';

const SEED_USERS: User[] = SEED_DEV_USERS_ENABLED
  ? [
      {
        id: 'local-admin',
        name: 'Admin (local)',
        email: 'admin@local.dev',
        apiKeyHash: hashApiKey('local-dev-key'),
        did: 'did:key:local-admin',
        status: 'active',
        createdAt: Date.now(),
      },
    ]
  : [];

interface UserRow {
  id: string;
  name: string;
  email: string;
  api_key_hash: string;
  did: string;
  status: string;
  created_at: number | null;
  identity: IdentityRecord | null;
  disclose_identity_always: boolean | null;
  previous_did?: string | null;
  api_key_retired_at?: number | string | null;
}

function fromRow(row: UserRow): User {
  return {
    id: row.id,
    name: row.name,
    email: row.email,
    apiKeyHash: row.api_key_hash,
    did: row.did,
    status: row.status as 'active' | 'suspended',
    createdAt: row.created_at ?? undefined,
    identity: row.identity ?? undefined,
    // Present only when set, so a fresh account reads back exactly as registered.
    ...(row.disclose_identity_always === true ? { discloseIdentityAlways: true } : {}),
    ...(row.previous_did ? { previousDid: row.previous_did } : {}),
    ...(row.api_key_retired_at != null ? { apiKeyRetiredAt: Number(row.api_key_retired_at) } : {}),
  };
}

// ─── Public API ───────────────────────────────────────────────────────────────

export async function initUsers(): Promise<void> {
  if (SEED_DEV_USERS_ENABLED && SEED_USERS.length > 0) {
    console.warn(
      '[AS] SUVEREN_SEED_DEV_USERS=1 — seeding the well-known dev admin ' +
      '(id "local-admin", api key "local-dev-key"). This is a PUBLIC, ' +
      'hardcoded credential. Never set this in a real deployment, and if it ' +
      'was ever set against a persistent database by mistake, delete the ' +
      '"local-admin" user afterward — unsetting this flag does not remove it.',
    );
  }
  for (const user of SEED_USERS) {
    const existing = await getUserById(user.id);
    if (existing) continue;
    try {
      await sql`
        insert into users (id, name, email, api_key_hash, did, status, created_at)
        values (${user.id}, ${user.name}, ${user.email}, ${user.apiKeyHash}, ${user.did}, ${user.status ?? 'active'}, ${user.createdAt ?? null})
        on conflict (id) do nothing
      `.execute(getDb());
    } catch (err) {
      // Idempotency race (two instances starting at once) or a stale row
      // left from a previous run under a different id scheme — either way,
      // this is dev/test convenience seeding, never worth failing startup over.
      console.warn('[AS] Seed user insert skipped:', (err as Error).message);
    }
  }
}

export async function registerUser(name: string, email: string): Promise<{ user: User }> {
  const existing = await getUserByEmail(email);
  if (existing) {
    throw new Error(`Email already registered: ${email}`);
  }

  const id = randomUUID();
  // v0.8: a KEY-BEARING did:key (protocol.md → Group roles, rule 2) instead
  // of the synthetic `did:key:<8 hex>` accounts used to get. The private key
  // is NOT kept — see generateKeyBearingDid and migrations/014_v08_wire.sql.
  const did = await generateKeyBearingDid();
  const createdAt = Date.now();

  try {
    await sql`
      insert into users (id, name, email, api_key_hash, did, status, created_at)
      values (${id}, ${name}, ${email}, '', ${did}, 'active', ${createdAt})
    `.execute(getDb());
  } catch (err) {
    // Race: two concurrent registrations for the same email — the unique
    // index is the real enforcement, the pre-check above is best-effort.
    if (isUniqueViolation(err)) throw new Error(`Email already registered: ${email}`);
    throw err;
  }

  const user: User = { id, name, email, apiKeyHash: '', did, status: 'active', createdAt };
  return { user };
}

function isUniqueViolation(err: unknown): boolean {
  return typeof err === 'object' && err !== null && (err as { code?: string }).code === '23505';
}

/**
 * A fresh key-bearing did:key (Ed25519) for an account.
 *
 * CUSTODY (decision open — docs/v08-wire-plan.md, Track B): the
 * private key is generated here and DISCARDED. This server never holds a
 * key that could sign as the account — an AS that held it could forge the
 * very approvals v0.8 signs by approver DID. The consequence: nobody can sign
 * as this DID yet. An approval signature by it (HAP-approval) becomes
 * possible only once the person's own device enrols its key and the account's
 * DID moves to that key, forward (protocol.md → Key lifecycle: enrol forward,
 * never export — so a server-held seed could never legitimately move there
 * anyway). Until then the DID is a correct NAME for the approver in signed
 * mandates, and fails closed as a signer.
 */
export async function generateKeyBearingDid(): Promise<string> {
  const seed = new Uint8Array(randomBytes(32));
  const publicKey = await ed.getPublicKeyAsync(seed);
  seed.fill(0);
  return encodeDidKey(publicKey);
}

/**
 * v0.8: make this account's DID key-bearing if it is not yet — needed the
 * moment the account is signed as an above-cap approver on a v0.8 mandate
 * (Group roles, rule 2). Forward-only: mandates already issued under the old
 * synthetic DID stay attributed to it as evidence (protocol.md → Key
 * lifecycle, "enroll forward, never re-attribute"). Deliberately NOT run on
 * every authentication. Side effect to know about: a gateway that cached the
 * old DID at sign-in (vault.sessionUser) gets DID_MISMATCH on this person's
 * own next mandate request until they sign in again — the mandate route says
 * so, using `previous_did`. Returns the current user.
 */
export async function ensureKeyBearingDid(user: User): Promise<User> {
  if (isKeyBearingDid(user.did)) return user;
  const did = await generateKeyBearingDid();
  const { rows } = await sql<UserRow>`
    update users set did = ${did}, previous_did = ${user.did}
    where id = ${user.id} and did = ${user.did}
    returning *
  `.execute(getDb());
  if (rows[0]) return fromRow(rows[0]);
  // Lost a race with another migration of the same account — read back.
  return (await getUserById(user.id)) ?? user;
}

export async function getUsersByIds(ids: readonly string[]): Promise<User[]> {
  if (ids.length === 0) return [];
  const { rows } = await sql<UserRow>`select * from users where id = any(${[...ids]})`.execute(getDb());
  return rows.map(fromRow);
}

export async function getUserByDid(did: string): Promise<User | undefined> {
  const { rows } = await sql<UserRow>`select * from users where did = ${did}`.execute(getDb());
  return rows[0] ? fromRow(rows[0]) : undefined;
}

export async function generateApiKey(userId: string): Promise<string> {
  const user = await getUserById(userId);
  if (!user) throw new Error('User not found');
  if (user.apiKeyHash) throw new Error('API key already generated');

  const plainApiKey = randomUUID();
  const apiKeyHash = hashApiKey(plainApiKey);

  // Conditional UPDATE: only claims the key if no key was generated meanwhile
  // (closes the same race createAuthorization guards against elsewhere).
  const result = await sql<{ id: string }>`
    update users set api_key_hash = ${apiKeyHash}
    where id = ${userId} and api_key_hash = ''
    returning id
  `.execute(getDb());
  if (result.rows.length === 0) throw new Error('API key already generated');

  return plainApiKey;
}

export async function getUserByApiKey(apiKey: string): Promise<User | undefined> {
  if (!apiKey) return undefined;
  const hash = hashApiKey(apiKey);
  const { rows } = await sql<UserRow>`select * from users where api_key_hash = ${hash}`.execute(getDb());
  return rows[0] ? fromRow(rows[0]) : undefined;
}

export async function getUserByEmail(email: string): Promise<User | undefined> {
  const { rows } = await sql<UserRow>`select * from users where email = ${email}`.execute(getDb());
  return rows[0] ? fromRow(rows[0]) : undefined;
}

/** The account for an address whatever the case of the stored address (Connect). */
export async function getUserByEmailCaseInsensitive(email: string, db: Executor = getDb()): Promise<User | undefined> {
  const { rows } = await sql<UserRow>`select * from users where lower(email) = ${email.toLowerCase()} order by created_at asc limit 1`.execute(db);
  return rows[0] ? fromRow(rows[0]) : undefined;
}

export async function getUserById(id: string): Promise<User | undefined> {
  const { rows } = await sql<UserRow>`select * from users where id = ${id}`.execute(getDb());
  return rows[0] ? fromRow(rows[0]) : undefined;
}

export async function renewApiKey(userId: string): Promise<string> {
  const user = await getUserById(userId);
  if (!user) throw new Error('User not found');

  const plainKey = randomUUID();
  const newHash = hashApiKey(plainKey);

  await sql`update users set api_key_hash = ${newHash} where id = ${userId}`.execute(getDb());

  // A new key ends every gateway signed in with the old one.
  await revokeGatewaySessions(userId);
  return plainKey;
}

export async function updateUser(
  userId: string,
  update: Partial<Pick<User, 'status' | 'identity'>>,
): Promise<User | null> {
  const user = await getUserById(userId);
  if (!user) return null;

  const status = update.status ?? user.status;
  const identity = 'identity' in update ? update.identity : user.identity;

  await sql`
    update users set status = ${status}, identity = ${identity ? JSON.stringify(identity) : null}::jsonb
    where id = ${userId}
  `.execute(getDb());

  // A suspended account's gateways stop at once, not when their 30 days run out.
  if (update.status === 'suspended') await revokeGatewaySessions(userId);
  return { ...user, status, identity };
}

/** The owner's standing disclosure choice — only ever called for the authenticated owner themselves. */
export async function setDiscloseIdentityAlways(userId: string, always: boolean): Promise<void> {
  await sql`update users set disclose_identity_always = ${always} where id = ${userId}`.execute(getDb());
}

export async function deleteUser(userId: string): Promise<boolean> {
  const user = await getUserById(userId);
  if (!user) return false;

  // Cascade: clean up group memberships before removing the user record so
  // we don't leave orphan rows showing the bare userId in admin UIs. Apply
  // the existing soft-disable side effects per group (revoke authorities,
  // reject pending proposals), then remove the membership entirely.
  const { getUserGroups, removeMember } = await import('./groups-store');
  const { applyMemberSideEffects } = await import('./member-side-effects');

  const groups = await getUserGroups(userId);
  for (const g of groups) {
    try {
      await applyMemberSideEffects(g.id, userId);
    } catch {
      // Best-effort cleanup; don't block user deletion on a side-effect failure.
    }
    await removeMember(g.id, userId);
  }

  // Its E2EE reader key goes with the account (leaving or losing a team no longer removes it).
  const { deletePubkey } = await import('./pubkey-store');
  await deletePubkey(userId);

  // A due new identity takes effect first: its old chain is then already history.
  const { applyDueResets } = await import('./device-keys/identity-reset');
  await applyDueResets(userId);

  // One transaction: the chain copy that team history needs (a past admin's chain stays readable by DID) and the delete.
  const { withTransaction } = await import('./db');
  const { retainChainOfDeletedUser } = await import('./device-keys/chain-store');
  await withTransaction(async (trx) => {
    await retainChainOfDeletedUser(trx, userId);
    // Device keys: a deleted account keeps no sealed mandate body, grant or receipt.
    await sql`delete from mandate_bodies where user_id = ${userId}`.execute(trx);
    await sql`delete from mandate_receipts where user_id = ${userId}`.execute(trx);
    await sql`delete from mandate_grants where user_id = ${userId}`.execute(trx);
    await sql`delete from mandate_issuances where user_id = ${userId}`.execute(trx);
    // An open request for a new root DID dies with the account (no foreign key holds it).
    await sql`delete from identity_resets where user_id = ${userId}`.execute(trx);
    // Passkeys (the phone's and the dashboard's) and dashboard passkeys waiting for a device's approval.
    await sql`delete from passkeys where user_id = ${userId}`.execute(trx);
    await sql`delete from passkey_registrations where user_id = ${userId}`.execute(trx);
    // Notifications: subscriptions and the counters of the limits.
    await sql`delete from push_subscriptions where user_id = ${userId}`.execute(trx);
    await sql`delete from push_sends where user_id = ${userId}`.execute(trx);
    await sql`delete from push_held where user_id = ${userId}`.execute(trx);
    // A computer's change request waiting for this account's phones dies with the account.
    await sql`delete from change_confirmations where user_id = ${userId}`.execute(trx);
    await sql`delete from users where id = ${userId}`.execute(trx);
  });
  await revokeGatewaySessions(userId);
  return true;
}

export async function deleteAllNonSeedUsers(): Promise<number> {
  const all = await getAllUsers();
  let deleted = 0;

  for (const user of all) {
    if (SEED_USER_IDS.has(user.id)) continue;
    await deleteUser(user.id);
    deleted++;
  }

  return deleted;
}

export async function getAllUsers(): Promise<User[]> {
  const { rows } = await sql<UserRow>`select * from users`.execute(getDb());
  return rows.map(fromRow);
}
