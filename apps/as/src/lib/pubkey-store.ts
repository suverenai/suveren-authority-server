/**
 * Pubkey Store — Postgres (`user_pubkeys` table). See docs/data-model.md.
 *
 * X25519 public key directory for E2EE intent encryption (Phase 5). Just
 * stores and retrieves opaque public-key strings (base64 or hex).
 */

import { sql } from 'kysely';
import { getDb } from './db';

/**
 * Register or rotate a user's E2EE public key. Overwrites any previously registered key.
 */
export async function setPubkey(userId: string, pubkey: string): Promise<void> {
  await sql`
    insert into user_pubkeys (user_id, pubkey) values (${userId}, ${pubkey})
    on conflict (user_id) do update set pubkey = excluded.pubkey
  `.execute(getDb());
}

/**
 * Fetch a user's registered public key, or null if not registered.
 */
export async function getPubkey(userId: string): Promise<string | null> {
  const { rows } = await sql<{ pubkey: string }>`select pubkey from user_pubkeys where user_id = ${userId}`.execute(getDb());
  return rows[0]?.pubkey ?? null;
}

/**
 * Deregister a user's public key (called on member disable/leave).
 */
export async function deletePubkey(userId: string): Promise<void> {
  await sql`delete from user_pubkeys where user_id = ${userId}`.execute(getDb());
}

/**
 * Fetch public keys for a list of user IDs.
 * Users without a registered key are omitted from the result.
 */
export async function getPubkeysForUsers(userIds: string[]): Promise<Record<string, string>> {
  if (userIds.length === 0) return {};
  const { rows } = await sql<{ user_id: string; pubkey: string }>`
    select user_id, pubkey from user_pubkeys where user_id = any(${userIds}::text[])
  `.execute(getDb());
  const result: Record<string, string> = {};
  for (const row of rows) result[row.user_id] = row.pubkey;
  return result;
}

// ─── Reset (for testing) ──────────────────────────────────────────────────────

export async function resetPubkeyStore(): Promise<void> {
  await sql`truncate table user_pubkeys`.execute(getDb());
}
