/**
 * Mandate owner-signature nonce store (v0.7) — `mandate_owner_nonces` table,
 * migration 005. See required-refusals vector "nonce-reused".
 *
 * Defence-in-depth against a third party replaying an owner's signed
 * projection under a different mandate request — NOT a defence against the
 * AS itself (an AS that wants to double-sign can just not check). The AS
 * MUST refuse a mandate request whose `(owner_did, nonce)` pair it has
 * already signed, with `MALFORMED_MANDATE`.
 */
import { sql } from 'kysely';
import { getDb } from './db';

/**
 * Atomically claim an (owner_did, nonce) pair. Returns `true` if this call
 * claimed it (first use), `false` if it was already claimed (replay) —
 * first-write-wins via the table's primary key, never a racy read-then-write.
 */
export async function claimOwnerNonce(ownerDid: string, nonce: string): Promise<boolean> {
  const { rows } = await sql`
    insert into mandate_owner_nonces (owner_did, nonce, claimed_at)
    values (${ownerDid}, ${nonce}, ${Math.floor(Date.now() / 1000)})
    on conflict (owner_did, nonce) do nothing
    returning owner_did
  `.execute(getDb());
  return rows.length > 0;
}

/** Test helper — truncate the nonce table. Test-only. */
export async function resetMandateOwnerNonces(): Promise<void> {
  await sql`truncate table mandate_owner_nonces`.execute(getDb());
}
