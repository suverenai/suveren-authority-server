/**
 * Authorization Store — per-ceremony identity (`authz_<uuid>`). Postgres.
 * See docs/data-model.md for the table layout.
 *
 * Design: doc/authorization-identity-design.md (2026-07-02). Core principle:
 * a fingerprint (boundsHash) describes CONTENT; an identity names a DECISION.
 * Every authorization ceremony gets its own immutable id, so same-bounds
 * grants can coexist (no silent merge), revocation is permanent (no
 * resurrection via re-attest), and every surface joins on the same key.
 *
 * Tables:
 * - authorizations                  — the record (NX create via unique PK)
 * - authorization_domains            — attested domains (atomic set)
 * - authorization_deferred_domains   — deferred-commitment domains (atomic set)
 * - authorization_attestations       — retained signed blobs per (id, domain)
 * - authorization_revocations        — permanent tombstone (no delete path)
 * - authorization_user_index         — every user who has ever attested a
 *                                       domain on this id (creator or co-approver)
 *
 * The fingerprint index (duplicate-bounds hint) is NOT a separate table — it
 * is a query over authorizations(bounds_hash, group_id), which is immutable
 * per row after creation and therefore always in sync.
 */

import { randomUUID } from 'crypto';
import { sql } from 'kysely';
import type { AgentBoundsParams } from '@humanagencyp/hap-core';
import { getDb } from './db';

// ─── Types ────────────────────────────────────────────────────────────────────

export const AUTHZ_ID_RE = /^authz_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export interface AuthorizationRecord {
  authorizationId: string;
  boundsHash: string;
  contextHash: string;
  gateContentHashes: Record<string, string>;
  profileId: string;
  bounds: AgentBoundsParams;
  requiredDomains: string[];
  deferredCommitmentDomains: string[];
  createdAt: number;
  createdBy: string;
  groupId: string;
  commitmentMode?: 'automatic' | 'review';
  aboveCap?: boolean;
  approversFrozen?: string[];
  title?: string;
  intentCiphertext?: string;
  encryptedKeys?: Record<string, { ct: string; enc: string }>;
  version: number;
  replaces?: string;
}

export interface StoredAuthzAttestation {
  authorizationId: string;
  domain: string;
  blob: string;
  expiresAt: number;
  publishedAt: number;
}

export interface AuthzRevocation {
  authorizationId: string;
  revokedBy: string;
  revokedAt: number;
  reason?: string;
}

export type CreateResult = 'created' | 'exists';

interface AuthzRow {
  authorization_id: string;
  bounds_hash: string;
  context_hash: string;
  gate_content_hashes: Record<string, string>;
  profile_id: string;
  bounds: AgentBoundsParams;
  required_domains: string[];
  deferred_commitment_domains: string[];
  created_at: number;
  created_by: string;
  group_id: string;
  commitment_mode: string | null;
  above_cap: boolean | null;
  approvers_frozen: string[] | null;
  title: string | null;
  intent_ciphertext: string | null;
  encrypted_keys: Record<string, { ct: string; enc: string }> | null;
  version: number;
  replaces: string | null;
}

function fromRow(row: AuthzRow): AuthorizationRecord {
  return {
    authorizationId: row.authorization_id,
    boundsHash: row.bounds_hash,
    contextHash: row.context_hash,
    gateContentHashes: row.gate_content_hashes,
    profileId: row.profile_id,
    bounds: row.bounds,
    requiredDomains: row.required_domains,
    deferredCommitmentDomains: row.deferred_commitment_domains,
    createdAt: row.created_at,
    createdBy: row.created_by,
    groupId: row.group_id,
    commitmentMode: (row.commitment_mode as 'automatic' | 'review') ?? undefined,
    aboveCap: row.above_cap ?? undefined,
    approversFrozen: row.approvers_frozen ?? undefined,
    title: row.title ?? undefined,
    intentCiphertext: row.intent_ciphertext ?? undefined,
    encryptedKeys: row.encrypted_keys ?? undefined,
    version: row.version,
    replaces: row.replaces ?? undefined,
  };
}

/**
 * Test helper — truncates every authz table. Test-only: no production code
 * path calls it (see groups-store.ts's resetGroupStore for why this is a real
 * wipe, not a no-op, and why file-level test parallelism is off).
 */
export async function resetAuthzStore(): Promise<void> {
  const db = getDb();
  await sql`truncate table
    authorizations, authorization_domains, authorization_deferred_domains,
    authorization_attestations, authorization_revocations, authorization_user_index
  `.execute(db);
}

// ─── Identity ─────────────────────────────────────────────────────────────────

export function mintAuthorizationId(): string {
  return `authz_${randomUUID()}`;
}

export function isValidAuthorizationId(id: string): boolean {
  return AUTHZ_ID_RE.test(id);
}

/**
 * Does an incoming ceremony's content match an existing record's? Identical
 * hashes ⇒ the call is an idempotent retry / additional approver / renew of
 * the SAME decision. Any difference ⇒ it is a different decision and must not
 * reuse the id (`409 AUTHZ_MISMATCH` at the route layer).
 */
export function contentMatches(
  record: AuthorizationRecord,
  incoming: { boundsHash: string; contextHash: string; gateContentHashes: Record<string, string> },
): boolean {
  if (record.boundsHash !== incoming.boundsHash) return false;
  if (record.contextHash !== incoming.contextHash) return false;
  const a = record.gateContentHashes ?? {};
  const b = incoming.gateContentHashes ?? {};
  const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
  for (const k of keys) if (a[k] !== b[k]) return false;
  return true;
}

// ─── Records (NX create — uniqueness ENFORCED, not assumed) ──────────────────

/**
 * Atomic first-write-wins create. Returns 'exists' when the id is already
 * taken — the caller then re-reads the record and validates owner + content
 * hashes (idempotent retry vs AUTHZ_MISMATCH). Never overwrites.
 */
export async function createAuthorization(record: AuthorizationRecord): Promise<CreateResult> {
  const { rows } = await sql`
    insert into authorizations (
      authorization_id, bounds_hash, context_hash, gate_content_hashes, profile_id, bounds,
      required_domains, deferred_commitment_domains, created_at, created_by, group_id,
      commitment_mode, above_cap, approvers_frozen, title, intent_ciphertext, encrypted_keys, version, replaces
    ) values (
      ${record.authorizationId}, ${record.boundsHash}, ${record.contextHash}, ${JSON.stringify(record.gateContentHashes)}::jsonb,
      ${record.profileId}, ${JSON.stringify(record.bounds)}::jsonb, ${JSON.stringify(record.requiredDomains)}::jsonb,
      ${JSON.stringify(record.deferredCommitmentDomains)}::jsonb, ${record.createdAt}, ${record.createdBy}, ${record.groupId},
      ${record.commitmentMode ?? null}, ${record.aboveCap ?? null}, ${record.approversFrozen ? JSON.stringify(record.approversFrozen) : null}::jsonb,
      ${record.title ?? null}, ${record.intentCiphertext ?? null}, ${record.encryptedKeys ? JSON.stringify(record.encryptedKeys) : null}::jsonb,
      ${record.version}, ${record.replaces ?? null}
    )
    on conflict (authorization_id) do nothing
    returning authorization_id
  `.execute(getDb());
  return rows.length > 0 ? 'created' : 'exists';
}

export async function getAuthorization(id: string): Promise<AuthorizationRecord | null> {
  const { rows } = await sql<AuthzRow>`select * from authorizations where authorization_id = ${id}`.execute(getDb());
  return rows[0] ? fromRow(rows[0]) : null;
}

/** Ids of the mandates that declare they replace `id`. */
export async function listReplacementsOf(id: string): Promise<string[]> {
  const { rows } = await sql<{ authorization_id: string }>`select authorization_id from authorizations where replaces = ${id}`.execute(getDb());
  return rows.map((r) => r.authorization_id);
}

/** Renew (expiry-only): bump the version counter. Content fields never change. No-op on an unknown id. */
export async function bumpAuthorizationVersion(id: string): Promise<void> {
  await sql`update authorizations set version = version + 1 where authorization_id = ${id}`.execute(getDb());
}

// ─── Attested domains (atomic set — no read-modify-write races) ──────────────

export async function addAttestedDomain(id: string, domain: string): Promise<void> {
  await sql`
    insert into authorization_domains (authorization_id, domain) values (${id}, ${domain})
    on conflict do nothing
  `.execute(getDb());
}

export async function getAttestedDomains(id: string): Promise<string[]> {
  const { rows } = await sql<{ domain: string }>`
    select domain from authorization_domains where authorization_id = ${id} order by domain
  `.execute(getDb());
  return rows.map((r) => r.domain);
}

// ─── Deferred-commitment domains (review mode, atomic set) ────────────────────

export async function addDeferredCommitmentDomain(id: string, domain: string): Promise<void> {
  await sql`
    insert into authorization_deferred_domains (authorization_id, domain) values (${id}, ${domain})
    on conflict do nothing
  `.execute(getDb());
}

export async function getDeferredCommitmentDomains(id: string): Promise<string[]> {
  const { rows } = await sql<{ domain: string }>`
    select domain from authorization_deferred_domains where authorization_id = ${id} order by domain
  `.execute(getDb());
  return rows.map((r) => r.domain);
}

// ─── Attestations (RETAINED, per (id, domain) — replace on re-attest) ────────

/**
 * Store the signed attestation blob. NO expiry — retention is deliberate (see
 * the original Redis-era comment in git history: profiles' retention_minimum
 * requires the signed artifact to outlive the grant). Replaces per (id, domain).
 */
export async function publishAuthzAttestation(att: StoredAuthzAttestation): Promise<void> {
  await sql`
    insert into authorization_attestations (authorization_id, domain, blob, expires_at, published_at)
    values (${att.authorizationId}, ${att.domain}, ${att.blob}, ${att.expiresAt}, ${att.publishedAt})
    on conflict (authorization_id, domain) do update set
      blob = excluded.blob, expires_at = excluded.expires_at, published_at = excluded.published_at
  `.execute(getDb());
}

/**
 * Every retained attestation for this authorization, expired ones INCLUDED.
 */
export async function getRetainedAuthzAttestations(id: string): Promise<StoredAuthzAttestation[]> {
  const { rows } = await sql<{ authorization_id: string; domain: string; blob: string; expires_at: number; published_at: number }>`
    select * from authorization_attestations where authorization_id = ${id}
  `.execute(getDb());
  return rows.map((r) => ({
    authorizationId: r.authorization_id,
    domain: r.domain,
    blob: r.blob,
    expiresAt: r.expires_at,
    publishedAt: r.published_at,
  }));
}

/**
 * Live attestations only — the JS application clock decides liveness, never
 * the database's.
 */
export async function getAuthzAttestations(id: string): Promise<StoredAuthzAttestation[]> {
  const now = Math.floor(Date.now() / 1000);
  const retained = await getRetainedAuthzAttestations(id);
  return retained.filter((att) => att.expiresAt > now);
}

// ─── Revocation (permanent — there is deliberately NO clear function) ────────

/**
 * Revoke an authorization. Idempotent with first-write-wins: a second revoke
 * returns the ORIGINAL entry unchanged. A revoked id can never be attested,
 * renewed, or un-revoked — "I want it back" is a new ceremony with a new id.
 */
export async function revokeAuthorization(id: string, revokedBy: string, reason?: string): Promise<AuthzRevocation> {
  // Before the legacy write: if this fails, nothing was revoked and the call can be repeated; it can never turn a
  // revocation that was written into a 500.
  await dropSealedBodies(id);
  const revokedAt = Math.floor(Date.now() / 1000);
  const { rows } = await sql<{ authorization_id: string; revoked_by: string; revoked_at: number; reason: string | null }>`
    insert into authorization_revocations (authorization_id, revoked_by, revoked_at, reason)
    values (${id}, ${revokedBy}, ${revokedAt}, ${reason ?? null})
    on conflict (authorization_id) do nothing
    returning *
  `.execute(getDb());

  if (rows.length > 0) {
    const r = rows[0];
    return { authorizationId: r.authorization_id, revokedBy: r.revoked_by, revokedAt: r.revoked_at, reason: r.reason ?? undefined };
  }

  const existing = (await getAuthzRevocation(id))!;
  return existing;
}

export async function getAuthzRevocation(id: string): Promise<AuthzRevocation | null> {
  const { rows } = await sql<{ authorization_id: string; revoked_by: string; revoked_at: number; reason: string | null }>`
    select * from authorization_revocations where authorization_id = ${id}
  `.execute(getDb());
  const r = rows[0];
  if (!r) return null;
  return { authorizationId: r.authorization_id, revokedBy: r.revoked_by, revokedAt: r.revoked_at, reason: r.reason ?? undefined };
}

/**
 * Every authorization record in the store. Maintenance/reporting use
 * (one-time migrations, audits). Never call this on a request path.
 */
export async function getAllAuthorizations(): Promise<AuthorizationRecord[]> {
  const { rows } = await sql<AuthzRow>`select * from authorizations`.execute(getDb());
  return rows.map(fromRow);
}

/**
 * Authorizations where `domain` is required but has not yet attested, and at
 * least one other domain holds a live attestation (i.e. a real in-progress
 * multi-owner ceremony, not an untouched draft).
 *
 * Server-internal only (no caller, full scan) — never expose over a route; a
 * domain name alone is not a scope. `GET /api/mandates/pending` uses the
 * scoped `getPendingAuthorizationsForDomainAndCaller` below instead.
 */
export async function getPendingAuthorizationsForDomain(domain: string): Promise<AuthorizationRecord[]> {
  const results: AuthorizationRecord[] = [];
  const all = await getAllAuthorizations();

  for (const record of all) {
    if (!record.requiredDomains.includes(domain)) continue;
    const attested = await getAttestedDomains(record.authorizationId);
    if (attested.includes(domain)) continue;
    const live = await getAuthzAttestations(record.authorizationId);
    if (live.length === 0) continue;
    if (await getAuthzRevocation(record.authorizationId)) continue;
    results.push(record);
  }
  return results;
}

/**
 * SECURITY FIX (2026-10-11) — `GET /api/mandates?authorization_id=` used to
 * answer any authenticated caller with any id's bounds, mandate blobs,
 * revocation state and domains: `getAuthorization(id)` has no caller at all.
 * This is the scoped replacement the route now uses: a caller may see the
 * record only if they created it, OR they appear in the per-ceremony user
 * index (`authorization_user_index` — everyone who has ever attested a
 * domain on this id; covers the creator too, but also a co-approver who
 * later left the group), OR they are a currently ACTIVE member of the
 * record's group (covers a team member checking status without having
 * attested anything themselves yet). An id that exists but fails all three
 * reads back exactly like an unknown id — the caller must not learn a
 * mandate exists from the response shape.
 */
export async function getAuthorizationForCaller(id: string, callerUserId: string): Promise<AuthorizationRecord | null> {
  const { rows } = await sql<AuthzRow>`
    select a.* from authorizations a
    where a.authorization_id = ${id}
      and (
        a.created_by = ${callerUserId}
        or exists (
          select 1 from authorization_user_index i
          where i.authorization_id = a.authorization_id and i.user_id = ${callerUserId}
        )
        or exists (
          select 1 from group_members m
          where m.group_id = a.group_id and m.user_id = ${callerUserId}
            and coalesce(m.status, 'active') <> 'disabled'
        )
      )
  `.execute(getDb());
  return rows[0] ? fromRow(rows[0]) : null;
}

/**
 * SECURITY FIX (2026-10-11) — `GET /api/mandates/pending?domain=` used to
 * scan every account's authorizations for ANY domain string and return
 * profile_id, bounds and required/attested domains for each match: no
 * caller, no scope, and `getPendingAuthorizationsForDomain`'s own full
 * `getAllAuthorizations()` scan on every call. A domain name alone is not a
 * scope (same lesson as proposal-store's `getProposalsByDomainForMember`):
 * every personal workspace uses 'owner', so filtering by name alone would
 * hand every personal user's pending ceremony to anyone who asked for
 * `?domain=owner`.
 *
 * Scoped to a CALLER: only candidates whose group the caller is an ACTIVE
 * member of, and where the caller holds `domain` — the same domain-holding
 * rule the proposals resolve route enforces (`member.domains` includes it,
 * or `domain` is bare the caller's own userId, the personal-assignment
 * fallback for team members whose `domains` was never renamed off their
 * join-time default). The query itself bounds the candidate set (no full
 * scan); the attested/live/revoked business rules below are unchanged from
 * `getPendingAuthorizationsForDomain`.
 */
export async function getPendingAuthorizationsForDomainAndCaller(
  domain: string,
  callerUserId: string,
): Promise<AuthorizationRecord[]> {
  const { rows } = await sql<AuthzRow>`
    select a.* from authorizations a
    join group_members m on m.group_id = a.group_id and m.user_id = ${callerUserId}
    where a.required_domains ? ${domain}
      and coalesce(m.status, 'active') <> 'disabled'
      and (m.domains ? ${domain} or ${domain} = ${callerUserId})
  `.execute(getDb());

  const results: AuthorizationRecord[] = [];
  for (const record of rows.map(fromRow)) {
    const attested = await getAttestedDomains(record.authorizationId);
    if (attested.includes(domain)) continue;
    const live = await getAuthzAttestations(record.authorizationId);
    if (live.length === 0) continue;
    if (await getAuthzRevocation(record.authorizationId)) continue;
    results.push(record);
  }
  return results;
}

/**
 * Device keys (plan 20.19): a mandate's sealed body is deleted whenever its authorization ends or is deleted,
 * by whatever path (revoke route, leave, disable, delete, new root DID). A no-op for an authorization with no
 * grant, so every other account is untouched.
 */
export async function dropSealedBodies(authorizationId: string): Promise<void> {
  await sql`
    delete from mandate_bodies where mandate_id in (
      select mandate_id from mandate_grants where authorization_id = ${authorizationId}
      union select mandate_id from mandate_issuances where authorization_id = ${authorizationId}
    )
  `.execute(getDb());
}

/**
 * Hard-delete an authorization's record, domain sets, attestation blobs, and
 * user-index entries. The revocation entry is deliberately KEPT as a
 * tombstone — deletion never re-opens an id for reuse.
 */
export async function deleteAuthorization(id: string, _userId: string): Promise<void> {
  await dropSealedBodies(id);
  await sql`delete from authorizations where authorization_id = ${id}`.execute(getDb());
  await sql`delete from authorization_domains where authorization_id = ${id}`.execute(getDb());
  await sql`delete from authorization_deferred_domains where authorization_id = ${id}`.execute(getDb());
  await sql`delete from authorization_attestations where authorization_id = ${id}`.execute(getDb());
  await sql`delete from authorization_user_index where authorization_id = ${id}`.execute(getDb());
}

/**
 * Demo/maintenance wipe of the ENTIRE authorization keyspace (records, sets,
 * attestations, revocations, indexes). Never used in normal operation.
 */
export async function deleteAllAuthorizations(): Promise<void> {
  const db = getDb();
  await sql`delete from authorizations`.execute(db);
  await sql`delete from authorization_domains`.execute(db);
  await sql`delete from authorization_deferred_domains`.execute(db);
  await sql`delete from authorization_attestations`.execute(db);
  await sql`delete from authorization_revocations`.execute(db);
  await sql`delete from authorization_user_index`.execute(db);
}

// ─── User index ───────────────────────────────────────────────────────────────

export async function indexUserAuthorization(userId: string, id: string): Promise<void> {
  await sql`
    insert into authorization_user_index (user_id, authorization_id) values (${userId}, ${id})
    on conflict do nothing
  `.execute(getDb());
}

export async function getUserAuthorizationIds(userId: string): Promise<string[]> {
  const { rows } = await sql<{ authorization_id: string }>`
    select authorization_id from authorization_user_index where user_id = ${userId} order by authorization_id
  `.execute(getDb());
  return rows.map((r) => r.authorization_id);
}

// ─── Fingerprint index (duplicate warning / overlap hints — never identity) ──
//
// Derived from authorizations(bounds_hash, group_id) — both immutable after
// creation, so a query is always in sync; no separate index table needed.

/** @deprecated no-op — the fingerprint index is now a query, not a write. Kept so callers need no changes. */
export async function indexFingerprint(_boundsHash: string, _groupId: string, _id: string): Promise<void> {
  // Intentionally a no-op.
}

export async function getAuthorizationIdsByFingerprint(boundsHash: string, groupId: string): Promise<string[]> {
  const { rows } = await sql<{ authorization_id: string }>`
    select authorization_id from authorizations where bounds_hash = ${boundsHash} and group_id = ${groupId}
    order by authorization_id
  `.execute(getDb());
  return rows.map((r) => r.authorization_id);
}
