/**
 * Mandate grants (device-keys plan 4.4, 6.2, 20.3, 20.20; build step 13, AS side).
 *
 * A grant is a device's signature on a mandate, with the device's check (DEC-47).
 * For an account with a device chain it is the authority: the Authority Server
 * stores it, serves it, and issues a mandate or a ticket only under a stored grant
 * that verifies against the owner's chain NOW. Everything is behind
 * SUVEREN_DEVICE_KEYS=on and bites only for an account with a chain
 * (`users.root_did`); any other account is handled exactly as before.
 *
 * Reading of 4.4 (strictest where the plan leaves a choice):
 * - The grant names the mandate by an id the DEVICE chose (`mandate_id`), not one the
 *   AS mints: an AS-minted id would let the AS issue what the owner never signed.
 * - The grant's members besides the fixed ones are, generically, the members of v0.8's
 *   owner-signature projection (hap-core `buildMandateProjection`), those a mandate does
 *   not have as `null`, plus `authorization_id`, `group_id` (so a grant cannot be moved to
 *   another authorization or team) and `chain_dids` (20.3). Member names that the
 *   projection shares with the grant's fixed members (`typ`, `owner_did`, `nonce`) or that
 *   only an owner signature carries (`binding`, `signing_surface`) are left out.
 *   The set of names is derived from the projection, not hand-listed (see GRANT_FIELD_KEYS).
 * - `grant` is version 1; `change` is exactly the highest stored version + 1; `revoke`
 *   names the highest stored version and is final. A lower or equal version is refused
 *   (GRANT_VERSION_REFUSED), a repeat of the very same grant answers as stored.
 * - A grant is verified against the chain of the SESSION's account (never a DID taken
 *   from the object), at the AS's current head: signature, device active, named head,
 *   check by a granting device over THIS grant's hash, every member equal.
 * - The stored grant is verified again, against the chain as it is then, each time a
 *   mandate or a ticket depends on it: a signer that was removed since no longer counts.
 * - A mandate stands on the grant of the version that was ISSUED (`mandate_issuances`), not on the
 *   newest stored one: a `change` is stored first and the previous version keeps working until the
 *   mandate of the new version is actually issued. Once a newer version of the mandate was issued, under
 *   any authorization, an older version gets no ticket and no proposal. A `change` may alter any member.
 *   A change of bounds, scope, the intent gate or the profile cannot update the same authorization (an
 *   authorization is one immutable decision), nor can a change of the commitment mode or of whether the
 *   mandate carries above-cap approvers (the record keeps the first version's mode and deferred domains):
 *   each names a NEW `authorization_id` and `replaces` = the previous one. Issuing it creates that
 *   authorization, and every older authorization of the mandate ends in the same moment. Cumulative
 *   counters are per (group, profile, action type), so a new authorization does not reset them. A new
 *   authorization is allowed whether or not the content differs; the same one is allowed only when the
 *   content is unchanged. A change that only moves the approvers, the expiry or the disclosed fields
 *   keeps the authorization.
 * - The guards bite for every account that has or had a chain (`users.root_did` set, or an applied
 *   request for a new root DID), whatever the flag says: the flag only opens the device routes.
 * - `title` is display text of the authorization record; it is in no grant and decides nothing.
 */
import { sql } from 'kysely';
import {
  buildMandateProjection,
  type MandatePayload,
} from '@humanagencyp/hap-core';
import {
  grantHash,
  jcs,
  verifyGrant,
  type MandateGrant,
} from '@humanagencyp/hap-core/device-keys';
import { getDb, type Executor } from '../db';
import { getAuthorization, isValidAuthorizationId } from '../authz-store';
import { resolveProfile } from '../profiles-store';
import { computeProfileHash } from '@humanagencyp/hap-core';
import { verifiedStateOf } from './chain-store';
import { refuse } from './errors';
import { deleteBodiesOfMandate, deleteBodiesBelowVersion, setBodyExpiry } from './mandate-bodies';

/** Members the projection and the grant both name, or that only an owner signature carries. */
const NOT_FROM_PROJECTION = new Set(['typ', 'owner_did', 'nonce', 'binding', 'signing_surface']);
/** Members the AS adds to the projection's (see the header). */
const EXTRA_MEMBERS = ['authorization_id', 'group_id', 'chain_dids', 'replaces'] as const;
/** The fixed members of every grant (hap-core `buildGrant`); `sig`, `sigs` and `checks` are never members. */
const FIXED_MEMBERS = new Set(['typ', 'v', 'op', 'owner_did', 'key_id', 'chain_seq', 'chain_head', 'mandate_id', 'mandate_version', 'granted_at', 'nonce']);

type ProjectionEntry = Parameters<typeof buildMandateProjection>[1];
function dummyEntry(did = 'did:key:z'): ProjectionEntry {
  return { did, nonce: 'n', binding: 'b', signing_surface: 's' } as unknown as ProjectionEntry;
}

function dummyPayload(full: boolean): MandatePayload {
  const base = {
    mandate_id: 'm', version: '0.8', profile_id: 'p', profile_hash: 'h', bounds_hash: 'h', scope_hash: 'h',
    execution_context_hash: 'h', gate_content_hashes: {}, issuer: 'i', mandate_owners: [{ did: 'did:key:z' }],
    commitment_mode: full ? 'review_above_cap' : 'review', issued_at: 0, expires_at: 0,
  };
  return (full
    ? { ...base, intent_disclosure_hash: 'h', disclose_fields: [], above_cap_caps: {}, above_cap_approvers: [], above_cap_approvals: 1 }
    : base) as unknown as MandatePayload;
}

function projectionKeys(full: boolean): string[] {
  return Object.keys(buildMandateProjection(dummyPayload(full), dummyEntry())).filter((k) => !NOT_FROM_PROJECTION.has(k));
}

let keyCache: { all: readonly string[]; required: ReadonlySet<string> } | null = null;
function keys() {
  keyCache ??= {
    all: [...projectionKeys(true), ...EXTRA_MEMBERS].sort(),
    // The members a mandate always has: these may never be null. The rest are null when the mandate lacks them.
    required: new Set([...projectionKeys(false), ...EXTRA_MEMBERS.filter((k) => k !== 'replaces')]),
  };
  return keyCache;
}
/** Every member (besides the fixed ones) a grant carries, derived from the owner-signature projection. Computed on first use. */
export function grantFieldKeys(): readonly string[] {
  return keys().all;
}

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

/** A device's `granted_at` may not lie further ahead of the AS's clock than this (seconds). */
export const GRANT_MAX_FUTURE_SKEW = 300;

// ─────────────────────────────────────────────────────────────────────────────
// What a mandate's grant must say
// ─────────────────────────────────────────────────────────────────────────────

/**
 * True for an account that has a device chain, or HAD one (a request for a new root DID took effect: its
 * root DID is empty until a new set-up, and a mandate made for it by an email-link session alone would be
 * the server-made mandate that 4.4 forbids). Independent of the flag: in production no such row exists.
 */
export async function accountHasChain(userId: string, db: Executor = getDb()): Promise<boolean> {
  const { rows } = await sql<{ chain: boolean }>`
    select (u.root_did is not null or exists (select 1 from identity_resets r where r.user_id = u.id and r.state = 'applied')) as chain
    from users u where u.id = ${userId}
  `.execute(db);
  return rows[0]?.chain === true;
}

/** Of these DIDs, those whose account has a device chain. */
export async function didsWithChain(dids: readonly string[]): Promise<Set<string>> {
  if (dids.length === 0) return new Set();
  const { rows } = await sql<{ root_did: string }>`select root_did from users where root_did = any(${[...dids]})`.execute(getDb());
  return new Set(rows.map((r) => r.root_did));
}

/** `chain_dids` (20.3): the DIDs among the owner and the approvers that have a chain, sorted, each once. */
export async function chainDidsOf(ownerDid: string, approverDids: readonly string[] | undefined): Promise<string[]> {
  const all = [...new Set([ownerDid, ...(approverDids ?? [])])];
  const have = await didsWithChain(all);
  return all.filter((d) => have.has(d)).sort();
}

/**
 * The members a grant must carry for this mandate: the owner-signature projection
 * of the mandate (a member the mandate does not have is `null`), plus the
 * authorization and group it was issued under, plus `chain_dids`.
 */
export async function grantFieldsOf(
  payload: MandatePayload,
  context: { authorizationId: string; groupId: string; replaces?: string | null },
): Promise<Record<string, unknown>> {
  const ownerDid = payload.mandate_owners?.[0]?.did;
  if (!ownerDid) refuse(400, 'MALFORMED_MANDATE', 'the mandate names no owner');
  const projection = buildMandateProjection(payload, dummyEntry(ownerDid)) as unknown as Record<string, unknown>;
  const fields: Record<string, unknown> = {};
  for (const k of grantFieldKeys()) {
    if ((EXTRA_MEMBERS as readonly string[]).includes(k)) continue;
    fields[k] = projection[k] === undefined ? null : projection[k];
  }
  fields.authorization_id = context.authorizationId;
  fields.group_id = context.groupId;
  fields.chain_dids = await chainDidsOf(ownerDid, payload.above_cap_approvers);
  fields.replaces = context.replaces ?? null;
  return fields;
}

/** The members of a grant that are not fixed ones: what it says about the mandate. */
export function mandateMembersOf(grant: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(grant)) if (!FIXED_MEMBERS.has(k)) out[k] = v;
  return out;
}

/** The grant's own members must be exactly the expected set, the always-present ones not null. */
function checkMemberSet(members: Record<string, unknown>): void {
  const have = Object.keys(members).sort();
  const all = grantFieldKeys();
  if (jcs(have) !== jcs([...all])) {
    const missing = all.filter((k) => !have.includes(k));
    const extra = have.filter((k) => !all.includes(k));
    refuse(400, 'GRANT_FIELDS_INVALID', `a grant carries exactly the mandate's members (missing: ${missing.join(', ') || 'none'}; extra: ${extra.join(', ') || 'none'})`);
  }
  for (const k of keys().required) {
    if (members[k] === null || members[k] === undefined) refuse(400, 'GRANT_FIELDS_INVALID', `grant member ${k} may not be null`);
  }
  // The approvers are named in one order: DIDs ascending, bytewise, each once (the Authority Server signs them so).
  if (Array.isArray(members.above_cap_approvers)) {
    const a = members.above_cap_approvers as unknown[];
    if (a.some((d) => typeof d !== 'string') || a.some((d, i) => i > 0 && !((a[i - 1] as string) < (d as string)))) {
      refuse(400, 'GRANT_FIELDS_INVALID', 'above_cap_approvers must be sorted ascending (bytewise) with no repeats');
    }
  }
  if (members.version !== '0.8') refuse(400, 'GRANT_FIELDS_INVALID', 'a grant covers a v0.8 mandate');
  if (typeof members.expires_at !== 'number' || !Number.isSafeInteger(members.expires_at)) refuse(400, 'GRANT_FIELDS_INVALID', 'expires_at must be an integer');
  if (typeof members.authorization_id !== 'string' || !isValidAuthorizationId(members.authorization_id)) refuse(400, 'GRANT_FIELDS_INVALID', 'authorization_id is not an authorization id');
  if (typeof members.group_id !== 'string' || members.group_id.length === 0) refuse(400, 'GRANT_FIELDS_INVALID', 'group_id must be a non-empty string');
  if (members.replaces !== null && (typeof members.replaces !== 'string' || !isValidAuthorizationId(members.replaces))) refuse(400, 'GRANT_FIELDS_INVALID', 'replaces must be null or an authorization id');
  if (!Array.isArray(members.chain_dids) || members.chain_dids.some((d) => typeof d !== 'string')) refuse(400, 'GRANT_FIELDS_INVALID', 'chain_dids must be a list of DIDs');
}

// ─────────────────────────────────────────────────────────────────────────────
// Storage
// ─────────────────────────────────────────────────────────────────────────────

export interface StoredGrant {
  mandateId: string;
  mandateVersion: number;
  op: 'grant' | 'change' | 'revoke';
  userId: string;
  keyId: string;
  authorizationId: string;
  groupId: string;
  grantHash: string;
  grant: MandateGrant;
  sig: string;
  check: unknown | null;
  asChainSeq: number;
  storedAt: number;
}

interface GrantRow {
  mandate_id: string; mandate_version: number; op: 'grant' | 'change' | 'revoke'; user_id: string; key_id: string;
  authorization_id: string; group_id: string; grant_hash: string; grant: MandateGrant; sig: string; check: unknown | null;
  as_chain_seq: number; stored_at: string | number;
}

function fromRow(r: GrantRow): StoredGrant {
  return {
    mandateId: r.mandate_id, mandateVersion: r.mandate_version, op: r.op, userId: r.user_id, keyId: r.key_id,
    authorizationId: r.authorization_id, groupId: r.group_id, grantHash: r.grant_hash, grant: r.grant, sig: r.sig,
    check: r.check, asChainSeq: r.as_chain_seq, storedAt: Number(r.stored_at),
  };
}

/** Every stored grant of a mandate, oldest version first. */
export async function grantsOfMandate(mandateId: string, db: Executor = getDb()): Promise<StoredGrant[]> {
  const { rows } = await sql<GrantRow>`
    select mandate_id, mandate_version, op, user_id, key_id, authorization_id, group_id, grant_hash, "grant" as grant, sig, "check" as check, as_chain_seq, stored_at
    from mandate_grants where mandate_id = ${mandateId} order by mandate_version, case op when 'revoke' then 1 else 0 end
  `.execute(db);
  return rows.map(fromRow);
}

/** The newest `grant` or `change` of the rows, or null. */
function newestGrant(rows: StoredGrant[]): StoredGrant | null {
  let best: StoredGrant | null = null;
  for (const r of rows) if (r.op !== 'revoke' && (!best || r.mandateVersion > best.mandateVersion)) best = r;
  return best;
}

function statusOfCode(code: string): number {
  switch (code) {
    case 'MALFORMED':
      return 400;
    case 'CHAIN_AHEAD':
    case 'GRANT_MISMATCH':
      return 409;
    default:
      return 403; // WRONG_ROOT, NOT_ACTIVE, BAD_SIGNATURE, CHECK_REQUIRED, FORK
  }
}

function asRefusal(e: unknown): never {
  const code = (e as { name?: string; code?: string })?.name === 'DeviceKeysError' ? (e as { code: string }).code : null;
  if (code) refuse(statusOfCode(code), code, `grant refused: ${(e as Error).message}`);
  throw e;
}

function isUniqueViolation(err: unknown): string | null {
  if (typeof err === 'object' && err !== null && (err as { code?: string }).code === '23505') return String((err as { constraint?: string }).constraint ?? '');
  return null;
}

export interface StoreGrantResult {
  /** 201 when stored now; 200 when the very same grant was on file. */
  status: 200 | 201;
  stored: StoredGrant;
  /** The authorization that a `revoke` ended now, if any. */
  revokedAuthorizationId?: string;
}

/**
 * Store `{ grant, sig, check }` for `mandateId` under the device session of `userId`.
 * Every refusal is a DeviceRouteError.
 */
export async function storeGrant(userId: string, mandateId: string, env: { grant: unknown; sig: unknown; check?: unknown }): Promise<StoreGrantResult> {
  if (typeof env.grant !== 'object' || env.grant === null || Array.isArray(env.grant)) refuse(400, 'MALFORMED', 'grant must be an object');
  if (typeof env.sig !== 'string' || env.sig.length === 0) refuse(400, 'MALFORMED', 'sig must be a string');
  if (env.check !== undefined && env.check !== null && (typeof env.check !== 'object' || Array.isArray(env.check))) refuse(400, 'MALFORMED', 'check must be an object');
  const raw = env.grant as Record<string, unknown>;
  const op = raw.op;
  const version = raw.mandate_version;
  if (op !== 'grant' && op !== 'change' && op !== 'revoke') refuse(400, 'MALFORMED', 'op must be grant, change or revoke');
  if (typeof version !== 'number' || !Number.isSafeInteger(version) || version < 1) refuse(400, 'MALFORMED', 'mandate_version must be an integer from 1');
  if (raw.mandate_id !== mandateId) refuse(409, 'GRANT_MISMATCH', 'the grant names another mandate than the route');

  // The owner's chain, from the AS's own store, at its current head.
  const verified = await verifiedStateOf(userId);
  if (!verified) refuse(403, 'NOT_ACTIVE', 'this account has no device chain');
  const chain = verified.state;

  // The profile may come over the network: resolved before any lock is taken.
  const profileId = typeof raw.profile_id === 'string' ? raw.profile_id : null;
  const profile = op !== 'revoke' && profileId ? await resolveProfile(profileId) : null;

  return getDb().transaction().execute(async (trx) => {
    // One grant at a time per account, and no chain entry lands while this one is checked.
    await sql`select id from users where id = ${userId} for update`.execute(trx);
    const { rows: headRows } = await sql<{ seq: number }>`select max(seq) as seq from device_chain_entries where user_id = ${userId}`.execute(trx);
    if (headRows[0]?.seq !== chain.head.seq) refuse(409, 'CHAIN_HEAD_MOVED', 'the chain has moved on; fetch it and sign again', { head: chain.head });

    const rows = await grantsOfMandate(mandateId, trx);
    if (rows.some((r) => r.userId !== userId)) refuse(409, 'MANDATE_ID_TAKEN', 'this mandate id belongs to another account');
    const revoked = rows.find((r) => r.op === 'revoke');
    const newest = newestGrant(rows);

    // ── what the grant must say about the mandate
    let mandateFields: Record<string, unknown>;
    if (op === 'revoke') {
      if (!newest) refuse(404, 'MANDATE_UNKNOWN', 'no grant is stored for this mandate, so there is nothing to revoke here');
      mandateFields = mandateMembersOf(newest.grant as unknown as Record<string, unknown>);
    } else {
      mandateFields = mandateMembersOf(raw);
      checkMemberSet(mandateFields);
    }

    // ── versions (4.4): never an older one, a revoke is final
    if (revoked) {
      if (op === 'revoke' && version === revoked.mandateVersion) return { status: 200 as const, stored: revoked };
      refuse(409, 'MANDATE_REVOKED', 'this mandate was revoked; a revocation is final');
    }
    const existing = rows.find((r) => r.mandateVersion === version && r.op === op);
    // An older version is refused, even the very grant that is on file: only the newest answers a retry.
    if (op !== 'revoke' && newest && version < newest.mandateVersion) {
      refuse(409, 'GRANT_VERSION_REFUSED', `the newest version is ${newest.mandateVersion}; an older one is refused`, { current_version: newest.mandateVersion });
    }
    if (op === 'grant') {
      if (version !== 1) refuse(409, 'GRANT_VERSION_REFUSED', 'a first grant is version 1');
    } else if (op === 'change') {
      if (!newest) refuse(409, 'GRANT_VERSION_REFUSED', 'a change needs a stored grant to change');
      if (!existing && version !== newest.mandateVersion + 1) {
        refuse(409, 'GRANT_VERSION_REFUSED', `the next version is ${newest.mandateVersion + 1}; an older or skipped version is refused`, { current_version: newest.mandateVersion });
      }
    } else if (version !== newest!.mandateVersion) {
      refuse(409, 'GRANT_VERSION_REFUSED', `a revoke names the current version (${newest!.mandateVersion})`, { current_version: newest!.mandateVersion });
    }

    // ── the signature, the device, the check, the head, every member
    let verifiedGrant: MandateGrant;
    try {
      verifiedGrant = await verifyGrant(env, { chain, mandateFields, expect: { ops: [op], mandate_id: mandateId, mandate_version: version } });
    } catch (e) {
      return asRefusal(e);
    }
    const hash = await grantHash(verifiedGrant);
    if (existing) {
      if (existing.grantHash === hash) return { status: 200 as const, stored: existing };
      refuse(409, 'GRANT_VERSION_REFUSED', 'another grant is stored for this version');
    }

    const now = nowSec();
    if (verifiedGrant.granted_at > now + GRANT_MAX_FUTURE_SKEW) refuse(400, 'MALFORMED', 'granted_at lies in the future');

    // ── where the mandate lives: the same authorization and team in every version, the owner's own
    const authorizationId = mandateFields.authorization_id as string;
    const groupId = mandateFields.group_id as string;
    if (op !== 'revoke') {
      if ((mandateFields.expires_at as number) <= now) refuse(409, 'MANDATE_EXPIRED', 'This mandate\'s expires_at is already in the past. Grant it again with a later expiry.');
      // Refuse here what could never be issued, so no unissuable grant (and sealed body) is kept for years.
      if (!profile || profile.id !== mandateFields.profile_id) refuse(400, 'PROFILE_NOT_FOUND', `unknown profile: ${String(mandateFields.profile_id)}`);
      if (computeProfileHash(profile) !== mandateFields.profile_hash) refuse(409, 'PROFILE_HASH_MISMATCH', 'profile_hash is not the hash of this Authority Server\'s bytes for the profile');
      if ((mandateFields.expires_at as number) > now + profile.ttl.max) {
        refuse(422, 'EXPIRES_BEYOND_MAX', `expires_at is later than now + the profile's max TTL (${profile.ttl.max}s); the Authority Server would not issue it`, { max: now + profile.ttl.max });
      }
      // Every approver and the owner must have a chain (9.2: no mixing), and `chain_dids` says so.
      const ownerDid = verifiedGrant.owner_did;
      const approvers = (mandateFields.above_cap_approvers as string[] | null) ?? [];
      const expectedChainDids = await chainDidsOf(ownerDid, approvers);
      const all = new Set([ownerDid, ...approvers]);
      if (expectedChainDids.length !== all.size) refuse(409, 'MIXED_CHAIN_ACCOUNTS', 'an approver has no device chain; a mandate does not mix accounts with and without one');
      if (jcs(mandateFields.chain_dids) !== jcs(expectedChainDids)) refuse(409, 'GRANT_MISMATCH', 'chain_dids is not the set of the owner and approvers that have a device chain at this Authority Server');
    }
    if (rows.length > 0 && rows[0].groupId !== groupId) refuse(409, 'GRANT_MISMATCH', 'every version of a mandate names the same team');
    const record = await getAuthorization(authorizationId);
    if (record && (record.createdBy !== userId || record.groupId !== groupId)) {
      refuse(403, 'NOT_AUTHORIZED_FOR_MANDATE', 'this authorization is not yours, or belongs to another team');
    }
    if (op !== 'revoke') {
      const previousReplaces = (newest?.grant as unknown as Record<string, unknown> | undefined)?.replaces ?? null;
      if (op === 'change' && newest && authorizationId !== newest.authorizationId) {
        // A change of what an authorization IS names a new one that takes over from the previous.
        if (mandateFields.replaces !== newest.authorizationId) refuse(409, 'CHANGE_NOT_ISSUABLE', `a change under a new authorization_id names the previous one in replaces (${newest.authorizationId})`);
      } else if (op === 'change' && mandateFields.replaces !== previousReplaces) {
        refuse(409, 'CHANGE_NOT_ISSUABLE', 'a change under the same authorization_id keeps replaces as it was');
      }
      // The record keeps the first version's mode, above-cap flag and deferred domains: a change of the mode
      // (review, review_above_cap, automatic) or of whether the mandate carries above-cap approvers is a new authorization.
      if (op === 'change' && newest && authorizationId === newest.authorizationId) {
        const before = newest.grant as unknown as Record<string, unknown>;
        if (before.commitment_mode !== mandateFields.commitment_mode || (before.above_cap_approvers === null) !== (mandateFields.above_cap_approvers === null)) {
          refuse(409, 'CHANGE_NOT_ISSUABLE', 'a change of the commitment mode, or of whether the mandate carries above-cap approvers, names a new authorization_id (and replaces)');
        }
      }
      // Under an authorization that exists, the content cannot differ: the Authority Server would answer AUTHZ_MISMATCH.
      if (record) {
        const gates = jcs(record.gateContentHashes ?? {}) === jcs(mandateFields.gate_content_hashes);
        const mode = mandateFields.commitment_mode === 'review_above_cap' ? 'review' : mandateFields.commitment_mode;
        if (record.profileId !== mandateFields.profile_id || record.boundsHash !== mandateFields.bounds_hash || record.contextHash !== mandateFields.scope_hash || !gates || record.commitmentMode !== mode) {
          refuse(409, 'CHANGE_NOT_ISSUABLE', 'bounds, scope, the intent gate, the mode and the profile of an authorization never change: name a new authorization_id (and replaces) for a change of any of them');
        }
      }
    }

    try {
      await sql`
        insert into mandate_grants (mandate_id, mandate_version, op, user_id, key_id, nonce, authorization_id, group_id, grant_hash, "grant", sig, "check", as_chain_seq, stored_at)
        values (${mandateId}, ${version}, ${op}, ${userId}, ${verifiedGrant.key_id}, ${verifiedGrant.nonce}, ${authorizationId}, ${groupId}, ${hash},
                ${JSON.stringify(verifiedGrant)}::jsonb, ${env.sig as string}, ${env.check ? JSON.stringify(env.check) : null}::jsonb, ${chain.head.seq}, ${now})
      `.execute(trx);
    } catch (err) {
      const constraint = isUniqueViolation(err);
      if (constraint === null) throw err;
      if (constraint.includes('nonce')) refuse(409, 'GRANT_NONCE_REUSED', 'this grant nonce was used before');
      refuse(409, 'GRANT_VERSION_REFUSED', 'a grant is already stored for this version');
    }
    const stored = fromRow({
      mandate_id: mandateId, mandate_version: version, op, user_id: userId, key_id: verifiedGrant.key_id, authorization_id: authorizationId,
      group_id: groupId, grant_hash: hash, grant: verifiedGrant, sig: env.sig as string, check: env.check ?? null, as_chain_seq: chain.head.seq, stored_at: now,
    });

    // ── consequences, in the same transaction
    let revokedAuthorizationId: string | undefined;
    if (op === 'revoke') {
      // Final: the mandate's sealed body goes, and the authorization ends for good (the same
      // permanent tombstone the revoke route writes; first write wins).
      await deleteBodiesOfMandate(trx, mandateId);
      // Every authorization this mandate was issued under (a change may have moved it to a new one), and the grant's own.
      const { rows: issued } = await sql<{ authorization_id: string }>`select authorization_id from mandate_issuances where mandate_id = ${mandateId}`.execute(trx);
      const ids = [...new Set([authorizationId, ...issued.map((r) => r.authorization_id)])];
      const { rows: tomb } = await sql<{ authorization_id: string }>`
        insert into authorization_revocations (authorization_id, revoked_by, revoked_at, reason)
        select a, ${userId}, ${now}, ${'revoked by a device signature'} from unnest(${ids}::text[]) as a
        on conflict (authorization_id) do nothing returning authorization_id
      `.execute(trx);
      if (tomb.some((t) => t.authorization_id === authorizationId)) revokedAuthorizationId = authorizationId;
    } else {
      // The body now lives until the mandate's signed expiry; a newer version replaces the older ones.
      await setBodyExpiry(trx, mandateId, version, mandateFields.expires_at as number);
      if (op === 'change') await deleteBodiesBelowVersion(trx, mandateId, version);
    }
    return { status: 201 as const, stored, ...(revokedAuthorizationId ? { revokedAuthorizationId } : {}) };
  });
}

// ─────────────────────────────────────────────────────────────────────────────
// Reads
// ─────────────────────────────────────────────────────────────────────────────

/** The grants of a mandate for a caller who may see them: the owner, or someone who may see its authorization. */
export async function grantsVisibleTo(callerUserId: string, mandateId: string): Promise<StoredGrant[]> {
  const rows = await grantsOfMandate(mandateId);
  if (rows.length === 0) return [];
  if (rows[0].userId === callerUserId) return rows;
  const { getAuthorizationForCaller } = await import('../authz-store');
  return (await getAuthorizationForCaller(rows[0].authorizationId, callerUserId)) ? rows : [];
}

// ─────────────────────────────────────────────────────────────────────────────
// The guard: a mandate or a ticket needs a valid grant
// ─────────────────────────────────────────────────────────────────────────────

function requiredRefusal(message: string, reason?: string): never {
  return refuse(403, 'MANDATE_GRANT_REQUIRED', message, reason ? { reason } : {});
}

/**
 * The stored grant that a mandate of a chain account stands on, verified against the
 * owner's chain as it is now. Throws `MANDATE_GRANT_REQUIRED` (or `MANDATE_REVOKED`).
 *
 * `fields` are the members the AS computed from the mandate it holds or is about to sign,
 * so a field that differs (an approver, a cap, the mode, the expiry) is refused here.
 */
export async function requireValidGrant(args: {
  ownerUserId: string;
  mandateId: string;
  /**
   * The version to hold the mandate to. `issuing`: the request's version, which must be the newest stored one.
   * `exercising`: the version that was issued, which may be older than the newest stored one (a change waits).
   */
  mandateVersion: number;
  mode: 'issuing' | 'exercising';
  fields: Record<string, unknown>;
}): Promise<StoredGrant> {
  const rows = await grantsOfMandate(args.mandateId);
  if (rows.length === 0) requiredRefusal('This mandate has no grant. A mandate for an account with a device chain is granted on a device first.');
  if (rows.some((r) => r.userId !== args.ownerUserId)) requiredRefusal('The grants stored for this mandate are not the owner\'s.');
  if (rows.some((r) => r.op === 'revoke')) refuse(403, 'MANDATE_REVOKED', 'This mandate was revoked on a device.');
  const newest = newestGrant(rows)!;
  if (args.mode === 'issuing' && args.mandateVersion !== newest.mandateVersion) {
    requiredRefusal(`The newest grant of this mandate is version ${newest.mandateVersion}; the request names ${args.mandateVersion}.`, 'GRANT_VERSION_REFUSED');
  }
  const stored = rows.find((r) => r.op !== 'revoke' && r.mandateVersion === args.mandateVersion);
  if (!stored) requiredRefusal(`No grant of version ${args.mandateVersion} is stored for this mandate.`, 'GRANT_VERSION_REFUSED');
  // 9.2 and 20.3: every approver has a chain; a mandate does not mix accounts with and without one.
  const chainDids = Array.isArray(args.fields.chain_dids) ? (args.fields.chain_dids as string[]) : [];
  const approvers = Array.isArray(args.fields.above_cap_approvers) ? (args.fields.above_cap_approvers as string[]) : [];
  if (approvers.some((a) => !chainDids.includes(a))) {
    refuse(409, 'MIXED_CHAIN_ACCOUNTS', 'An approver has no device chain at this Authority Server. A mandate does not mix accounts with and without one.');
  }
  const verified = await verifiedStateOf(args.ownerUserId);
  if (!verified) requiredRefusal('The owner has no device chain at this Authority Server.', 'NOT_ACTIVE');
  try {
    await verifyGrant(
      { grant: stored.grant, sig: stored.sig, check: stored.check ?? undefined },
      { chain: verified.state, mandateFields: args.fields, expect: { ops: [stored.op], mandate_id: args.mandateId, mandate_version: stored.mandateVersion } },
    );
  } catch (e) {
    const code = (e as { name?: string; code?: string })?.name === 'DeviceKeysError' ? (e as { code: string }).code : null;
    if (!code) throw e;
    return requiredRefusal(`The stored grant does not hold for this mandate: ${(e as Error).message}`, code);
  }
  return stored;
}

/**
 * The mandate of version `version` was issued under `authorizationId`. Written by the mandate route after
 * the blob is published. When the version moved the mandate to a new authorization (a change of bounds,
 * scope, the intent gate or the mode), the previous authorization ends in the same moment: from now on
 * the new version is the only one that stands.
 */
export async function recordIssuance(args: { userId: string; mandateId: string; version: number; authorizationId: string }): Promise<void> {
  const now = nowSec();
  await getDb().transaction().execute(async (trx) => {
    await sql`
      insert into mandate_issuances (mandate_id, mandate_version, user_id, authorization_id, issued_at)
      values (${args.mandateId}, ${args.version}, ${args.userId}, ${args.authorizationId}, ${now})
      on conflict (mandate_id, mandate_version) do update set issued_at = excluded.issued_at
      where mandate_issuances.authorization_id = excluded.authorization_id
    `.execute(trx);
    await sql`
      insert into authorization_revocations (authorization_id, revoked_by, revoked_at, reason)
      select authorization_id, ${args.userId}, ${now}, ${'replaced by a signed change'} from (
        select authorization_id from mandate_issuances where mandate_id = ${args.mandateId} and mandate_version < ${args.version}
        union select authorization_id from mandate_grants where mandate_id = ${args.mandateId} and mandate_version < ${args.version} and op <> 'revoke'
      ) older where authorization_id <> ${args.authorizationId}
      on conflict (authorization_id) do nothing
    `.execute(trx);
  });
}

/** For a mandate that exists (a ticket or a proposal rides on it): the grant of the version issued must hold for the mandate as signed. */
export async function requireGrantForMandate(args: { ownerUserId: string; payload: MandatePayload; authorizationId: string; groupId: string; replaces?: string | null }): Promise<void> {
  const ownerDid = args.payload.mandate_owners?.[0]?.did;
  const { rows } = await sql<{ root_did: string | null }>`select root_did from users where id = ${args.ownerUserId}`.execute(getDb());
  if (!ownerDid || rows[0]?.root_did !== ownerDid) requiredRefusal('The mandate does not name the owner\'s device-chain identity.', 'WRONG_ROOT');
  const { rows: iss } = await sql<{ v: number | null }>`
    select max(mandate_version) as v from mandate_issuances where mandate_id = ${args.payload.mandate_id} and authorization_id = ${args.authorizationId}
  `.execute(getDb());
  if (iss[0]?.v == null) requiredRefusal('This mandate was not issued under a device grant.', 'NOT_ISSUED');
  // A newer version of this mandate was issued, under any authorization: this one is superseded.
  const { rows: newer } = await sql<{ n: string }>`
    select count(*)::text as n from mandate_issuances where mandate_id = ${args.payload.mandate_id} and mandate_version > ${iss[0].v}
  `.execute(getDb());
  if (Number(newer[0].n) > 0) requiredRefusal('A newer version of this mandate was issued; this one is superseded.', 'SUPERSEDED');
  await requireValidGrant({
    ownerUserId: args.ownerUserId,
    mandateId: args.payload.mandate_id,
    mandateVersion: iss[0].v,
    mode: 'exercising',
    fields: await grantFieldsOf(args.payload, { authorizationId: args.authorizationId, groupId: args.groupId, replaces: args.replaces ?? null }),
  });
}

/**
 * For the routes that read a mandate: nothing happens for an account that never had a chain. The flag does not
 * matter here: it only opens the device routes.
 */
export async function guardMandateGrant(args: { ownerUserId: string; payload: MandatePayload | null; authorizationId: string; groupId: string | undefined; replaces?: string | null }): Promise<void> {
  if (!args.payload) return;
  if (!(await accountHasChain(args.ownerUserId))) return;
  if (!args.groupId) requiredRefusal('The authorization names no team.');
  await requireGrantForMandate({ ownerUserId: args.ownerUserId, payload: args.payload, authorizationId: args.authorizationId, groupId: args.groupId, replaces: args.replaces });
}

/**
 * After the authorization was created for a mandate of a chain account: a revoke may have been stored between the grant
 * check and the creation. The tombstone is written in one transaction with the check, so the mandate never goes live.
 * Returns true when it was revoked (the caller refuses).
 */
export async function endIfRevokedMeanwhile(args: { mandateId: string; authorizationId: string; userId: string }): Promise<boolean> {
  return getDb().transaction().execute(async (trx) => {
    const { rows } = await sql<{ n: string }>`select count(*)::text as n from mandate_grants where mandate_id = ${args.mandateId} and op = 'revoke'`.execute(trx);
    if (Number(rows[0].n) === 0) return false;
    await sql`
      insert into authorization_revocations (authorization_id, revoked_by, revoked_at, reason)
      values (${args.authorizationId}, ${args.userId}, ${nowSec()}, ${'revoked by a device signature'})
      on conflict (authorization_id) do nothing
    `.execute(trx);
    return true;
  });
}
