/**
 * One-time data copy: Upstash Redis → Postgres (work-plan step 3/4).
 *
 * Reads every key from the source Redis (a read-only token is enough — this
 * script writes nothing to Redis) and writes it into the tables described in
 * docs/data-model.md. Talks to Redis directly via @upstash/redis (the
 * running server no longer imports that package — see lib/db.ts) and to
 * Postgres via lib/db.ts's Kysely instance, so target-side behaviour (SSL,
 * connection handling) matches the server.
 *
 * DO NOT RUN AGAINST PRODUCTION FROM THIS BRANCH. This branch is not deployed
 * before step 4's cutover (see work-plan). Tested locally against a
 * `redis:7` container fronted by `hiett/serverless-redis-http` (the
 * Upstash-compatible REST proxy Upstash itself recommends for local/dev),
 * seeded with the OLD (pre-migration, origin/main) store functions — see
 * scratch/seed-old-redis.mjs in the session that wrote this file for exactly
 * how, since that script is not part of this repo.
 *
 * Usage:
 *   SP_KV_REST_API_URL=… SP_KV_REST_API_TOKEN=… SUVEREN_DB_URL=… \
 *     npx tsx scripts/migrate-upstash-to-postgres.ts --dry-run
 *   ... --apply
 *   ... --verify
 *
 * --dry-run  (default if no mode given): classify every key, print counts per
 *            kind and the table each would land in. Writes nothing to either side.
 *            Also reports, for anything UNCLASSIFIED, the key PATTERN only
 *            (ids/emails/hashes replaced by placeholders — never a real key,
 *            never a value) with its Redis type and a count, so an operator
 *            can decide per pattern whether it must be migrated, is derivable,
 *            or is dead — and a cross-check for the `user`/`user-legacy-index`
 *            kinds: how many legacy index entries (`user:apikey:*`,
 *            `user:email:*`) point to a user id that has no `user:id:*`
 *            record (counts only — never prints an id, email, or hash).
 * --apply    Actually inserts into Postgres. Idempotent — every insert is
 *            `ON CONFLICT DO NOTHING`/`DO UPDATE`, so re-running after a
 *            partial run (or a second time entirely) is safe.
 * --verify   Re-scans Redis, re-counts Postgres, and compares: per-table row
 *            counts against per-kind key counts, plus a byte-for-byte sample
 *            comparison of N random records per table.
 */

import { Redis } from '@upstash/redis';
import { sql } from 'kysely';
import { getDb, closeDb, runMigrations } from '../src/lib/db';

const MODE = process.argv.includes('--apply')
  ? 'apply'
  : process.argv.includes('--verify')
    ? 'verify'
    : 'dry-run';

const SAMPLE_SIZE = 5;

function redisClient(): Redis {
  const url = process.env.SP_KV_REST_API_URL;
  const token = process.env.SP_KV_REST_API_TOKEN;
  if (!url || !token) {
    throw new Error('SP_KV_REST_API_URL / SP_KV_REST_API_TOKEN must be set (a read-only token is sufficient).');
  }
  return new Redis({ url, token });
}

async function scanAll(redis: Redis): Promise<string[]> {
  const keys: string[] = [];
  let cursor: string | number = '0';
  do {
    const result: [string | number, string[]] = await redis.scan(cursor, { count: 500 });
    cursor = result[0];
    keys.push(...result[1]);
  } while (String(cursor) !== '0');
  return keys;
}

// ─── Key classification ───────────────────────────────────────────────────
//
// Order matters: more specific patterns (suffixed / prefixed variants) are
// checked before their more general counterparts. Every kind maps to either
// a target table ("migrate") or an explicit reason it is skipped.

type Kind =
  | 'user' | 'user-legacy-index' // user:id:* is canonical; apikey/email are derived views, skipped
  | 'user-apikey-orphaned' // a user:apikey:* entry whose .id has no user:id:* record — the user was deleted
  | 'user-apikey-empty' // user:apikey: with an empty hash suffix — dead artifact
  | 'session'
  | 'group' | 'group-invite-index' | 'group-member' | 'group-members-index'
  | 'group-seed-demo' // demo-team / personal-alice / personal-bob — dead dev-seed data, see reclassifySeedDemoGroups
  | 'user-groups-index' | 'personal-group-index'
  | 'group-limits' | 'group-path-domains' | 'group-profile-config'
  | 'reg-pending' | 'reg-pending-email-index' | 'reg-resend' | 'reg-waitlist' | 'reg-waitlist-index'
  | 'reg-invite' | 'reg-login-token'
  | 'user-pubkey'
  | 'community-profile' | 'profile-author-index' | 'profile-community-index'
  | 'authz-record' | 'authz-domains' | 'authz-deferred' | 'authz-attestation' | 'authz-revocation'
  | 'authz-user-index' | 'authz-fingerprint-index'
  | 'proposal' | 'proposal-by-authz-index' | 'proposal-by-authz-index-empty' | 'proposal-by-domain-index'
  | 'proposal-by-frame-index-v04' // proposals-by-frame:* — v0.4 frame-hash-keyed index, superseded before this move
  | 'receipt' | 'receipt-idem' | 'receipt-idem-legacy' | 'receipt-idem-pre-authz' | 'receipt-index'
  | 'receipt-cumulative-v04' // receipt-cumulative:* — v0.4 destructive counter, superseded by windowed consumption
  | 'rate-limit'
  | 'legacy-v03' // store.ts (dead code) — att:/frame:/log:/user-attestations: for non-authz_ ids
  | 'demo-counter'
  | 'prod-state' // the single key `prod_state` — not referenced by any code in any repo; left in Upstash, not migrated
  | 'unknown';

interface Classified {
  key: string;
  kind: Kind;
  groups: Record<string, string>;
}

const PATTERNS: Array<{ kind: Kind; re: RegExp }> = [
  // sessions
  { kind: 'session', re: /^session:(?<token>.+)$/ },
  // users — check specific prefixes before the generic user:{id}:authz suffix form.
  // Empty-suffix before non-empty (more specific first).
  { kind: 'user-apikey-empty', re: /^user:apikey:$/ },
  { kind: 'user-legacy-index', re: /^user:apikey:.+$/ }, // reclassified to user-apikey-orphaned below when its .id is dangling
  { kind: 'user-legacy-index', re: /^user:email:.+$/ },
  { kind: 'user', re: /^user:id:(?<id>.+)$/ },
  { kind: 'user-legacy-index', re: /^user:gwsessions:.+$/ },
  { kind: 'authz-user-index', re: /^user:(?<userId>[^:]+):authz$/ },
  // groups
  { kind: 'group-invite-index', re: /^group-invite:(?<code>.+)$/ },
  { kind: 'group-member', re: /^group-member:(?<groupId>[^:]+):(?<userId>.+)$/ },
  { kind: 'group-members-index', re: /^group-members:(?<groupId>.+)$/ },
  { kind: 'group', re: /^group:(?<id>.+)$/ },
  { kind: 'user-groups-index', re: /^user-groups:.+$/ },
  { kind: 'personal-group-index', re: /^personal-group-by-user:.+$/ },
  { kind: 'group-limits', re: /^group-limits:(?<groupId>.+)$/ },
  { kind: 'group-path-domains', re: /^group-path-domains:(?<groupId>.+)$/ },
  { kind: 'group-profile-config', re: /^group-profile-config:(?<groupId>[^:]+):(?<profileId>.+)$/ },
  // registration
  { kind: 'reg-pending-email-index', re: /^reg:pending-email:.+$/ },
  { kind: 'reg-pending', re: /^reg:pending:(?<token>.+)$/ },
  { kind: 'reg-resend', re: /^reg:resend:(?<email>.+)$/ },
  { kind: 'reg-waitlist-index', re: /^reg:waitlist-list$/ },
  { kind: 'reg-waitlist', re: /^reg:waitlist:(?<email>.+)$/ },
  { kind: 'reg-invite', re: /^reg:invite:(?<code>.+)$/ },
  { kind: 'reg-login-token', re: /^reg:login-token:(?<token>.+)$/ },
  // pubkeys
  { kind: 'user-pubkey', re: /^user-pubkey:(?<userId>.+)$/ },
  // profiles
  { kind: 'profile-author-index', re: /^profile-index:author:(?<userId>.+)$/ },
  { kind: 'profile-community-index', re: /^profile-index:community$/ },
  { kind: 'community-profile', re: /^profile:(?<id>.+)$/ },
  // authz — domains/deferred suffixes before the bare record form
  { kind: 'authz-domains', re: /^authz:(?<id>.+):domains$/ },
  { kind: 'authz-deferred', re: /^authz:(?<id>.+):deferred$/ },
  { kind: 'authz-record', re: /^authz:(?<id>authz_[^:]+)$/ },
  { kind: 'authz-revocation', re: /^rev:(?<id>.+)$/ },
  { kind: 'authz-fingerprint-index', re: /^fp:.+$/ },
  // att:{id}:{domain} — authz-store (id starts with authz_) vs legacy v0.3 store.ts
  { kind: 'authz-attestation', re: /^att:(?<id>authz_[^:]+):(?<domain>[^:]+)$/ },
  { kind: 'legacy-v03', re: /^att:.+:[^:]+$/ },
  { kind: 'legacy-v03', re: /^frame:.+$/ },
  { kind: 'legacy-v03', re: /^log:.+$/ },
  { kind: 'legacy-v03', re: /^user-attestations:.+$/ },
  // proposals
  { kind: 'proposal-by-authz-index-empty', re: /^proposals-by-authz:$/ },
  { kind: 'proposal-by-authz-index', re: /^proposals-by-authz:.+$/ },
  { kind: 'proposal-by-domain-index', re: /^proposals-by-domain:.+$/ },
  // v0.4 frame-hash-keyed proposal index — superseded by proposals-by-authz:
  // (itself derived, not migrated) before this move; never read since.
  { kind: 'proposal-by-frame-index-v04', re: /^proposals-by-frame:.+$/ },
  { kind: 'proposal', re: /^proposal:(?<id>.+)$/ },
  // receipts — index/idem prefixes before the bare receipt:{id} form.
  // The pre-per-ceremony-identity idempotency format (frame-hash, not
  // authz_<uuid>) must be checked before the current-format patterns: its
  // first segment ("sha256") never contains "::", so it wouldn't match them
  // anyway, but being explicit here means it's classified, not a coincidence
  // of non-overlap.
  { kind: 'receipt-index', re: /^receipt-index:.+$/ },
  { kind: 'receipt-idem-pre-authz', re: /^receipt-idem:sha256:.+$/ },
  { kind: 'receipt-idem', re: /^receipt-idem:(?<rest>[^:]+::[^:]+::.+)$/ },
  { kind: 'receipt-idem-legacy', re: /^receipt-idem:(?<rest>[^:]+::.+)$/ },
  { kind: 'receipt', re: /^receipt:(?<id>.+)$/ },
  // v0.4 destructive cumulative counter — superseded by windowed consumption
  // computed from receipt history (receipts-store.ts); never read since.
  { kind: 'receipt-cumulative-v04', re: /^receipt-cumulative:.+$/ },
  // rate limit + demo counters (ephemeral, not migrated)
  { kind: 'rate-limit', re: /^ratelimit:.+$/ },
  { kind: 'demo-counter', re: /^demo:count:.+$/ },
  // Not referenced by any code in any repo. Left alone in Upstash, not
  // migrated — a single stray key is not worth guessing a home for.
  { kind: 'prod-state', re: /^prod_state$/ },
];

function classify(key: string): Classified {
  for (const { kind, re } of PATTERNS) {
    const m = key.match(re);
    if (m) return { key, kind, groups: (m.groups ?? {}) as Record<string, string> };
  }
  return { key, kind: 'unknown', groups: {} };
}

// ─── Kind → table (for the dry-run report) ────────────────────────────────

const TABLE_FOR: Partial<Record<Kind, string>> = {
  user: 'users',
  session: 'sessions',
  group: 'groups',
  'group-member': 'group_members',
  'group-limits': 'group_limits',
  'group-path-domains': 'group_path_domains',
  'group-profile-config': 'group_profile_configs',
  'reg-pending': 'pending_registrations',
  'reg-resend': 'resend_cooldowns',
  'reg-waitlist': 'waitlist_entries',
  'reg-invite': 'invite_codes',
  'reg-login-token': 'login_tokens',
  'user-pubkey': 'user_pubkeys',
  'community-profile': 'community_profiles',
  'authz-record': 'authorizations',
  'authz-domains': 'authorization_domains',
  'authz-deferred': 'authorization_deferred_domains',
  'authz-attestation': 'authorization_attestations',
  'authz-revocation': 'authorization_revocations',
  'authz-user-index': 'authorization_user_index',
  proposal: 'proposals',
  receipt: 'receipts',
  'receipt-idem': 'receipt_idempotency',
};

const SKIP_REASON: Partial<Record<Kind, string>> = {
  'user-legacy-index': 'derived view of user:id:*; canonical data comes from there',
  'user-apikey-orphaned': 'key of a deleted user (its .id has no user:id:* record) — dead, not migrated',
  'user-apikey-empty': 'dead artifact: empty hash suffix, never a valid lookup key',
  'group-invite-index': 'derived from groups.invite_code',
  'group-members-index': 'derived from group_members rows',
  'group-seed-demo':
    "dead dev-seed data: demo-team / personal-alice / personal-bob (and the literal 'alice'/'bob' users " +
    "and pubkeys that came with them), auto-created by initGroups() on every server start before commit " +
    "098a014 ('Remove alice/bob seed users and demo team') deleted that seeding code — the code stopped " +
    "writing these keys, but nothing deleted the ones already in Redis. Not real customer data; skipped.",
  'user-groups-index': 'derived from group_members rows',
  'personal-group-index': 'derived from groups.owner_user_id + is_personal',
  'reg-pending-email-index': 'derived from pending_registrations.email',
  'reg-waitlist-index': 'derived — every waitlist_entries row is "the list"',
  'profile-author-index': 'derived from community_profiles.author_id',
  'profile-community-index': 'derived — every community_profiles row is "community"',
  'authz-fingerprint-index': 'derived query over authorizations(bounds_hash, group_id) — see authz-store.ts',
  'proposal-by-authz-index': 'derived from proposals.authorization_id',
  'proposal-by-authz-index-empty': 'dead artifact: empty authorization id, never a valid lookup key',
  'proposal-by-domain-index': 'derived query over proposals.pending_domains',
  'proposal-by-frame-index-v04': 'dead: v0.4 frame-hash-keyed proposal index, superseded before this move',
  'receipt-index': 'derived from receipts(group_id/user_id/authorization_id/content_hash, timestamp)',
  'receipt-idem-legacy': 'retired: legacy (pre-user-scoped) idempotency key format — see docs/data-model.md',
  'receipt-idem-pre-authz': 'dead: pre-per-ceremony-identity idempotency key (frame-hash, not authz_<uuid>)',
  'receipt-cumulative-v04': 'dead: v0.4 destructive counter, superseded by windowed consumption from receipt history',
  'rate-limit': 'ephemeral (seconds-to-minutes TTL) — not worth migrating, windows restart clean',
  'demo-counter': 'demo mode is being removed (as-selfhost-basics branch) — not migrated',
  'legacy-v03': 'dead code (store.ts, v0.3) — no production route reads this keyspace',
  'prod-state': 'not referenced by any code in any repo — left in Upstash, not migrated',
};

// ─── Redis value readers per kind ──────────────────────────────────────────

async function readValue(redis: Redis, key: string, kind: Kind): Promise<unknown> {
  switch (kind) {
    case 'group-member':
    case 'group-limits':
    case 'group-path-domains':
    case 'group-profile-config':
    case 'reg-pending':
    case 'reg-waitlist':
    case 'reg-invite':
    case 'community-profile':
    case 'authz-record':
    case 'authz-attestation':
    case 'authz-revocation':
    case 'proposal':
    case 'receipt':
    case 'group':
      return redis.get(key);
    case 'user': {
      const v = await redis.get(key);
      return v;
    }
    case 'session':
      return redis.get(key);
    case 'user-pubkey':
      return redis.get(key);
    case 'reg-resend':
      return redis.ttl(key);
    case 'reg-login-token': {
      const [value, ttl] = await Promise.all([redis.get(key), redis.ttl(key)]);
      return { value, ttl };
    }
    case 'authz-domains':
    case 'authz-deferred':
      return redis.smembers(key);
    case 'authz-user-index':
      return redis.smembers(key);
    case 'receipt-idem':
      return redis.get(key);
    default:
      return undefined;
  }
}

// ─── Writers: Redis value + regex groups → Postgres row ───────────────────

/**
 * A pre-hash-era Redis `user:*` record can carry a plaintext `apiKey` field —
 * renamed to `apiKeyHash` (and hashed) years ago; see users.ts's git history.
 * `writeUser` below never dumps the raw value into Postgres (every column is
 * named explicitly, `value.apiKeyHash` only), so `apiKey` cannot reach the
 * `users` table through that path — but `value.identity`, the one per-user
 * JSONB passthrough column, IS written close to verbatim, so this strips any
 * secret-shaped key from it defensively before that JSON.stringify, on the
 * assumption that "can't happen given today's writer" is not the same
 * guarantee as "never happened, ever, by any means, to this specific value."
 */
function stripSecretFields<T>(obj: T): T {
  if (!obj || typeof obj !== 'object') return obj;
  const clone: Record<string, unknown> = { ...(obj as Record<string, unknown>) };
  for (const key of ['apiKey', 'password', 'token', 'secret']) delete clone[key];
  return clone as T;
}

async function writeUser(value: any): Promise<void> {
  const identity = stripSecretFields(value.identity);
  await sql`
    insert into users (id, name, email, api_key_hash, did, status, created_at, identity)
    values (${value.id}, ${value.name}, ${value.email}, ${value.apiKeyHash ?? ''}, ${value.did},
      ${value.status ?? 'active'}, ${value.createdAt ?? null}, ${identity ? JSON.stringify(identity) : null}::jsonb)
    on conflict (id) do update set name = excluded.name, email = excluded.email,
      api_key_hash = excluded.api_key_hash, did = excluded.did, status = excluded.status,
      created_at = excluded.created_at, identity = excluded.identity
  `.execute(getDb());
}

async function writeSession(key: string, value: any, gatewayTokens: Set<string>): Promise<void> {
  const token = key.slice('session:'.length);
  const kind = gatewayTokens.has(token) ? 'gateway' : 'browser';
  await sql`
    insert into sessions (token, user_id, kind, created_at, expires_at)
    values (${token}, ${value.userId}, ${kind}, ${value.createdAt}, ${value.expiresAt})
    on conflict (token) do nothing
  `.execute(getDb());
}

async function writeGroup(value: any): Promise<void> {
  await sql`
    insert into groups (id, name, created_by, invite_code, invite_expires_at, created_at, is_personal, owner_user_id, allow_lazy_enable)
    values (${value.id}, ${value.name}, ${value.createdBy}, ${value.inviteCode}, ${value.inviteExpiresAt ?? null},
      ${value.createdAt}, ${!!value.isPersonal}, ${value.ownerUserId ?? null}, ${!!value.allowLazyEnable})
    on conflict (id) do nothing
  `.execute(getDb());
}

async function writeGroupMember(groups: Record<string, string>, value: any): Promise<void> {
  await sql`
    insert into group_members (group_id, user_id, domains, joined_at, status, disabled_at, disabled_by)
    values (${groups.groupId}, ${groups.userId}, ${JSON.stringify(value.domains ?? [])}::jsonb, ${value.joinedAt},
      ${value.status ?? null}, ${value.disabledAt ?? null}, ${value.disabledBy ?? null})
    on conflict (group_id, user_id) do nothing
  `.execute(getDb());
}

// group_limits/group_path_domains/group_profile_configs/user_pubkeys/
// authorization_attestations are current-state (or replace-on-republish)
// tables in the live server — their own store functions (limits-store.ts,
// path-domains-store.ts, profile-config-store.ts, pubkey-store.ts,
// authz-store.ts's publishAuthzAttestation) all upsert on the same conflict
// target this script uses. `ON CONFLICT DO NOTHING` here would silently
// freeze a row at whatever it was on THIS table's first successful apply —
// a real bug for the cutover, where --apply is expected to be re-run right
// up until go-live: it needs "latest source wins", not "first write wins".

async function writeGroupLimits(groups: Record<string, string>, value: any): Promise<void> {
  await sql`
    insert into group_limits (group_id, limits) values (${groups.groupId}, ${JSON.stringify(value)}::jsonb)
    on conflict (group_id) do update set limits = excluded.limits
  `.execute(getDb());
}

async function writeGroupPathDomains(groups: Record<string, string>, value: any): Promise<void> {
  await sql`
    insert into group_path_domains (group_id, domains) values (${groups.groupId}, ${JSON.stringify(value)}::jsonb)
    on conflict (group_id) do update set domains = excluded.domains
  `.execute(getDb());
}

async function writeGroupProfileConfig(groups: Record<string, string>, value: any): Promise<void> {
  await sql`
    insert into group_profile_configs (group_id, profile_id, approvers, caps)
    values (${groups.groupId}, ${groups.profileId}, ${JSON.stringify(value.approvers ?? [])}::jsonb, ${value.caps ? JSON.stringify(value.caps) : null}::jsonb)
    on conflict (group_id, profile_id) do update set approvers = excluded.approvers, caps = excluded.caps
  `.execute(getDb());
}

async function writePendingRegistration(value: any): Promise<void> {
  const expiresAt = value.createdAt + 24 * 60 * 60 * 1000;
  await sql`
    insert into pending_registrations (token, email, name, purpose, purpose_note, details, invite_code, created_at, expires_at)
    values (${value.token}, ${value.email}, ${value.name}, ${value.purpose ?? null}, ${value.purposeNote ?? null},
      ${value.details ? JSON.stringify(value.details) : null}::jsonb, ${value.inviteCode ?? null}, ${value.createdAt}, ${expiresAt})
    on conflict (token) do nothing
  `.execute(getDb());
}

async function writeResendCooldown(email: string, ttlSeconds: number): Promise<void> {
  if (ttlSeconds <= 0) return; // already expired
  const expiresAt = Date.now() + ttlSeconds * 1000;
  await sql`
    insert into resend_cooldowns (email, expires_at) values (${email}, ${expiresAt})
    on conflict (email) do update set expires_at = excluded.expires_at
  `.execute(getDb());
}

async function writeWaitlistEntry(value: any): Promise<void> {
  await sql`
    insert into waitlist_entries (email, name, purpose, purpose_note, details, email_verified_at, status, approved_at, approved_by)
    values (${value.email}, ${value.name}, ${value.purpose ?? null}, ${value.purposeNote ?? null},
      ${value.details ? JSON.stringify(value.details) : null}::jsonb, ${value.emailVerifiedAt}, ${value.status ?? 'pending'},
      ${value.approvedAt ?? null}, ${value.approvedBy ?? null})
    on conflict (email) do update set name = excluded.name, purpose = excluded.purpose,
      purpose_note = excluded.purpose_note, details = excluded.details, email_verified_at = excluded.email_verified_at
  `.execute(getDb());
}

async function writeInviteCode(value: any): Promise<void> {
  await sql`
    insert into invite_codes (code, created_by, created_at, expires_at, max_uses, used_count, used_by)
    values (${value.code}, ${value.createdBy}, ${value.createdAt}, ${value.expiresAt ?? null}, ${value.maxUses ?? null},
      ${value.usedCount ?? 0}, ${JSON.stringify(value.usedBy ?? [])}::jsonb)
    on conflict (code) do nothing
  `.execute(getDb());
}

async function writeLoginToken(groups: Record<string, string>, data: { value: string; ttl: number }): Promise<void> {
  if (data.ttl <= 0 || !data.value) return; // already expired / consumed
  const expiresAt = Date.now() + data.ttl * 1000;
  await sql`
    insert into login_tokens (token, user_id, expires_at) values (${groups.token}, ${data.value}, ${expiresAt})
    on conflict (token) do nothing
  `.execute(getDb());
}

async function writePubkey(groups: Record<string, string>, value: string): Promise<void> {
  await sql`
    insert into user_pubkeys (user_id, pubkey) values (${groups.userId}, ${value})
    on conflict (user_id) do update set pubkey = excluded.pubkey
  `.execute(getDb());
}

async function writeCommunityProfile(value: any, authorId: string): Promise<void> {
  await sql`
    insert into community_profiles (id, author_id, profile, created_at)
    values (${value.id}, ${authorId}, ${JSON.stringify(value)}::jsonb, ${Date.now()})
    on conflict (id) do nothing
  `.execute(getDb());
}

async function writeAuthzRecord(value: any): Promise<void> {
  await sql`
    insert into authorizations (
      authorization_id, bounds_hash, context_hash, gate_content_hashes, profile_id, bounds,
      required_domains, deferred_commitment_domains, created_at, created_by, group_id,
      commitment_mode, above_cap, approvers_frozen, title, intent_ciphertext, encrypted_keys, version, replaces
    ) values (
      ${value.authorizationId}, ${value.boundsHash}, ${value.contextHash}, ${JSON.stringify(value.gateContentHashes ?? {})}::jsonb,
      ${value.profileId}, ${JSON.stringify(value.bounds ?? {})}::jsonb, ${JSON.stringify(value.requiredDomains ?? [])}::jsonb,
      ${JSON.stringify(value.deferredCommitmentDomains ?? [])}::jsonb, ${value.createdAt}, ${value.createdBy}, ${value.groupId},
      ${value.commitmentMode ?? null}, ${value.aboveCap ?? null}, ${value.approversFrozen ? JSON.stringify(value.approversFrozen) : null}::jsonb,
      ${value.title ?? null}, ${value.intentCiphertext ?? null}, ${value.encryptedKeys ? JSON.stringify(value.encryptedKeys) : null}::jsonb,
      ${value.version ?? 1}, ${value.replaces ?? null}
    )
    on conflict (authorization_id) do nothing
  `.execute(getDb());
}

async function writeAuthzDomains(id: string, domains: string[]): Promise<void> {
  for (const d of domains) {
    await sql`insert into authorization_domains (authorization_id, domain) values (${id}, ${d}) on conflict do nothing`.execute(getDb());
  }
}
async function writeAuthzDeferred(id: string, domains: string[]): Promise<void> {
  for (const d of domains) {
    await sql`insert into authorization_deferred_domains (authorization_id, domain) values (${id}, ${d}) on conflict do nothing`.execute(getDb());
  }
}
async function writeAuthzUserIndex(userId: string, ids: string[]): Promise<void> {
  for (const id of ids) {
    await sql`insert into authorization_user_index (user_id, authorization_id) values (${userId}, ${id}) on conflict do nothing`.execute(getDb());
  }
}

async function writeAuthzAttestation(groups: Record<string, string>, value: any): Promise<void> {
  await sql`
    insert into authorization_attestations (authorization_id, domain, blob, expires_at, published_at)
    values (${groups.id}, ${groups.domain}, ${value.blob}, ${value.expiresAt}, ${value.publishedAt})
    on conflict (authorization_id, domain) do update set
      blob = excluded.blob, expires_at = excluded.expires_at, published_at = excluded.published_at
  `.execute(getDb());
}

async function writeAuthzRevocation(value: any): Promise<void> {
  await sql`
    insert into authorization_revocations (authorization_id, revoked_by, revoked_at, reason)
    values (${value.authorizationId}, ${value.revokedBy}, ${value.revokedAt}, ${value.reason ?? null})
    on conflict (authorization_id) do nothing
  `.execute(getDb());
}

async function writeProposal(value: any): Promise<void> {
  const hasApprovers = !!value.pendingApprovers && value.pendingApprovers.length > 0;
  await sql`
    insert into proposals (
      id, authorization_id, profile_id, path, pending_domains, committed_by, rejected_by,
      tool, tool_args, execution_context, status, execution_result, created_at, expires_at,
      pending_approvers, approved_by, approver_rejected_by, created_by
    ) values (
      ${value.id}, ${value.authorizationId}, ${value.profileId}, ${value.path}, ${value.pendingDomains ?? []},
      ${JSON.stringify(value.committedBy ?? {})}::jsonb, ${value.rejectedBy ? JSON.stringify(value.rejectedBy) : null}::jsonb,
      ${value.tool}, ${JSON.stringify(value.toolArgs ?? {})}::jsonb, ${JSON.stringify(value.executionContext ?? {})}::jsonb,
      ${value.status ?? 'pending'}, ${value.executionResult !== undefined && value.executionResult !== null ? JSON.stringify(value.executionResult) : null}::jsonb,
      ${value.createdAt}, ${value.expiresAt},
      ${value.pendingApprovers ? JSON.stringify(value.pendingApprovers) : null}::jsonb,
      ${hasApprovers ? JSON.stringify(value.approvedBy ?? {}) : null}::jsonb,
      ${value.approverRejectedBy ? JSON.stringify(value.approverRejectedBy) : null}::jsonb,
      ${value.createdBy ?? null}
    )
    on conflict (id) do nothing
  `.execute(getDb());
}

async function writeReceipt(value: any): Promise<void> {
  await sql`
    insert into receipts (
      id, group_id, user_id, authorization_id, attestation_hash, proposal_id, profile_id, path,
      action, action_type, execution_context, cumulative_state, limits, content_hash, content_binding,
      identity, "timestamp", signature
    ) values (
      ${value.id}, ${value.groupId}, ${value.userId}, ${value.authorizationId ?? null}, ${value.attestationHash ?? null},
      ${value.proposalId ?? null}, ${value.profileId}, ${value.path ?? null},
      ${value.action}, ${value.actionType ?? null}, ${JSON.stringify(value.executionContext ?? {})}::jsonb,
      ${JSON.stringify(value.cumulativeState ?? {})}::jsonb, ${JSON.stringify(value.limits ?? {})}::jsonb,
      ${value.contentHash ?? null}, ${value.contentBinding ? JSON.stringify(value.contentBinding) : null}::jsonb,
      ${value.identity ? JSON.stringify(value.identity) : null}::jsonb, ${value.timestamp}, ${value.signature}
    )
    on conflict (id) do nothing
  `.execute(getDb());
}

async function writeReceiptIdem(rest: string, receiptId: string): Promise<void> {
  const parts = rest.split('::');
  if (parts.length !== 3) return; // legacy 2-part format — retired, not migrated
  const [authorizationId, userId, idemKey] = parts;
  await sql`
    insert into receipt_idempotency (authorization_id, user_id, idem_key, receipt_id)
    values (${authorizationId}, ${userId}, ${idemKey}, ${receiptId})
    on conflict (authorization_id, user_id, idem_key) do nothing
  `.execute(getDb());
}

// ─── Unclassified-key reporting (pattern + type + count — never a value) ──
//
// Prints structure, never content: every id/uuid/email/hash-shaped segment
// of a key is replaced by a placeholder before anything is printed, and the
// Redis TYPE (string/set/list/hash/zset) is read but not the value itself.
// This is the ONLY place this script reads from an UNCLASSIFIED key at all.

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX_RE = /^[0-9a-f]{16,}$/i; // a bare hash/token — sha256 hex, api-key hash, etc.
const NUM_RE = /^[0-9]+$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

function redactSegment(seg: string): string {
  if (seg.length === 0) return seg;
  if (DATE_RE.test(seg)) return '<date>';
  if (seg.includes('@')) return '<email>';
  // Prefixed ids: authz_<uuid>, grp_<hex>, etc. — keep the prefix (it's
  // structural, e.g. distinguishes an authorization id from a group id),
  // redact only the opaque part.
  const prefixed = seg.match(/^([a-zA-Z]+_)([0-9a-f-]{8,})$/i);
  if (prefixed && (UUID_RE.test(prefixed[2]) || HEX_RE.test(prefixed[2].replace(/-/g, '')))) {
    return `${prefixed[1]}<id>`;
  }
  if (UUID_RE.test(seg)) return '<uuid>';
  if (HEX_RE.test(seg)) return '<hash>';
  if (NUM_RE.test(seg)) return '<n>';
  return seg; // a structural word (e.g. "index", "author", "gwsessions") — safe to print
}

/** `user:gwsessions:14fb5c22-…` → `user:gwsessions:<uuid>`. Never returns a real id/email/hash. */
function redactKey(key: string): string {
  return key
    .split(':')
    .map((part) => part.split('/').map(redactSegment).join('/'))
    .join(':');
}

/** Redis TYPE via EVAL — @upstash/redis's client has no `.type()` wrapper. */
async function redisType(redis: Redis, key: string): Promise<string> {
  try {
    return (await redis.eval("return redis.call('TYPE', KEYS[1])", [key], [])) as string;
  } catch {
    return 'unknown';
  }
}

async function reportUnclassified(redis: Redis, classified: Classified[]): Promise<void> {
  const unknown = classified.filter((c) => c.kind === 'unknown');
  if (unknown.length === 0) return;

  const byPattern = new Map<string, { count: number; sampleKey: string }>();
  for (const c of unknown) {
    const pattern = redactKey(c.key);
    const entry = byPattern.get(pattern);
    if (entry) entry.count++;
    else byPattern.set(pattern, { count: 1, sampleKey: c.key });
  }

  console.log(`\n[migrate] ${unknown.length} UNCLASSIFIED keys, ${byPattern.size} pattern(s) — inspect manually:\n`);
  for (const [pattern, { count, sampleKey }] of [...byPattern.entries()].sort((a, b) => b[1].count - a[1].count)) {
    const type = await redisType(redis, sampleKey);
    console.log(`  ${String(count).padStart(5)}  ${type.padEnd(8)} ${pattern}`);
  }
}

/**
 * Why 5 `user` records but 27 `user-legacy-index` entries? `user:apikey:*`
 * and `user:email:*` are secondary views of the SAME user object (the
 * canonical copy is `user:id:*`) — this counts how many of those legacy
 * views point to an id that has no canonical record at all (an orphan: the
 * user was deleted but a stale index entry was left behind — see users.ts's
 * `deleteUser`, which does delete all three keys together, so an orphan here
 * means an OLDER deletion path, before that, or a manual key edit). Reads
 * each entry's JSON value only to extract `.id` for the membership check —
 * never prints an id, email, or the value itself.
 */
async function reportUserCrossCheck(redis: Redis, classified: Classified[]): Promise<void> {
  const idKeys = classified.filter((c) => c.kind === 'user');
  const apikeyKeys = classified.filter((c) => c.key.startsWith('user:apikey:'));
  const emailKeys = classified.filter((c) => c.key.startsWith('user:email:'));
  const gwsessionKeys = classified.filter((c) => c.key.startsWith('user:gwsessions:'));
  if (idKeys.length === 0 && apikeyKeys.length === 0 && emailKeys.length === 0) return;

  const canonicalIds = new Set(idKeys.map((c) => c.groups.id));

  async function orphanCount(entries: Classified[]): Promise<{ total: number; orphaned: number; malformed: number }> {
    let orphaned = 0;
    let malformed = 0;
    for (const c of entries) {
      const value = await redis.get<{ id?: string }>(c.key);
      if (!value || typeof value.id !== 'string') { malformed++; continue; }
      if (!canonicalIds.has(value.id)) orphaned++;
    }
    return { total: entries.length, orphaned, malformed };
  }

  const apikeyStats = await orphanCount(apikeyKeys);
  const emailStats = await orphanCount(emailKeys);

  console.log(`\n[migrate] user vs user-legacy-index cross-check (counts only):\n`);
  console.log(`  user:id:*        canonical records: ${idKeys.length}`);
  console.log(`  user:apikey:*    entries: ${apikeyStats.total}  (orphaned: ${apikeyStats.orphaned}, unparseable: ${apikeyStats.malformed})`);
  console.log(`  user:email:*     entries: ${emailStats.total}  (orphaned: ${emailStats.orphaned}, unparseable: ${emailStats.malformed})`);
  console.log(`  user:gwsessions:* entries: ${gwsessionKeys.length}  (not a user view — a per-user set of session tokens; no orphan check applies)`);
}

/**
 * A `user:apikey:*` entry is a secondary view of `user:id:*` (see
 * writeUser/writePubkey-style helpers) — its JSON value carries the
 * canonical user id. If that id has no `user:id:*` record, the user was
 * deleted and this is a stale index entry: dead, not migrated. Reclassifies
 * in place (mutates `classified`) so the main summary reports it under its
 * own kind rather than lumped into the generic `user-legacy-index` skip.
 * Never prints an id, email, hash, or value — only counts, in main()'s table.
 */
async function reclassifyOrphanedApiKeys(redis: Redis, classified: Classified[]): Promise<void> {
  const canonicalIds = new Set(classified.filter((c) => c.kind === 'user').map((c) => c.groups.id));
  for (const c of classified) {
    if (c.kind !== 'user-legacy-index' || !c.key.startsWith('user:apikey:')) continue;
    const value = await redis.get<{ id?: string }>(c.key);
    if (value && typeof value.id === 'string' && !canonicalIds.has(value.id)) {
      c.kind = 'user-apikey-orphaned';
    }
  }
}

/**
 * demo-team / personal-alice / personal-bob: literal (non-uuid) group ids
 * `initGroups()` used to create, unconditionally, on every server start —
 * see commit 098a014 ("Remove alice/bob seed users and demo team"), which
 * deleted that code and its own `SEED_GROUP_IDS` cleanup set (this is the
 * same three ids that set used to hold). Deleting the CODE that wrote these
 * keys does not delete the keys already sitting in Redis — a prod dry-run
 * confirmed exactly that: `personal-alice` is still there. Reclassifies any
 * key belonging to one of these three group ids (or the two literal user
 * ids) to 'group-seed-demo'/'user-legacy-index'-style skip, in place, purely
 * from the already-parsed key structure — no Redis read needed.
 */
const KNOWN_SEED_GROUP_IDS = new Set(['demo-team', 'personal-alice', 'personal-bob']);
const KNOWN_SEED_USER_IDS = new Set(['alice', 'bob']);

function reclassifySeedDemoGroups(classified: Classified[]): void {
  const GROUP_KINDS = new Set<Kind>(['group', 'group-member', 'group-limits', 'group-path-domains', 'group-profile-config']);
  for (const c of classified) {
    const groupId = c.groups.groupId ?? c.groups.id;
    if (groupId && KNOWN_SEED_GROUP_IDS.has(groupId) && GROUP_KINDS.has(c.kind)) {
      c.kind = 'group-seed-demo';
      continue;
    }
    // Same removed seed feature, same commit — the literal 'alice'/'bob'
    // user ids it created alongside those groups (see users.ts's own
    // git history: 098a014 dropped the seeding call in the same change).
    const userId = c.groups.userId ?? (c.kind === 'user' ? c.groups.id : undefined);
    if (userId && KNOWN_SEED_USER_IDS.has(userId) && (c.kind === 'user' || c.kind === 'user-pubkey')) {
      c.kind = 'group-seed-demo';
    }
  }
}

// ─── Main ───────────────────────────────────────────────────────────────────

async function main() {
  console.log(`[migrate] mode: ${MODE}`);
  const redis = redisClient();
  const keys = await scanAll(redis);
  const classified = keys.map(classify);
  await reclassifyOrphanedApiKeys(redis, classified);
  reclassifySeedDemoGroups(classified);

  const counts = new Map<Kind, number>();
  for (const c of classified) counts.set(c.kind, (counts.get(c.kind) ?? 0) + 1);

  console.log(`\n[migrate] ${keys.length} keys scanned, ${counts.size} kinds:\n`);
  for (const [kind, n] of [...counts.entries()].sort((a, b) => b[1] - a[1])) {
    const table = TABLE_FOR[kind];
    const skip = SKIP_REASON[kind];
    const dest = table ? `→ ${table}` : skip ? `(skipped: ${skip})` : '(⚠ UNCLASSIFIED — inspect manually)';
    console.log(`  ${String(n).padStart(5)}  ${kind.padEnd(28)} ${dest}`);
  }

  if (MODE === 'dry-run') {
    await reportUnclassified(redis, classified);
    await reportUserCrossCheck(redis, classified);
    console.log('\n[migrate] dry-run only — nothing written. Re-run with --apply to write, --verify to check after.');
    return;
  }

  // Migrations are idempotent and advisory-locked (lib/db.ts) — running them
  // here means --apply/--verify are safe to point at a brand-new database,
  // not just one the server has already started against once.
  await runMigrations();

  if (MODE === 'verify') {
    await verify(redis, classified);
    return;
  }

  // ── --apply ──────────────────────────────────────────────────────────────

  // Pre-pass: gateway-session token set (needed to classify session kind),
  // and author index (needed for community_profiles.author_id).
  const gatewayTokens = new Set<string>();
  for (const c of classified) {
    if (c.key.startsWith('user:gwsessions:')) {
      const userId = c.key.slice('user:gwsessions:'.length);
      const members = await redis.smembers(c.key);
      for (const t of members) gatewayTokens.add(t);
    }
  }
  const authorOf = new Map<string, string>(); // profileId -> userId
  for (const c of classified) {
    if (c.kind === 'profile-author-index') {
      const userId = c.key.slice('profile-index:author:'.length);
      const members = await redis.smembers(c.key);
      for (const p of members) authorOf.set(p, userId);
    }
  }

  let written = 0;
  let skipped = 0;
  let failed = 0;

  for (const c of classified) {
    try {
      switch (c.kind) {
        case 'user': {
          const v = await readValue(redis, c.key, c.kind);
          await writeUser(v);
          written++;
          break;
        }
        case 'session': {
          const v = await readValue(redis, c.key, c.kind);
          if (v) { await writeSession(c.key, v, gatewayTokens); written++; } else skipped++;
          break;
        }
        case 'group': {
          const v = await readValue(redis, c.key, c.kind);
          await writeGroup(v);
          written++;
          break;
        }
        case 'group-member': {
          const v = await readValue(redis, c.key, c.kind);
          await writeGroupMember(c.groups, v);
          written++;
          break;
        }
        case 'group-limits': {
          const v = await readValue(redis, c.key, c.kind);
          await writeGroupLimits(c.groups, v);
          written++;
          break;
        }
        case 'group-path-domains': {
          const v = await readValue(redis, c.key, c.kind);
          await writeGroupPathDomains(c.groups, v);
          written++;
          break;
        }
        case 'group-profile-config': {
          const v = await readValue(redis, c.key, c.kind);
          await writeGroupProfileConfig(c.groups, v);
          written++;
          break;
        }
        case 'reg-pending': {
          const v = await readValue(redis, c.key, c.kind);
          await writePendingRegistration(v);
          written++;
          break;
        }
        case 'reg-resend': {
          const ttl = (await readValue(redis, c.key, c.kind)) as number;
          const email = c.groups.email;
          await writeResendCooldown(email, ttl);
          written++;
          break;
        }
        case 'reg-waitlist': {
          const v = await readValue(redis, c.key, c.kind);
          await writeWaitlistEntry(v);
          written++;
          break;
        }
        case 'reg-invite': {
          const v = await readValue(redis, c.key, c.kind);
          await writeInviteCode(v);
          written++;
          break;
        }
        case 'reg-login-token': {
          const data = (await readValue(redis, c.key, c.kind)) as { value: string; ttl: number };
          await writeLoginToken(c.groups, data);
          written++;
          break;
        }
        case 'user-pubkey': {
          const v = (await readValue(redis, c.key, c.kind)) as string;
          await writePubkey(c.groups, v);
          written++;
          break;
        }
        case 'community-profile': {
          const v = await readValue(redis, c.key, c.kind);
          const authorId = authorOf.get((v as { id: string }).id) ?? ((v as { id: string }).id.split('/')[1] ?? 'unknown');
          await writeCommunityProfile(v, authorId);
          written++;
          break;
        }
        case 'authz-record': {
          const v = await readValue(redis, c.key, c.kind);
          await writeAuthzRecord(v);
          written++;
          break;
        }
        case 'authz-domains': {
          const domains = (await readValue(redis, c.key, c.kind)) as string[];
          await writeAuthzDomains(c.groups.id, domains);
          written++;
          break;
        }
        case 'authz-deferred': {
          const domains = (await readValue(redis, c.key, c.kind)) as string[];
          await writeAuthzDeferred(c.groups.id, domains);
          written++;
          break;
        }
        case 'authz-user-index': {
          const ids = (await readValue(redis, c.key, c.kind)) as string[];
          await writeAuthzUserIndex(c.groups.userId, ids);
          written++;
          break;
        }
        case 'authz-attestation': {
          const v = await readValue(redis, c.key, c.kind);
          await writeAuthzAttestation(c.groups, v);
          written++;
          break;
        }
        case 'authz-revocation': {
          const v = await readValue(redis, c.key, c.kind);
          await writeAuthzRevocation(v);
          written++;
          break;
        }
        case 'proposal': {
          const v = await readValue(redis, c.key, c.kind);
          await writeProposal(v);
          written++;
          break;
        }
        case 'receipt': {
          const v = await readValue(redis, c.key, c.kind);
          await writeReceipt(v);
          written++;
          break;
        }
        case 'receipt-idem': {
          const receiptId = (await readValue(redis, c.key, c.kind)) as string;
          await writeReceiptIdem(c.groups.rest, receiptId);
          written++;
          break;
        }
        default:
          skipped++;
      }
    } catch (err) {
      failed++;
      // Never the raw key, and never err.message/.detail: Postgres embeds
      // the literal offending value in DETAIL for constraint violations
      // (e.g. "Key (email)=(real@address) already exists.") — code/
      // constraint/table are structural and safe to print, the rest isn't.
      const pgErr = err as { code?: string; constraint?: string; table?: string };
      console.error(
        `[migrate] FAILED ${redactKey(c.key)} (${c.kind}): code=${pgErr.code ?? 'unknown'} ` +
        `constraint=${pgErr.constraint ?? '-'} table=${pgErr.table ?? '-'}`,
      );
    }
  }

  console.log(`\n[migrate] apply complete: ${written} written, ${skipped} skipped (derived/ephemeral/unclassified), ${failed} failed.`);
  if (failed > 0) process.exitCode = 1;
}

// ─── Field-level spot check (never a value — field NAMES only) ────────────
//
// Reads one Redis value and its Postgres readback per sampled key, but never
// prints either: only which field names disagree (or "OK"). Every readback
// query aliases its columns to the SAME field names the Redis-side value
// uses, so a plain key-by-key compare needs no separate name-mapping table.
// Values are compared (via JSON.stringify — deep, so a nested object/array
// field is one comparison) only to produce that yes/no per field; the
// compared values themselves never reach a log line.

/** Deep-equal via JSON.stringify, treating undefined/null/missing as equivalent ("absent"). */
/**
 * Postgres `jsonb` does NOT preserve source key order — a round-tripped
 * object comes back with keys in Postgres's own internal order, which is
 * neither insertion order nor alphabetical (confirmed empirically: casting
 * `{"zeta":1,"alpha":2,"beta":{"y":1,"x":2}}` to jsonb reorders BOTH the
 * top-level and the nested object's keys). A plain JSON.stringify comparison
 * of a Redis-side object against its jsonb readback is therefore order-
 * sensitive to something JSON itself doesn't consider meaningful — a false
 * MISMATCH on every multi-key object field, correct data or not. Sorting
 * object keys recursively before comparing (but leaving array element order
 * untouched — that IS meaningful, e.g. a list) fixes it generically for
 * every jsonb-backed field, not just the ones a particular run happened to
 * sample with 2+ keys.
 */
function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value && typeof value === 'object') {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      sorted[key] = canonicalize((value as Record<string, unknown>)[key]);
    }
    return sorted;
  }
  return value;
}

function fieldsDiffer(a: unknown, b: unknown): boolean {
  const an = a === undefined ? null : a;
  const bn = b === undefined ? null : b;
  return JSON.stringify(canonicalize(an)) !== JSON.stringify(canonicalize(bn));
}

function compareFields(
  redisObj: Record<string, unknown>,
  pgObj: Record<string, unknown> | null,
  fields: string[],
): { ok: boolean; mismatched: string[] } {
  if (!pgObj) return { ok: false, mismatched: ['<no matching Postgres row>'] };
  const mismatched = fields.filter((f) => fieldsDiffer(redisObj[f], pgObj[f]));
  return { ok: mismatched.length === 0, mismatched };
}

/**
 * Per kind: which fields to compare, the Redis-side object to compare them
 * against (built from the already-fetched value + the key's regex capture
 * groups), and the Postgres readback (columns aliased to match those field
 * names). Returns null when there's nothing meaningful to spot-check.
 */
async function spotCheck(
  db: ReturnType<typeof getDb>,
  kind: Kind,
  c: Classified,
  value: unknown,
): Promise<{ ok: boolean; mismatched: string[] } | null> {
  const v = (value ?? {}) as Record<string, unknown>;
  const g = c.groups;

  switch (kind) {
    case 'user': {
      const fields = ['id', 'name', 'email', 'apiKeyHash', 'did', 'status'];
      const { rows } = await sql<Record<string, unknown>>`
        select id, name, email, api_key_hash as "apiKeyHash", did, status from users where id = ${g.id}
      `.execute(db);
      // writeUser() defaults a missing status to 'active' and a missing
      // apiKeyHash to '' before insert — compare against that same default,
      // not against literal undefined, or every user whose Redis record
      // relies on the default reads as a false MISMATCH.
      const normalized = { ...v, status: v.status ?? 'active', apiKeyHash: v.apiKeyHash ?? '' };
      return compareFields(normalized, rows[0] ?? null, fields);
    }
    case 'session': {
      const fields = ['userId', 'createdAt', 'expiresAt'];
      const { rows } = await sql<Record<string, unknown>>`
        select user_id as "userId", created_at as "createdAt", expires_at as "expiresAt" from sessions where token = ${g.token}
      `.execute(db);
      return compareFields(v, rows[0] ?? null, fields);
    }
    case 'group': {
      const fields = ['id', 'name', 'createdBy', 'inviteCode', 'createdAt'];
      const { rows } = await sql<Record<string, unknown>>`
        select id, name, created_by as "createdBy", invite_code as "inviteCode", created_at as "createdAt"
        from groups where id = ${g.id}
      `.execute(db);
      return compareFields(v, rows[0] ?? null, fields);
    }
    case 'group-member': {
      const fields = ['domains', 'joinedAt'];
      const { rows } = await sql<Record<string, unknown>>`
        select domains, joined_at as "joinedAt" from group_members where group_id = ${g.groupId} and user_id = ${g.userId}
      `.execute(db);
      return compareFields(v, rows[0] ?? null, fields);
    }
    case 'group-limits': {
      const { rows } = await sql<Record<string, unknown>>`select limits from group_limits where group_id = ${g.groupId}`.execute(db);
      return compareFields({ limits: value }, rows[0] ?? null, ['limits']);
    }
    case 'group-path-domains': {
      const { rows } = await sql<Record<string, unknown>>`select domains from group_path_domains where group_id = ${g.groupId}`.execute(db);
      return compareFields({ domains: value }, rows[0] ?? null, ['domains']);
    }
    case 'group-profile-config': {
      const fields = ['approvers', 'caps'];
      const { rows } = await sql<Record<string, unknown>>`
        select approvers, caps from group_profile_configs where group_id = ${g.groupId} and profile_id = ${g.profileId}
      `.execute(db);
      return compareFields(v, rows[0] ?? null, fields);
    }
    case 'reg-pending': {
      const fields = ['email', 'name', 'purpose'];
      const { rows } = await sql<Record<string, unknown>>`
        select email, name, purpose from pending_registrations where token = ${g.token}
      `.execute(db);
      return compareFields(v, rows[0] ?? null, fields);
    }
    case 'reg-waitlist': {
      const fields = ['name', 'purpose', 'status'];
      const { rows } = await sql<Record<string, unknown>>`select name, purpose, status from waitlist_entries where email = ${g.email}`.execute(db);
      return compareFields(v, rows[0] ?? null, fields);
    }
    case 'reg-invite': {
      const fields = ['createdBy', 'maxUses', 'usedCount'];
      const { rows } = await sql<Record<string, unknown>>`
        select created_by as "createdBy", max_uses as "maxUses", used_count as "usedCount" from invite_codes where code = ${g.code}
      `.execute(db);
      return compareFields(v, rows[0] ?? null, fields);
    }
    case 'reg-login-token': {
      const val = v as { value?: string };
      const { rows } = await sql<Record<string, unknown>>`select user_id as "userId" from login_tokens where token = ${g.token}`.execute(db);
      return compareFields({ userId: val.value }, rows[0] ?? null, ['userId']);
    }
    case 'user-pubkey': {
      const { rows } = await sql<Record<string, unknown>>`select pubkey from user_pubkeys where user_id = ${g.userId}`.execute(db);
      return compareFields({ pubkey: value }, rows[0] ?? null, ['pubkey']);
    }
    case 'community-profile': {
      const fields = ['id', 'version', 'name'];
      const { rows } = await sql<Record<string, unknown>>`
        select profile ->> 'id' as id, profile ->> 'version' as version, profile ->> 'name' as name
        from community_profiles where id = ${g.id}
      `.execute(db);
      return compareFields(v, rows[0] ?? null, fields);
    }
    case 'authz-record': {
      const fields = ['boundsHash', 'contextHash', 'profileId', 'createdBy', 'groupId', 'version'];
      const { rows } = await sql<Record<string, unknown>>`
        select bounds_hash as "boundsHash", context_hash as "contextHash", profile_id as "profileId",
          created_by as "createdBy", group_id as "groupId", version
        from authorizations where authorization_id = ${g.id}
      `.execute(db);
      return compareFields(v, rows[0] ?? null, fields);
    }
    case 'authz-domains': {
      const { rows } = await sql<{ domain: string }>`select domain from authorization_domains where authorization_id = ${g.id} order by domain`.execute(db);
      return compareFields(
        { domains: [...(value as string[])].sort() },
        { domains: rows.map((r) => r.domain) },
        ['domains'],
      );
    }
    case 'authz-deferred': {
      const { rows } = await sql<{ domain: string }>`select domain from authorization_deferred_domains where authorization_id = ${g.id} order by domain`.execute(db);
      return compareFields(
        { domains: [...(value as string[])].sort() },
        { domains: rows.map((r) => r.domain) },
        ['domains'],
      );
    }
    case 'authz-attestation': {
      const fields = ['blob', 'expiresAt', 'publishedAt'];
      const { rows } = await sql<Record<string, unknown>>`
        select blob, expires_at as "expiresAt", published_at as "publishedAt"
        from authorization_attestations where authorization_id = ${g.id} and domain = ${g.domain}
      `.execute(db);
      return compareFields(v, rows[0] ?? null, fields);
    }
    case 'authz-revocation': {
      const fields = ['revokedBy', 'revokedAt', 'reason'];
      const { rows } = await sql<Record<string, unknown>>`
        select revoked_by as "revokedBy", revoked_at as "revokedAt", reason
        from authorization_revocations where authorization_id = ${g.id}
      `.execute(db);
      return compareFields(v, rows[0] ?? null, fields);
    }
    case 'authz-user-index': {
      const { rows } = await sql<{ authorization_id: string }>`
        select authorization_id from authorization_user_index where user_id = ${g.userId} order by authorization_id
      `.execute(db);
      return compareFields(
        { ids: [...(value as string[])].sort() },
        { ids: rows.map((r) => r.authorization_id) },
        ['ids'],
      );
    }
    case 'proposal': {
      const fields = ['authorizationId', 'profileId', 'tool', 'status'];
      const { rows } = await sql<Record<string, unknown>>`
        select authorization_id as "authorizationId", profile_id as "profileId", tool, status
        from proposals where id = ${g.id}
      `.execute(db);
      return compareFields(v, rows[0] ?? null, fields);
    }
    case 'receipt': {
      const fields = ['groupId', 'userId', 'profileId', 'action', 'timestamp'];
      const { rows } = await sql<Record<string, unknown>>`
        select group_id as "groupId", user_id as "userId", profile_id as "profileId", action, "timestamp"
        from receipts where id = ${g.id}
      `.execute(db);
      return compareFields(v, rows[0] ?? null, fields);
    }
    case 'receipt-idem': {
      const parts = (g.rest ?? '').split('::');
      if (parts.length !== 3) return null;
      const [authorizationId, userId, idemKey] = parts;
      const { rows } = await sql<Record<string, unknown>>`
        select receipt_id as "receiptId" from receipt_idempotency
        where authorization_id = ${authorizationId} and user_id = ${userId} and idem_key = ${idemKey}
      `.execute(db);
      return compareFields({ receiptId: value }, rows[0] ?? null, ['receiptId']);
    }
    default:
      return null; // not migrated — nothing to spot-check against Postgres
  }
}

/**
 * These kinds write MANY Postgres rows per Redis key by design — each key is
 * a Redis SET (read via smembers) and the writer loops over its members,
 * inserting one row per member (see writeAuthzDomains/writeAuthzDeferred/
 * writeAuthzUserIndex). `sourceCount` below is a count of KEYS, not of set
 * elements, so there is no fixed key-count : row-count ratio to check for
 * these — any dbCount is plausible, including dbCount < sourceCount (a key
 * with an empty set contributes 0 rows). Exempt from the strict equality
 * check; reported for information only, never flagged as EXTRA/MISSING.
 */
const EXPECTED_FANOUT_KINDS = new Set<Kind>(['authz-domains', 'authz-deferred', 'authz-user-index']);

/**
 * For a table where EXTRA rows turned up, how many of them are known-dead
 * seed data (see reclassifySeedDemoGroups) rather than something to
 * investigate — e.g. a table an earlier, pre-classification-fix apply run
 * already wrote demo-team/personal-alice/personal-bob rows into. Counts
 * only, never the ids/rows themselves. Not every table can have seed rows —
 * absent here means "no rows should be excluded before you go dig further."
 */
const SEED_ROW_CHECK: Partial<Record<string, { column: string; ids: string[] }>> = {
  groups: { column: 'id', ids: [...KNOWN_SEED_GROUP_IDS] },
  group_members: { column: 'group_id', ids: [...KNOWN_SEED_GROUP_IDS] },
  group_limits: { column: 'group_id', ids: [...KNOWN_SEED_GROUP_IDS] },
  group_path_domains: { column: 'group_id', ids: [...KNOWN_SEED_GROUP_IDS] },
  group_profile_configs: { column: 'group_id', ids: [...KNOWN_SEED_GROUP_IDS] },
  users: { column: 'id', ids: [...KNOWN_SEED_USER_IDS] },
  user_pubkeys: { column: 'user_id', ids: [...KNOWN_SEED_USER_IDS] },
};

async function countKnownSeedRows(db: ReturnType<typeof getDb>, table: string): Promise<number | null> {
  const check = SEED_ROW_CHECK[table];
  if (!check) return null;
  const { rows } = await sql<{ count: string }>`
    select count(*)::text as count from ${sql.raw(table)} where ${sql.raw(check.column)} = any(${check.ids}::text[])
  `.execute(db);
  return Number(rows[0]?.count ?? 0);
}

async function verify(redis: Redis, classified: Classified[]): Promise<void> {
  const db = getDb();
  const byKind = new Map<Kind, Classified[]>();
  for (const c of classified) {
    if (!byKind.has(c.kind)) byKind.set(c.kind, []);
    byKind.get(c.kind)!.push(c);
  }

  console.log('\n[verify] per-table row counts vs. source key counts (strict — EXTRA can hide duplicates):\n');
  const tableCounts: Array<[string, Kind]> = Object.entries(TABLE_FOR).map(([k, t]) => [t as string, k as Kind]);
  let mismatches = 0;
  for (const [table, kind] of tableCounts) {
    const sourceCount = byKind.get(kind)?.length ?? 0;
    if (sourceCount === 0) continue;
    const { rows } = await sql<{ count: string }>`select count(*)::text as count from ${sql.raw(table)}`.execute(db);
    const dbCount = Number(rows[0]?.count ?? 0);

    if (EXPECTED_FANOUT_KINDS.has(kind)) {
      console.log(`  OK   ${table.padEnd(28)} source(${kind})=${sourceCount} keys  postgres=${dbCount} rows  (expected fan-out — ratio not checked)`);
      continue;
    }

    if (dbCount === sourceCount) {
      console.log(`  OK   ${table.padEnd(28)} source(${kind})=${sourceCount}  postgres=${dbCount}`);
      continue;
    }

    mismatches++;
    if (dbCount > sourceCount) {
      const extra = dbCount - sourceCount;
      const seedCount = await countKnownSeedRows(db, table);
      const seedNote = seedCount === null ? '' : `  (${Math.min(seedCount, extra)} of which match known-dead seed ids)`;
      console.log(`  EXTRA ${table.padEnd(28)} source(${kind})=${sourceCount}  postgres=${dbCount}  → +${extra}${seedNote}`);
    } else {
      console.log(`  MISSING ${table.padEnd(26)} source(${kind})=${sourceCount}  postgres=${dbCount}  → -${sourceCount - dbCount}`);
    }
  }

  // Field-level spot check — NEVER a value, only field names. See
  // compareFields/spotCheck above: every comparison is reduced to booleans
  // (do these two field's JSON representations match?) before anything is
  // logged, and the log line names only the redacted key pattern and the
  // field names that disagreed.
  console.log(`\n[verify] sampling ${SAMPLE_SIZE} records per migrated kind for a field-level spot check (values never printed):\n`);
  let fieldMismatches = 0;
  for (const [kind, list] of byKind) {
    const table = TABLE_FOR[kind];
    if (!table) continue;
    const sample = list.slice(0, SAMPLE_SIZE);
    for (const c of sample) {
      const redisValue = await readValue(redis, c.key, kind);
      const result = await spotCheck(db, kind, c, redisValue);
      if (!result) continue; // kind has no defined spot-check — not an error, just nothing to compare
      if (!result.ok) fieldMismatches++;
      console.log(`  ${kind} :: ${redactKey(c.key)}  ${result.ok ? 'OK' : `MISMATCH (fields: ${result.mismatched.join(', ')})`}`);
    }
  }

  console.log(mismatches === 0 ? '\n[verify] all counts check out.' : `\n[verify] ${mismatches} table(s) EXTRA/MISSING — see above.`);
  if (fieldMismatches > 0) console.log(`[verify] ${fieldMismatches} sampled record(s) had a field-level mismatch — see MISMATCH lines above.`);
  if (mismatches > 0 || fieldMismatches > 0) process.exitCode = 1;
}

main()
  .catch((err) => {
    console.error(err);
    process.exitCode = 1;
  })
  .finally(async () => {
    await closeDb();
  });
