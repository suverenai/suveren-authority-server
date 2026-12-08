-- 001_initial.sql — Redis → Postgres move (work-plan, "Added 2026-09-29", step 3).
--
-- See docs/data-model.md for the full Redis-key → table mapping this schema
-- replaces. Timestamps are epoch seconds (bigint) or epoch milliseconds,
-- matching whatever the original Redis value stored — the application clock
-- (Date.now()) is always the source of truth, never `now()` in SQL, except
-- for schema_migrations.applied_at (pure operational metadata).

-- ─── users ────────────────────────────────────────────────────────────────────

create table users (
  id             text primary key,
  name           text not null,
  email          text not null,
  api_key_hash   text not null default '',
  did            text not null,
  status         text not null default 'active',
  created_at     bigint,
  identity       jsonb
);
create unique index users_email_key on users (email);
-- Partial unique index: api_key_hash is '' (sentinel for "no key yet") for
-- accounts that have not generated a key, and there can be many of those.
create unique index users_api_key_hash_key on users (api_key_hash) where api_key_hash <> '';

-- ─── sessions ─────────────────────────────────────────────────────────────────

create table sessions (
  token       text primary key,
  user_id     text not null,
  kind        text not null default 'browser', -- 'browser' | 'gateway'
  created_at  bigint not null,
  expires_at  bigint not null
);
create index sessions_user_kind_idx on sessions (user_id, kind);

-- ─── groups ───────────────────────────────────────────────────────────────────

create table groups (
  id                 text primary key,
  name               text not null,
  created_by         text not null,
  invite_code        text not null,
  invite_expires_at  bigint,
  created_at         bigint not null,
  is_personal        boolean not null default false,
  owner_user_id      text,
  allow_lazy_enable  boolean not null default false
);
create unique index groups_invite_code_key on groups (invite_code);

create table group_members (
  group_id     text not null,
  user_id      text not null,
  domains      jsonb not null default '[]',
  joined_at    bigint not null,
  -- NULL until disableMember/reactivateMember explicitly sets it — matches
  -- the Redis-era GroupMember shape, where a never-touched member had no
  -- status key at all ("legacy records without this field default to
  -- active" — see memberStatus()). Queries must treat NULL as active.
  status       text,
  disabled_at  bigint,
  disabled_by  text,
  primary key (group_id, user_id)
);
create index group_members_user_idx on group_members (user_id);

create table group_limits (
  group_id  text primary key,
  limits    jsonb not null
);

create table group_path_domains (
  group_id  text primary key,
  domains   jsonb not null
);

create table group_profile_configs (
  group_id    text not null,
  profile_id  text not null,
  approvers   jsonb not null default '[]',
  caps        jsonb,
  primary key (group_id, profile_id)
);

-- ─── registration ─────────────────────────────────────────────────────────────

create table pending_registrations (
  token        text primary key,
  email        text not null,
  name         text not null,
  purpose      text,
  purpose_note text,
  details      jsonb,
  invite_code  text,
  created_at   bigint not null,
  expires_at   bigint not null
);
create unique index pending_registrations_email_key on pending_registrations (email);

create table resend_cooldowns (
  email       text primary key,
  expires_at  bigint not null
);

create table waitlist_entries (
  email               text primary key,
  name                text not null,
  purpose             text,
  purpose_note        text,
  details             jsonb,
  email_verified_at   bigint not null,
  status              text not null default 'pending',
  approved_at         bigint,
  approved_by         text
);

create table invite_codes (
  code        text primary key,
  created_by  text not null,
  created_at  bigint not null,
  expires_at  bigint,
  max_uses    integer,
  used_count  integer not null default 0,
  used_by     jsonb not null default '[]'
);

create table login_tokens (
  token       text primary key,
  user_id     text not null,
  expires_at  bigint not null
);

-- ─── E2EE public keys ─────────────────────────────────────────────────────────

create table user_pubkeys (
  user_id  text primary key,
  pubkey   text not null
);

-- ─── community profiles ──────────────────────────────────────────────────────

create table community_profiles (
  id          text primary key,
  author_id   text not null,
  profile     jsonb not null,
  created_at  bigint not null
);
create index community_profiles_author_idx on community_profiles (author_id);

-- ─── authorizations (mandates) ────────────────────────────────────────────────

create table authorizations (
  authorization_id             text primary key,
  bounds_hash                  text not null,
  context_hash                 text not null,
  gate_content_hashes          jsonb not null default '{}',
  profile_id                   text not null,
  bounds                       jsonb not null default '{}',
  required_domains             jsonb not null default '[]',
  deferred_commitment_domains  jsonb not null default '[]',
  created_at                   bigint not null,
  created_by                   text not null,
  group_id                     text not null,
  commitment_mode              text,
  above_cap                    boolean,
  approvers_frozen             jsonb,
  title                        text,
  intent_ciphertext            text,
  encrypted_keys               jsonb,
  version                      integer not null default 1,
  replaces                     text
);
create index authorizations_group_idx on authorizations (group_id);
create index authorizations_fingerprint_idx on authorizations (bounds_hash, group_id);

-- Every user who has ever attested a domain on an authorization (creator or
-- co-approver) — NOT derivable from authorizations.created_by alone.
create table authorization_user_index (
  user_id           text not null,
  authorization_id  text not null,
  primary key (user_id, authorization_id)
);

create table authorization_domains (
  authorization_id  text not null,
  domain            text not null,
  primary key (authorization_id, domain)
);

create table authorization_deferred_domains (
  authorization_id  text not null,
  domain            text not null,
  primary key (authorization_id, domain)
);

-- Retained (no TTL, no expiry-based eviction) — see authz-store.ts.
create table authorization_attestations (
  authorization_id  text not null,
  domain            text not null,
  blob              text not null,
  expires_at        bigint not null,
  published_at      bigint not null,
  primary key (authorization_id, domain)
);

-- Permanent — deliberately no delete path.
create table authorization_revocations (
  authorization_id  text primary key,
  revoked_by        text not null,
  revoked_at        bigint not null,
  reason            text
);

-- ─── proposals ────────────────────────────────────────────────────────────────

create table proposals (
  id                    text primary key,
  authorization_id      text not null,
  profile_id            text not null,
  path                  text not null,
  pending_domains       text[] not null default '{}',
  committed_by          jsonb not null default '{}',
  rejected_by           jsonb,
  tool                  text not null,
  tool_args             jsonb not null default '{}',
  execution_context     jsonb not null default '{}',
  status                text not null default 'pending',
  execution_result      jsonb,
  created_at            bigint not null,
  expires_at            bigint not null,
  pending_approvers     jsonb,
  approved_by           jsonb,
  approver_rejected_by  jsonb,
  created_by            text
);
create index proposals_authorization_idx on proposals (authorization_id);
create index proposals_pending_domains_idx on proposals using gin (pending_domains);
create index proposals_status_idx on proposals (status);

-- ─── receipts (tickets) ───────────────────────────────────────────────────────

create table receipts (
  id                 text primary key,
  group_id           text not null,
  user_id            text not null,
  authorization_id   text,
  attestation_hash   text,
  proposal_id        text,
  profile_id         text not null,
  path               text,
  action             text not null,
  action_type        text,
  execution_context  jsonb not null default '{}',
  cumulative_state   jsonb not null default '{}',
  limits             jsonb not null default '{}',
  content_hash       text,
  content_binding    jsonb,
  identity           jsonb,
  "timestamp"        bigint not null,
  signature          text not null
);
-- Governs getWindowedConsumption / getReceiptsSince — the hot path.
create index receipts_budget_idx on receipts (group_id, profile_id, action_type, "timestamp");
create index receipts_user_idx on receipts (user_id, "timestamp");
create index receipts_authorization_idx on receipts (authorization_id);
create index receipts_attestation_hash_idx on receipts (attestation_hash);
create index receipts_content_hash_idx on receipts (content_hash);

-- Claimed atomically (unique constraint) in the SAME transaction as the
-- receipt insert — this IS the fix for the parallel-idempotent-replay bug
-- (C2 in docs/conformance-detail.md).
create table receipt_idempotency (
  authorization_id  text not null,
  user_id           text not null,
  idem_key          text not null,
  receipt_id        text not null,
  primary key (authorization_id, user_id, idem_key)
);

-- ─── rate limiting (public endpoints) ─────────────────────────────────────────

create table rate_limit_buckets (
  key         text not null,
  bucket      bigint not null,
  count       integer not null default 0,
  expires_at  bigint not null,
  primary key (key, bucket)
);
