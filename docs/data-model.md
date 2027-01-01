# Data model — Postgres (migrated from Redis; the cutover is done)

One connection setting: `SUVEREN_DB_URL` (a `postgres://` URL). No in-memory
fallback anywhere in `apps/as/src/lib/*-store.ts` — every store requires a
real Postgres. Migrations: plain SQL files in `apps/as/migrations/`, applied
at server start under a `pg_advisory_lock`, tracked in `schema_migrations`
(see `apps/as/src/lib/db.ts`).

Timestamps are epoch seconds or milliseconds (matching whatever the original
Redis value stored) in `bigint` columns — decided by the **application
clock** (`Date.now()`), never SQL `now()`. JSON blobs are stored as `jsonb`
and round-trip through the `pg` driver's automatic (de)serialization.

## Redis key pattern → table

| Store module | Redis key(s) | Postgres table(s) |
|---|---|---|
| `users.ts` | `user:apikey:{hash}`, `user:email:{email}`, `user:id:{userId}` | `users` (partial unique index on `api_key_hash` where non-empty) |
| `session.ts` | `session:{token}`, `user:gwsessions:{userId}` | `sessions` (`kind` column replaces the separate gateway-session index; `revokeGatewaySessions` is `DELETE ... WHERE kind='gateway'`; `kind` is `browser`, `gateway`, `email-link` (a dashboard session from an email link) or `device`) |
| `groups-store.ts` | `group:{id}`, `group-invite:{code}`, `group-members:{groupId}`, `group-member:{groupId}:{userId}`, `user-groups:{userId}`, `personal-group-by-user:{userId}` | `groups`, `group_members` (composite PK `(group_id,user_id)`; `owner_user_id`+`is_personal` replaces the reverse index; `user-groups`/`group-members` are queries, not separate tables) |
| `limits-store.ts` | `group-limits:{groupId}` | `group_limits` |
| `path-domains-store.ts` | `group-path-domains:{groupId}` | `group_path_domains` |
| `profile-config-store.ts` | `group-profile-config:{groupId}:{profileId}` | `group_profile_configs` |
| `registration-store.ts` | `reg:pending:{token}`, `reg:pending-email:{email}`, `reg:resend:{email}`, `reg:waitlist:{email}`, `reg:waitlist-list`, `reg:invite:{code}`, `reg:login-token:{token}` | `pending_registrations` (unique on `email`), `resend_cooldowns`, `waitlist_entries`, `invite_codes`, `login_tokens` |
| `pubkey-store.ts` | `user-pubkey:{userId}` | `user_pubkeys` |
| `profiles-store.ts` | — | none. Profiles are read from the configured sources (`profile-fetcher.ts`); the store keeps nothing. The table `community_profiles` (migration `001`) is no longer read or written; it is left in place with its rows. |
| `authz-store.ts` | `authz:{id}`, `authz:{id}:domains`, `authz:{id}:deferred`, `att:{id}:{domain}`, `rev:{id}`, `user:{userId}:authz`, `fp:{boundsHash}:{groupId}` | `authorizations`, `authorization_domains`, `authorization_deferred_domains`, `authorization_attestations`, `authorization_revocations`, `authorization_user_index`. The fingerprint index (`fp:*`) is **not** a table — `bounds_hash`/`group_id` are immutable columns on `authorizations`, so `getAuthorizationIdsByFingerprint` is a plain query; `indexFingerprint` is now a no-op kept for call-site compatibility. |
| `proposal-store.ts` | `proposal:{id}`, `proposals-by-authz:{authorizationId}`, `proposals-by-domain:{domain}` | `proposals` (`pending_domains text[]`; by-authz/by-domain are queries: `WHERE authorization_id=…` / `WHERE domain = ANY(pending_domains)`) |
| `receipts-store.ts` | `receipt:{id}`, `receipt-index:group:{groupId}:{date}`, `receipt-index:user:{userId}:{date}`, `receipt-index:attestation:{frameHash}`, `receipt-index:content:{contentHash}`, `receipt-idem:{scopedKey}` | `receipts` (day-bucket indexes replaced by a `(group_id, profile_id, action_type, timestamp)` index and range queries — no day bucketing needed; a bound over every action type reads `(group_id, profile_id, timestamp)`, migration `047_receipts_all_action_types_idx.sql`), `receipt_idempotency` (composite PK `(authorization_id,user_id,idem_key)` — see C2 below) |
| `device-keys/*.ts` (new, no Redis predecessor) | — | `device_chain_entries` (PK `(user_id, seq)` is the fork guard), `devices` (derived from the chain in the append transaction, never written alone), `device_challenges`, `enrolment_codes` (SHA-256 of the code only), `users.root_did`, `sessions.device_key_id` with `kind='device'`; migration `015_device_chain.sql`; Connect (step 6, 20.18): `connect_codes` (SHA-256 of the authorisation code, PKCE challenge, 60 s, one use) and `enrolment_codes.bound_key_id`, migration `018_device_connect.sql`; Connect email sign-in: `connect_signins` (SHA-256 of the bind cookie and of the link token, the 6-digit code, tries, the pending port/state/PKCE challenge, 10 min link / 15 min request, one use), migration `021_connect_signins.sql`; `connect_signin_events` (per-address mail and code-try log, sliding 24 h counters, fail closed) and the session/authorisation columns of `connect_signins`, migration `022_connect_signin_hardening.sql`; `code_verified_at` and a plain index on `lower(users.email)`, migration `023_connect_signin_code_verified.sql`; phone pairing (stage D1): `pairing_mailboxes` (messages as sent, a joining phone's passkey registration, 10-minute expiry on the application clock), `passkeys` (a phone's passkey, unique per person and credential id, written in the transaction that stores the phone) and `sessions.last_use_at` (a phone session's idle clock; null for a gateway), migration `030_phone_pairing.sql`; dashboard passkeys (step 17): `passkeys` rows of kind 'dashboard' (one per credential id), `passkey_registrations` (a request waiting for a granting device, 10 minutes), `passkey_login_challenges` (single use, 2 minutes), migration `032_retention_dashboard_passkeys.sql`, which also adds the one foreign key to `users` (`identity_resets.user_id`, on delete cascade); notifications (step 15): `push_subscriptions` (one Web Push subscription per phone, deleted with the device, the account or on a 404/410), `push_sends` (one row per notification to a person, for the hourly cap and the ten-minute grouping; older than a day deleted) and `push_held` (proposals the grouping holds back), migration `033_push_notifications.sql`; API key retirement (switch `SUVEREN_API_KEY_RETIRE`): `users.api_key_retired_at` (set once when a device approves the first dashboard passkey; the key hash stays) and `sessions.opened_by` (`apikey`, `passkey`, `email-link`), migration `037_api_key_retire.sql`; self-hosted without email: `recovery_admin_codes` (one open administrator's code per recovery hand-off, a keyed hash only), `recovery_handoffs.code_tries` and `server_admin_events.detail`, migration `049_recovery_admin_codes.sql`; change confirmations (stage D3, plan 7 phone path): `change_confirmations` (the gateway's signed envelope, the sealed change and one HPKE wrap per phone, the phone's signed answer and check; never the change in readable form; deleted at expiry, 15 minutes), migration `034_change_confirmations.sql`; self-hosted one-time sign-in codes from the administrator: `member_signin_codes` (one open code per account, SHA-256 of `<account id>:<code>` only, who made it, 24 h, deleted when used or cancelled, on delete cascade from `users`; wrong tries are counted in `connect_signin_events`), migration `043_member_signin_codes.sql`; self-hosted administrator rights: `server_admins` (one row per administrator, who granted it and when, on delete cascade from `users`) and `server_admin_events` (every grant and removal with both addresses as they were, no foreign key so the log outlives a deleted account), migration `044_server_admins.sql`; `ADMIN_USER_IDS` still makes an account an administrator on its own; administrator passkeys: `passkeys` rows of kind 'admin' (made on the admin dashboard, `registered_by_key_id` null) and the log actions 'passkey-add' / 'passkey-reset', migration `045_admin_passkeys.sql`; the log action 'key-rotate' (a new API key for an administrator, `suveren-as rotate-admin-key`), migration `046_admin_key_rotate.sql` |
| `device-keys/decisions.ts` (new) | — | `proposal_decisions` (PK `(proposal_id, user_id)`; unique `(user_id, nonce)`; the signed decision, its signature, the device `key_id`, the chain seq the AS verified at), `proposals.action_type` (as the gateway sent it; read only by the decision check, never in a response); migration `016_device_decisions.sql`. The plan's `content_device_keys`, `content_context`, `content_deleted_at` columns are NOT here: they come with step 8; `content_deleted_at` came with step 17 (migration `032_retention_dashboard_passkeys.sql`, set by the retention sweep, switch on only) |
| `device-keys/mandate-grants.ts`, `mandate-bodies.ts`, `mandate-receipts.ts` (new) | — | `mandate_grants` (PK `(mandate_id, mandate_version, op)`; unique `(user_id, nonce)`; the grant, its signature and check, `grant_hash`), `mandate_receipts` (PK `(mandate_id, mandate_version, key_id)`), `mandate_bodies` (PK `(mandate_id, mandate_version)`; ciphertext and device wraps only; `expires_at`); `mandate_issuances` (PK `(mandate_id, mandate_version)`; which version was issued under which authorization); migrations `025_mandate_grants.sql`, `026_mandate_issuances.sql` |
| `rate-limit.ts` | `ratelimit:{key}:{bucket}` | `rate_limit_buckets` (`INSERT … ON CONFLICT DO UPDATE SET count = count + 1 RETURNING count`; `key` holds the caller's IP address, so expired rows are deleted by `housekeeping.ts`; index on `expires_at`, migration `040_privacy_retention.sql`, which also adds `waitlist_entries.rejected_at`) |
| `store.ts` (v0.3 legacy) | `att:*`, `frame:*`, `log:*`, `user-attestations:*` | **None** — this module is dead in production (no route imports it; see its file header) and was left as in-memory-only rather than ported, to avoid giving dead code a false appearance of being load-bearing. |
| `demo-limits.ts` | `demo:count:{type}:{date}` | **None** — stripped to a process-local in-memory counter. This file is being removed entirely by the parallel `as-selfhost-basics` branch; porting its Redis usage would be wasted work. |

## Retired, not carried forward

Per `store-contract/README.md` → "Not testable here": the legacy
(pre-user-scoped) idempotency-key fallback, plain-key API-key lookups, and
`backfillContentIndex` (meaningless on Postgres — `content_hash` is a plain
indexed column from day one, no separate structure to backfill). The two
Redis-only unit-test files exercising these (`legacy-api-key.test.ts`, and
the Redis half of `authority-hardening.test.ts`) were deleted/trimmed
accordingly.

## Concurrency fixes (docs/conformance-detail.md C1–C4)

- **C1 (cumulative bounds)**: `receipts-store.ts`'s `lockBudget(trx, groupId,
  profileId)` takes `pg_advisory_xact_lock(hashtextextended(key, 0))` — an
  advisory lock keyed by (team, profile), not a `SELECT … FOR UPDATE` on a
  pre-existing row, because consumption is derived from receipt history and
  there is no row to lock. A cumulative bound counts every action type it
  governs (its `appliesTo`, or all action types of the profile when it has
  none), so tickets of different action types share it and the lock is not
  per action type. The ticket route reads each bound's consumption over
  those action types; the ticket's own `cumulativeState` stays the bucket of
  its own action type. The receipt route runs the lock, the windowed-consumption
  reads, the bound checks, and the receipt insert inside one `withTransaction`.
- **C2 (idempotency)**: `receipt_idempotency`'s composite primary key is the
  atomic claim — `claimIdempotencyKeyTx` does `INSERT … ON CONFLICT DO
  NOTHING` in the SAME transaction as the receipt insert.
- **C3/C4 (proposals)**: `proposal-store.ts`'s `casCommitDomain` /
  `casRejectDomain` / `casApprove` / `casReject` are single `UPDATE …  WHERE
  status = 'pending' [AND NOT already-approved]` statements — Postgres's
  row-level locking serializes concurrent callers; the loser's `WHERE` no
  longer matches once the winner commits.

## Notable schema decisions

- `group_members.status` is `NULL` (not `'active'` by default) until
  `disableMember`/`reactivateMember` explicitly sets it — this reproduces the
  Redis-era `GroupMember` shape, where a never-touched member had no `status`
  key at all (`memberStatus()` already treats absence as `'active'`; queries
  use `coalesce(status, 'active') = 'active'`).
- `consumeInviteCode` and `bumpAuthorizationVersion`/`consumeLoginToken` are
  single atomic SQL statements (`used_count = used_count + 1`, `DELETE …
  RETURNING`), fixing the read-then-write lost-update races the Redis-era
  code had.
- `receipts.idempotency_key` (`003_receipt_idempotency_key.sql`, nullable) —
  **G4**: the request's `idempotencyKey`, carried into the SIGNED payload
  (`receipts-store.ts`'s `ExecutionReceipt.idempotencyKey`), not only used as
  a lookup key (that role stays `receipt_idempotency`, untouched). `NULL` on
  every row written before this migration and on any receipt whose request
  sent no key — `fromRow` maps that to `undefined`, which hap-core's
  `canonicalize` drops when building the signed bytes, so those receipts
  verify exactly as they did before the column existed.
- `014_v08_wire.sql` (HAP v0.8 wire, all nullable, nothing backfilled):
  `users.previous_did` — the synthetic `did:key:<8 hex>` an account carried
  before `ensureKeyBearingDid` (lib/users.ts) moved it to a key-bearing
  did:key; read only to answer a stale gateway with "sign in again". **No
  private key is stored**: the key is generated and discarded (custody
  decision open). `proposals.content_unreadable` — the v0.8 envelope's
  `unreadable` list (`readers` is the key set of `content_keys`).
  `receipts.proposal_content_hash` — the fingerprint signed into a v0.8
  review-path ticket, stored so a replay returns the original signed bytes.
