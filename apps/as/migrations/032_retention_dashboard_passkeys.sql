-- 032_retention_dashboard_passkeys.sql — device keys, build step 17 (stage E). AS side.
--
-- Additive, except the foreign key at the end (which first deletes rows that point at no account).
--
-- 1. Retention (plan section 5 "Retention", DEC-22). `proposals.content_deleted_at` is set by the
--    retention sweep (lib/device-keys/proposal-retention.ts) when it deletes a proposal's ciphertext,
--    content keys, device wraps and card context. Only under SUVEREN_DEVICE_KEYS=on; null otherwise.
--
-- 2. Dashboard sign-in by passkey (plan 6.4, DEC-20). The `passkeys` table (030) already has `kind`;
--    a dashboard passkey is kind 'dashboard'. New:
--    - `passkey_registrations`: a dashboard passkey waiting for a granting device's signed approval
--      (`suveren-passkey-register`). Made by a `browser` dashboard session; it changes nothing until a
--      device signs it. 10 minutes.
--    - `passkey_login_challenges`: single-use sign-in challenges, 2 minutes.
--    - Sign-in finds the account by the assertion's user handle (a hash of the account id), then the credential.
--
-- 3. The one foreign key to `users` in this schema, on purpose: `identity_resets.user_id` references `users(id) ON DELETE CASCADE` (follows the code fix in
--    lib/users.ts `deleteUser`, 46f78bc): a deleted account takes its reset requests with it.

alter table proposals add column content_deleted_at bigint null;

create table passkey_registrations (
  request_id      text   primary key,          -- 16 random bytes, base64url
  user_id         text   not null,             -- no foreign key (house rule); lib/users.ts deleteUser removes the rows
  challenge       text   not null,             -- 32 random bytes, base64url (the WebAuthn create challenge)
  cred_id         text,                        -- set when the browser has made the passkey
  public_key      text,                        -- COSE_Key, base64url
  sign_count      bigint not null default 0,
  created_at      bigint not null,
  expires_at      bigint not null,
  credential_at   bigint,                      -- when the browser sent the credential
  approved_at     bigint                       -- when a granting device approved it (the passkey is then in `passkeys`)
);
create index passkey_registrations_user_idx on passkey_registrations (user_id, created_at);

create table passkey_login_challenges (
  challenge   text   primary key,              -- 32 random bytes, base64url
  expires_at  bigint not null
);

-- A dashboard credential id is unique per account, like every passkey (primary key of 030); sign-in finds the account
-- by the assertion's user handle, then the credential. This index serves the lookup by credential id.
create index passkeys_credential_idx on passkeys (credential_id);

-- The retention sweep (bounded batches): proposals that still hold content, by status and expiry; and the backstop,
-- by creation time, for rows with content or an encrypted note.
create index proposals_retention_due on proposals (status, expires_at) where content_ciphertext is not null;
create index proposals_retention_backstop on proposals (created_at)
  where content_ciphertext is not null
     or coalesce(rejected_by ? 'noteEncrypted', false)
     or coalesce(approver_rejected_by ? 'noteEncrypted', false)
     or coalesce(withdrawn_by ? 'noteEncrypted', false);

delete from identity_resets r where not exists (select 1 from users u where u.id = r.user_id);
alter table identity_resets
  add constraint identity_resets_user_fk foreign key (user_id) references users(id) on delete cascade;
