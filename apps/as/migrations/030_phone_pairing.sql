-- 030_phone_pairing.sql — device keys, stage D1 (AS side): the phone approval app's routes.
--
-- Additive. Every route that reads or writes these answers 404 unless SUVEREN_DEVICE_KEYS=on, and no
-- existing row or column changes meaning. (Numbers 028 and 029 are team trust and proposal wraps;
-- the team hand-over branch also wrote a 029: whichever merges second renumbers. Check migrations/ at merge.)

-- Pairing mailbox (plan 4.3, 6.1): a table named by `pairing_id`, which both devices derive from the QR's
-- secret. The server only carries messages: at most 5, one per kind, 8 KB each; each carries a MAC only the two
-- devices can make. The row holds neither the secret nor the comparison code. It is deleted 10 minutes after
-- it was created. `user_id` is the owner of the granting device that opened it. `passkey` is the registration
-- of a NEW PHONE that a computer or phone is about to admit (the joiner has no session, the pairing id is its
-- capability); it is read only by the `add` that admits the phone, under the same pairing id.
create table pairing_mailboxes (
  pairing_id         text   primary key,
  user_id            text   not null,
  created_by_key_id  text   not null,
  messages           jsonb  not null default '[]'::jsonb,
  passkey            jsonb,
  created_at         bigint not null,
  expires_at         bigint not null
);
create index pairing_mailboxes_user_idx on pairing_mailboxes (user_id);
create index pairing_mailboxes_expires_idx on pairing_mailboxes (expires_at);

-- A phone's passkey (plan 6.1): stored in the same transaction as the entry that admits the phone.
-- `origin` is the app address the registration was made at.
-- Unique per person, not globally: a credential id and its public key are not secret, so a global key would let a
-- fabricated registration of someone else's credential id block that person for good. The sign-in never reads this
-- table (it verifies against the check key in the chain).
create table passkeys (
  credential_id        text   not null,
  user_id              text   not null,
  kind                 text   not null,        -- 'app' (the phone's check key) | 'dashboard' (later)
  origin               text   not null,
  public_key           text   not null,        -- COSE_Key, base64url, as in the chain entry
  sign_count           bigint not null default 0,
  registered_by_key_id text   not null,        -- the phone's own key id
  created_at           bigint not null,
  primary key (user_id, credential_id)
);

-- A phone's session limit (plan 6.2, DEC-47): an hour without a write, 12 hours from the check that opened it.
-- Null for a gateway's session. Only a write refreshes it: the server cannot tell a poll from a person's tap on a
-- read, so reads never count (they end at the 12 hours).
alter table sessions add column last_use_at bigint;
