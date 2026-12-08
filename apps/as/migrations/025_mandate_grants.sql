-- 025_mandate_grants.sql — device keys, build step 13 (AS side): mandate grants
-- (device-keys plan 4.4, 6.1, 6.2, 20.19, 20.20; DEC-10, DEC-23, DEC-47, DEC-58, DEC-61).
--
-- Additive. No existing column changes meaning and no existing row is touched.
-- The routes that write these rows only do so under SUVEREN_DEVICE_KEYS=on, and
-- the guards that read them only bite for an account with a device chain
-- (users.root_did set).
--
-- (Numbers 021 to 024 belong to the parallel Connect and recovery branches.)

-- A mandate grant: a device's signature on a mandate, with its check (DEC-47).
-- One row per (mandate, version, op). `grant_hash` is the hash of the signed
-- object (hap-core `grantHash`), the value a receipt names. `nonce` is copied
-- out of the grant for the replay check: one nonce per person, once.
-- `authorization_id` and `group_id` are members of the grant as well (the AS
-- names them so a grant cannot be moved to another authorization or team); they
-- are copied out so every grant of one mandate can be held to the same ones.
create table mandate_grants (
  mandate_id        text not null,
  mandate_version   int  not null,
  op                text not null check (op in ('grant', 'change', 'revoke')),
  user_id           text not null,
  key_id            text not null,
  nonce             text not null,
  authorization_id  text not null,
  group_id          text not null,
  grant_hash        text not null,
  "grant"           jsonb not null,
  sig               text not null,
  "check"           jsonb,
  as_chain_seq      int  not null,
  stored_at         bigint not null,
  primary key (mandate_id, mandate_version, op)
);
create unique index mandate_grants_nonce_key on mandate_grants (user_id, nonce);
create index mandate_grants_user_idx on mandate_grants (user_id);
create index mandate_grants_authz_idx on mandate_grants (authorization_id);

-- The gateway's signed receipt of a grant (DEC-23). The AS only carries it.
-- `key_id` is the gateway that signed it.
create table mandate_receipts (
  mandate_id       text not null,
  mandate_version  int  not null,
  key_id           text not null,
  user_id          text not null,
  grant_hash       text not null,
  receipt          jsonb not null,
  sig              text not null,
  stored_at        bigint not null,
  primary key (mandate_id, mandate_version, key_id)
);
create index mandate_receipts_user_idx on mandate_receipts (user_id);

-- The sealed body of a mandate (scope and intent), encrypted to every active
-- device of the owner (4.4 transport, 20.19, DEC-58). Ciphertext and device
-- wraps only: the AS never holds the plaintext. A row without a grant at the
-- same (mandate_id, mandate_version) is a prepared mandate waiting for a
-- device to grant it (it expires after seven days); once the grant is stored
-- the row lives until the mandate's signed expiry, and is deleted on revoke
-- and when a newer version supersedes it.
create table mandate_bodies (
  mandate_id           text not null,
  mandate_version      int  not null,
  user_id              text not null,
  submitted_by_key_id  text not null,
  ciphertext           text not null,
  device_keys          jsonb not null,
  stored_at            bigint not null,
  expires_at           bigint not null,
  primary key (mandate_id, mandate_version)
);
create index mandate_bodies_user_idx on mandate_bodies (user_id);
create index mandate_bodies_expires_idx on mandate_bodies (expires_at);
