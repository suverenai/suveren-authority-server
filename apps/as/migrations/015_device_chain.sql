-- 015_device_chain.sql — device keys, steps 3 and 4 (device list and sign-in by device key).
--
-- Everything here is additive: no existing column changes meaning, no existing
-- row is touched. Accounts on today's mechanism (account key, user_pubkeys)
-- never get a row in these tables. The routes that write them are off unless
-- SUVEREN_DEVICE_KEYS=on (lib/device-keys/flag.ts).
--
-- Tables for later steps (pairing mailboxes, recovery requests, change
-- confirmations, push subscriptions, passkeys) come with those steps.

-- The person's root DID, set by `genesis`. Genesis also sets users.did to the
-- same value and moves the old one to users.previous_did (one transaction).
alter table users add column root_did text;
create unique index users_root_did_key on users (root_did) where root_did is not null;

-- The chain itself, entries as received (with sigs and checks).
-- The primary key (user_id, seq) is the fork guard: two appends at the same
-- seq, one wins, the other gets 409 CHAIN_HEAD_MOVED.
create table device_chain_entries (
  user_id     text not null,
  seq         int not null,
  entry_hash  text not null unique,
  entry       jsonb not null,
  stored_at   bigint not null,
  primary key (user_id, seq)
);

-- Derived from the chain in the same transaction as the append; never written
-- on its own. key_id is global: one key belongs to one chain only.
create table devices (
  key_id        text primary key,
  user_id       text not null,
  sign_pub      text not null,
  read_pub      text not null,
  kind          text not null,      -- 'gateway' | 'approve-app'
  label         text not null,
  "check"       jsonb,              -- the check key (DEC-47), null when none
  added_seq     int not null,
  removed_seq   int,
  last_seen_at  bigint
);
create index devices_user_idx on devices (user_id);

-- Single-use sign-in nonces (4.1): issued for one key_id, valid 60 seconds.
create table device_challenges (
  nonce       text primary key,
  key_id      text not null,
  expires_at  bigint not null,
  used_at     bigint
);
create index device_challenges_expires_idx on device_challenges (expires_at);

-- One-time enrolment codes for `genesis`: 128 random bits, 10 minutes, one use.
-- Only the SHA-256 of the code is stored.
create table enrolment_codes (
  code_hash   text primary key,
  user_id     text not null,
  expires_at  bigint not null,
  used_at     bigint
);
create index enrolment_codes_user_idx on enrolment_codes (user_id);

-- Device sessions: sessions.kind = 'device', token sent as a bearer token.
alter table sessions add column device_key_id text;
create index sessions_device_key_idx on sessions (device_key_id) where device_key_id is not null;
