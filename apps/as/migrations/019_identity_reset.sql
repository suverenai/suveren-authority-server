-- 019_identity_reset.sql — a new root DID without the recovery code (device-keys
-- plan 10, 6.2, 20.1 item 4; DEC-21, DEC-33, DEC-35, DEC-41), AS side. Additive.
--
-- identity_resets: one row per request for a new root DID.
--   state 'open'      — waiting out the 72 hours (effective_at).
--   state 'cancelled' — an active device of the old chain cancelled it.
--   state 'applied'   — it took effect; the account got an empty chain.
-- At most ONE open request per account (partial unique index: the backstop to
-- the row lock the code takes).
create table identity_resets (
  id                    text primary key,
  user_id               text not null,
  state                 text not null check (state in ('open', 'cancelled', 'applied')),
  requested_at          bigint not null,
  effective_at          bigint not null,
  requested_via         text not null default 'email-link',
  old_root_did          text not null,
  old_head_seq          int not null,
  old_head_hash         text not null,
  cancelled_at          bigint,
  cancelled_by_key_id   text,
  -- The support override (20.1 item 4): who approved, the call attestation, when.
  -- Once set, a device of the old chain can no longer cancel. The delay still runs.
  override              jsonb,
  override_at           bigint,
  -- A proposed override waiting for the second admin (two steps, two different admins).
  -- It changes nothing until confirmed: only `override` blocks a device's cancel.
  override_proposal     jsonb,
  applied_at            bigint
);
create unique index identity_resets_one_open on identity_resets (user_id) where state = 'open';
create index identity_resets_user_idx on identity_resets (user_id, requested_at);

-- The old chain, kept as history when a reset takes effect. It is no longer
-- read by any verifier; the live table device_chain_entries is emptied for the
-- account so a new genesis can run.
create table device_chain_history (
  reset_id    text not null,
  user_id     text not null,
  seq         int not null,
  entry_hash  text not null,
  entry       jsonb not null,
  stored_at   bigint not null,
  primary key (reset_id, seq)
);
create index device_chain_history_user_idx on device_chain_history (user_id);

-- The old devices stay in `devices` (key_id stays globally unique: a new
-- genesis needs fresh keys). A retired row can never be revived.
alter table devices add column retired_reset_id text;

-- DEC-35: after a new root DID a team member enters no approver list until a
-- team admin confirms them again. Set by the reset taking effect; cleared only by
-- confirmMemberRootDid (lib/device-keys/approver-confirmation.ts).
alter table group_members add column reconfirm_required boolean not null default false;
alter table group_members add column confirmed_root_did text;
