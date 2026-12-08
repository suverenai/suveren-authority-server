-- 016_device_decisions.sql — device keys, step 12 (AS side): device-signed decisions.
--
-- Additive. No existing column changes meaning and no existing row is touched.
-- The routes that write these rows only do so under SUVEREN_DEVICE_KEYS=on.

-- The proposal's action type, as the gateway sent it beside the proposal. A
-- device decision (4.2) signs `action_type`, and the AS can only compare it
-- with what it was told at submission. Null for every row written before this
-- and for a gateway that sends none; a device decision on such a proposal is
-- refused (ACTION_TYPE_UNKNOWN). Never part of any response body.
alter table proposals add column action_type text;

-- One device decision per (proposal, person): the signed object, its
-- signature, and the device it came from (device-keys plan 4.2, DEC-47).
-- `nonce` is copied from the decision for the replay check: a nonce is used
-- once per person. `as_chain_seq` is the head at which the AS verified it.
create table proposal_decisions (
  proposal_id   text not null,
  user_id       text not null,
  key_id        text not null,
  nonce         text not null,
  decision      jsonb not null,
  sig           text not null,
  as_chain_seq  int not null,
  stored_at     bigint not null,
  primary key (proposal_id, user_id)
);
create unique index proposal_decisions_nonce_key on proposal_decisions (user_id, nonce);
create index proposal_decisions_key_idx on proposal_decisions (key_id);
