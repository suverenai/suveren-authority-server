-- 049_recovery_admin_codes.sql — self-hosted without email: the administrator's one-time code for ONE waiting change
-- made with the master code. Additive only.
--
-- On such a server (one company, no email that reaches people) the single-use email link that confirms a root-signed
-- entry reaches nobody. The administrator makes a code for the entry that waits instead and hands it to the person, who
-- types it on the /recover page their own gateway opened (lib/device-keys/recovery-admin-code.ts).
--
-- One open code per hand-off (the primary key); a new one replaces it. Only a keyed hash (HMAC) of the hand-off
-- and the code is stored, never the code. The row goes when the code is used and when the hand-off goes. suveren.ai never writes it.
create table recovery_admin_codes (
  handoff_id_hash text primary key references recovery_handoffs(id_hash) on delete cascade,
  code_hash       text not null,
  created_by      text,            -- the administrator who made it; null when the `suveren-as` command made it
  created_at      bigint not null,
  expires_at      bigint not null  -- the hand-off's own end
);
-- Codes typed for this hand-off, right or wrong. Counted here, not on the code: a new code gives no new tries.
alter table recovery_handoffs add column code_tries integer not null default 0;

-- The administrator log (044, 045, 046) also records a code made, a code used, and too many wrong codes; `detail` is the kind of change
-- ('reset', 'rotate-root', 'set'). Additive: only the allowed actions grow.
alter table server_admin_events add column detail text;
alter table server_admin_events drop constraint server_admin_events_action_check;
alter table server_admin_events add constraint server_admin_events_action_check
  check (action in ('grant', 'remove', 'passkey-add', 'passkey-reset', 'key-rotate', 'recovery-code', 'recovery-code-used', 'recovery-code-failed'));
