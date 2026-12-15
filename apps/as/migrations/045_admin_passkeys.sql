-- 045_admin_passkeys.sql — administrators act only after a passkey sign-in (owner decision 2026-12-11).
--
-- 1. An administrator's own passkey: a `passkeys` row of kind 'admin' (lib/admin-passkey.ts). It is made on the admin
--    dashboard by the administrator, not approved by a device, so `registered_by_key_id` is null for it. Every other
--    kind ('app', 'dashboard') still always sets it; nothing reads it for kind 'admin'.
-- 2. The administrator log (044) also records passkey changes: 'passkey-add' (an administrator registered a passkey)
--    and 'passkey-reset' (an administrator's passkeys were removed, on the dashboard or by the `suveren-as` command).
alter table passkeys alter column registered_by_key_id drop not null;

alter table server_admin_events drop constraint server_admin_events_action_check;
alter table server_admin_events add constraint server_admin_events_action_check
  check (action in ('grant', 'remove', 'passkey-add', 'passkey-reset'));
