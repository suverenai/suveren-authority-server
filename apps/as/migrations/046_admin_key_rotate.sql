-- 046_admin_key_rotate.sql — the administrator log (044, 045) also records a new API key made for an administrator
-- by `suveren-as rotate-admin-key` ('key-rotate'). Additive: only the allowed actions grow.
alter table server_admin_events drop constraint server_admin_events_action_check;
alter table server_admin_events add constraint server_admin_events_action_check
  check (action in ('grant', 'remove', 'passkey-add', 'passkey-reset', 'key-rotate'));
