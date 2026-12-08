-- 037_api_key_retire.sql — retiring the API key per account (temp/api-key-retire-plan.md, step "18a"). Additive only.
--
-- users.api_key_retired_at: set once (epoch seconds) when an account has a device chain AND a dashboard passkey
--   (lib/device-keys/dashboard-passkeys.ts approveRegistration). Sticky. It changes nothing by itself: the key is
--   refused only while SUVEREN_DEVICE_KEYS=on and SUVEREN_API_KEY_RETIRE=on. The api_key_hash is NOT touched, so
--   clearing this column brings the key back.
-- sessions.opened_by: how a cookie session was opened: 'apikey' (api/auth/session, browser or gateway),
--   'passkey' (api/passkeys/login), 'email-link' (welcome, verify-email). Null for sessions that predate this
--   migration and for device / Connect sessions.

alter table users add column api_key_retired_at bigint null;
alter table sessions add column opened_by text null;
