-- 034_change_confirmations.sql — device keys, stage D3 (AS side): a computer's change to a connector login confirmed on
-- the person's phone (device-keys plan section 7 "new confirmation for sensitive changes", phone path; 6.1, 6.2, 20.4, 20.13;
-- DEC-29 as revised by DEC-44 and DEC-47).
--
-- Additive. Every route that reads or writes this table answers 404 unless SUVEREN_DEVICE_KEYS=on. (Numbers 032 and 033 are
-- retention / dashboard passkeys and notifications on their own branches; whichever merges later keeps its number, they do
-- not touch this table.)
--
-- The Authority Server only CARRIES a change request: the gateway seals what the phone will show (AES-256-GCM under a fresh
-- content key, the content key HPKE-wrapped to each of the person's phones, plan 5), and signs an envelope over the hash of
-- that plaintext (20.4). The row never holds the change in readable form, a connector login, or a secret. The phone's answer
-- is a signed `suveren-change-confirmation` with its check (WebAuthn); the gateway verifies it against its OWN verified chain
-- before it runs the change. The first answer wins. A row is deleted once it has expired (15 minutes until notifications
-- ship, 20.13), or when the gateway withdraws it.
create table change_confirmations (
  request_id          text   primary key,     -- 16 random bytes, base64url, made by the gateway
  user_id             text   not null,
  gateway_key_id      text   not null,        -- the sending gateway: its device session's key
  envelope            jsonb  not null,        -- the signed `suveren-gateway-envelope` (20.4)
  sender_sig          text   not null,
  ciphertext          text   not null,        -- base64url(IV || ct || tag); associated data binds it to request_id
  device_keys         jsonb  not null,        -- { key_id: { ct, enc } }, one per phone; a phone is served only its own
  answer              jsonb,                  -- the phone's `suveren-change-confirmation`
  answer_sig          text,
  answer_check        jsonb,                  -- the phone's WebAuthn proof over the answer's hash (an "allow" only)
  answered_by_key_id  text,
  answered_at         bigint,
  created_at          bigint not null,
  expires_at          bigint not null
);
create index change_confirmations_user_idx on change_confirmations (user_id);
create index change_confirmations_expires_idx on change_confirmations (expires_at);
