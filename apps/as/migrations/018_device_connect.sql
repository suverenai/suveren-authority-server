-- 018_device_connect.sql — Connect (device-keys plan 20.18, DEC-56), AS side.
--
-- A gateway learns its account through the system browser (RFC 8252 with
-- PKCE, RFC 7636) instead of a copied account key. Additive only.
--
-- connect_codes: the short-lived authorisation code the browser redirect
-- carries. Only its SHA-256 is stored. One use.
create table connect_codes (
  code_hash       text primary key,
  user_id         text not null,
  code_challenge  text not null,   -- PKCE S256: base64url(sha256(verifier))
  expires_at      bigint not null,
  used_at         bigint
);
create index connect_codes_user_idx on connect_codes (user_id);

-- An enrolment code issued by Connect is bound to the gateway's key: the AS
-- stores a `genesis` with such a code only if its first device is that key
-- (20.18 point 5). Null for a code issued by /api/enrolment-codes.
alter table enrolment_codes add column bound_key_id text;
