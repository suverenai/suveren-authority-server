-- 022_connect_signin_hardening.sql — review fixes for the Connect email sign-in. Additive only.
--
-- connect_signin_events: a log of mails and code tries per address (SHA-256 of the lower-cased
-- address), so daily caps count a true sliding window (rows of the last 24 h), cannot be doubled at a
-- window boundary, and are kept in SQL: a database error refuses, it never lets a guess through.
--   kind 'mail'      one row per mail sent
--   kind 'code_try'  one row per code try (written BEFORE the comparison)
--   kind 'code_fail' same, deleted when a link or a right code completes a sign-in for the address
create table connect_signin_events (
  id            bigserial primary key,
  address_hash  text not null,
  kind          text not null,
  at            bigint not null
);
create index connect_signin_events_idx on connect_signin_events (address_hash, kind, at);

-- The sign-in a session belongs to, and the one authorisation it may make.
alter table connect_signins add column session_hash text;
alter table connect_signins add column authorized_at bigint;
create index connect_signins_session_idx on connect_signins (session_hash) where session_hash is not null;
