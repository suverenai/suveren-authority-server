-- 021_connect_signins.sql — email sign-in for Connect (device-keys plan 20.18, DEC-56, DEC-57).
--
-- One row per sign-in request: made by a browser (bound by a cookie whose
-- SHA-256 is cookie_hash), emailed a link (link_hash = SHA-256 of the link
-- token) and a 6-digit code. Additive only.
--
-- The Connect parameters (loopback port, state, PKCE challenge) wait here, tied
-- to the cookie, so the emailed link carries no Connect data.
-- No account is looked up or created at start (DEC-57): `email` is just what
-- the person typed. user_id is set when the sign-in completes.
-- `code` is kept readable: the page opened in another browser shows it
-- (20.18). It lives at most 10 minutes and is refused after 5 wrong tries.
create table connect_signins (
  id                  text primary key,
  cookie_hash         text not null unique,
  link_hash           text not null unique,
  email               text not null,
  code                text not null,
  attempts            integer not null default 0,
  port                integer not null,
  state               text not null,
  code_challenge      text not null,
  link_expires_at     bigint not null,
  request_expires_at  bigint not null,
  used_at             bigint,
  user_id             text,
  created_at          bigint not null
);
create index connect_signins_expiry_idx on connect_signins (request_expires_at);
