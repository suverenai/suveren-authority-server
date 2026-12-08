-- 024_device_recovery_handoff.sql — the recovery hand-off (device-keys plan 10, DEC-15, DEC-37; build step 7).
--
-- A root-signed entry (`reset`, `rotate-root`) made on a fresh gateway is STAGED here with no session
-- (the entry carries its own proof). It is appended only when the person presses the button in their
-- own browser, in the session that the SINGLE-USE LINK MAILED TO THE ACCOUNT minted for exactly this
-- handoff. No other session of the account, however old or however it was opened, can do it.
-- Additive only.
--
-- Nothing secret is kept in the clear: the handoff id, the mailed link token, the browser session
-- and the one-time code are stored as SHA-256.
--   status  staged     entry verified against the head, nothing appended
--           replaced   a newer entry was staged for the account (at most ONE open handoff per account)
--           authorized the button was pressed; claimed ONCE, before the append; the one-time code
--                      exists but cannot be redeemed yet
--           appended   appendEntry stored the entry; the code can be redeemed (60 seconds)
--           failed     the append was refused; the code never leaves the server
--           (redeemed_at is set by the first redeem attempt, right or wrong: the code is used up)
create table recovery_handoffs (
  id_hash             text primary key,   -- sha256(handoff id), hex
  user_id             text not null,
  entry               jsonb not null,
  entry_hash          text not null,
  code_challenge      text not null,      -- PKCE S256: base64url(sha256(verifier))
  port                integer not null,   -- the loopback port, fixed at stage time (like an OAuth redirect_uri)
  state_hash          text not null,      -- base64url(sha256(state)), fixed at stage time
  created_at          bigint not null,
  requested_from      text not null default '',  -- the caller's network, coarse (a.b.c.x), shown to the person
  expires_at          bigint not null,    -- the handoff: created_at + 10 minutes
  status              text not null default 'staged',
  link_hash           text unique,        -- sha256(mailed link token)
  link_used_at        bigint,             -- single use
  session_hash        text unique,        -- sha256(cookie value of the session the link minted)
  session_expires_at  bigint,             -- never later than expires_at
  authorized_at       bigint,
  code_hash           text unique,        -- sha256(one-time code), hex; set when authorized
  code_expires_at     bigint,             -- 60 seconds after the append stored the entry
  head_seq            integer,            -- the head the append made
  head_hash           text,
  redeemed_at         bigint
);
create index recovery_handoffs_user_idx on recovery_handoffs (user_id, status, expires_at);
-- ONE open handoff per account, also under concurrency (the stage transaction also locks the account row).
create unique index recovery_handoffs_one_open_idx on recovery_handoffs (user_id) where status = 'staged';

-- Replay guard of the signed lookup: a signed request is answered once. Rows live twice the
-- accepted clock skew.
create table recovery_lookup_seen (
  sig_hash    text primary key,
  expires_at  bigint not null
);

-- Finding the account whose root key IN FORCE is a rotated one (`rotate-root`): users.root_did keeps
-- the first root, so a lookup by a later root key searches the chain entries.
-- UNIQUE: one root key is the `new_root` of at most one rotate-root entry, so it is never in force
-- at two accounts (ROOT_KEY_TAKEN; chain-store.ts refuseTakenRootKey also covers the first roots).
create unique index device_chain_entries_new_root_idx on device_chain_entries ((entry->>'new_root')) where entry->>'op' = 'rotate-root';
