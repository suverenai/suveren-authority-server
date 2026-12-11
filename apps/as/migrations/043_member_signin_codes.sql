-- 043_member_signin_codes.sql — self-hosted: a one-time sign-in code from the administrator. Additive only.
--
-- On a self-hosted server without email, a team member cannot receive the Connect sign-in mail. The
-- administrator makes a code for the member instead (admin dashboard or `suveren-as create-user`) and hands it
-- over in person. The member types it on the Connect page where the emailed code would go
-- (lib/member-signin-code.ts, lib/device-keys/connect-signin.ts).
--
-- One open code per account (the primary key); a new one replaces it. Only a SHA-256 of the account id and the
-- code is stored, never the code. The row is deleted when the code is used or cancelled. Wrong tries are counted
-- by the Connect sign-in's own counters (connect_signin_events), not here. suveren.ai never writes this table.
create table member_signin_codes (
  user_id     text primary key references users(id) on delete cascade,
  code_hash   text not null,
  -- the administrator who made it; null when the `suveren-as` command made it
  created_by  text,
  created_at  bigint not null,
  expires_at  bigint not null
);
