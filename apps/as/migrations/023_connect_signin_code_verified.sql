-- 023_connect_signin_code_verified.sql — Connect email sign-in. Additive only.
--
-- code_verified_at: the 6-digit code matched, but a refusal the person can correct followed (name
-- missing, invite code wrong, ...). The retry with the name or the invite skips the code budget:
-- a right code is not a try and a correctable refusal is not a fail. Set under the address lock.
alter table connect_signins add column code_verified_at bigint;

-- Connect looks accounts up by lower(email) (one account per address whatever its case). A plain,
-- NON-unique index: making it unique would change what registration may do and could fail on data.
create index users_lower_email_idx on users (lower(email));
