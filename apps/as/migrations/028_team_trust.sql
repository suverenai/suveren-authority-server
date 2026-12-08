-- 028_team_trust.sql — device keys, DEC-73 (design 20.21): who is a colleague. AS side.
--
-- Additive. No existing column changes meaning and no existing row is touched. The routes that
-- write these rows exist only under SUVEREN_DEVICE_KEYS=on (flag off: they answer 404).
--
-- The AS only stores and carries these objects. It verifies them with hap-core so that garbage
-- does not fill the tables, but it never vouches: every gateway verifies them again.
--
-- (Number 027 is left to #145, which may land first. Check migrations/ on main at merge.)

-- The history of a team's signed member list. The primary key is the fork guard: one list per
-- version. `list_hash` is the object hash (the version's identity). `sigs` holds the
-- signature(s) with their checks: one, or two for a change of admin. Rows are never updated.
create table team_member_lists (
  team_id     text   not null,
  version     int    not null,
  list_hash   text   not null,
  list        jsonb  not null,
  sigs        jsonb  not null,
  stored_by   text   not null,
  stored_at   bigint not null,
  primary key (team_id, version)
);
create unique index team_member_lists_hash_key on team_member_lists (list_hash);

-- A member's own statement "I trust this admin for this team" (the anchor), one line per account
-- and team. (The design names (user_id, version) as the key; a person who changes team starts a
-- new line at version 1, so the team belongs in the key.)
create table team_anchors (
  user_id      text   not null,
  team_id      text   not null,
  version      int    not null,
  anchor_hash  text   not null,
  anchor       jsonb  not null,
  sig          text   not null,
  "check"      jsonb,
  stored_at    bigint not null,
  -- the list version this anchor admitted its member in: one anchor admits once (a re-add needs a new one)
  admitted_in_version int,
  primary key (user_id, team_id, version)
);
create unique index team_anchors_hash_key on team_anchors (anchor_hash);

-- A member's signed leave. Carried so that every gateway can apply it before the admin signs the
-- next list version. One row per leave (the hash is its identity).
create table team_leaves (
  seq           bigserial not null,
  leave_hash    text   primary key,
  team_id       text   not null,
  user_id       text   not null,
  member_did    text   not null,
  list_version  int    not null,
  leave         jsonb  not null,
  sig           text   not null,
  stored_at     bigint not null
);
create index team_leaves_team_idx on team_leaves (team_id, list_version);
create index team_leaves_seq_idx on team_leaves (team_id, seq);

-- The join request carries the requester's root DID and the name from the sign-up, copied when the
-- request is made. The admin's screen reads them; the name is a label, never an identity.
alter table group_join_requests add column member_did text;
alter table group_join_requests add column member_name text;
