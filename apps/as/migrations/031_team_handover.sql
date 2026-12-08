-- 031_team_handover.sql — device keys, DEC-73 step 5 (design 20.21.5, "Change of admin"). AS side.
--
-- Additive. A hand-over of a team's admin needs a signature of each admin's device on the SAME list bytes, and the two
-- admins sit on different computers. The AS carries the half-signed list between them: the old admin posts the list with
-- the old admin's signature, the new admin adds the second signature, and only then is the list stored (as a
-- change of admin, with `groups.created_by`). Until then it is a proposal that changes nothing.
-- The routes exist only under SUVEREN_DEVICE_KEYS=on.
--
-- ROLLBACK NOTE: this migration changes `team_anchors` (new NOT NULL column `member_did`, new primary key). Application code from before
-- this migration inserts anchors WITHOUT `member_did`, so rolling the code back while 031 stays applied makes every anchor insert fail.
-- Roll back migration and code together (drop the column and the sequence, restore the old key), never the code alone.
-- (The number follows 028_team_trust.sql of this branch; renumber at merge by looking at migrations/ on main that day.)
create table team_handover_proposals (
  team_id           text primary key,
  new_admin_user_id text   not null,
  proposed_by       text   not null,
  handover          jsonb  not null,
  list              jsonb,
  sigs              jsonb,
  created_at        bigint not null,
  expires_at        bigint not null
);

-- A person who takes a new identity (a new root DID) is a new join (DEC-73): a NEW anchor line for the same account and team,
-- version 1, prev null (hap-core refuses a prev of another member DID). So a line is (account, team, member DID); the newest
-- row (`seq`) is the head. Rows of 028 are filled from their own anchor object.
alter table team_anchors add column member_did text;
update team_anchors set member_did = anchor->>'member_did';
alter table team_anchors alter column member_did set not null;
-- `seq` orders the rows of an account and team: the newest row is the head. Existing rows are numbered by (stored_at, version), which is
-- their order of storing (a line's versions only grow), so the head of every existing line stays the head. New rows take the sequence.
alter table team_anchors add column seq bigint;
update team_anchors a set seq = r.n
  from (select user_id, team_id, version, row_number() over (order by stored_at, version, user_id, team_id) as n from team_anchors) r
  where a.user_id = r.user_id and a.team_id = r.team_id and a.version = r.version;
create sequence team_anchors_seq owned by team_anchors.seq;
select setval('team_anchors_seq', coalesce((select max(seq) from team_anchors), 0) + 1, false);
alter table team_anchors alter column seq set default nextval('team_anchors_seq');
alter table team_anchors alter column seq set not null;
alter table team_anchors drop constraint team_anchors_pkey;
alter table team_anchors add primary key (user_id, team_id, member_did, version);
