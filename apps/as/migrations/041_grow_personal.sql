-- 041_grow_personal.sql — "Create a team" turns the person's own Personal workspace into the team, in place
-- (option B, 2026-12-10; behind SUVEREN_GROW_PERSONAL). Additive only: no column on `groups`, so the Group shape
-- every gateway reads (`/api/groups`, `/api/groups/me`) stays exactly as it is.
--
-- One row per change of the rules a team's mandates were signed under:
--   kind 'grown'    — the row was a Personal workspace and became a team (admin_user_id = its former owner);
--   kind 'handover' — admin changed hands (admin_user_id = the new admin).
-- Mandates of the group created before the latest row's `at` are "from earlier rules": the admin sees them in a
-- notice until `dismissed_at` is set, and v0.7 ones created before a 'grown' row are flagged "sign again".
-- No foreign key (test resets truncate `groups`); groups-store.ts deletes a group's rows with the group.
create table group_rule_epochs (
  id            bigserial primary key,
  group_id      text not null,
  kind          text not null check (kind in ('grown', 'handover')),
  at            bigint not null,
  admin_user_id text not null,
  dismissed_at  bigint
);
create index group_rule_epochs_group_idx on group_rule_epochs (group_id, at desc);
