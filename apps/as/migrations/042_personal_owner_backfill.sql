-- 042_personal_owner_backfill.sql — give an owner back to Personal workspaces that lost it. Changes data on deploy.
--
-- Every lookup of a person's Personal workspace goes by `groups.owner_user_id` (groups-store.ts getPersonalGroup;
-- active-workspace.ts personalPausedError compares it with the caller). A Personal row with owner_user_id NULL is
-- invisible to all of them. Such rows exist in production (14 on 2026-12-10): the Upstash -> Postgres copy
-- (scripts/migrate-upstash-to-postgres.ts writeGroup) stored `ownerUserId ?? null`, and the copied Redis records had
-- no ownerUserId. Redis found a Personal workspace through its own index `personal-group-by-user:{userId}`, which the
-- copy skipped as "derived from owner_user_id".
--
-- Sets owner_user_id = created_by on a row only when ALL of these hold; any other row is left exactly as it is:
--   1. is_personal and owner_user_id is null;
--   2. the row has exactly one member, and that member is created_by;
--   3. created_by is an existing account;
--   4. that account owns no other Personal workspace (otherwise getPersonalGroup's `limit 1` would have two to
--      choose from), and has no second ownerless Personal row (we could not tell which one is the real one).
-- Nothing else changes: not allow_lazy_enable, not the member's domains, no other column or table.
-- Idempotent: a fixed row no longer matches condition 1, so a second run changes nothing.
-- Logs how many rows it fixed and how many ownerless Personal rows it left (RAISE NOTICE: shown by psql; the server's
-- migration runner does not print notices, so read the counts with the check queries in the pull request).
do $$
declare
  fixed integer;
  left_untouched integer;
begin
  update groups g
     set owner_user_id = g.created_by
   where g.is_personal
     and g.owner_user_id is null
     and (select count(*) from group_members m where m.group_id = g.id) = 1
     and exists (select 1 from group_members m where m.group_id = g.id and m.user_id = g.created_by)
     and exists (select 1 from users u where u.id = g.created_by)
     and not exists (
       select 1 from groups o
        where o.is_personal and o.owner_user_id = g.created_by
     )
     and (
       select count(*) from groups n
        where n.is_personal and n.owner_user_id is null and n.created_by = g.created_by
     ) = 1;
  get diagnostics fixed = row_count;

  select count(*) into left_untouched from groups where is_personal and owner_user_id is null;

  raise notice '042_personal_owner_backfill: % Personal workspace(s) got their owner; % ownerless Personal row(s) left untouched',
    fixed, left_untouched;
end
$$;
