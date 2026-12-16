-- 047_receipts_all_action_types_idx.sql — a cumulative bound without `appliesTo` counts every action type of the
-- profile, so the ticket route, the proposal room and the dashboard read receipts by (group_id, profile_id, "timestamp")
-- with no action_type filter. receipts_budget_idx (group_id, profile_id, action_type, "timestamp") cannot serve that
-- range. Additive and idempotent.
--
-- Plain CREATE INDEX, not CONCURRENTLY: the migration runner applies every pending file inside one transaction
-- (db.ts `applyMigrationsListed`), and Postgres refuses CREATE INDEX CONCURRENTLY inside a transaction block. The build
-- holds a lock that blocks writes to `receipts` until it finishes (reads continue); on a table of this size that is
-- brief.
create index if not exists receipts_group_profile_time_idx on receipts (group_id, profile_id, "timestamp");
