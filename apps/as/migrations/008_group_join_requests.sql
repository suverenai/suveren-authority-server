-- 008_group_join_requests.sql — WS0: join = request, not membership.
--
-- Entering an invite code no longer creates a group_members row directly
-- (work-plan "Added 2026-10-11 — an account is Personal OR in one team",
-- WS0). It creates a row here; the group admin confirms (→ group_members
-- insert + WS1 side effects) or declines (→ row deleted) on the Members page.
--
-- One row per USER (primary key user_id, not (group_id, user_id)): decision
-- 1's singleton-team invariant means a person can be meaningfully pending
-- for at most one team at a time — the primary key enforces that directly,
-- which is also where POST /api/groups/join's "already has a pending
-- request" (409 REQUEST_PENDING) check comes from.
create table group_join_requests (
  user_id       text primary key,
  group_id      text not null,
  requested_at  bigint not null
);
create index group_join_requests_group_idx on group_join_requests (group_id);
