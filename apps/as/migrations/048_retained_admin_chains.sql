-- 048_retained_admin_chains.sql — a past admin's device chain stays readable by DID. Additive.
--
-- A hand-over, a new identity or a deleted account of a past admin must not stop the team's list history from
-- verifying: every verifier needs that admin's chain. The chain read route now also answers, read-only, for a DID
-- named by a stored team list, hand-over or anchor, from `device_chain_history` (a deleted account's chain is
-- copied there under reset_id 'deleted:<user id>'). These expression indexes serve that lookup.
create index if not exists device_chain_history_root_did_idx on device_chain_history ((entry->>'root_did'));
create index if not exists team_member_lists_admin_did_idx on team_member_lists ((list->>'admin_did'));
create index if not exists team_member_lists_handover_admin_did_idx on team_member_lists ((list->'handover'->>'admin_did'));
create index if not exists team_anchors_admin_did_idx on team_anchors ((anchor->>'admin_did'));
