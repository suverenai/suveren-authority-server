-- 012_team_cap_roles.sql — TR5/TR6 (work-plan "Added 2026-10-14 — Team:
-- permissions, above-cap approval, read limits"; direction:
-- content/0.7/review.md "Group roles: who may grant, who approves above the
-- cap" and "A group can cap reads and capability switches", hap-protocol #14).
--
-- Splits the single `approvers` role (grant permission + above-cap control
-- conflated) into `grantors` (who may sign) and `approvers` (who may clear
-- an above-cap proposal), adds `approvals` (how many distinct approvers are
-- needed — default 1, "one approval is enough", decided 2026-10-14), and
-- reshapes `caps` from a bare number per field to `{value, kind}` so an
-- admin can mark each cap hard or needs-approval.
--
-- Backfill, decided (task brief):
--   grantors  = the existing approvers              (nobody loses grant permission)
--   approvers = the existing approvers               (unchanged)
--   approvals = 1                                    (decided default, see above)
--   caps[*]   = { value: <old number>, kind: 'approval' }
--
-- Why every existing cap backfills to kind='approval', not 'hard': a cap on
-- a field the Gatekeeper alone enforces (`enforcedBy: "gatekeeper"`) or on
-- an enum capability switch is ALWAYS forced hard regardless of this stored
-- kind — see `effectiveCapKind` in lib/profile-config-store.ts. That
-- override is computed at READ time from the profile's current schema, not
-- baked into this migration, because the profile that owns a given field
-- can itself change (a field's `enforcedBy` could be added or removed in a
-- later profile version) — a one-time stored classification would go stale.
-- So this migration only needs to pick a default for the fields where the
-- admin's choice actually matters (ordinary AS-enforced numeric caps), and
-- 'approval' is the correct default there: these caps already had approvers
-- configured when they were set (the old "caps without approvers is not
-- available" rule), so demoting them to hard here would silently remove an
-- approval path that existed before this migration ran.
-- `grantors` stays NULLABLE, deliberately: null means "falls back to
-- approvers", computed fresh on every read (lib/profile-config-store.ts's
-- `effectiveGrantors`/`isGrantor`), never a frozen snapshot. Backfilling it
-- to a concrete copy of `approvers` here would freeze TODAY's approvers —
-- a later write that only changes `approvers` (e.g.
-- scripts/migrate-team-approvers.ts, which does
-- `setProfileConfig(..., {...existingConfig, approvers: target})`) would
-- then silently keep the stale grantors list instead of tracking the new
-- approvers, defeating the fallback the lack of an explicit grantors value
-- is supposed to give for free. So: add the column, leave every row's
-- value null (every existing row therefore reads as "grantors = whatever
-- approvers is right now" — exactly "nobody loses grant permission").
alter table group_profile_configs add column grantors jsonb;
alter table group_profile_configs add column approvals integer not null default 1;

update group_profile_configs
set caps = (
  select jsonb_object_agg(key, jsonb_build_object('value', value, 'kind', 'approval'))
  from jsonb_each(caps)
)
where caps is not null and jsonb_typeof(caps) = 'object' and caps <> '{}'::jsonb;
