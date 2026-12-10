-- 039_security_batch_c.sql — security fixes, batch C. Additive only.
--
-- proposals.submitted_by: the account whose request created the proposal (C7). `created_by` is
-- what released gateways send (the mandate owner, also from a teammate's gateway); this is the
-- authenticated caller. Null on older rows: they keep the earlier rule (any active group member).
alter table proposals add column if not exists submitted_by text;

-- profile_snapshots: the profile bytes a mandate pinned by `profile_hash` (C2/C10). Keyed by the
-- hash, so a later in-place edit of the published file cannot change what an old mandate meant.
-- Written when the served bytes match a mandate's hash (at signing or at the first ticket),
-- or when the bytes were recovered from the publisher's history.
create table if not exists profile_snapshots (
  profile_hash text primary key,
  profile_id   text not null,
  profile      text not null,   -- the bytes as JSON text (jsonb would reorder keys); re-hashed on read
  created_at   bigint not null
);
