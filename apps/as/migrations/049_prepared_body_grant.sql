-- 049_prepared_body_grant.sql — a prepared mandate may name the grant it belongs to. Additive.
--
-- `grant_members_hash` is the objectHash of the members the grant of this body carries (null: an older gateway
-- did not name it). With it a prepared mandate nobody granted can be replaced, and a phone that still shows the
-- replaced one cannot store a grant of it (src/lib/device-keys/mandate-bodies.ts).
alter table mandate_bodies add column if not exists grant_members_hash text;
