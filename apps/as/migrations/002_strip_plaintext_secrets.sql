-- 002_strip_plaintext_secrets.sql — defensive cleanup.
--
-- No code path in this schema is DESIGNED to carry a plaintext-secret-shaped
-- field into Postgres: users.ts's writeUser (migrate-upstash-to-postgres.ts)
-- inserts named columns only, never a raw JSONB dump of the source Redis
-- value. But a pre-hash-era Redis `user:*` record can carry a plaintext
-- `apiKey` field (renamed to `apiKeyHash`, and hashed, years ago — see
-- users.ts's git history), and `users.identity` is the one per-user JSONB
-- column written close to verbatim from that same source value's `.identity`
-- sub-object. "The current writer doesn't do this" is not the same claim as
-- "this never happened, by any means, to any row already in this table" —
-- strip defensively rather than assume.
update users
set identity = identity - 'apiKey' - 'password' - 'token' - 'secret'
where identity ?| array['apiKey', 'password', 'token', 'secret'];
