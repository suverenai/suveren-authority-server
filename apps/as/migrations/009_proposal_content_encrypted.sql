-- 009_proposal_content_encrypted.sql — PE1: proposals encrypted end to end.
--
-- temp/briefs/pe1-encryption-brief.md (decisions 1-5): the Authority Server
-- must not be able to read what an action contains. `tool_args` becomes
-- OPTIONAL (null for an encrypted row — the content lives only in
-- `content_ciphertext`/`content_keys`, HPKE-sealed per recipient by the
-- gateway) and `content_hash` is the fingerprint the AS checks at ticket
-- time, computed over hap-core's JCS of the plaintext tool_args — by the
-- gateway for an encrypted row, by the AS itself (identically) for a legacy
-- plaintext row, so the two are comparable byte-for-byte.
--
-- `v` (content version) and `alg` (the HPKE/AES construction) are NOT
-- persisted: phase 1 has exactly one value for each, validated on write and
-- reconstructed on read (src/lib/proposal-content.ts).
alter table proposals alter column tool_args drop not null;
alter table proposals add column content_ciphertext text;
alter table proposals add column content_keys jsonb;
alter table proposals add column content_hash text;
