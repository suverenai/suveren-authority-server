-- 005_mandate_owner_nonces.sql — v0.7 owner-signature replay defence.
--
-- Mandate rule 7 / MandateOwnerEntry.nonce: "Defence-in-depth against
-- duplicate issuance by an HONEST AS only." The required-refusals vector
-- "nonce-reused" (content/0.7/vectors/required-refusals.json) requires the
-- AS to refuse a mandate request whose (owner_did, nonce) pair it has
-- already signed, with MALFORMED_MANDATE. This table is the AS-side replay
-- store that check needs — additive only, no existing table or column is
-- touched (CLAUDE.md: "do NOT rename tables/columns" / "never delete
-- history").
--
-- No expiry: a nonce is claimed forever once signed, matching the spec's
-- framing ("the AS has already signed" — not "signed recently").
create table if not exists mandate_owner_nonces (
  owner_did text not null,
  nonce text not null,
  claimed_at bigint not null,
  primary key (owner_did, nonce)
);
