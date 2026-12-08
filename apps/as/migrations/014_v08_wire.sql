-- 014_v08_wire.sql — HAP v0.8 wire (suveren-as/docs/v08-wire-plan.md, Track B).
--
-- users.previous_did: v0.8 names every above-cap approver by a KEY-BEARING
-- did:key (protocol.md → Group roles, rule 2). Accounts used to carry a
-- synthetic `did:key:<8 hex>`; new accounts now get a real Ed25519 did:key,
-- and an existing one is moved to one the first time it is signed as an
-- approver on a v0.8 mandate (lib/users.ts → ensureKeyBearingDid). The private
-- key is NOT stored anywhere (custody decision open, see generateKeyBearingDid).
-- previous_did keeps the old synthetic DID only so a gateway still holding it
-- is told to sign in again rather than getting a bare DID_MISMATCH.
alter table users add column previous_did text;

-- proposals.content_unreadable: v0.8 proposal envelope (protocol.md →
-- Proposals, rule 2) — the signed deciders for whom no reader key exists.
-- `readers` is the key set of content_keys; `unreadable` has no other home.
alter table proposals add column content_unreadable jsonb;

-- receipts.proposal_content_hash: v0.8 Ticket Payload rule 5 — on the review
-- path the signed ticket carries the proposal's content fingerprint, copied
-- verbatim from the proposal the AS compared it against. Stored so a replay
-- returns the ORIGINAL signed bytes (ticket-signed-subset.ts).
alter table receipts add column proposal_content_hash text;
