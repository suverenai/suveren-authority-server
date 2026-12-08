-- 006_tickets_mandate_fields.sql — v0.7 Ticket Payload Schema additions.
--
-- The v0.7 ticket payload adds three REQUIRED signed fields with no existing
-- column: `mandateId` (the mandate_id this ticket was issued under --
-- distinct from authorization_id, which already has its own column and
-- names the CEREMONY, not the signed artifact), `version` (the ticket's
-- protocol version), and `issuer` (the AS DID that signed it).
--
-- These are NOT optional metadata: `verifyPayload`/`verify-ticket` (and the
-- public-ticket projection) reconstruct the signed object FROM THE STORED
-- ROW and re-verify the Ed25519 signature against it. A field that is part
-- of the signed payload but absent from storage would make every future
-- re-verification of a NEW ticket fail -- so, per CLAUDE.md's "additive
-- only, new nullable column, numbered 005_..., and you must report it",
-- this migration is unavoidable (reported in the Phase 1 report).
--
-- Nullable: every ticket stored before this migration has none of these
-- fields in its signed payload either (it was signed before v0.7), so NULL
-- here reproduces exactly what was actually signed -- no existing signature
-- is invalidated by this column's presence.
alter table receipts add column mandate_id text;
alter table receipts add column version text;
alter table receipts add column issuer text;
