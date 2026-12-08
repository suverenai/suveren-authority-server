-- 029_proposal_device_wraps.sql — device keys, step 8 (AS side): proposal content encrypted to every device.
--
-- Additive. Both columns stay null for every proposal a gateway without a device chain files, and the
-- routes that write or read them answer 404 (or ignore the member) unless SUVEREN_DEVICE_KEYS=on.
--
-- content_device_keys: { "<key_id>": { "ct", "enc" } }, one wrap per active device of each reader
--   (device-keys plan 5). The AS never reads a wrap; it only checks that every key id is an active
--   device of a reader of the proposal.
-- content_context: the card context, a second ciphertext (base64url) under a key derived from the
--   content key. Opaque to the AS; it can be dropped, the app then says so.
alter table proposals add column content_device_keys jsonb null;
alter table proposals add column content_context text null;
