-- 004_users_disclose_identity_always.sql — the owner's standing disclosure choice.
--
-- Identity disclosure is opt-in (protocol.md → Identity Assurance). Until now
-- the opt-in travelled only on each attest request, so a path that never asked
-- (the gateway's AI-proposed mandates) silently produced pseudonymous mandates
-- for a verified owner who meant to stand behind them. This column holds the
-- owner's explicit, revocable choice "attach my verified name to every mandate
-- I give" (content/0.7/review.md → "The owner's disclosure choice can be
-- standing"). Default false: nobody's name is attached unless they chose it.
alter table users add column disclose_identity_always boolean not null default false;
