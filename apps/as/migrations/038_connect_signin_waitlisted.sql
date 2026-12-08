-- 038_connect_signin_waitlisted.sql — Connect email sign-in. Additive only.
--
-- waitlisted_at: this browser's sign-in proved the address (the right code or the link, with the
-- browser's own cookie) and then ended on the waiting list (APPROVAL_REQUIRED or WAITLISTED). The
-- request is over: /status answers stage "waitlisted" (never "waiting" again), and tells THIS browser
-- when the address has an active account, so the page can offer a new code. Nothing else reads it.
alter table connect_signins add column waitlisted_at bigint;
