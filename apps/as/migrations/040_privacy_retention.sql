-- 040_privacy_retention.sql — deletions the privacy page promises. Additive only.
--
-- waitlist_entries.rejected_at: when an admin rejected the registration (ms, like email_verified_at).
-- The privacy page promises "rejected registrations: deleted within 90 days"; before this column the
-- rejection time was not recorded, so the 90 days could not be counted. Rows already rejected get
-- email_verified_at, which is never later than the real rejection: they are deleted no later than
-- promised, possibly earlier.
alter table waitlist_entries add column rejected_at bigint;
update waitlist_entries set rejected_at = email_verified_at where status = 'rejected';

-- rate_limit_buckets.key holds the caller's IP address; expired rows are now deleted by the sweep in
-- lib/housekeeping.ts, which finds them by expires_at.
create index rate_limit_buckets_expires on rate_limit_buckets (expires_at);
