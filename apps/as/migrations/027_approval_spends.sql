-- 027_approval_spends.sql — device keys, step 6 (AS side): one approved proposal, one mandate creation.
--
-- Additive. Written only by the spend routes, which answer 404 unless SUVEREN_DEVICE_KEYS=on.
-- One row per proposal (the primary key is the atomic claim). `key_id` is the device (computer) that
-- holds the claim; `mandate_id` is the mandate it is creating (set at claim or at done); `spent_at` is
-- set once the mandate was issued. A claim that was never spent lapses after 10 minutes, unless the
-- mandate it names was issued meanwhile.
create table approval_spends (
  proposal_id text primary key,
  user_id     text not null,
  mandate_id  text null,
  key_id      text not null,
  -- Highest issued version of the named mandate when the claim was made (0 = none). For a CHANGE the
  -- mandate already has issuances; only a version above this one counts as "the claim's mandate was issued".
  base_version int not null default 0,
  claimed_at  bigint not null,
  spent_at    bigint null
);
create index approval_spends_user_idx on approval_spends (user_id);
