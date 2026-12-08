-- 033_push_notifications.sql — device keys, step 15 / stage D4 (AS side): notifications to phones.
--
-- Additive. Every route that reads or writes these answers 404 unless SUVEREN_DEVICE_KEYS=on, and nothing is sent
-- unless SUVEREN_VAPID_PRIVATE_KEY is set. (032 is the retention step, 17.)

-- One Web Push subscription per phone (plan 6.1). Deleted in the same transaction as the device's removal, with its
-- sessions; also when the push service answers 404 or 410 (the subscription is gone).
create table push_subscriptions (
  key_id      text   primary key,
  user_id     text   not null,
  endpoint    text   not null,
  p256dh      text   not null,   -- base64url, uncompressed P-256 point
  auth        text   not null,   -- base64url, 16 bytes
  created_at  bigint not null
);
create index push_subscriptions_user_idx on push_subscriptions (user_id);

-- What was sent to a person, for the limits (DEC-28: 50 per person and hour; DEC-40: grouped after the third in ten
-- minutes). One row per notification to a person, however many phones it reached. Rows older than a day are deleted.
create table push_sends (
  user_id  text   not null,
  sent_at  bigint not null,
  count    int    not null      -- proposals the notification named (1, or more when grouped)
);
create index push_sends_user_idx on push_sends (user_id, sent_at);

-- Proposals held back by the grouping, sent later as one notification that names them all.
create table push_held (
  user_id      text   not null,
  proposal_id  text   not null,
  held_at      bigint not null,
  primary key (user_id, proposal_id)
);
