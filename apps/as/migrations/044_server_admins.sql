-- 044_server_admins.sql — self-hosted: administrator rights stored in the database. Additive only.
--
-- server_admins: one row per account that is an administrator of this server. Granted and removed on the admin
-- dashboard (an administrator in person) or by `suveren-as create-user --admin`. ADMIN_USER_IDS in the server's
-- environment still makes an account an administrator on its own (the emergency route); nothing is copied from it.
-- suveren.ai never reads or writes these tables: its administrators are ADMIN_USER_IDS only.
create table server_admins (
  user_id     text primary key references users(id) on delete cascade,
  granted_by  text,          -- the administrator's account id; null when the `suveren-as` command granted it
  granted_at  bigint not null
);

-- Every grant and removal, kept when an account is deleted (no foreign key; the address is kept as it was).
create table server_admin_events (
  id           bigserial primary key,
  action       text not null check (action in ('grant', 'remove')),
  user_id      text not null,
  user_email   text not null,
  by_user_id   text,          -- null: the `suveren-as` command
  by_email     text,
  at           bigint not null
);
create index server_admin_events_at on server_admin_events (at desc);
