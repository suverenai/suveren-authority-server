-- 026_mandate_issuances.sql — device keys, step 13 (AS side), review round: which version of a
-- mandate the AS actually issued, and under which authorization.
--
-- Additive. A mandate of an account with a device chain stands on the grant of the version that was
-- ISSUED, not on the newest stored one: a `change` is stored first, the owner's gateway then asks for
-- the mandate of that version, and until it is issued the previous version keeps working. One row per
-- (mandate, version); written by the mandate route after the blob is published.
create table mandate_issuances (
  mandate_id        text not null,
  mandate_version   int  not null,
  user_id           text not null,
  authorization_id  text not null,
  issued_at         bigint not null,
  primary key (mandate_id, mandate_version)
);
create index mandate_issuances_authz_idx on mandate_issuances (authorization_id);
create index mandate_issuances_user_idx on mandate_issuances (user_id);
