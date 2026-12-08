-- 020_member_confirmation.sql — Suveren support confirms a team admin's new root DID (DEC-62, C).
-- Two steps by two different staff admins, as for the override of a new root DID. Additive.
--
-- A team admin who replaced their own root DID is normally re-confirmed by the NEW admin after the
-- admin role was handed over (confirmMemberRootDid). This is the safety net when that cannot happen.
create table member_confirmation_requests (
  id            text primary key,
  group_id      text not null,
  user_id       text not null,            -- the member whose new root DID is confirmed (the group's admin)
  state         text not null check (state in ('pending', 'confirmed', 'withdrawn')),
  root_did      text not null,            -- the root DID the proposal was made for; confirmation must see the same one
  proposed_by   text not null,
  attestation   jsonb not null,           -- { held_at, summary }: the verification, recorded by staff
  proposed_at   bigint not null,
  confirmed_by  text,
  confirmed_at  bigint,
  withdrawn_by  text,
  withdrawn_at  bigint
);
create unique index member_confirmation_one_pending on member_confirmation_requests (group_id, user_id) where state = 'pending';
