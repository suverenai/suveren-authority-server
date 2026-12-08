-- Live events (0.46.1, DEC-107): the Authority Server tells a connected gateway the moment something it cares about
-- changes, instead of the gateway asking every few seconds. Standard Postgres only.
--
-- Every relevant write calls suveren_live_emit() in the SAME transaction (triggers below), which sends one NOTIFY on
-- channel `suveren_live` with the affected keys, a kind and an id — never content.
-- Superseded before release by 036 (never applied to production): 036 adds the on/off switch, the append-only log the
-- counter mode reads, and the proposals trigger (statement-level). This file creates no trigger on proposals and no
-- counter table, so applying 035+036 together takes no AccessExclusive lock on proposals.
-- Keys: `user:<user id>` and `group:<group id>` (personal workspaces are groups too). A NOTIFY is only delivered on
-- commit, so a rolled-back write announces nothing.
--
-- The emitter never breaks the write it rides on: any error inside it is swallowed (the gateway's 5-minute backup
-- poll still finds the change). The triggers run whether or not the server offers the stream (SUVEREN_LIVE_EVENTS);
-- with nobody listening a NOTIFY costs nothing, and the counter is one row per user and per team.

create or replace function suveren_live_emit(p_keys text[], p_type text, p_id text) returns void
language plpgsql as $$
declare
  ks text[];
begin
  select coalesce(array_agg(distinct x), '{}') into ks from unnest(p_keys) as x where x is not null and x <> 'user:' and x <> 'group:';
  if array_length(ks, 1) is null then return; end if;
  -- ids only; a NOTIFY payload is limited to 8000 bytes, so very wide fan-outs are cut to "resync".
  if octet_length(array_to_string(ks, ',')) < 7000 then
    perform pg_notify('suveren_live', json_build_object('k', ks, 't', p_type, 'i', p_id)::text);
  else
    perform pg_notify('suveren_live', json_build_object('k', ks[1:50], 't', 'resync', 'i', null)::text);
  end if;
exception when others then
  -- Never fail the write this rides on.
  return;
end;
$$;

-- The group an authorization (mandate) belongs to, as a key; null when unknown.
create or replace function suveren_live_group_of(p_authorization_id text) returns text
language sql stable as $$
  select 'group:' || group_id from authorizations where authorization_id = p_authorization_id and group_id is not null
$$;

create or replace function suveren_live_jsonb_strings(p jsonb) returns text[]
language sql immutable as $$
  select case
    when p is null then '{}'::text[]
    when jsonb_typeof(p) = 'array' then coalesce((select array_agg(x) from jsonb_array_elements_text(p) as x), '{}')
    when jsonb_typeof(p) = 'object' then coalesce((select array_agg(x) from jsonb_object_keys(p) as x), '{}')
    else '{}'::text[]
  end
$$;

-- proposals: the creator, every pending domain (a person's own domain is their user id), every pending approver,
-- whoever already decided, and the mandate's group.
create or replace function suveren_live_proposals() returns trigger
language plpgsql as $$
declare
  ks text[] := array[]::text[];
begin
  begin
    ks := ks || ('user:' || coalesce(new.created_by, ''));
    ks := ks || coalesce((select array_agg('user:' || d) from unnest(new.pending_domains) as d), '{}');
    ks := ks || coalesce((select array_agg('user:' || d) from unnest(suveren_live_jsonb_strings(new.pending_approvers)) as d), '{}');
    ks := ks || coalesce((select array_agg('user:' || d) from unnest(suveren_live_jsonb_strings(new.approved_by)) as d), '{}');
    ks := ks || coalesce((select array_agg('user:' || d) from unnest(suveren_live_jsonb_strings(new.committed_by)) as d), '{}');
    ks := ks || ('user:' || coalesce(new.rejected_by ->> 'userId', ''));
    ks := ks || ('user:' || coalesce(new.approver_rejected_by ->> 'userId', ''));
    ks := ks || suveren_live_group_of(new.authorization_id);
    perform suveren_live_emit(ks, 'proposal', new.id);
  exception when others then null;
  end;
  return new;
end;
$$;

create or replace function suveren_live_proposal_decisions() returns trigger
language plpgsql as $$
begin
  begin
    perform suveren_live_emit(array['user:' || new.user_id,
      (select suveren_live_group_of(authorization_id) from proposals where id = new.proposal_id)], 'proposal', new.proposal_id);
  exception when others then null;
  end;
  return new;
end;
$$;

create or replace function suveren_live_authorizations() returns trigger
language plpgsql as $$
begin
  begin
    perform suveren_live_emit(array['user:' || coalesce(new.created_by, ''),
      case when new.group_id is not null then 'group:' || new.group_id end], 'mandates', new.authorization_id);
  exception when others then null;
  end;
  return new;
end;
$$;

-- Tables keyed by authorization_id only (attestations, revocations, the user index).
create or replace function suveren_live_by_authorization() returns trigger
language plpgsql as $$
begin
  begin
    perform suveren_live_emit(array[suveren_live_group_of(new.authorization_id),
      (select 'user:' || created_by from authorizations where authorization_id = new.authorization_id)], 'mandates', new.authorization_id);
  exception when others then null;
  end;
  return new;
end;
$$;

create or replace function suveren_live_mandate_grants() returns trigger
language plpgsql as $$
begin
  begin
    perform suveren_live_emit(array['user:' || new.user_id,
      case when new.group_id is not null then 'group:' || new.group_id end], 'mandates', new.mandate_id);
  exception when others then null;
  end;
  return new;
end;
$$;

create or replace function suveren_live_user_row() returns trigger
language plpgsql as $$
begin
  begin
    perform suveren_live_emit(array['user:' || new.user_id], tg_argv[0], null);
  exception when others then null;
  end;
  return new;
end;
$$;

create or replace function suveren_live_group_members() returns trigger
language plpgsql as $$
begin
  begin
    perform suveren_live_emit(array['user:' || new.user_id, 'group:' || new.group_id], 'team', new.group_id);
  exception when others then null;
  end;
  return new;
end;
$$;

create trigger suveren_live_proposal_decisions after insert on proposal_decisions
  for each row execute function suveren_live_proposal_decisions();
create trigger suveren_live_authorizations after insert or update on authorizations
  for each row execute function suveren_live_authorizations();
create trigger suveren_live_authorization_attestations after insert or update on authorization_attestations
  for each row execute function suveren_live_by_authorization();
create trigger suveren_live_authorization_revocations after insert on authorization_revocations
  for each row execute function suveren_live_by_authorization();
create trigger suveren_live_mandate_grants after insert on mandate_grants
  for each row execute function suveren_live_mandate_grants();
create trigger suveren_live_mandate_bodies after insert on mandate_bodies
  for each row execute function suveren_live_user_row('mandates');
create trigger suveren_live_device_chain_entries after insert on device_chain_entries
  for each row execute function suveren_live_user_row('devices');
create trigger suveren_live_group_members after insert or update on group_members
  for each row execute function suveren_live_group_members();
