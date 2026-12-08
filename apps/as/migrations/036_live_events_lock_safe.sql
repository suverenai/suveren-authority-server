-- Live events, made free when off and lock-safe when on (0.46.1, independent review of 035).
--
-- 035 bumped one counter row per user and per team inside every writing transaction. A row lock is held until
-- commit, so two writes in the same team waited for each other, even with the feature off; and a statement or
-- connection timeout during that wait failed the write. This migration:
--   (1) adds a one-row switch (live_events_settings.enabled, default off). The server sets it from
--       SUVEREN_LIVE_EVENTS at start (lib/live-events.ts syncLiveEventsSetting). While it is off every trigger returns
--       at once: no NOTIFY, no row written, no subtransaction.
--   (2) replaces the counter rows with an append-only log (live_event_log). Inserts never wait for each other, so
--       writes in one team no longer serialise. A key's version is the newest log id for it. Rows older than an
--       hour are pruned by the server (they only serve streams that are open now).
--   (3) makes the proposals trigger statement-level with transition tables, firing only for the columns a gateway
--       cares about (status, who must or did decide). A bulk content-only update (the retention sweep) announces
--       nothing; a bulk status change (identity reset) is one announcement for the whole statement, not one
--       subtransaction per row.
--   (4) builds `user:` keys only from user ids (uuids), never from team domain names.

create table if not exists live_events_settings (
  singleton boolean primary key default true check (singleton),
  enabled   boolean not null default false
);
insert into live_events_settings (singleton, enabled) values (true, false) on conflict (singleton) do nothing;

create or replace function suveren_live_on() returns boolean
language sql stable as $$
  select coalesce((select enabled from live_events_settings where singleton), false)
$$;

create table if not exists live_event_log (
  id    bigserial primary key,
  key   text   not null,
  type  text   not null,
  item  text,
  at    bigint not null
);
create index if not exists live_event_log_key_id on live_event_log (key, id);
create index if not exists live_event_log_at on live_event_log (at);

drop table if exists live_event_counters;

-- A user key only for a value that is a user id (uuid); team domain names are reached through their group key.
create or replace function suveren_live_user_keys(p text[]) returns text[]
language sql immutable as $$
  select coalesce(array_agg('user:' || x), '{}') from unnest(p) as x
  where x ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
$$;

create or replace function suveren_live_emit(p_keys text[], p_type text, p_id text) returns void
language plpgsql as $$
declare
  ks text[];
  payload text;
  now_s bigint := extract(epoch from now())::bigint;
begin
  if not suveren_live_on() then return; end if;
  select coalesce(array_agg(distinct x), '{}') into ks from unnest(p_keys) as x where x is not null and x <> 'user:' and x <> 'group:';
  if array_length(ks, 1) is null then return; end if;
  begin
    insert into live_event_log (key, type, item, at) select k, p_type, p_id, now_s from unnest(ks) as k;
    -- ids only; a NOTIFY payload must stay under 8000 bytes, measured on the JSON actually sent.
    payload := json_build_object('k', ks, 't', p_type, 'i', p_id)::text;
    if octet_length(payload) >= 7900 then
      payload := json_build_object('k', ks[1:50], 't', 'resync', 'i', null)::text;
    end if;
    perform pg_notify('suveren_live', payload);
  exception when others then
    -- Never fail the write this rides on (the gateway's backup poll still finds the change).
    return;
  end;
end;
$$;

-- proposals: one statement-level trigger per event, only for changes a gateway sees.
drop trigger if exists suveren_live_proposals on proposals;

create or replace function suveren_live_proposals_stmt() returns trigger
language plpgsql as $$
declare
  ks text[];
  n int;
  one_id text;
begin
  if not suveren_live_on() then return null; end if;
  begin
  if tg_op = 'INSERT' then
    select count(distinct p.id), min(p.id),
      coalesce(array_agg(distinct k) filter (where k is not null), '{}')
      into n, one_id, ks
    from new_rows p
    left join lateral unnest(
      suveren_live_user_keys(array[p.created_by])
      || suveren_live_user_keys(p.pending_domains)
      || suveren_live_user_keys(suveren_live_jsonb_strings(p.pending_approvers))
      || array[suveren_live_group_of(p.authorization_id)]
    ) as k on true;
  else
    select count(distinct p.id), min(p.id),
      coalesce(array_agg(distinct k) filter (where k is not null), '{}')
      into n, one_id, ks
    from new_rows p join old_rows o on o.id = p.id
    left join lateral unnest(
      suveren_live_user_keys(array[p.created_by, p.rejected_by ->> 'userId', p.approver_rejected_by ->> 'userId', p.withdrawn_by ->> 'userId'])
      || suveren_live_user_keys(p.pending_domains)
      || suveren_live_user_keys(suveren_live_jsonb_strings(p.pending_approvers))
      || suveren_live_user_keys(suveren_live_jsonb_strings(p.approved_by))
      || suveren_live_user_keys(suveren_live_jsonb_strings(p.committed_by))
      || array[suveren_live_group_of(p.authorization_id)]
    ) as k on true
    where o.status is distinct from p.status
       or o.pending_domains is distinct from p.pending_domains
       or o.pending_approvers is distinct from p.pending_approvers
       or o.approved_by is distinct from p.approved_by
       or o.committed_by is distinct from p.committed_by
       or (o.rejected_by ->> 'userId') is distinct from (p.rejected_by ->> 'userId')
       or (o.approver_rejected_by ->> 'userId') is distinct from (p.approver_rejected_by ->> 'userId')
       or (o.withdrawn_by ->> 'userId') is distinct from (p.withdrawn_by ->> 'userId');
  end if;
  if coalesce(n, 0) > 0 then
    if n = 1 then
      perform suveren_live_emit(ks, 'proposal', one_id);
    else
      perform suveren_live_emit(ks, 'resync', null);
    end if;
  end if;
  exception when others then null;
  end;
  return null;
end;
$$;

create trigger suveren_live_proposals_ins after insert on proposals
  referencing new table as new_rows for each statement execute function suveren_live_proposals_stmt();
create trigger suveren_live_proposals_upd after update on proposals
  referencing old table as old_rows new table as new_rows for each statement execute function suveren_live_proposals_stmt();

-- The row-level triggers: return at once while off (before any subtransaction); one guarded block when on.
create or replace function suveren_live_proposal_decisions() returns trigger
language plpgsql as $$
begin
  if not suveren_live_on() then return new; end if;
  begin
    perform suveren_live_emit(suveren_live_user_keys(array[new.user_id])
      || (select suveren_live_group_of(authorization_id) from proposals where id = new.proposal_id), 'proposal', new.proposal_id);
  exception when others then null;
  end;
  return new;
end;
$$;

create or replace function suveren_live_authorizations() returns trigger
language plpgsql as $$
begin
  if not suveren_live_on() then return new; end if;
  begin
    perform suveren_live_emit(suveren_live_user_keys(array[new.created_by])
      || case when new.group_id is not null then 'group:' || new.group_id end, 'mandates', new.authorization_id);
  exception when others then null;
  end;
  return new;
end;
$$;

create or replace function suveren_live_by_authorization() returns trigger
language plpgsql as $$
begin
  if not suveren_live_on() then return new; end if;
  begin
    perform suveren_live_emit(array[suveren_live_group_of(new.authorization_id)]
      || suveren_live_user_keys(array[(select created_by from authorizations where authorization_id = new.authorization_id)]),
      'mandates', new.authorization_id);
  exception when others then null;
  end;
  return new;
end;
$$;

create or replace function suveren_live_mandate_grants() returns trigger
language plpgsql as $$
begin
  if not suveren_live_on() then return new; end if;
  begin
    perform suveren_live_emit(suveren_live_user_keys(array[new.user_id])
      || case when new.group_id is not null then 'group:' || new.group_id end, 'mandates', new.mandate_id);
  exception when others then null;
  end;
  return new;
end;
$$;

create or replace function suveren_live_user_row() returns trigger
language plpgsql as $$
begin
  if not suveren_live_on() then return new; end if;
  begin
    perform suveren_live_emit(suveren_live_user_keys(array[new.user_id]), tg_argv[0], null);
  exception when others then null;
  end;
  return new;
end;
$$;

create or replace function suveren_live_group_members() returns trigger
language plpgsql as $$
begin
  if not suveren_live_on() then return new; end if;
  begin
    perform suveren_live_emit(suveren_live_user_keys(array[new.user_id]) || ('group:' || new.group_id), 'team', new.group_id);
  exception when others then null;
  end;
  return new;
end;
$$;

drop function if exists suveren_live_proposals();
