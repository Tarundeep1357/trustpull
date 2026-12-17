-- TrustPull opt-in beta analytics. Apply in the Supabase SQL editor.
-- Detail rows omit repository URLs, source code, IP addresses, and email.
-- Names and event times are visible only through the owner-verified server API.

create table if not exists public.trustpull_usage_events (
  id bigint generated always as identity primary key,
  event_id uuid not null unique,
  event_type text not null check (event_type in ('page_view', 'login', 'scan_completed')),
  actor_id uuid null references auth.users(id) on delete cascade,
  display_name text null check (display_name is null or length(display_name) <= 80),
  visitor_hash text not null check (visitor_hash ~ '^[a-f0-9]{64}$'),
  occurred_at timestamptz not null default now()
);

create index if not exists trustpull_usage_events_time_idx
  on public.trustpull_usage_events (occurred_at desc);
create index if not exists trustpull_usage_events_actor_type_idx
  on public.trustpull_usage_events (actor_id, event_type, occurred_at desc);
create index if not exists trustpull_usage_events_visitor_type_idx
  on public.trustpull_usage_events (visitor_hash, event_type, occurred_at desc);

-- Long-term trend counts contain no names, IDs, or browser hashes.
create table if not exists public.trustpull_usage_daily (
  day date primary key,
  visits bigint not null default 0,
  scans bigint not null default 0,
  logins bigint not null default 0
);

alter table public.trustpull_usage_events enable row level security;
alter table public.trustpull_usage_daily enable row level security;
revoke all on table public.trustpull_usage_events, public.trustpull_usage_daily from public, anon, authenticated;
grant insert, delete on table public.trustpull_usage_events, public.trustpull_usage_daily to service_role;

create or replace function public.trustpull_prune_usage_events()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  delete from public.trustpull_usage_events
  where occurred_at < now() - interval '90 days';
  return new;
end;
$$;

drop trigger if exists trustpull_usage_events_prune on public.trustpull_usage_events;
create trigger trustpull_usage_events_prune
before insert on public.trustpull_usage_events
for each row execute function public.trustpull_prune_usage_events();

create or replace function public.trustpull_aggregate_usage_event()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  event_day date := (new.occurred_at at time zone 'UTC')::date;
begin
  insert into public.trustpull_usage_daily as usage_day(day, visits, scans, logins)
  values (
    event_day,
    case when new.event_type = 'page_view' then 1 else 0 end,
    case when new.event_type = 'scan_completed' then 1 else 0 end,
    case when new.event_type = 'login' then 1 else 0 end
  )
  on conflict (day) do update set
    visits = usage_day.visits + excluded.visits,
    scans = usage_day.scans + excluded.scans,
    logins = usage_day.logins + excluded.logins;

  delete from public.trustpull_usage_daily where day < (now() at time zone 'UTC')::date - 364;
  return new;
end;
$$;

drop trigger if exists trustpull_usage_events_aggregate on public.trustpull_usage_events;
create trigger trustpull_usage_events_aggregate
after insert on public.trustpull_usage_events
for each row execute function public.trustpull_aggregate_usage_event();

create or replace function public.trustpull_analytics_summary(p_days integer default 90)
returns jsonb
language sql
security definer
set search_path = ''
as $$
  with settings as (
    select greatest(1, least(coalesce(p_days, 90), 365)) as days
  ),
  recent as (
    select * from public.trustpull_usage_events
    where occurred_at >= now() - interval '90 days'
  ),
  people as (
    select actor_id,
      coalesce(max(display_name) filter (where display_name is not null), 'Signed-in user') as display_name,
      count(*) filter (where event_type = 'scan_completed')::int as scans,
      min(occurred_at) filter (where event_type = 'login') as first_login,
      max(occurred_at) filter (where event_type = 'login') as last_login,
      max(occurred_at) filter (where event_type = 'scan_completed') as last_scan
    from recent where actor_id is not null
    group by actor_id
  ),
  anonymous_people as (
    select visitor_hash,
      count(*) filter (where event_type = 'scan_completed')::int as scans,
      max(occurred_at) filter (where event_type = 'scan_completed') as last_scan
    from recent where actor_id is null
    group by visitor_hash
  ),
  people_rows as (
    select display_name as name, scans, first_login, last_login, last_scan from people
    union all
    select 'Anonymous browser #' || row_number() over (order by scans desc, last_scan desc nulls last)::text,
      scans, null::timestamptz, null::timestamptz, last_scan
    from anonymous_people where scans > 0
  ),
  anonymous_labels as (
    select visitor_hash,
      'Anonymous browser #' || row_number() over (order by scans desc, last_scan desc nulls last)::text as label
    from anonymous_people
  ),
  totals as (
    select
      coalesce(sum(d.visits), 0)::bigint as visits,
      coalesce(sum(d.scans), 0)::bigint as scans,
      coalesce(sum(d.logins), 0)::bigint as logins,
      (select count(distinct visitor_hash) from recent where event_type = 'page_view')::bigint as unique_browsers_90d,
      (select count(distinct coalesce(actor_id::text, visitor_hash)) from recent where event_type = 'scan_completed')::bigint as unique_scanners_90d
    from public.trustpull_usage_daily d, settings s
    where d.day >= (now() at time zone 'UTC')::date - (s.days - 1)
  ),
  daily as (
    select d.day, d.visits, d.scans, d.logins
    from public.trustpull_usage_daily d, settings s
    where d.day >= (now() at time zone 'UTC')::date - (s.days - 1)
    order by d.day
  )
  select jsonb_build_object(
    'window_days', (select days from settings),
    'generated_at', now(),
    'totals', (select to_jsonb(totals) from totals),
    'daily', coalesce((select jsonb_agg(to_jsonb(daily) order by day) from daily), '[]'::jsonb),
    'people', coalesce((
      select jsonb_agg(jsonb_build_object(
        'name', name, 'scans', scans,
        'first_login', first_login, 'last_login', last_login, 'last_scan', last_scan
      ) order by scans desc, last_scan desc nulls last)
      from (select * from people_rows order by scans desc, last_scan desc nulls last limit 250) people_rows
    ), '[]'::jsonb),
    'recent_activity', coalesce((
      select jsonb_agg(jsonb_build_object(
        'event_type', event_type,
        'name', coalesce(activity.display_name, case when activity.actor_id is null then anonymous_labels.label else 'Signed-in user' end),
        'occurred_at', activity.occurred_at
      ) order by activity.occurred_at desc)
      from (select * from recent order by occurred_at desc limit 100) activity
      left join anonymous_labels using (visitor_hash)
    ), '[]'::jsonb)
  );
$$;

revoke all on function public.trustpull_prune_usage_events() from public, anon, authenticated;
revoke all on function public.trustpull_aggregate_usage_event() from public, anon, authenticated;
revoke all on function public.trustpull_analytics_summary(integer) from public, anon, authenticated;
grant execute on function public.trustpull_analytics_summary(integer) to service_role;
