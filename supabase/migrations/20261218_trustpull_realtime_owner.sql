-- Provider-independent, owner-only Supabase Realtime access and database retention.
-- Run after 20261217_trustpull_usage_analytics.sql.

create table if not exists public.trustpull_analytics_owners (
  user_id uuid primary key references auth.users(id) on delete cascade
);
alter table public.trustpull_analytics_owners enable row level security;
revoke all on table public.trustpull_analytics_owners from public, anon, authenticated, service_role;

create or replace function public.trustpull_is_analytics_owner()
returns boolean language sql stable security definer set search_path = ''
as $$ select auth.uid() is not null and exists (
  select 1 from public.trustpull_analytics_owners where user_id = auth.uid()
) $$;
revoke all on function public.trustpull_is_analytics_owner() from public, anon;
grant execute on function public.trustpull_is_analytics_owner() to authenticated;

create or replace function public.trustpull_analytics_is_owner(p_user_id uuid)
returns boolean language sql stable security definer set search_path = ''
as $$ select exists (
  select 1 from public.trustpull_analytics_owners where user_id = p_user_id
) $$;
revoke all on function public.trustpull_analytics_is_owner(uuid) from public, anon, authenticated;
grant execute on function public.trustpull_analytics_is_owner(uuid) to service_role;

-- Realtime checks this SELECT policy for each INSERT event; DELETE is not subscribed to.
grant select on table public.trustpull_usage_events to authenticated;
drop policy if exists trustpull_analytics_owner_read on public.trustpull_usage_events;
create policy trustpull_analytics_owner_read on public.trustpull_usage_events
  for select to authenticated using (public.trustpull_is_analytics_owner());

do $$
begin
  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'trustpull_usage_events'
  ) then
    alter publication supabase_realtime add table public.trustpull_usage_events;
  end if;
end $$;

create or replace function public.trustpull_cleanup_usage_analytics()
returns void language plpgsql security definer set search_path = ''
as $$
begin
  delete from public.trustpull_usage_events where occurred_at < now() - interval '90 days';
  delete from public.trustpull_usage_daily where day < (now() at time zone 'UTC')::date - 364;
end;
$$;
revoke all on function public.trustpull_cleanup_usage_analytics() from public, anon, authenticated, service_role;

create extension if not exists pg_cron with schema pg_catalog;
grant usage on schema cron to postgres;
do $$
declare existing_job bigint;
begin
  select jobid into existing_job from cron.job where jobname = 'trustpull-analytics-retention';
  if existing_job is not null then perform cron.unschedule(existing_job); end if;
  perform cron.schedule('trustpull-analytics-retention', '17 4 * * *', 'select public.trustpull_cleanup_usage_analytics()');
end $$;

-- Replace with your own Supabase Auth user UUID, using the SQL editor:
-- insert into public.trustpull_analytics_owners(user_id) values ('YOUR_AUTH_USER_UUID') on conflict do nothing;
