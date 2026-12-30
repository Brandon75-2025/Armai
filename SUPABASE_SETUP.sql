-- UNUR ILONGOH Association: Supabase schema and access policies
-- Run this once in the Supabase SQL Editor as the postgres role.
-- This script is transactional and safe to re-run.

begin;

create table if not exists public.executive_members (
  email text primary key check (email = lower(btrim(email))),
  active boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.association_members (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  position text not null unique,
  created_at timestamptz not null default now()
);

create table if not exists public.association_contacts (
  id smallint primary key default 1 check (id = 1),
  email text,
  phone text,
  social text,
  updated_at timestamptz not null default now()
);

create table if not exists public.meeting_reports (
  id uuid primary key default gen_random_uuid(),
  meeting_type text,
  meeting_date date,
  report_data jsonb not null check (jsonb_typeof(report_data) = 'object'),
  created_by uuid references auth.users(id) on delete set null default auth.uid(),
  created_at timestamptz not null default now()
);

create or replace function public.is_executive()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1
    from public.executive_members as member
    where member.active
      and member.email = lower(coalesce((select auth.jwt() ->> 'email'), ''))
  );
$function$;

revoke all on function public.is_executive() from public, anon;
grant execute on function public.is_executive() to authenticated;

alter table public.executive_members enable row level security;
alter table public.association_members enable row level security;
alter table public.association_contacts enable row level security;
alter table public.meeting_reports enable row level security;

revoke all on table public.executive_members, public.association_members, public.association_contacts, public.meeting_reports from anon, authenticated;
grant select on table public.executive_members to authenticated;
grant select on table public.association_members, public.association_contacts to anon, authenticated;
grant insert, update, delete on table public.association_members to authenticated;
grant insert, update on table public.association_contacts to authenticated;
grant select, insert, delete on table public.meeting_reports to authenticated;

drop policy if exists "Executives can read their own membership" on public.executive_members;
create policy "Executives can read their own membership"
on public.executive_members for select to authenticated
using (active and email = lower(coalesce((select auth.jwt() ->> 'email'), '')));

drop policy if exists "Public can read association members" on public.association_members;
create policy "Public can read association members"
on public.association_members for select to anon, authenticated
using (true);

drop policy if exists "Executives manage association members" on public.association_members;
create policy "Executives manage association members"
on public.association_members for all to authenticated
using ((select public.is_executive()))
with check ((select public.is_executive()));

drop policy if exists "Public can read association contacts" on public.association_contacts;
create policy "Public can read association contacts"
on public.association_contacts for select to anon, authenticated
using (true);

drop policy if exists "Executives can add association contacts" on public.association_contacts;
create policy "Executives can add association contacts"
on public.association_contacts for insert to authenticated
with check ((select public.is_executive()));

drop policy if exists "Executives can update association contacts" on public.association_contacts;
create policy "Executives can update association contacts"
on public.association_contacts for update to authenticated
using ((select public.is_executive()))
with check ((select public.is_executive()));

drop policy if exists "Executives manage meeting reports" on public.meeting_reports;
create policy "Executives manage meeting reports"
on public.meeting_reports for all to authenticated
using ((select public.is_executive()))
with check ((select public.is_executive()));

commit;

-- To approve an invited executive account, run this separately for each member:
-- insert into public.executive_members (email)
-- values (lower('member@example.com'))
-- on conflict (email) do update set active = true;

-- To revoke access without deleting their auth account:
-- update public.executive_members set active = false where email = lower('member@example.com');
