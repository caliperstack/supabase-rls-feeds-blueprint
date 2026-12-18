-- Intentionally vulnerable early-stage MVP schema used ONLY to demonstrate
-- the pre-launch findings caught by `scripts/audit-supabase-security.mjs`.
-- DO NOT deploy this directory.

create table public.user_goals (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null,
  title text not null
);

create view public.v_active_catalog as
select id, title from public.user_goals;

create function public.promote_partner(p_user uuid)
returns void
language sql
security definer
as $$
  select 1;
$$;

create policy open_goals_read on public.user_goals
  for select to authenticated
  using (true);

create policy goals_user_meta_update on public.user_goals
  for update to authenticated
  using ((user_metadata ->> 'role') = 'admin' or auth.uid() = user_id);
