-- Least-privilege grants + strict RLS policies across all exposed `public` tables.
-- Rules enforced:
-- 1. Zero reliance on user-editable `user_metadata` (only `auth.uid()` and `app_metadata`).
-- 2. Explicit `(select auth.uid())` wrapping so Postgres initializes once per statement instead of per row.
-- 3. Both `using` and `with check` specified on mutating policies.
-- 4. `internal` schema explicitly locked down from `public`, `anon`, and `authenticated`.

-- Lock down `internal` schema completely from PostgREST client roles.
revoke all on schema internal from public, anon, authenticated;
revoke all on all tables in schema internal from public, anon, authenticated;
revoke all on all sequences in schema internal from public, anon, authenticated;
revoke all on all functions in schema internal from public, anon, authenticated;

grant usage on schema internal to service_role;
grant all on all tables in schema internal to service_role;
grant all on all sequences in schema internal to service_role;
grant execute on all functions in schema internal to service_role;

-- Prevent future migrations from accidentally granting table/function defaults to client roles.
alter default privileges in schema public revoke all on tables from public, anon, authenticated;
alter default privileges in schema public revoke all on sequences from public, anon, authenticated;
alter default privileges in schema public revoke all on functions from public, anon, authenticated;

-- Lock down `public` default grants first, then grant strictly per resource.
revoke all on all tables in schema public from public, anon, authenticated;
revoke all on all sequences in schema public from public, anon, authenticated;

-- Enable RLS on all `public` tables.
alter table public.profiles enable row level security;
alter table public.habits enable row level security;
alter table public.habit_checkins enable row level security;
alter table public.partners enable row level security;
alter table public.partner_products enable row level security;

-- ----------------------------------------------------------------------------
-- 1. `public.profiles`: owner-only select/insert/update (no cross-user reads)
-- ----------------------------------------------------------------------------
grant select, insert, update, delete on table public.profiles to authenticated;

create policy profiles_select_own
  on public.profiles
  for select
  to authenticated
  using ((select auth.uid()) = id);

create policy profiles_insert_own
  on public.profiles
  for insert
  to authenticated
  with check ((select auth.uid()) = id);

create policy profiles_update_own
  on public.profiles
  for update
  to authenticated
  using ((select auth.uid()) = id)
  with check ((select auth.uid()) = id);

create policy profiles_delete_own
  on public.profiles
  for delete
  to authenticated
  using ((select auth.uid()) = id);

-- ----------------------------------------------------------------------------
-- 2. `public.habits`: owner-only CRUD
-- ----------------------------------------------------------------------------
grant select, insert, update, delete on table public.habits to authenticated;

create policy habits_select_own
  on public.habits
  for select
  to authenticated
  using ((select auth.uid()) = user_id);

create policy habits_insert_own
  on public.habits
  for insert
  to authenticated
  with check ((select auth.uid()) = user_id);

create policy habits_update_own
  on public.habits
  for update
  to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

create policy habits_delete_own
  on public.habits
  for delete
  to authenticated
  using ((select auth.uid()) = user_id);

-- ----------------------------------------------------------------------------
-- 3. `public.habit_checkins`: owner-only CRUD + composite FK protects habit ownership
-- ----------------------------------------------------------------------------
grant select, insert, update, delete on table public.habit_checkins to authenticated;

create policy habit_checkins_select_own
  on public.habit_checkins
  for select
  to authenticated
  using ((select auth.uid()) = user_id);

create policy habit_checkins_insert_own
  on public.habit_checkins
  for insert
  to authenticated
  with check ((select auth.uid()) = user_id);

create policy habit_checkins_update_own
  on public.habit_checkins
  for update
  to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

create policy habit_checkins_delete_own
  on public.habit_checkins
  for delete
  to authenticated
  using ((select auth.uid()) = user_id);

-- ----------------------------------------------------------------------------
-- 4. `public.partners` & `public.partner_products`:
--    - `authenticated` can read ONLY active partner catalog rows (needed for `security_invoker` view).
--    - Operators (`app_metadata.role = 'feed_operator'`) can INSERT and UPDATE without DELETE cascade risk.
--    - `anon` has NO grants.
-- ----------------------------------------------------------------------------
grant select, insert, update on table public.partners to authenticated;
grant select, insert, update on table public.partner_products to authenticated;
grant select on table public.catalog_active_products to authenticated;

create policy partners_read_active
  on public.partners
  for select
  to authenticated
  using (is_active = true);

create policy partners_operator_insert
  on public.partners
  for insert
  to authenticated
  with check (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'feed_operator');

create policy partners_operator_update
  on public.partners
  for update
  to authenticated
  using (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'feed_operator')
  with check (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'feed_operator');

create policy partner_products_read_active
  on public.partner_products
  for select
  to authenticated
  using (
    status = 'active'
    and exists (
      select 1
      from public.partners p
      where p.id = partner_id
        and p.is_active = true
    )
  );

create policy partner_products_operator_insert
  on public.partner_products
  for insert
  to authenticated
  with check (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'feed_operator');

create policy partner_products_operator_update
  on public.partner_products
  for update
  to authenticated
  using (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'feed_operator')
  with check (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'feed_operator');
