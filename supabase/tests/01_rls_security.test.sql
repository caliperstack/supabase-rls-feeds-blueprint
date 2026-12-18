begin;

select plan(19);

-- 1. Verify RLS is enabled on all exposed public tables
select is(
  (select count(*)::int from pg_catalog.pg_tables where schemaname = 'public' and rowsecurity = false),
  0,
  'All public tables must have RLS enabled'
);

-- 2. Verify all public views use security_invoker = true
select is(
  (
    select count(*)::int
    from pg_catalog.pg_class c
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    where n.nspname = 'public'
      and c.relkind = 'v'
      and not ('security_invoker=true' = any(coalesce(c.reloptions, array[]::text[])))
  ),
  0,
  'All public views must specify security_invoker=true'
);

-- 3. Verify internal schema is inaccessible to anon and authenticated
select ok(
  not has_schema_privilege('anon', 'internal', 'USAGE')
  and not has_schema_privilege('authenticated', 'internal', 'USAGE'),
  'internal schema must not grant USAGE to anon or authenticated'
);

-- Seed two auth users and profiles cleanly as postgres
insert into auth.users (id, email, raw_user_meta_data, raw_app_meta_data)
values
  ('11111111-1111-1111-1111-111111111111', 'alice@example.test', '{"role":"feed_operator"}', '{"role":"member"}'),
  ('22222222-2222-2222-2222-222222222222', 'bob@example.test', '{}', '{"role":"member"}'),
  ('33333333-3333-3333-3333-333333333333', 'ops@example.test', '{}', '{"role":"feed_operator"}');

insert into public.profiles (id, display_name, locale, country)
values
  ('11111111-1111-1111-1111-111111111111', 'Alice', 'fr', 'FR'),
  ('22222222-2222-2222-2222-222222222222', 'Bob', 'de', 'CH');

insert into public.habits (id, user_id, title, cadence)
values
  ('aaaaaaa1-aaaa-aaaa-aaaa-aaaaaaaaaaa1', '11111111-1111-1111-1111-111111111111', 'Hydratation', 'daily'),
  ('bbbbbbb2-bbbb-bbbb-bbbb-bbbbbbbbbbb2', '22222222-2222-2222-2222-222222222222', 'Spaziergang', 'daily');

insert into public.habit_checkins (habit_id, user_id, checkin_date, note)
values
  ('aaaaaaa1-aaaa-aaaa-aaaa-aaaaaaaaaaa1', '11111111-1111-1111-1111-111111111111', '2026-12-18', 'Alice note'),
  ('bbbbbbb2-bbbb-bbbb-bbbb-bbbbbbbbbbb2', '22222222-2222-2222-2222-222222222222', '2026-12-18', 'Bob note');

insert into public.partners (id, slug, name, country, is_active)
values
  ('99999999-9999-9999-9999-999999999991', 'bio-coop-fr', 'Bio Coop FR', 'FR', true),
  ('99999999-9999-9999-9999-999999999992', 'dormant-partner', 'Dormant Partner', 'CH', false);

insert into public.partner_products (
  partner_id, external_id, gtin, title_i18n, category, currency, price_cents, countries_available, content_hash, status
)
values
  (
    '99999999-9999-9999-9999-999999999991', 'SKU-ACTIVE', '3760000000017',
    '{"fr":"The vert"}', 'nutrition', 'EUR', 1290, array['FR','BE'],
    repeat('a', 64), 'active'
  ),
  (
    '99999999-9999-9999-9999-999999999991', 'SKU-GRACE', null,
    '{"fr":"Infusion"}', 'nutrition', 'EUR', 990, array['FR'],
    repeat('b', 64), 'grace_missing'
  ),
  (
    '99999999-9999-9999-9999-999999999992', 'SKU-INACTIVE-PARTNER', null,
    '{"de":"Schlaf"}', 'wellness', 'CHF', 1500, array['CH'],
    repeat('c', 64), 'active'
  );

-- 4. Test anon cannot read user profiles or partner catalog
set local role anon;
select throws_ok(
  $$ select count(*) from public.profiles $$,
  '42501',
  null,
  'anon has no SELECT grant on public.profiles'
);
select throws_ok(
  $$ select count(*) from public.catalog_active_products $$,
  '42501',
  null,
  'anon has no SELECT grant on public.catalog_active_products'
);

-- 5. Switch to Alice (authenticated, note Alice spoofed user_metadata.role = feed_operator!)
reset role;
set local role authenticated;
select set_config(
  'request.jwt.claims',
  json_build_object(
    'sub', '11111111-1111-1111-1111-111111111111',
    'role', 'authenticated',
    'user_metadata', json_build_object('role', 'feed_operator'),
    'app_metadata', json_build_object('role', 'member')
  )::text,
  true
);

select is(
  (select count(*)::int from public.profiles),
  1,
  'Alice sees only her own profile row'
);
select is(
  (select count(*)::int from public.habits),
  1,
  'Alice sees only her own habit row'
);
select is(
  (select count(*)::int from public.habit_checkins),
  1,
  'Alice sees only her own habit_checkins row'
);

-- 6. Alice cannot spoof user_id on INSERT
select throws_ok(
  $$ insert into public.habits (user_id, title, cadence)
     values ('22222222-2222-2222-2222-222222222222', 'Hacked', 'daily') $$,
  '42501',
  null,
  'Alice cannot insert a habit with Bob user_id'
);

-- 7. Alice cannot attach a check-in to Bob habit_id even using Alice own user_id (composite FK blocks it)
select throws_ok(
  $$ insert into public.habit_checkins (habit_id, user_id, checkin_date)
     values ('bbbbbbb2-bbbb-bbbb-bbbb-bbbbbbbbbbb2', '11111111-1111-1111-1111-111111111111', '2026-12-19') $$,
  '23503',
  null,
  'Alice cannot attach her check-in to Bob habit_id'
);

-- 8. Alice cannot update Bob profile (0 rows affected)
update public.profiles set display_name = 'Pwned' where id = '22222222-2222-2222-2222-222222222222';
reset role;
select is(
  (select display_name from public.profiles where id = '22222222-2222-2222-2222-222222222222'),
  'Bob',
  'Alice UPDATE cannot mutate Bob profile'
);

-- 9. Re-assume Alice (who put role=feed_operator in user_metadata!) and verify she CANNOT write partners
set local role authenticated;
select set_config(
  'request.jwt.claims',
  json_build_object(
    'sub', '11111111-1111-1111-1111-111111111111',
    'role', 'authenticated',
    'user_metadata', json_build_object('role', 'feed_operator'),
    'app_metadata', json_build_object('role', 'member')
  )::text,
  true
);

select throws_ok(
  $$ insert into public.partners (slug, name, country) values ('rogue', 'Rogue', 'FR') $$,
  '42501',
  null,
  'Spoofing feed_operator inside user_metadata cannot bypass partners write lock'
);

-- 10. Catalog view exposes ONLY active products of active partners
select is(
  (select count(*)::int from public.catalog_active_products),
  1,
  'catalog_active_products shows only 1 active product of active partner'
);
select is(
  (select external_id from public.catalog_active_products limit 1),
  'SKU-ACTIVE',
  'grace_missing and inactive partner rows stay hidden from authenticated callers'
);

-- 11. Authenticated user cannot query internal.feed_runs directly
select throws_ok(
  $$ select count(*) from internal.feed_runs $$,
  '42501',
  null,
  'authenticated cannot access internal schema tables'
);

-- 12. Operator with app_metadata.role = feed_operator CAN insert partner (verifies legitimate operator path)
select set_config(
  'request.jwt.claims',
  json_build_object(
    'sub', '33333333-3333-3333-3333-333333333333',
    'role', 'authenticated',
    'app_metadata', json_build_object('role', 'feed_operator')
  )::text,
  true
);
select lives_ok(
  $$ insert into public.partners (slug, name, country) values ('swiss-well', 'Swiss Well', 'CH') $$,
  'Operator with app_metadata.role=feed_operator can create partners'
);
select throws_ok(
  $$ delete from public.partners where slug = 'swiss-well' $$,
  '42501',
  null,
  'Even feed_operator cannot DELETE partners and trigger cascade catalog wipe'
);

-- 13. Test merge_partner_feed abort threshold when active catalog >= 5 drops > 30%
reset role;
insert into public.partner_products (
  partner_id, external_id, title_i18n, category, currency, price_cents, countries_available, content_hash, status
)
select
  '99999999-9999-9999-9999-999999999991',
  'BULK-' || g,
  jsonb_build_object('fr', 'Produit ' || g),
  'wellness',
  'EUR',
  1500,
  array['FR'],
  repeat('d', 64),
  'active'
from generate_series(1, 5) g;

select internal.acquire_feed_lease('99999999-9999-9999-9999-999999999991', '77777777-7777-7777-7777-777777777771', 60);

insert into internal.feed_runs (id, partner_id, source_checksum, source_format, status, total_rows)
values ('88888888-8888-8888-8888-888888888881', '99999999-9999-9999-9999-999999999991', repeat('e', 64), 'csv', 'running', 1);

insert into internal.feed_staging (run_id, row_num, external_id, gtin, title_i18n, category, currency, price_cents, countries_available, content_hash)
values ('88888888-8888-8888-8888-888888888881', 1, 'SKU-ACTIVE', '3760000000017', '{"fr":"The vert"}', 'nutrition', 'EUR', 1290, array['FR','BE'], repeat('a', 64));

select is(
  (select run_status from internal.merge_partner_feed(
    '88888888-8888-8888-8888-888888888881',
    '99999999-9999-9999-9999-999999999991',
    '77777777-7777-7777-7777-777777777771',
    0.30,
    2
  )),
  'aborted_threshold',
  'Sudden >30% active drop aborts before deactivating live catalog'
);

select is(
  (select count(*)::int from public.partner_products where partner_id = '99999999-9999-9999-9999-999999999991' and status = 'active'),
  6,
  'All 6 active products remain active after abort_threshold'
);

select * from finish();
rollback;
