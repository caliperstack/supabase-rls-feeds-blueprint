-- Core consumer habit schema + FR/CH/BE partner feed ingestion architecture.
-- All raw feed payloads, staging rows, quarantine logs, and leases live in the private `internal` schema
-- so PostgREST never exposes operational tables to `anon` or `authenticated`.

create extension if not exists pgcrypto with schema extensions;

create schema if not exists internal;

-- ============================================================================
-- 1. Consumer Habit Tables (`public` schema, strict owner-isolated RLS)
-- ============================================================================

create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  display_name text not null check (char_length(trim(display_name)) between 1 and 80),
  locale text not null default 'fr' check (locale in ('fr', 'de', 'nl', 'it', 'en')),
  country text not null default 'FR' check (country in ('FR', 'CH', 'BE')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.habits (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles (id) on delete cascade,
  title text not null check (char_length(trim(title)) between 1 and 140),
  cadence text not null default 'daily' check (cadence in ('daily', 'weekly')),
  archived_at timestamptz,
  created_at timestamptz not null default now(),
  unique (id, user_id)
);

create index idx_habits_user_id on public.habits (user_id);

create table public.habit_checkins (
  id uuid primary key default gen_random_uuid(),
  habit_id uuid not null,
  user_id uuid not null references public.profiles (id) on delete cascade,
  checkin_date date not null,
  note text check (note is null or char_length(note) <= 500),
  created_at timestamptz not null default now(),
  unique (habit_id, checkin_date),
  -- Composite FK guarantees a user can never attach a check-in to another user's habit UUID.
  foreign key (habit_id, user_id) references public.habits (id, user_id) on delete cascade
);

create index idx_habit_checkins_user_id on public.habit_checkins (user_id);

-- ============================================================================
-- 2. Partner Catalog Tables (`public` schema, operator-only writes)
-- ============================================================================

create table public.partners (
  id uuid primary key default gen_random_uuid(),
  slug text not null unique check (slug ~ '^[a-z0-9-]+$'),
  name text not null check (char_length(trim(name)) between 1 and 120),
  country text not null check (country in ('FR', 'CH', 'BE')),
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);

create table public.partner_products (
  id uuid primary key default gen_random_uuid(),
  partner_id uuid not null references public.partners (id) on delete cascade,
  external_id text not null check (char_length(trim(external_id)) between 1 and 128),
  gtin text check (gtin is null or gtin ~ '^[0-9]{8,14}$'),
  title_i18n jsonb not null default '{}'::jsonb check (jsonb_typeof(title_i18n) = 'object'),
  category text not null check (char_length(trim(category)) between 1 and 80),
  currency text not null check (currency in ('EUR', 'CHF')),
  price_cents integer not null check (price_cents >= 0),
  countries_available text[] not null check (
    cardinality(countries_available) >= 1
    and countries_available <@ array['FR', 'CH', 'BE']::text[]
  ),
  content_hash text not null check (content_hash ~ '^[0-9a-f]{64}$'),
  status text not null default 'active' check (status in ('active', 'grace_missing', 'archived')),
  missing_streak integer not null default 0 check (missing_streak >= 0),
  last_seen_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (partner_id, external_id)
);

create index idx_partner_products_partner_status on public.partner_products (partner_id, status);
create index idx_partner_products_gtin on public.partner_products (gtin) where gtin is not null;

-- `security_invoker = true` ensures the view respects underlying RLS policies of the caller.
create view public.catalog_active_products
with (security_invoker = true) as
select
  pp.id,
  pp.partner_id,
  p.slug as partner_slug,
  p.name as partner_name,
  pp.external_id,
  pp.gtin,
  pp.title_i18n,
  pp.category,
  pp.currency,
  pp.price_cents,
  pp.countries_available,
  pp.last_seen_at
from public.partner_products pp
join public.partners p on p.id = pp.partner_id
where pp.status = 'active'
  and p.is_active = true;

-- Lock down all exposed `public` tables immediately in 0001 (fail-closed even before 0002 grants).
alter table public.profiles enable row level security;
alter table public.habits enable row level security;
alter table public.habit_checkins enable row level security;
alter table public.partners enable row level security;
alter table public.partner_products enable row level security;

revoke all on all tables in schema public from public, anon, authenticated;
revoke all on all sequences in schema public from public, anon, authenticated;

-- ============================================================================
-- 3. Internal Feed Operations (`internal` schema, zero PostgREST exposure)
-- ============================================================================

create table internal.feed_runs (
  id uuid primary key default gen_random_uuid(),
  partner_id uuid not null references public.partners (id) on delete cascade,
  source_checksum text not null check (source_checksum ~ '^[0-9a-f]{64}$'),
  source_format text not null check (source_format in ('csv', 'json')),
  status text not null check (
    status in ('queued', 'running', 'succeeded', 'skipped_unchanged', 'aborted_threshold', 'failed', 'replayed')
  ),
  is_replay boolean not null default false,
  replayed_from_run_id uuid references internal.feed_runs (id),
  total_rows integer not null default 0,
  valid_rows integer not null default 0,
  inserted_rows integer not null default 0,
  updated_rows integer not null default 0,
  unchanged_rows integer not null default 0,
  quarantined_rows integer not null default 0,
  grace_missing_rows integer not null default 0,
  archived_rows integer not null default 0,
  abort_reason text,
  started_at timestamptz not null default now(),
  finished_at timestamptz
);

create index idx_feed_runs_partner_checksum on internal.feed_runs (partner_id, source_checksum, status);

create table internal.feed_raw_archives (
  run_id uuid primary key references internal.feed_runs (id) on delete cascade,
  partner_id uuid not null references public.partners (id) on delete cascade,
  source_format text not null check (source_format in ('csv', 'json')),
  raw_payload text not null,
  captured_at timestamptz not null default now()
);

create table internal.feed_staging (
  run_id uuid not null references internal.feed_runs (id) on delete cascade,
  row_num integer not null,
  external_id text not null,
  gtin text,
  title_i18n jsonb not null,
  category text not null,
  currency text not null,
  price_cents integer not null,
  countries_available text[] not null,
  content_hash text not null,
  primary key (run_id, row_num),
  unique (run_id, external_id)
);

create table internal.feed_quarantine (
  id bigserial primary key,
  run_id uuid not null references internal.feed_runs (id) on delete cascade,
  partner_id uuid not null references public.partners (id) on delete cascade,
  row_num integer not null,
  raw_row jsonb not null,
  error_code text not null,
  error_detail text not null,
  created_at timestamptz not null default now()
);

create table internal.feed_leases (
  partner_id uuid primary key references public.partners (id) on delete cascade,
  lease_token uuid not null,
  acquired_at timestamptz not null default now(),
  expires_at timestamptz not null
);

create table internal.partner_webhook_credentials (
  partner_id uuid primary key references public.partners (id) on delete cascade,
  hmac_secret text not null check (char_length(hmac_secret) >= 16),
  is_active boolean not null default true,
  rotated_at timestamptz not null default now()
);

create table internal.webhook_deliveries (
  id bigserial primary key,
  partner_id uuid not null references public.partners (id) on delete cascade,
  delivery_hash text not null check (delivery_hash ~ '^[0-9a-f]{64}$'),
  received_at timestamptz not null default now(),
  unique (partner_id, delivery_hash)
);

-- Service-role-only helper RPCs for Edge Function webhook verification and durable queuing
-- (keeps `internal` out of PostgREST `api.schemas`).
create or replace function public.get_partner_webhook_secret(
  p_partner_slug text
)
returns table (
  partner_id uuid,
  hmac_secret text
)
language sql
security definer
set search_path = ''
as $$
  select p.id, c.hmac_secret
  from public.partners p
  join internal.partner_webhook_credentials c on c.partner_id = p.id
  where p.slug = p_partner_slug
    and p.is_active = true
    and c.is_active = true
  limit 1;
$$;

create or replace function public.enqueue_partner_webhook_feed(
  p_partner_slug text,
  p_delivery_hash text,
  p_source_checksum text,
  p_source_format text,
  p_raw_payload text
)
returns table (
  run_id uuid,
  is_duplicate boolean
)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_partner_id uuid;
  v_inserted_delivery bigint;
  v_run_id uuid;
begin
  select p.id
  into v_partner_id
  from public.partners p
  where p.slug = p_partner_slug
    and p.is_active = true;

  if v_partner_id is null then
    raise exception 'Unknown or inactive partner slug: %', p_partner_slug;
  end if;

  insert into internal.webhook_deliveries (partner_id, delivery_hash)
  values (v_partner_id, p_delivery_hash)
  on conflict (partner_id, delivery_hash) do nothing
  returning id into v_inserted_delivery;

  if v_inserted_delivery is null then
    return query select null::uuid, true;
    return;
  end if;

  insert into internal.feed_runs (partner_id, source_checksum, source_format, status)
  values (v_partner_id, p_source_checksum, p_source_format, 'queued')
  returning id into v_run_id;

  insert into internal.feed_raw_archives (run_id, partner_id, source_format, raw_payload)
  values (v_run_id, v_partner_id, p_source_format, p_raw_payload);

  return query select v_run_id, false;
end;
$$;

revoke all on function public.get_partner_webhook_secret(text) from public, anon, authenticated;
grant execute on function public.get_partner_webhook_secret(text) to service_role;

revoke all on function public.enqueue_partner_webhook_feed(text, text, text, text, text) from public, anon, authenticated;
grant execute on function public.enqueue_partner_webhook_feed(text, text, text, text, text) to service_role;

-- ============================================================================
-- 4. Atomic Lease & Set-Based Feed Merge Functions
-- ============================================================================

create or replace function internal.acquire_feed_lease(
  p_partner_id uuid,
  p_lease_token uuid,
  p_ttl_seconds integer default 300
)
returns boolean
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_acquired boolean := false;
begin
  insert into internal.feed_leases (partner_id, lease_token, acquired_at, expires_at)
  values (
    p_partner_id,
    p_lease_token,
    pg_catalog.now(),
    pg_catalog.now() + pg_catalog.make_interval(secs => p_ttl_seconds)
  )
  on conflict (partner_id) do update
    set lease_token = excluded.lease_token,
        acquired_at = excluded.acquired_at,
        expires_at = excluded.expires_at
    where internal.feed_leases.expires_at < pg_catalog.now();

  select (lease_token = p_lease_token)
  into v_acquired
  from internal.feed_leases
  where partner_id = p_partner_id;

  return coalesce(v_acquired, false);
end;
$$;

create or replace function internal.release_feed_lease(
  p_partner_id uuid,
  p_lease_token uuid
)
returns void
language sql
security invoker
set search_path = ''
as $$
  delete from internal.feed_leases
  where partner_id = p_partner_id
    and lease_token = p_lease_token;
$$;

create or replace function internal.merge_partner_feed(
  p_run_id uuid,
  p_partner_id uuid,
  p_lease_token uuid,
  p_abort_drop_ratio numeric default 0.30,
  p_grace_misses integer default 2
)
returns table (
  run_status text,
  inserted_count integer,
  updated_count integer,
  unchanged_count integer,
  grace_missing_count integer,
  archived_count integer,
  abort_reason text
)
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_run_status text;
  v_is_replay boolean := false;
  v_active_before integer := 0;
  v_staged_count integer := 0;
  v_matched_active integer := 0;
  v_drop_ratio numeric := 0;
  v_inserted integer := 0;
  v_updated integer := 0;
  v_unchanged integer := 0;
  v_grace integer := 0;
  v_archived integer := 0;
  v_reason text := null;
begin
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_partner_id::text, 0));

  if p_lease_token is null or not exists (
    select 1
    from internal.feed_leases fl
    where fl.partner_id = p_partner_id
      and fl.lease_token = p_lease_token
      and fl.expires_at > pg_catalog.now()
  ) then
    raise exception 'Missing or expired fencing lease for partner %', p_partner_id;
  end if;

  select fr.status, fr.is_replay
  into v_run_status, v_is_replay
  from internal.feed_runs fr
  where fr.id = p_run_id
    and fr.partner_id = p_partner_id
  for update;

  if v_run_status is distinct from 'running' then
    raise exception 'Invalid run state for merge (run_id=%, partner_id=%, status=%)',
      p_run_id, p_partner_id, coalesce(v_run_status, 'missing');
  end if;

  select pg_catalog.count(*)::integer
  into v_staged_count
  from internal.feed_staging
  where run_id = p_run_id;

  select pg_catalog.count(*)::integer
  into v_active_before
  from public.partner_products
  where partner_id = p_partner_id
    and status in ('active', 'grace_missing');

  -- Prevent accidental catalog wipeout on truncated/empty partner files once catalog has >= 5 live/grace items.
  if v_active_before >= 5 then
    if v_staged_count = 0 then
      v_reason := pg_catalog.format(
        'Empty valid staging set against %s live/grace products; aborting before catalog mutation',
        v_active_before
      );
    else
      select pg_catalog.count(*)::integer
      into v_matched_active
      from public.partner_products pp
      join internal.feed_staging st
        on st.run_id = p_run_id
       and st.external_id = pp.external_id
      where pp.partner_id = p_partner_id
        and pp.status in ('active', 'grace_missing');

      v_drop_ratio := (v_active_before - v_matched_active)::numeric / v_active_before::numeric;
      if v_drop_ratio > p_abort_drop_ratio then
        v_reason := pg_catalog.format(
          'Sudden active drop ratio %s exceeds threshold %s (%s -> %s matched)',
          pg_catalog.round(v_drop_ratio, 2)::text,
          pg_catalog.round(p_abort_drop_ratio, 2)::text,
          v_active_before,
          v_matched_active
        );
      end if;
    end if;
  end if;

  if v_reason is not null then
    update internal.feed_runs
    set status = 'aborted_threshold',
        abort_reason = v_reason,
        finished_at = pg_catalog.now()
    where id = p_run_id;

    return query
    select 'aborted_threshold'::text, 0, 0, 0, 0, 0, v_reason;
    return;
  end if;

  with upserted as (
    insert into public.partner_products (
      partner_id,
      external_id,
      gtin,
      title_i18n,
      category,
      currency,
      price_cents,
      countries_available,
      content_hash,
      status,
      missing_streak,
      last_seen_at,
      updated_at
    )
    select
      p_partner_id,
      st.external_id,
      st.gtin,
      st.title_i18n,
      st.category,
      st.currency,
      st.price_cents,
      st.countries_available,
      st.content_hash,
      'active',
      0,
      pg_catalog.now(),
      pg_catalog.now()
    from internal.feed_staging st
    where st.run_id = p_run_id
    on conflict (partner_id, external_id) do update
      set gtin = excluded.gtin,
          title_i18n = excluded.title_i18n,
          category = excluded.category,
          currency = excluded.currency,
          price_cents = excluded.price_cents,
          countries_available = excluded.countries_available,
          content_hash = excluded.content_hash,
          status = 'active',
          missing_streak = 0,
          last_seen_at = pg_catalog.now(),
          updated_at = pg_catalog.now()
      where public.partner_products.content_hash is distinct from excluded.content_hash
         or public.partner_products.status is distinct from 'active'
         or public.partner_products.missing_streak <> 0
    returning (xmax = 0) as is_insert
  )
  select
    pg_catalog.count(*) filter (where is_insert)::integer,
    pg_catalog.count(*) filter (where not is_insert)::integer
  into v_inserted, v_updated
  from upserted;

  -- Touch last_seen_at for unchanged staged items without creating unnecessary content churn.
  update public.partner_products pp
  set last_seen_at = pg_catalog.now()
  from internal.feed_staging st
  where st.run_id = p_run_id
    and pp.partner_id = p_partner_id
    and pp.external_id = st.external_id
    and pp.content_hash = st.content_hash
    and pp.status = 'active'
    and pp.missing_streak = 0;

  v_unchanged := greatest(v_staged_count - v_inserted - v_updated, 0);

  with missed as (
    update public.partner_products pp
    set missing_streak = pp.missing_streak + 1,
        status = case
          when (pp.missing_streak + 1) >= p_grace_misses then 'archived'
          else 'grace_missing'
        end,
        updated_at = pg_catalog.now()
    where pp.partner_id = p_partner_id
      and pp.status in ('active', 'grace_missing')
      and not exists (
        select 1
        from internal.feed_staging st
        where st.run_id = p_run_id
          and st.external_id = pp.external_id
      )
    returning status
  )
  select
    pg_catalog.count(*) filter (where status = 'grace_missing')::integer,
    pg_catalog.count(*) filter (where status = 'archived')::integer
  into v_grace, v_archived
  from missed;

  update internal.feed_runs
  set status = case when v_is_replay then 'replayed' else 'succeeded' end,
      valid_rows = v_staged_count,
      inserted_rows = v_inserted,
      updated_rows = v_updated,
      unchanged_rows = v_unchanged,
      grace_missing_rows = v_grace,
      archived_rows = v_archived,
      finished_at = pg_catalog.now()
  where id = p_run_id;

  return query
  select
    (select status from internal.feed_runs where id = p_run_id),
    v_inserted,
    v_updated,
    v_unchanged,
    v_grace,
    v_archived,
    null::text;
end;
$$;
