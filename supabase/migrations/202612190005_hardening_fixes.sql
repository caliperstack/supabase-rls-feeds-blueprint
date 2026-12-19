-- Hardening migration:
-- 1. Enforce advisory lock + FOR UPDATE lease validation with clock_timestamp() in lease & merge RPCs.
-- 2. Track optional delivery_key on feed_runs and raw_row_escaped on feed_quarantine for PG-safe Unicode preservation.
-- 3. Preserve last-known-good catalog rows for present-but-quarantined external_ids (p_observed_ids).
-- 4. Compare actual content fields on upsert conflict so manual edits do not drift from content_hash.
-- 5. Allow feed_operator SELECT visibility on inactive partners/products so reactivation works via PostgREST.
-- 6. Revoke global default function EXECUTE from public/anon/authenticated for future functions.
-- 7. Maintain public.profiles.updated_at automatically via BEFORE INSERT OR UPDATE trigger.

alter table internal.feed_runs
  add column if not exists delivery_key text;

create unique index if not exists idx_feed_runs_partner_delivery_key
  on internal.feed_runs (partner_id, delivery_key)
  where delivery_key is not null
    and status in ('succeeded', 'replayed', 'skipped_unchanged');

alter table internal.feed_raw_archives
  add column if not exists raw_payload_b64 text;

alter table internal.feed_quarantine
  add column if not exists raw_row_escaped text;

-- Maintain public.partner_products.updated_at whenever content columns change (including manual operator edits),
-- so the unchanged-checksum shortcut automatically detects and reconciles manual drift.
create or replace function public.touch_partner_products_updated_at()
returns trigger
language plpgsql
security invoker
set search_path = ''
as $$
begin
  if new.gtin is distinct from old.gtin
     or new.title_i18n is distinct from old.title_i18n
     or new.category is distinct from old.category
     or new.currency is distinct from old.currency
     or new.price_cents is distinct from old.price_cents
     or new.countries_available is distinct from old.countries_available then
    new.updated_at := pg_catalog.clock_timestamp();
  end if;
  return new;
end;
$$;

revoke all on function public.touch_partner_products_updated_at() from public, anon, authenticated;

drop trigger if exists trg_partner_products_touch_updated_at on public.partner_products;
create trigger trg_partner_products_touch_updated_at
  before update on public.partner_products
  for each row
  execute function public.touch_partner_products_updated_at();

-- Global default privilege hardening for future functions created by this role.
alter default privileges revoke execute on functions from public, anon, authenticated;

-- Allow feed_operator to view inactive/archived rows for reactivation (catalog_active_products still filters active-only).
do $$
begin
  if not exists (
    select 1 from pg_catalog.pg_policies
    where schemaname = 'public' and tablename = 'partners' and policyname = 'partners_operator_read_all'
  ) then
    create policy partners_operator_read_all
      on public.partners
      for select
      to authenticated
      using (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'feed_operator');
  end if;

  if not exists (
    select 1 from pg_catalog.pg_policies
    where schemaname = 'public' and tablename = 'partner_products' and policyname = 'partner_products_operator_read_all'
  ) then
    create policy partner_products_operator_read_all
      on public.partner_products
      for select
      to authenticated
      using (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'feed_operator');
  end if;
end $$;

-- Server-maintained updated_at trigger for public.profiles.
create or replace function public.touch_profiles_updated_at()
returns trigger
language plpgsql
security invoker
set search_path = ''
as $$
begin
  new.updated_at := pg_catalog.clock_timestamp();
  return new;
end;
$$;

revoke all on function public.touch_profiles_updated_at() from public, anon, authenticated;

drop trigger if exists trg_profiles_touch_updated_at on public.profiles;
create trigger trg_profiles_touch_updated_at
  before insert or update on public.profiles
  for each row
  execute function public.touch_profiles_updated_at();

-- Lease acquisition guarded by per-partner transaction advisory lock + wall-clock expiry check.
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
  v_now timestamptz;
  v_acquired boolean := false;
begin
  if p_partner_id is null or p_lease_token is null or p_ttl_seconds is null or p_ttl_seconds < 1 then
    raise exception 'Invalid lease arguments (partner_id=%, ttl_seconds=%)', p_partner_id, p_ttl_seconds;
  end if;

  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_partner_id::text, 0));
  v_now := pg_catalog.clock_timestamp();

  insert into internal.feed_leases (partner_id, lease_token, acquired_at, expires_at)
  values (
    p_partner_id,
    p_lease_token,
    v_now,
    v_now + pg_catalog.make_interval(secs => p_ttl_seconds)
  )
  on conflict (partner_id) do update
    set lease_token = excluded.lease_token,
        acquired_at = excluded.acquired_at,
        expires_at = excluded.expires_at
    where internal.feed_leases.expires_at <= v_now;

  select (fl.lease_token = p_lease_token)
  into v_acquired
  from internal.feed_leases fl
  where fl.partner_id = p_partner_id;

  return coalesce(v_acquired, false);
end;
$$;

-- Lease release guarded by the same per-partner advisory lock.
create or replace function internal.release_feed_lease(
  p_partner_id uuid,
  p_lease_token uuid
)
returns void
language plpgsql
security invoker
set search_path = ''
as $$
begin
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_partner_id::text, 0));
  delete from internal.feed_leases
  where partner_id = p_partner_id
    and lease_token = p_lease_token;
end;
$$;

-- Helper: lock partner advisory key + lease row FOR UPDATE and validate wall-clock expiry.
create or replace function internal.assert_feed_lease_held(
  p_partner_id uuid,
  p_lease_token uuid
)
returns void
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_expires_at timestamptz;
begin
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_partner_id::text, 0));

  if p_lease_token is null then
    raise exception 'Missing fencing lease token for partner %', p_partner_id;
  end if;

  select fl.expires_at
  into v_expires_at
  from internal.feed_leases fl
  where fl.partner_id = p_partner_id
    and fl.lease_token = p_lease_token
  for update;

  if v_expires_at is null or v_expires_at <= pg_catalog.clock_timestamp() then
    raise exception 'Missing or expired fencing lease for partner %', p_partner_id;
  end if;
end;
$$;

-- Drop old 5-arg signature so callers resolve unambiguously to the hardened 6-arg version.
drop function if exists internal.merge_partner_feed(uuid, uuid, uuid, numeric, integer);

create or replace function internal.merge_partner_feed(
  p_run_id uuid,
  p_partner_id uuid,
  p_lease_token uuid,
  p_abort_drop_ratio numeric default 0.30,
  p_grace_misses integer default 2,
  p_observed_ids text[] default null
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
  v_matched_observed integer := 0;
  v_drop_ratio numeric := 0;
  v_inserted integer := 0;
  v_updated integer := 0;
  v_unchanged integer := 0;
  v_grace integer := 0;
  v_archived integer := 0;
  v_reason text := null;
  v_now timestamptz;
begin
  perform internal.assert_feed_lease_held(p_partner_id, p_lease_token);
  v_now := pg_catalog.clock_timestamp();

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
    if v_staged_count = 0 and coalesce(pg_catalog.cardinality(p_observed_ids), 0) = 0 then
      v_reason := pg_catalog.format(
        'Empty valid staging set against %s live/grace products; aborting before catalog mutation',
        v_active_before
      );
    else
      select pg_catalog.count(*)::integer
      into v_matched_observed
      from public.partner_products pp
      where pp.partner_id = p_partner_id
        and pp.status in ('active', 'grace_missing')
        and (
          exists (
            select 1
            from internal.feed_staging st
            where st.run_id = p_run_id
              and st.external_id = pp.external_id
          )
          or (p_observed_ids is not null and pp.external_id = any(p_observed_ids))
        );

      v_drop_ratio := (v_active_before - v_matched_observed)::numeric / v_active_before::numeric;
      if v_drop_ratio > p_abort_drop_ratio then
        v_reason := pg_catalog.format(
          'Sudden active drop ratio %s exceeds threshold %s (%s -> %s observed)',
          pg_catalog.round(v_drop_ratio, 2)::text,
          pg_catalog.round(p_abort_drop_ratio, 2)::text,
          v_active_before,
          v_matched_observed
        );
      end if;
    end if;
  end if;

  if v_reason is not null then
    update internal.feed_runs
    set status = 'aborted_threshold',
        abort_reason = v_reason,
        finished_at = v_now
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
      v_now,
      v_now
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
          last_seen_at = v_now,
          updated_at = v_now
      where public.partner_products.content_hash is distinct from excluded.content_hash
         or public.partner_products.gtin is distinct from excluded.gtin
         or public.partner_products.title_i18n is distinct from excluded.title_i18n
         or public.partner_products.category is distinct from excluded.category
         or public.partner_products.currency is distinct from excluded.currency
         or public.partner_products.price_cents is distinct from excluded.price_cents
         or public.partner_products.countries_available is distinct from excluded.countries_available
         or public.partner_products.status is distinct from 'active'
         or public.partner_products.missing_streak <> 0
    returning (xmax = 0) as is_insert
  )
  select
    pg_catalog.count(*) filter (where is_insert)::integer,
    pg_catalog.count(*) filter (where not is_insert)::integer
  into v_inserted, v_updated
  from upserted;

  -- Touch last_seen_at for unchanged staged items without creating content churn.
  update public.partner_products pp
  set last_seen_at = v_now
  from internal.feed_staging st
  where st.run_id = p_run_id
    and pp.partner_id = p_partner_id
    and pp.external_id = st.external_id
    and pp.content_hash = st.content_hash
    and pp.gtin is not distinct from st.gtin
    and pp.title_i18n is not distinct from st.title_i18n
    and pp.category is not distinct from st.category
    and pp.currency is not distinct from st.currency
    and pp.price_cents is not distinct from st.price_cents
    and pp.countries_available is not distinct from st.countries_available
    and pp.status = 'active'
    and pp.missing_streak = 0;

  -- Preserve last-known-good rows for quarantined-but-present external_ids by refreshing last_seen_at only.
  if p_observed_ids is not null and pg_catalog.cardinality(p_observed_ids) > 0 then
    update public.partner_products pp
    set last_seen_at = v_now
    where pp.partner_id = p_partner_id
      and pp.status in ('active', 'grace_missing')
      and pp.external_id = any(p_observed_ids)
      and not exists (
        select 1
        from internal.feed_staging st
        where st.run_id = p_run_id
          and st.external_id = pp.external_id
      );
  end if;

  v_unchanged := greatest(v_staged_count - v_inserted - v_updated, 0);

  with missed as (
    update public.partner_products pp
    set missing_streak = pp.missing_streak + 1,
        status = case
          when (pp.missing_streak + 1) >= p_grace_misses then 'archived'
          else 'grace_missing'
        end,
        updated_at = v_now
    where pp.partner_id = p_partner_id
      and pp.status in ('active', 'grace_missing')
      and not exists (
        select 1
        from internal.feed_staging st
        where st.run_id = p_run_id
          and st.external_id = pp.external_id
      )
      and (p_observed_ids is null or not exists (
        select 1
        from pg_catalog.unnest(p_observed_ids) as obs(id)
        where obs.id = pp.external_id
      ))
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
      finished_at = pg_catalog.clock_timestamp()
  where id = p_run_id;

  return query
  select
    (select fr.status from internal.feed_runs fr where fr.id = p_run_id),
    v_inserted,
    v_updated,
    v_unchanged,
    v_grace,
    v_archived,
    null::text;
end;
$$;

revoke all on all functions in schema internal from public, anon, authenticated;
grant execute on all functions in schema internal to service_role;
