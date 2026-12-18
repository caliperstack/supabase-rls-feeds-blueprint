-- Defense-in-depth: enable RLS (without FORCE, 0 policies = default-deny) on all `internal` tables.
-- Schema `internal` is already revoked from `public`, `anon`, and `authenticated` (PostgREST PGRST106).
-- Table owner `postgres` (pg_cron) and `service_role` (BYPASSRLS) retain operational access.

alter table internal.feed_runs enable row level security;
alter table internal.feed_raw_archives enable row level security;
alter table internal.feed_staging enable row level security;
alter table internal.feed_quarantine enable row level security;
alter table internal.feed_leases enable row level security;
alter table internal.partner_webhook_credentials enable row level security;
alter table internal.webhook_deliveries enable row level security;
