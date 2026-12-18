# Supabase RLS, Security Audit & FR/CH/BE Partner Feed Blueprint

[![CI](https://github.com/caliperstack/supabase-rls-feeds-blueprint/actions/workflows/ci.yml/badge.svg)](https://github.com/caliperstack/supabase-rls-feeds-blueprint/actions/workflows/ci.yml)

Reference implementation for multi-tenant consumer apps on Supabase (`Postgres 17`, `GoTrue Auth`, `PostgREST`, `Kong`, `Deno Edge Runtime`) paired with an idempotent FR/CH/BE partner product feed pipeline.

Designed to prevent common vulnerabilities and operational bugs in early-stage Supabase backends before launch: missing RLS on exposed tables, `user_metadata` privilege escalation, `SECURITY DEFINER` search-path hijacking, non-invoker views bypassing row policies, client-bundle `service_role` leaks, brittle row-by-row catalog syncs, and silent catalog drops on truncated vendor files.

## Architecture Overview

1. **Consumer Schema (`public`)**
   - `public.profiles` — owner-scoped user profile (`locale` in `fr/de/nl/it/en`, `country` in `FR/CH/BE`).
   - `public.habits` — owner-scoped habits with composite uniqueness `(id, user_id)`.
   - `public.habit_checkins` — owner-scoped check-ins bound by composite FK `(habit_id, user_id) -> public.habits (id, user_id)` so a client can never attach a check-in to another user's habit UUID.
   - `public.partners` & `public.partner_products` — catalog tables allowing authenticated reads **only** on active products of active partners; `INSERT` / `UPDATE` (never cascading `DELETE`) restricted to `service_role` or operator JWTs carrying server-signed `app_metadata.role = 'feed_operator'`.
   - `public.catalog_active_products` — `WITH (security_invoker = true)` view enforcing caller RLS while filtering out `grace_missing` and `archived` SKUs.

2. **Private Operational Schema (`internal`)**
   - Completely revoked from `public`, `anon`, and `authenticated` (excluded from PostgREST `api.schemas`).
   - `internal.feed_runs`, `internal.feed_raw_archives`, `internal.feed_staging`, `internal.feed_quarantine`, `internal.feed_leases`, `internal.partner_webhook_credentials`, and `internal.webhook_deliveries`.
   - `internal.acquire_feed_lease`, `internal.release_feed_lease`, and `internal.merge_partner_feed` use transaction-scoped `pg_advisory_xact_lock`, fencing-token lease verification, `FOR UPDATE` run-state enforcement, and `SET search_path = ''`.

3. **Edge Webhook Receiver (`supabase/functions/ingest-partner-feed/index.ts`)**
   - Validates `Content-Type` (`application/json`, `text/csv`, `application/csv`) and enforces a `2 MB` streaming byte cap **before** full payload buffering.
   - Verifies per-partner HMAC-SHA256 (`X-Partner-Signature: sha256=<hex>`) over raw payload bytes (`${ts}.${slug}.${raw_bytes}`) using credentials stored in `internal.partner_webhook_credentials` (fetched via `service_role`-only RPC).
   - Enforces a strict numeric timestamp window (`±300s`), rejects non-UTF-8 payloads, deduplicates signed deliveries in `internal.webhook_deliveries` (`409 Conflict` on replay), and atomically persists `internal.feed_runs` (`status = 'queued'`) + `internal.feed_raw_archives` before returning `202 Accepted`.

4. **FR/CH/BE Feed Pipeline (`src/feed-normalizer.mjs`, `src/feed-importer.mjs`)**
   - Strips UTF-8 BOM, NFC-normalizes strings, rejects `\uFFFD` encoding corruption, and handles quoted `;`/`,` CSV exports (including bare inch marks such as `24"` inside unquoted cells) or JSON feeds.
   - Normalizes European & Swiss price strings (`"14,90"`, `"1 250,50"`, `"1'250.50"`, `"1.250,05"`) via exact integer string arithmetic into `int4` cents; rejects scientific notation, ambiguous mixed punctuation (`"1,2.3"`), negative numbers, booleans, and overflows.
   - Accepts `gtin` strictly as text (`0123456789012`), rejecting numeric JSON GTINs so leading zeros are never lost, and verifies GS1 check digits (`GTIN-8/12/13/14`).
   - Persists committed `feed_runs` + `feed_raw_archives` records prior to transactional merge so failures retain full forensics; isolates malformed rows in `internal.feed_quarantine`.
   - Protects live catalogs via latest-run checksum short-circuiting (supporting `A -> B -> A` reversions), concurrent partner leases + transaction fencing, `> 30%` live/grace drop circuit breaking (`aborted_threshold`), missing-SKU grace periods (`grace_missing` -> `archived`), bounded HTTP retries with backoff/jitter (`fetchWithBackoff`), and archive replay (`replayArchivedFeedRun`).

## Actor × Action × Resource Matrix

| Actor / Role | Consumer (`profiles`, `habits`, `habit_checkins`) | Partner Catalog (`partners`, `partner_products`) | View (`catalog_active_products`) | Operational Schema (`internal.*`) |
|---|---|---|---|---|
| `anon` (unauthenticated) | Denied (`0` grants) | Denied (`0` grants) | Denied (`0` grants) | Denied (`0` grants) |
| `authenticated` (standard user JWT) | Owner CRUD only (`(select auth.uid()) = user_id` + composite FK) | Read `active` rows of `is_active` partners only; writes denied | Read allowed (`security_invoker = true`) | Denied (`0` grants; PostgREST profile rejected) |
| `authenticated` (`user_metadata.role = 'feed_operator'`) | Owner CRUD only | Writes **denied** (`user_metadata` ignored) | Read allowed | Denied (`0` grants) |
| `authenticated` (`app_metadata.role = 'feed_operator'`) | Owner CRUD only | Read active + `INSERT`/`UPDATE` only (`DELETE` denied) | Read allowed | Denied (`0` grants) |
| `service_role` (server / cron / Edge backend) | Full server access | Full server access | Full server access | Full access via `service_role` / scoped RPCs |

## Pre-Launch Security Guard (`scripts/audit-supabase-security.mjs`)

Runs pattern-based checks across SQL migrations and server/Edge sources, plus live PostgreSQL system catalog queries (`--db-url`) against `pg_tables`, `pg_views`, `pg_proc`, `pg_policies`, and `pg_catalog.has_schema_privilege`:
- Blocks `public` tables missing `ENABLE ROW LEVEL SECURITY`.
- Blocks `public` views missing `WITH (security_invoker = true)`.
- Blocks `SECURITY DEFINER` functions missing `SET search_path = ''` or callable by `anon` / `authenticated`.
- Blocks RLS policies referencing user-editable `user_metadata` instead of `app_metadata`.
- Blocks permissive `USING (true)` / `WITH CHECK (true)` rules and mutating policies omitting `WITH CHECK`.
- Flags bare `auth.uid()` / `auth.jwt()` calls without `(select auth.uid())` initPlan wrapping.
- Blocks `service_role` env variables (`EXPO_PUBLIC_*`, `NEXT_PUBLIC_*`, `VITE_*`) or committed JWTs in source files.

## Quickstart & Verification

```bash
npm install

# 1. Static security audit + unit tests (offline, zero DB needed)
npm run audit:security
npm run test:unit

# 2. Boot local Supabase stack (Postgres 17 + GoTrue Auth + PostgREST + Kong + Edge Runtime)
npx supabase start -x postgres-meta -x imgproxy -x logflare -x vector -x supavisor
npx supabase db reset --yes

# 3. Live Postgres catalog audit, pgTAP RLS suite, HTTP JWT tests, feed integration & Edge HMAC tests
export SUPABASE_DB_URL="$(npx supabase status -o env | awk -F= '/^DB_URL=/{gsub(/"/,"",$2); print $2}')"
node scripts/audit-supabase-security.mjs --db-url "$SUPABASE_DB_URL"
npm run test:db
npm run test:integration
npm run test:edge
```

## Sample Week-1 Security Audit Deliverable

See [docs/SAMPLE_WEEK1_AUDIT_REPORT.md](docs/SAMPLE_WEEK1_AUDIT_REPORT.md) for a reproducible Week-1 audit report generated by running the auditor against `examples/vulnerable-starter/`:

```bash
node scripts/audit-supabase-security.mjs --root examples/vulnerable-starter
```

## Live Hosted Verification (`examples/live-cloud-smoke.mjs`)

To run black-box RLS, `user_metadata` escalation, `internal` schema isolation, and active catalog checks against a live hosted Supabase project:

```bash
DEMO_USER_A_EMAIL=alice@yourdomain.com DEMO_USER_A_PASS='StrongPass#2026!' \
DEMO_USER_B_EMAIL=bob@yourdomain.com   DEMO_USER_B_PASS='StrongPass#2026!' \
node examples/live-cloud-smoke.mjs https://<project-ref>.supabase.co <publishable_or_anon_key>
```

See `.env.example` for server-side environment variables. Note that `supabase/config.jsonc` configures a local dev/test environment (local confirmations disabled for automated signup tests; enable confirmations and tighten password complexity for hosted production). Never commit `.env` or expose `SUPABASE_SERVICE_ROLE_KEY` in client bundles.

## License

MIT
