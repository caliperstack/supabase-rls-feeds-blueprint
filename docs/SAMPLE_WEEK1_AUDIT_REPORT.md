# Sample Week-1 Backend & RLS Pre-Launch Audit Report

Reference deliverable illustrating what a Week-1 Supabase backend audit produces before beta launch: automated static/live catalog inspection, concrete exploit paths, prioritized P0/P1 remediations, and executable negative tests.

## Target Reviewed (Reproducible Sample)

Sample intentionally vulnerable starter files live under `examples/vulnerable-starter/`:
- `examples/vulnerable-starter/supabase/migrations/0001_initial.sql`
- `examples/vulnerable-starter/src/supabaseClient.ts`

Reproduce exact scanner output locally:

```bash
node scripts/audit-supabase-security.mjs --root examples/vulnerable-starter
```

Observed tool output:

```text
[ERROR] PUBLIC_TABLE_NO_RLS (supabase/migrations): Table public.user_goals is created without ALTER TABLE public.user_goals ENABLE ROW LEVEL SECURITY
[ERROR] VIEW_WITHOUT_SECURITY_INVOKER (supabase/migrations): View public.v_active_catalog omits WITH (security_invoker = true) and risks bypassing underlying RLS
[ERROR] DEFINER_UNSAFE_SEARCH_PATH (supabase/migrations): SECURITY DEFINER function public.promote_partner is missing SET search_path = ''
[ERROR] POLICY_PERMISSIVE_TRUE (supabase/migrations): Policy open_goals_read on public.user_goals uses unrestricted boolean literal (true)
[ERROR] POLICY_USES_USER_METADATA (supabase/migrations): Policy goals_user_meta_update on public.user_goals references user-editable user_metadata; use app_metadata instead
[ERROR] POLICY_MISSING_WITH_CHECK (supabase/migrations): Mutating policy goals_user_meta_update on public.user_goals is missing explicit WITH CHECK (...)
[WARN] POLICY_UNWRAPPED_AUTH_FN (supabase/migrations): Policy goals_user_meta_update on public.user_goals calls auth.uid()/auth.jwt() directly; wrap as (select auth.uid()) for initPlan caching
[ERROR] CLIENT_SERVICE_ROLE_LEAK (src/supabaseClient.ts): Privileged service_role variable exposed under public client env prefix
[ERROR] CLIENT_SERVICE_ROLE_FALLBACK (src/supabaseClient.ts): Client bundle code references SUPABASE_SERVICE_ROLE_KEY
AUDIT FAIL: 1 migration(s) checked -> 8 error(s), 1 warning(s).
```

---

## Prioritized Findings & Remediations

### P0 — Immediate Security Blockers (Ship-Stoppers)

| ID | Code | Risk & Exploit Path | Required Fix | Regression Gate |
|---|---|---|---|---|
| **P0-1** | `CLIENT_SERVICE_ROLE_LEAK` / `CLIENT_SERVICE_ROLE_FALLBACK` | `EXPO_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` is bundled into client JS/native builds. Anyone extracting the bundle gains full `BYPASSRLS` access across every table and `auth.users`. | Remove `service_role` from all `EXPO_PUBLIC_*` / `NEXT_PUBLIC_*` / `VITE_*` variables and keep privileged tokens strictly in server workers or Edge Function secrets. | `auditClientSource` static gate (`npm run audit:security`) |
| **P0-2** | `PUBLIC_TABLE_NO_RLS` | `public.user_goals` lacks `ENABLE ROW LEVEL SECURITY`. Any holder of the public `anon` key can dump and mutate rows via `/rest/v1/user_goals`. | `ALTER TABLE public.<tbl> ENABLE ROW LEVEL SECURITY; REVOKE ALL ON ALL TABLES IN SCHEMA public FROM public, anon, authenticated;` in the creating migration itself. | `pgTAP` check + `anon` HTTP `401/403` assertion |
| **P0-3** | `POLICY_USES_USER_METADATA` | `goals_user_meta_update` checks `user_metadata ->> 'role'`. Standard authenticated users can self-assign `role: "admin"` via `PUT /auth/v1/user` and escalate privileges. | Authorize strictly from server-managed `app_metadata` (`(select auth.jwt()) -> 'app_metadata' ->> 'role'`) or dedicated `service_role`-only RPCs. | JWT `/auth/v1/user` escalation negative test (`tests/jwt-postgrest.test.mjs`) |
| **P0-4** | `POLICY_PERMISSIVE_TRUE` | `USING (true)` on `open_goals_read` exposes every user's rows to every signed-in caller regardless of ownership. | Scope personal data strictly to `(select auth.uid()) = user_id` and add composite foreign keys where child rows reference parent IDs. | Cross-user `User B -> User A` HTTP read/write denial tests |
| **P0-5** | `DEFINER_UNSAFE_SEARCH_PATH` | `SECURITY DEFINER` function `public.promote_partner` omits `SET search_path = ''` and inherits default `EXECUTE` for `PUBLIC`/`anon`/`authenticated`, allowing object-shadowing or unauthorized RPC calls. | Add `SET search_path = ''`, qualify every schema object, `REVOKE ALL ... FROM public, anon, authenticated`, and grant `EXECUTE` only to `service_role`. | Live `pg_proc` catalog check (`--db-url`) |

### P1 — Authorization & View Boundaries

| ID | Code | Risk & Exact Fix |
|---|---|---|
| **P1-1** | `VIEW_WITHOUT_SECURITY_INVOKER` | Views created without `WITH (security_invoker = true)` run as view owner and bypass caller RLS. Recreate with `WITH (security_invoker = true)` and test with an active/inactive status filter (`public.catalog_active_products`). |
| **P1-2** | `POLICY_MISSING_WITH_CHECK` | `UPDATE`/`INSERT` policies without `WITH CHECK (...)` permit callers to reassign `user_id` to another tenant or bypass write constraints. Always declare explicit `WITH CHECK` matching ownership rules. |

### P2 — Query Performance at Scale

| ID | Code | Risk & Exact Fix |
|---|---|---|
| **P2-1** | `POLICY_UNWRAPPED_AUTH_FN` | Bare `auth.uid()` / `auth.jwt()` evaluates per row in sequential scans. Wrap as `(select auth.uid())` / `(select auth.jwt())` and index every policy join/owner column (`idx_habits_user_id`, `idx_habit_checkins_user_id`). |

---

## Verified Target Baseline (`supabase/migrations/`)

Running the exact same auditor against the hardened schema in this repository (`supabase/migrations/202612180001` + `0002`) and live Postgres system catalogs passes cleanly with **`0 error(s), 0 warning(s)`** and **`40/40`** automated tests passing across `unit`, `pgTAP`, GoTrue JWT/PostgREST HTTP, FR/CH/BE feed ingestion, and Deno Edge webhook verification.
