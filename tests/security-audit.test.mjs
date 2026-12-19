import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { auditClientSource, auditRepository, auditSqlText } from "../scripts/audit-supabase-security.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");

test("repository migrations and source code pass security audit with 0 errors and 0 warnings", () => {
  const res = auditRepository(ROOT);
  assert.ok(res.sqlFilesCount >= 2);
  assert.deepEqual(res.findings, []);
});

test("auditSqlText catches all 6 common Supabase RLS misconfigurations", () => {
  const vulnerableSql = `
    create table public.leaky_notes (id uuid primary key);
    create view public.leaky_view as select * from public.leaky_notes;
    create function public.bad_fn() returns void language sql security definer as $$ select 1; $$;
    create function public.bad_fn2() returns void language sql security definer set search_path = public as $$ select 1; $$;
    create policy bad_pol_1 on public.leaky_notes for all to authenticated
      using (user_metadata ->> 'role' = 'admin');
    create policy bad_pol_2 on public.leaky_notes for select to authenticated
      using (true);
    create policy bad_pol_3 on public.leaky_notes for update to authenticated
      using (auth.uid() = id);
  `;
  const findings = auditSqlText(vulnerableSql, "bad.sql");
  const codes = new Set(findings.map((f) => f.code));
  assert.ok(codes.has("PUBLIC_TABLE_NO_RLS"));
  assert.ok(codes.has("VIEW_WITHOUT_SECURITY_INVOKER"));
  assert.equal(findings.filter((f) => f.code === "DEFINER_UNSAFE_SEARCH_PATH").length, 2);
  assert.ok(codes.has("POLICY_USES_USER_METADATA"));
  assert.ok(codes.has("POLICY_PERMISSIVE_TRUE"));
  assert.ok(codes.has("POLICY_MISSING_WITH_CHECK"));
  assert.ok(codes.has("POLICY_UNWRAPPED_AUTH_FN"));
});

test("auditClientSource catches leaked service_role env vars and hardcoded JWTs", () => {
  const sampleJwt = ["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "eyJyb2xlIjoic2VydmljZV9yb2xlIn0", "FakeSignatureValue123"].join(".");
  const badTs = [
    "const key = process.env.EXPO_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;",
    `const tok = "${sampleJwt}";`,
  ].join("\n");
  const findings = auditClientSource(badTs, "App.tsx");
  const codes = new Set(findings.map((f) => f.code));
  assert.ok(codes.has("CLIENT_SERVICE_ROLE_LEAK"));
  assert.ok(codes.has("CLIENT_SERVICE_ROLE_FALLBACK"));
  assert.ok(codes.has("HARDCODED_JWT_SECRET"));

  // Modern sb_secret_* caught, while public anon JWT is NOT misclassified as a secret
  const anonJwt = ["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "eyJyb2xlIjoiYW5vbiJ9", "PublicAnonSig123456"].join(".");
  assert.deepEqual(auditClientSource(`const a = "${anonJwt}";`, "anon.ts"), []);
  const sbFindings = auditClientSource('const k = "sb_secret_abcdefghijklmnop1234";', "leak.ts");
  assert.ok(sbFindings.some((f) => f.code === "HARDCODED_SB_SECRET_KEY"));
});

test("auditSqlText tracks ordered RLS/view state, ALTER POLICY, quoted identifiers, and DEFINER grants", () => {
  const bypassSql = `
    create table "public"."orders" (id uuid primary key);
    alter table "public"."orders" enable row level security;
    alter table public.orders disable row level security;
    create view public.v_orders with (security_invoker = true) as select * from public.orders;
    alter view public.v_orders set (security_invoker = false);
    alter policy p_orders on public.orders using (true);
    create function public.admin_exec() returns void language sql security definer set search_path = '' as $$ select 1; $$;
    grant execute on function public.admin_exec() to authenticated;
  `;
  const codes = new Set(auditSqlText(bypassSql, "bypass.sql").map((f) => f.code));
  assert.ok(codes.has("PUBLIC_TABLE_NO_RLS"));
  assert.ok(codes.has("VIEW_WITHOUT_SECURITY_INVOKER"));
  assert.ok(codes.has("POLICY_PERMISSIVE_TRUE"));
  assert.ok(codes.has("DEFINER_PUBLIC_EXECUTE"));
  assert.throws(() => auditRepository("/nonexistent-audit-target-path"), /does not exist/i);

  // Additional edge cases: CREATE ... (no space), DROP+recreate, quoted view option, DO block, body search_path spoof, grant->revoke
  const edgeSql = `
    create table "public"."no_space"(id int);
    create table public.recreated (id int);
    alter table public.recreated enable row level security;
    drop table public.recreated;
    create table public.recreated (id int);
    create view public.v_quoted with (security_invoker = true) as select 1;
    alter view public.v_quoted set (security_invoker = 'false');
    do $$ begin create policy p_do on public.no_space for select using (true); end $$;
    create function public.spoof_path() returns text language sql security definer as $$ select 'set search_path = '''''; $$;
    create function public.revoked_fn() returns void language sql security definer set search_path = '' as $$ select 1; $$;
    grant execute on function public.revoked_fn() to authenticated;
    revoke execute on function public.revoked_fn() from authenticated;
  `;
  const edgeFindings = auditSqlText(edgeSql, "edge.sql");
  const edgeTables = edgeFindings.filter((f) => f.code === "PUBLIC_TABLE_NO_RLS").map((f) => f.detail).join(" ");
  assert.match(edgeTables, /no_space/);
  assert.match(edgeTables, /recreated/);
  assert.ok(edgeFindings.some((f) => f.code === "VIEW_WITHOUT_SECURITY_INVOKER" && f.detail.includes("v_quoted")));
  assert.ok(edgeFindings.some((f) => f.code === "POLICY_PERMISSIVE_TRUE" && f.detail.includes("p_do")));
  assert.ok(edgeFindings.some((f) => f.code === "DEFINER_UNSAFE_SEARCH_PATH" && f.detail.includes("spoof_path")));
  assert.equal(edgeFindings.some((f) => f.code === "DEFINER_PUBLIC_EXECUTE" && f.detail.includes("revoked_fn")), false);
});
