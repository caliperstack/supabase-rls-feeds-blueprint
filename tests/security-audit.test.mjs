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
});
