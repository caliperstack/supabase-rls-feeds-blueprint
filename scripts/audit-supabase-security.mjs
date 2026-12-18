#!/usr/bin/env node
/**
 * Supabase Pre-Launch Security Auditor
 *
 * Audits SQL migrations and client/edge source files for common Supabase / RLS vulnerabilities:
 *  1. Tables created in `public` without `ENABLE ROW LEVEL SECURITY`.
 *  2. Exposed `public` views created without `security_invoker = true`.
 *  3. `SECURITY DEFINER` functions missing `SET search_path = ''` (or callable by anon/authenticated).
 *  4. Policies using `user_metadata` (editable by end users) instead of `app_metadata`.
 *  5. Overly permissive `USING (true)` / `WITH CHECK (true)` policies or `INSERT/UPDATE/ALL` without `WITH CHECK`.
 *  6. Unwrapped `auth.uid()` / `auth.jwt()` calls inside policies (prefer `(select auth.uid())` initPlan caching).
 *  7. Privileged `service_role` tokens or secrets referenced inside client-facing `EXPO_PUBLIC_*` / `NEXT_PUBLIC_*` code.
 *
 * Optionally connects to live Postgres (`--db-url`) to verify live catalog state (`pg_tables`, `pg_views`, `pg_policies`).
 */

import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const DEFAULT_ROOT = path.resolve(import.meta.dirname, "..");

function walkFiles(dirPath, exts) {
  if (!fs.existsSync(dirPath)) return [];
  const out = [];
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name === ".git" || entry.name === ".temp") continue;
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full, exts));
    } else if (exts.some((ext) => entry.name.endsWith(ext))) {
      out.push(full);
    }
  }
  return out.sort();
}

function stripSqlComments(sql) {
  return sql
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/--[^\n]*/g, " ");
}

export function auditSqlText(sqlText, label = "migration.sql") {
  const findings = [];
  const clean = stripSqlComments(sqlText);

  // 1. Public tables vs RLS enablement
  const createdPublicTables = new Set();
  const rlsEnabledTables = new Set();

  for (const m of clean.matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?public\.([a-z0-9_]+)/gi)) {
    createdPublicTables.add(m[1].toLowerCase());
  }
  for (const m of clean.matchAll(/alter\s+table\s+(?:only\s+)?public\.([a-z0-9_]+)\s+enable\s+row\s+level\s+security/gi)) {
    rlsEnabledTables.add(m[1].toLowerCase());
  }
  for (const tbl of createdPublicTables) {
    if (!rlsEnabledTables.has(tbl)) {
      findings.push({
        severity: "ERROR",
        code: "PUBLIC_TABLE_NO_RLS",
        file: label,
        detail: `Table public.${tbl} is created without ALTER TABLE public.${tbl} ENABLE ROW LEVEL SECURITY`,
      });
    }
  }

  // 2. Public views must specify security_invoker = true
  for (const m of clean.matchAll(/create\s+(?:or\s+replace\s+)?view\s+public\.([a-z0-9_]+)([\s\S]{0,250}?)\bas\b/gi)) {
    const viewName = m[1];
    const header = m[2] || "";
    if (!/security_invoker\s*=\s*true/i.test(header)) {
      findings.push({
        severity: "ERROR",
        code: "VIEW_WITHOUT_SECURITY_INVOKER",
        file: label,
        detail: `View public.${viewName} omits WITH (security_invoker = true) and risks bypassing underlying RLS`,
      });
    }
  }

  // 3. SECURITY DEFINER functions must lock search_path to '' (empty string) anywhere in function attrs
  const fnRe = /create\s+(?:or\s+replace\s+)?function\s+([a-z0-9_.]+)\s*\([^)]*\)([\s\S]*?);/gi;
  for (const m of clean.matchAll(fnRe)) {
    const fnName = m[1];
    const bodyAndAttrs = m[2] || "";
    if (/security\s+definer/i.test(bodyAndAttrs) && !/set\s+search_path\s*=\s*(?:''|"")/i.test(bodyAndAttrs)) {
      findings.push({
        severity: "ERROR",
        code: "DEFINER_UNSAFE_SEARCH_PATH",
        file: label,
        detail: `SECURITY DEFINER function ${fnName} is missing SET search_path = ''`,
      });
    }
  }

  // 4. Policy checks: user_metadata, USING(true), missing WITH CHECK, unwrapped auth.uid()
  const policyRe = /create\s+policy\s+([a-z0-9_]+)\s+on\s+([a-z0-9_.]+)([\s\S]*?);/gi;
  for (const m of clean.matchAll(policyRe)) {
    const polName = m[1];
    const target = m[2];
    const body = m[3] || "";

    if (/\buser_metadata\b/i.test(body)) {
      findings.push({
        severity: "ERROR",
        code: "POLICY_USES_USER_METADATA",
        file: label,
        detail: `Policy ${polName} on ${target} references user-editable user_metadata; use app_metadata instead`,
      });
    }

    if (/\b(?:using|with\s+check)\s*\(\s*true\s*\)/i.test(body)) {
      findings.push({
        severity: "ERROR",
        code: "POLICY_PERMISSIVE_TRUE",
        file: label,
        detail: `Policy ${polName} on ${target} uses unrestricted boolean literal (true)`,
      });
    }

    const isMutating = /\bfor\s+(?:insert|update|all)\b/i.test(body) || !/\bfor\s+(?:select|delete)\b/i.test(body);
    if (isMutating && !/\bwith\s+check\b/i.test(body)) {
      findings.push({
        severity: "ERROR",
        code: "POLICY_MISSING_WITH_CHECK",
        file: label,
        detail: `Mutating policy ${polName} on ${target} is missing explicit WITH CHECK (...)`,
      });
    }

    // Warn/error if auth.uid() or auth.jwt() appears without preceding `(select `
    const strippedWrapped = body.replace(/\(\s*select\s+auth\.(?:uid|jwt)\(\)\s*\)/gi, "");
    if (/\bauth\.(?:uid|jwt)\s*\(/i.test(strippedWrapped)) {
      findings.push({
        severity: "WARN",
        code: "POLICY_UNWRAPPED_AUTH_FN",
        file: label,
        detail: `Policy ${polName} on ${target} calls auth.uid()/auth.jwt() directly; wrap as (select auth.uid()) for initPlan caching`,
      });
    }
  }

  return findings;
}

export function auditClientSource(sourceText, label = "client.ts") {
  const findings = [];
  const patterns = [
    {
      code: "CLIENT_SERVICE_ROLE_LEAK",
      re: /(?:EXPO_PUBLIC_|NEXT_PUBLIC_|VITE_)[A-Z0-9_]*SERVICE_ROLE/i,
      detail: "Privileged service_role variable exposed under public client env prefix",
    },
    {
      code: "CLIENT_SERVICE_ROLE_FALLBACK",
      re: /(?:EXPO_PUBLIC_|NEXT_PUBLIC_|VITE_).{0,120}SUPABASE_SERVICE_ROLE_KEY/i,
      detail: "Client bundle code references SUPABASE_SERVICE_ROLE_KEY",
    },
    {
      code: "HARDCODED_JWT_SECRET",
      re: /eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}/,
      detail: "Hardcoded JWT token committed in source file",
    },
  ];
  for (const p of patterns) {
    if (p.re.test(sourceText)) {
      findings.push({
        severity: "ERROR",
        code: p.code,
        file: label,
        detail: p.detail,
      });
    }
  }
  return findings;
}

export function auditRepository(rootDir = DEFAULT_ROOT) {
  const migrationsDir = path.join(rootDir, "supabase", "migrations");
  const sqlFiles = walkFiles(migrationsDir, [".sql"]);
  const combinedSql = sqlFiles.map((f) => fs.readFileSync(f, "utf8")).join("\n\n");
  const sqlFindings = auditSqlText(combinedSql, path.relative(rootDir, migrationsDir));

  const codeFindings = [];
  for (const dirName of ["src", "scripts", "supabase/functions"]) {
    const dir = path.join(rootDir, dirName);
    for (const file of walkFiles(dir, [".js", ".mjs", ".ts", ".tsx"])) {
      if (path.basename(file) === "audit-supabase-security.mjs") continue;
      codeFindings.push(...auditClientSource(fs.readFileSync(file, "utf8"), path.relative(rootDir, file)));
    }
  }
  return {
    sqlFilesCount: sqlFiles.length,
    findings: [...sqlFindings, ...codeFindings],
  };
}

export async function auditLiveDatabase(dbUrl) {
  const { default: pg } = await import("pg");
  const client = new pg.Client({ connectionString: dbUrl });
  await client.connect();
  const findings = [];
  try {
    const { rows: noRls } = await client.query(`
      select tablename
      from pg_catalog.pg_tables
      where schemaname = 'public'
        and rowsecurity = false
      order by tablename
    `);
    for (const r of noRls) {
      findings.push({
        severity: "ERROR",
        code: "LIVE_PUBLIC_TABLE_NO_RLS",
        file: "live-db",
        detail: `Live table public.${r.tablename} has rowsecurity = false`,
      });
    }

    const { rows: badViews } = await client.query(`
      select c.relname as viewname
      from pg_catalog.pg_class c
      join pg_catalog.pg_namespace n on n.oid = c.relnamespace
      where n.nspname = 'public'
        and c.relkind = 'v'
        and not exists (
          select 1
          from unnest(coalesce(c.reloptions, array[]::text[])) opt
          where opt = 'security_invoker=true'
        )
    `);
    for (const r of badViews) {
      findings.push({
        severity: "ERROR",
        code: "LIVE_VIEW_NO_SECURITY_INVOKER",
        file: "live-db",
        detail: `Live view public.${r.viewname} lacks security_invoker=true`,
      });
    }

    const { rows: internalPrivs } = await client.query(`
      select r.role_name
      from (values ('anon'), ('authenticated')) as r(role_name)
      where pg_catalog.has_schema_privilege(r.role_name, 'internal', 'USAGE')
    `);
    for (const r of internalPrivs) {
      findings.push({
        severity: "ERROR",
        code: "LIVE_INTERNAL_SCHEMA_EXPOSED",
        file: "live-db",
        detail: `Schema internal grants USAGE to ${r.role_name}`,
      });
    }

    const { rows: definerFns } = await client.query(`
      select
        n.nspname || '.' || p.proname as fn_name,
        p.proconfig,
        pg_catalog.has_function_privilege('anon', p.oid, 'EXECUTE') as anon_exec,
        pg_catalog.has_function_privilege('authenticated', p.oid, 'EXECUTE') as auth_exec
      from pg_catalog.pg_proc p
      join pg_catalog.pg_namespace n on n.oid = p.pronamespace
      where n.nspname in ('public', 'internal')
        and p.prosecdef = true
    `);
    for (const fn of definerFns) {
      const hasEmptyPath = Array.isArray(fn.proconfig) && fn.proconfig.some((c) => /^search_path=(?:""|''|)$/.test(c));
      if (!hasEmptyPath) {
        findings.push({
          severity: "ERROR",
          code: "LIVE_DEFINER_UNSAFE_SEARCH_PATH",
          file: "live-db",
          detail: `SECURITY DEFINER function ${fn.fn_name} lacks SET search_path = ''`,
        });
      }
      if (fn.anon_exec || fn.auth_exec) {
        findings.push({
          severity: "ERROR",
          code: "LIVE_DEFINER_PUBLIC_EXECUTE",
          file: "live-db",
          detail: `SECURITY DEFINER function ${fn.fn_name} grants EXECUTE to anon/authenticated`,
        });
      }
    }

    const { rows: livePolicies } = await client.query(`
      select schemaname, tablename, policyname, cmd, qual, with_check
      from pg_catalog.pg_policies
      where schemaname = 'public'
    `);
    for (const pol of livePolicies) {
      const expr = `${pol.qual || ""} ${pol.with_check || ""}`;
      if (/\buser_metadata\b/i.test(expr)) {
        findings.push({
          severity: "ERROR",
          code: "LIVE_POLICY_USER_METADATA",
          file: "live-db",
          detail: `Live policy ${pol.policyname} on ${pol.tablename} references user_metadata`,
        });
      }
      if (/^\s*true\s*$/i.test(pol.qual || "") || /^\s*true\s*$/i.test(pol.with_check || "")) {
        findings.push({
          severity: "ERROR",
          code: "LIVE_POLICY_PERMISSIVE_TRUE",
          file: "live-db",
          detail: `Live policy ${pol.policyname} on ${pol.tablename} evaluates to literal true`,
        });
      }
      if (["INSERT", "UPDATE", "ALL"].includes(pol.cmd) && !pol.with_check) {
        findings.push({
          severity: "ERROR",
          code: "LIVE_POLICY_MISSING_WITH_CHECK",
          file: "live-db",
          detail: `Live mutating policy ${pol.policyname} on ${pol.tablename} (${pol.cmd}) omits WITH CHECK`,
        });
      }
    }
  } finally {
    await client.end();
  }
  return findings;
}

async function main() {
  const args = process.argv.slice(2);
  const dbFlagIdx = args.indexOf("--db-url");
  const rootFlagIdx = args.indexOf("--root");
  const dbUrl = dbFlagIdx !== -1 ? args[dbFlagIdx + 1] : process.env.SUPABASE_DB_URL;
  const targetRoot = rootFlagIdx !== -1 ? path.resolve(args[rootFlagIdx + 1]) : DEFAULT_ROOT;

  const staticResult = auditRepository(targetRoot);
  let liveFindings = [];
  if (dbUrl) {
    liveFindings = await auditLiveDatabase(dbUrl);
  }

  const allFindings = [...staticResult.findings, ...liveFindings];
  const errors = allFindings.filter((f) => f.severity === "ERROR");
  const warns = allFindings.filter((f) => f.severity === "WARN");

  for (const f of allFindings) {
    console.log(`[${f.severity}] ${f.code} (${f.file}): ${f.detail}`);
  }
  console.log(
    `AUDIT ${errors.length === 0 ? "PASS" : "FAIL"}: ${staticResult.sqlFilesCount} migration(s) checked${
      dbUrl ? " + live Postgres catalog" : ""
    } -> ${errors.length} error(s), ${warns.length} warning(s).`,
  );
  process.exit(errors.length === 0 ? 0 : 1);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error("AUDIT ERROR:", err);
    process.exit(1);
  });
}
