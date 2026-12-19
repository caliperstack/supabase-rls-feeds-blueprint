#!/usr/bin/env node
/**
 * Supabase Pre-Launch Security Auditor
 *
 * Audits SQL migrations and client/edge source files for common Supabase / RLS vulnerabilities:
 *  1. Tables created in `public` without final `ENABLE ROW LEVEL SECURITY` state.
 *  2. Exposed `public` views created without `security_invoker = true` (or altered back to false).
 *  3. `SECURITY DEFINER` functions missing `SET search_path = ''` (or granted EXECUTE to anon/authenticated/public).
 *  4. Policies (CREATE/ALTER) using `user_metadata` instead of `app_metadata`.
 *  5. Overly permissive `USING (true)` / `WITH CHECK (true)` policies or `INSERT/UPDATE/ALL` without `WITH CHECK`.
 *  6. Unwrapped `auth.uid()` / `auth.jwt()` calls inside policies (prefer `(select auth.uid())` initPlan caching).
 *  7. Privileged `service_role` tokens, `sb_secret_*` keys, or service-role JWTs referenced inside client-facing code.
 *
 * Optionally connects to live Postgres (`--db-url`) to verify live catalog state (`pg_tables`, `pg_views`, `pg_policies`).
 */

import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const DEFAULT_ROOT = path.resolve(import.meta.dirname, "..");
const CLIENT_SCAN_DIRS = ["src", "app", "pages", "apps", "components", "lib", "scripts", "supabase/functions", "dist", "build", ".next/static"];
const CLIENT_SCAN_EXTS = [".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx"];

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

/**
 * Splits SQL text into top-level statements separated by `;` outside single quotes,
 * double quotes, and dollar-quoted blocks (`$$...$$` or `$tag$...$tag$`).
 */
function splitSqlStatements(sql) {
  const stmts = [];
  let buf = "";
  let inSingle = false;
  let inDouble = false;
  let dollarTag = null;

  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    if (dollarTag) {
      if (sql.startsWith(dollarTag, i)) {
        buf += dollarTag;
        i += dollarTag.length - 1;
        dollarTag = null;
      } else {
        buf += ch;
      }
      continue;
    }
    if (inSingle) {
      buf += ch;
      if (ch === "'" && sql[i + 1] === "'") {
        buf += sql[i + 1];
        i++;
      } else if (ch === "'") {
        inSingle = false;
      }
      continue;
    }
    if (inDouble) {
      buf += ch;
      if (ch === '"' && sql[i + 1] === '"') {
        buf += sql[i + 1];
        i++;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      buf += ch;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      buf += ch;
      continue;
    }
    if (ch === "$") {
      const m = /^\$[A-Za-z_][A-Za-z0-9_]*\$|^\$\$/.exec(sql.slice(i));
      if (m) {
        dollarTag = m[0];
        buf += dollarTag;
        i += dollarTag.length - 1;
        continue;
      }
    }
    if (ch === ";") {
      const trimmed = buf.trim();
      if (trimmed) stmts.push(trimmed);
      buf = "";
    } else {
      buf += ch;
    }
  }
  const trimmed = buf.trim();
  if (trimmed) stmts.push(trimmed);
  return stmts;
}

/** Replaces single-quoted literals and dollar-quoted bodies with empty markers for DDL keyword scanning. */
function blankSqlLiterals(stmt) {
  let out = "";
  let inSingle = false;
  let dollarTag = null;
  for (let i = 0; i < stmt.length; i++) {
    const ch = stmt[i];
    if (dollarTag) {
      if (stmt.startsWith(dollarTag, i)) {
        out += dollarTag;
        i += dollarTag.length - 1;
        dollarTag = null;
      } else {
        out += " ";
      }
      continue;
    }
    if (inSingle) {
      if (ch === "'" && stmt[i + 1] === "'") {
        out += "  ";
        i++;
      } else if (ch === "'") {
        out += "'";
        inSingle = false;
      } else {
        out += " ";
      }
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      out += "'";
      continue;
    }
    if (ch === "$") {
      const m = /^\$[A-Za-z_][A-Za-z0-9_]*\$|^\$\$/.exec(stmt.slice(i));
      if (m) {
        dollarTag = m[0];
        out += dollarTag;
        i += dollarTag.length - 1;
        continue;
      }
    }
    out += ch;
  }
  return out;
}

function normalizeIdentifier(rawIdent, defaultSchema = "public") {
  const parts = rawIdent
    .split(/\s*\.\s*/)
    .map((p) => p.trim().replace(/^"|"$/g, "").replace(/""/g, '"').toLowerCase());
  if (parts.length === 1) return { schema: defaultSchema, name: parts[0] };
  return { schema: parts[0], name: parts[1] };
}

function decodeJwtRole(token) {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const payloadJson = Buffer.from(parts[1], "base64url").toString("utf8");
    const payload = JSON.parse(payloadJson);
    return typeof payload?.role === "string" ? payload.role : null;
  } catch {
    return null;
  }
}

function extractDollarQuotedBody(stmt) {
  const m = /(\$[A-Za-z_][A-Za-z0-9_]*\$|\$\$)([\s\S]*)\1/.exec(stmt);
  return m ? m[2] : null;
}

export function auditSqlText(sqlText, label = "migration.sql") {
  const findings = [];
  const clean = stripSqlComments(sqlText);
  const statements = splitSqlStatements(clean);

  // Ordered table/view/function lifecycle & effective security state across migrations
  const publicTablesRls = new Map(); // name -> boolean
  const publicViewsInvoker = new Map(); // name -> boolean
  const definerFunctions = new Map(); // schema.name -> { definer: boolean, searchPathOk: boolean }
  const publicExecGrants = new Set(); // schema.name granted EXECUTE to public/anon/authenticated
  const schemaWideExecGrants = new Set(); // schema names with bulk GRANT EXECUTE ON ALL FUNCTIONS
  const identPat = `(?:"(?:[^"]|"")+"|[a-z0-9_]+)(?:\\s*\\.\\s*(?:"(?:[^"]|"")+"|[a-z0-9_]+))?`;

  for (const stmt of statements) {
    const ddlOnly = blankSqlLiterals(stmt);

    // 0. Inspect procedural DO $$...$$ blocks recursively so embedded DDL/policies cannot hide
    if (/^do\b/i.test(ddlOnly)) {
      const doBody = extractDollarQuotedBody(stmt);
      if (doBody && /\b(?:create|alter|drop|grant|revoke)\b/i.test(doBody)) {
        const unwrappedBody = doBody
          .replace(/(^|;)\s*(?:begin|declare[\s\S]*?begin|if\b[\s\S]*?\bthen|else|elsif\b[\s\S]*?\bthen)\s+/gi, "$1 ")
          .replace(/\bend\s+if\b/gi, "");
        findings.push(...auditSqlText(unwrappedBody, `${label} (DO block)`));
      }
      continue;
    }

    // 1. CREATE / DROP / ALTER TABLE ... ENABLE|DISABLE ROW LEVEL SECURITY
    const createTableMatch = new RegExp(`^create\\s+(?:global\\s+|local\\s+|unlogged\\s+)?table\\s+(?:if\\s+not\\s+exists\\s+)?(${identPat})(?![a-z0-9_"])`, "i").exec(ddlOnly);
    if (createTableMatch) {
      const { schema, name } = normalizeIdentifier(createTableMatch[1]);
      if (schema === "public") {
        if (!/if\s+not\s+exists/i.test(ddlOnly) || !publicTablesRls.has(name)) {
          publicTablesRls.set(name, false);
        }
      }
      continue;
    }

    const dropTableMatch = new RegExp(`^drop\\s+table\\s+(?:if\\s+exists\\s+)?(${identPat})(?![a-z0-9_"])`, "i").exec(ddlOnly);
    if (dropTableMatch) {
      const { schema, name } = normalizeIdentifier(dropTableMatch[1]);
      if (schema === "public") publicTablesRls.delete(name);
      continue;
    }

    const rlsToggleMatch = new RegExp(`^alter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?(${identPat})\\s+(enable|disable)\\s+row\\s+level\\s+security(?![a-z0-9_"])`, "i").exec(ddlOnly);
    if (rlsToggleMatch) {
      const { schema, name } = normalizeIdentifier(rlsToggleMatch[1]);
      if (schema === "public") {
        publicTablesRls.set(name, rlsToggleMatch[2].toLowerCase() === "enable");
      }
      continue;
    }

    // 2. CREATE / DROP / ALTER VIEW security_invoker checks (accepts quoted option values)
    const createViewMatch = new RegExp(`^create\\s+(?:or\\s+replace\\s+)?(?:temp\\s+|temporary\\s+)?view\\s+(${identPat})([\\s\\S]*?)\\bas\\b`, "i").exec(ddlOnly);
    if (createViewMatch) {
      const { schema, name } = normalizeIdentifier(createViewMatch[1]);
      if (schema === "public") {
        const rawHeader = stmt.slice(0, createViewMatch[0].length);
        publicViewsInvoker.set(name, /security_invoker\s*=\s*['"]?(?:true|on|1)['"]?(?![a-z0-9_])/i.test(rawHeader));
      }
      continue;
    }

    const dropViewMatch = new RegExp(`^drop\\s+view\\s+(?:if\\s+exists\\s+)?(${identPat})(?![a-z0-9_"])`, "i").exec(ddlOnly);
    if (dropViewMatch) {
      const { schema, name } = normalizeIdentifier(dropViewMatch[1]);
      if (schema === "public") publicViewsInvoker.delete(name);
      continue;
    }

    const alterViewMatch = new RegExp(`^alter\\s+view\\s+(?:if\\s+exists\\s+)?(${identPat})\\s+(set|reset)\\s*\\(([^)]*)\\)`, "i").exec(stmt);
    if (alterViewMatch) {
      const { schema, name } = normalizeIdentifier(alterViewMatch[1]);
      if (schema === "public") {
        const action = alterViewMatch[2].toLowerCase();
        const opts = alterViewMatch[3] || "";
        if (action === "reset" && /\bsecurity_invoker\b/i.test(opts)) {
          publicViewsInvoker.set(name, false);
        } else if (action === "set" && /security_invoker\s*=\s*['"]?(?:false|off|0)['"]?(?![a-z0-9_])/i.test(opts)) {
          publicViewsInvoker.set(name, false);
        } else if (action === "set" && /security_invoker\s*=\s*['"]?(?:true|on|1)['"]?(?![a-z0-9_])/i.test(opts)) {
          publicViewsInvoker.set(name, true);
        }
      }
      continue;
    }

    // 3. CREATE FUNCTION ... SECURITY DEFINER (inspect attributes outside dollar-quoted body ONLY)
    const createFnMatch = new RegExp(`^create\\s+(?:or\\s+replace\\s+)?function\\s+(${identPat})\\s*\\(`, "i").exec(ddlOnly);
    if (createFnMatch) {
      const { schema, name } = normalizeIdentifier(createFnMatch[1]);
      const fullKey = `${schema}.${name}`;
      const isDefiner = /\bsecurity\s+definer\b/i.test(ddlOnly);
      if (isDefiner) {
        // Strip dollar-quoted bodies completely from raw stmt so body text cannot satisfy SET search_path
        const attrOnly = stmt.replace(/(\$[A-Za-z_][A-Za-z0-9_]*\$|\$\$)[\s\S]*?\1/g, " ");
        const searchPathOk = /\bset\s+search_path\s*(?:=|to)\s*(?:''|"")/i.test(attrOnly);
        definerFunctions.set(fullKey, { definer: true, searchPathOk });
      } else {
        definerFunctions.set(fullKey, { definer: false, searchPathOk: true });
      }
      continue;
    }

    // Track GRANT / REVOKE EXECUTE (per-function and ALL FUNCTIONS IN SCHEMA)
    const bulkGrantMatch = /^grant\s+(?:execute|all(?:\s+privileges)?)\s+on\s+all\s+functions\s+in\s+schema\s+([a-z0-9_"]+)\s+to\s+([\s\S]+)$/i.exec(ddlOnly);
    if (bulkGrantMatch) {
      const schemaName = normalizeIdentifier(bulkGrantMatch[1]).name;
      if (/\b(?:public|anon|authenticated)\b/i.test(bulkGrantMatch[2] || "")) {
        schemaWideExecGrants.add(schemaName);
      }
      continue;
    }

    const bulkRevokeMatch = /^revoke\s+(?:execute|all(?:\s+privileges)?)\s+on\s+all\s+functions\s+in\s+schema\s+([a-z0-9_"]+)\s+from\s+([\s\S]+)$/i.exec(ddlOnly);
    if (bulkRevokeMatch) {
      const schemaName = normalizeIdentifier(bulkRevokeMatch[1]).name;
      if (/\b(?:public|anon|authenticated)\b/i.test(bulkRevokeMatch[2] || "")) {
        schemaWideExecGrants.delete(schemaName);
        for (const key of [...publicExecGrants]) {
          if (key.startsWith(`${schemaName}.`)) publicExecGrants.delete(key);
        }
      }
      continue;
    }

    const grantExecMatch = new RegExp(`^grant\\s+(?:execute|all(?:\\s+privileges)?)\\s+on\\s+function\\s+(${identPat})\\s*\\([^)]*\\)\\s+to\\s+([\\s\\S]+)$`, "i").exec(ddlOnly);
    if (grantExecMatch) {
      const { schema, name } = normalizeIdentifier(grantExecMatch[1]);
      if (/\b(?:public|anon|authenticated)\b/i.test(grantExecMatch[2] || "")) {
        publicExecGrants.add(`${schema}.${name}`);
      }
      continue;
    }

    const revokeExecMatch = new RegExp(`^revoke\\s+(?:execute|all(?:\\s+privileges)?)\\s+on\\s+function\\s+(${identPat})\\s*\\([^)]*\\)\\s+from\\s+([\\s\\S]+)$`, "i").exec(ddlOnly);
    if (revokeExecMatch) {
      const { schema, name } = normalizeIdentifier(revokeExecMatch[1]);
      if (/\b(?:public|anon|authenticated)\b/i.test(revokeExecMatch[2] || "")) {
        publicExecGrants.delete(`${schema}.${name}`);
      }
      continue;
    }

    // 4. CREATE POLICY & ALTER POLICY checks
    const createPolMatch = new RegExp(`^create\\s+policy\\s+(?:"(?:[^"]|"")+"|[a-z0-9_]+)\\s+on\\s+(${identPat})([\\s\\S]*)$`, "i").exec(stmt);
    const alterPolMatch = new RegExp(`^alter\\s+policy\\s+(?:"(?:[^"]|"")+"|[a-z0-9_]+)\\s+on\\s+(${identPat})([\\s\\S]*)$`, "i").exec(stmt);
    if (createPolMatch || alterPolMatch) {
      const isCreate = Boolean(createPolMatch);
      const match = createPolMatch || alterPolMatch;
      const target = match[1].replace(/\s+/g, "");
      const body = match[2] || "";
      const polNameMatch = /^(?:create|alter)\s+policy\s+("(?:[^"]|"")+"|[a-z0-9_]+)/i.exec(stmt);
      const polName = polNameMatch ? polNameMatch[1] : "<policy>";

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

      if (isCreate) {
        const isMutating = /\bfor\s+(?:insert|update|all)\b/i.test(body) || !/\bfor\s+(?:select|delete)\b/i.test(body);
        if (isMutating && !/\bwith\s+check\b/i.test(body)) {
          findings.push({
            severity: "ERROR",
            code: "POLICY_MISSING_WITH_CHECK",
            file: label,
            detail: `Mutating policy ${polName} on ${target} is missing explicit WITH CHECK (...)`,
          });
        }
      }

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
  }

  for (const [fullKey, fnState] of definerFunctions.entries()) {
    if (!fnState.definer) continue;
    const schemaName = fullKey.split(".")[0];
    if (!fnState.searchPathOk) {
      findings.push({
        severity: "ERROR",
        code: "DEFINER_UNSAFE_SEARCH_PATH",
        file: label,
        detail: `SECURITY DEFINER function ${fullKey} is missing SET search_path = ''`,
      });
    }
    if (publicExecGrants.has(fullKey) || schemaWideExecGrants.has(schemaName)) {
      findings.push({
        severity: "ERROR",
        code: "DEFINER_PUBLIC_EXECUTE",
        file: label,
        detail: `SECURITY DEFINER function ${fullKey} effectively grants EXECUTE to public/anon/authenticated`,
      });
    }
  }

  for (const [tbl, enabled] of publicTablesRls.entries()) {
    if (!enabled) {
      findings.push({
        severity: "ERROR",
        code: "PUBLIC_TABLE_NO_RLS",
        file: label,
        detail: `Table public.${tbl} lacks effective ENABLE ROW LEVEL SECURITY state`,
      });
    }
  }

  for (const [viewName, invoker] of publicViewsInvoker.entries()) {
    if (!invoker) {
      findings.push({
        severity: "ERROR",
        code: "VIEW_WITHOUT_SECURITY_INVOKER",
        file: label,
        detail: `View public.${viewName} lacks effective WITH (security_invoker = true) and risks bypassing underlying RLS`,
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
      re: /(?:EXPO_PUBLIC_|NEXT_PUBLIC_|VITE_|PUBLIC_)[A-Z0-9_]*SERVICE_ROLE/i,
      detail: "Privileged service_role variable exposed under public client env prefix",
    },
    {
      code: "CLIENT_SERVICE_ROLE_FALLBACK",
      re: /(?:EXPO_PUBLIC_|NEXT_PUBLIC_|VITE_|PUBLIC_).{0,120}SUPABASE_SERVICE_ROLE_KEY/i,
      detail: "Client bundle code references SUPABASE_SERVICE_ROLE_KEY",
    },
    {
      code: "HARDCODED_SB_SECRET_KEY",
      re: /\bsb_secret_[A-Za-z0-9_-]{16,}\b/,
      detail: "Hardcoded Supabase secret key (sb_secret_*) committed in source file",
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

  // Inspect JWT literals by decoding payload role (flags service_role, avoids false-positives on public anon JWTs).
  for (const m of sourceText.matchAll(/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g)) {
    const role = decodeJwtRole(m[0]);
    if (role === "service_role" || role === "supabase_admin") {
      findings.push({
        severity: "ERROR",
        code: "HARDCODED_JWT_SECRET",
        file: label,
        detail: `Hardcoded privileged JWT token (role=${role}) committed in source file`,
      });
      break;
    }
  }

  return findings;
}

export function auditRepository(rootDir = DEFAULT_ROOT, { allowEmpty = false } = {}) {
  if (!fs.existsSync(rootDir) || !fs.statSync(rootDir).isDirectory()) {
    throw new Error(`Audit target directory does not exist: ${rootDir}`);
  }

  const migrationsDir = path.join(rootDir, "supabase", "migrations");
  const sqlFiles = walkFiles(migrationsDir, [".sql"]);
  const combinedSql = sqlFiles.map((f) => fs.readFileSync(f, "utf8")).join("\n\n");
  const sqlFindings = sqlFiles.length > 0 ? auditSqlText(combinedSql, path.relative(rootDir, migrationsDir)) : [];

  const codeFindings = [];
  let sourceFilesCount = 0;
  // Scan supported root-level client entry files (e.g. App.tsx, index.js)
  for (const entry of fs.readdirSync(rootDir, { withFileTypes: true })) {
    if (!entry.isFile()) continue;
    if (!CLIENT_SCAN_EXTS.some((ext) => entry.name.endsWith(ext))) continue;
    const file = path.join(rootDir, entry.name);
    sourceFilesCount++;
    codeFindings.push(...auditClientSource(fs.readFileSync(file, "utf8"), entry.name));
  }
  for (const dirName of CLIENT_SCAN_DIRS) {
    const dir = path.join(rootDir, dirName);
    for (const file of walkFiles(dir, CLIENT_SCAN_EXTS)) {
      if (path.basename(file) === "audit-supabase-security.mjs") continue;
      sourceFilesCount++;
      codeFindings.push(...auditClientSource(fs.readFileSync(file, "utf8"), path.relative(rootDir, file)));
    }
  }

  if (!allowEmpty && sqlFiles.length === 0 && sourceFilesCount === 0) {
    throw new Error(`Audit target contains zero SQL migrations and zero scanned source files: ${rootDir}`);
  }

  return {
    sqlFilesCount: sqlFiles.length,
    sourceFilesCount,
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
  const allowEmpty = args.includes("--allow-empty");
  const dbUrl = dbFlagIdx !== -1 ? args[dbFlagIdx + 1] : process.env.SUPABASE_DB_URL;
  const targetRoot = rootFlagIdx !== -1 ? path.resolve(args[rootFlagIdx + 1]) : DEFAULT_ROOT;

  const staticResult = auditRepository(targetRoot, { allowEmpty });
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
    `AUDIT ${errors.length === 0 ? "PASS" : "FAIL"}: ${staticResult.sqlFilesCount} migration(s), ${staticResult.sourceFilesCount} source file(s) checked${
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
