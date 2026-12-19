import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { execSync } from "node:child_process";
import pg from "pg";
import { auditLiveDatabase } from "../scripts/audit-supabase-security.mjs";

function loadSupabaseEnv() {
  if (
    process.env.SUPABASE_API_URL &&
    process.env.SUPABASE_ANON_KEY &&
    process.env.SUPABASE_SERVICE_ROLE_KEY &&
    process.env.SUPABASE_DB_URL
  ) {
    return {
      apiUrl: process.env.SUPABASE_API_URL,
      anonKey: process.env.SUPABASE_ANON_KEY,
      serviceRoleKey: process.env.SUPABASE_SERVICE_ROLE_KEY,
      dbUrl: process.env.SUPABASE_DB_URL,
    };
  }
  const raw = execSync("npx --yes supabase status -o json", { encoding: "utf8" });
  const jsonStart = raw.indexOf("{");
  const status = JSON.parse(raw.slice(jsonStart));
  return {
    apiUrl: status.API_URL || status.api_url,
    anonKey: status.ANON_KEY || status.anon_key,
    serviceRoleKey: status.SERVICE_ROLE_KEY || status.service_role_key,
    dbUrl: status.DB_URL || status.db_url,
  };
}

let env;
let db;
const runSuffix = Date.now();
const createdUserIds = [];
let createdPartnerIds = [];

async function signupUser(email, password = "TestPassword#2026!") {
  const res = await fetch(`${env.apiUrl}/auth/v1/signup`, {
    method: "POST",
    headers: {
      apikey: env.anonKey,
      "content-type": "application/json",
    },
    body: JSON.stringify({ email, password }),
  });
  const body = await res.json();
  assert.equal(res.status, 200, `Signup failed for ${email}: ${JSON.stringify(body)}`);
  assert.ok(body.access_token, "Expected GoTrue access_token");
  assert.ok(body.user?.id, "Expected GoTrue user.id");
  createdUserIds.push(body.user.id);
  return { id: body.user.id, token: body.access_token, email, password };
}

before(async () => {
  env = loadSupabaseEnv();
  db = new pg.Client({ connectionString: env.dbUrl });
  await db.connect();
});

after(async () => {
  for (const pid of createdPartnerIds) {
    await db.query("delete from public.partners where id = $1", [pid]);
  }
  for (const uid of createdUserIds) {
    await fetch(`${env.apiUrl}/auth/v1/admin/users/${uid}`, {
      method: "DELETE",
      headers: {
        apikey: env.serviceRoleKey,
        authorization: `Bearer ${env.serviceRoleKey}`,
      },
    });
  }
  if (db) await db.end();
});

test("live Postgres catalog passes automated security audit with 0 findings", async () => {
  const findings = await auditLiveDatabase(env.dbUrl);
  assert.deepEqual(findings, []);
});

test("anon key has zero PostgREST read access to consumer or partner tables", async () => {
  for (const resource of ["profiles", "habits", "habit_checkins", "partners", "partner_products", "catalog_active_products"]) {
    const res = await fetch(`${env.apiUrl}/rest/v1/${resource}?select=*`, {
      headers: {
        apikey: env.anonKey,
        authorization: `Bearer ${env.anonKey}`,
      },
    });
    assert.ok(
      res.status === 401 || res.status === 403,
      `Expected 401/403 for anon on ${resource}, got ${res.status}`,
    );
  }
});

test("authenticated users have strict JWT RLS isolation & composite FK prevents cross-user checkins", async () => {
  const userA = await signupUser(`alice.${runSuffix}@example.test`);
  const userB = await signupUser(`bob.${runSuffix}@example.test`);

  // User A creates profile
  let res = await fetch(`${env.apiUrl}/rest/v1/profiles`, {
    method: "POST",
    headers: {
      apikey: env.anonKey,
      authorization: `Bearer ${userA.token}`,
      "content-type": "application/json",
      prefer: "return=representation",
    },
    body: JSON.stringify({ id: userA.id, display_name: "Alice CH", locale: "fr", country: "CH" }),
  });
  assert.equal(res.status, 201);

  // User B creates own profile
  res = await fetch(`${env.apiUrl}/rest/v1/profiles`, {
    method: "POST",
    headers: {
      apikey: env.anonKey,
      authorization: `Bearer ${userB.token}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({ id: userB.id, display_name: "Bob FR", locale: "fr", country: "FR" }),
  });
  assert.equal(res.status, 201);

  // User A creates habit + check-in
  res = await fetch(`${env.apiUrl}/rest/v1/habits`, {
    method: "POST",
    headers: {
      apikey: env.anonKey,
      authorization: `Bearer ${userA.token}`,
      "content-type": "application/json",
      prefer: "return=representation",
    },
    body: JSON.stringify({ user_id: userA.id, title: "Morning walk", cadence: "daily" }),
  });
  assert.equal(res.status, 201);
  const [habitA] = await res.json();

  res = await fetch(`${env.apiUrl}/rest/v1/habit_checkins`, {
    method: "POST",
    headers: {
      apikey: env.anonKey,
      authorization: `Bearer ${userA.token}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({ habit_id: habitA.id, user_id: userA.id, checkin_date: "2026-12-18", note: "Done" }),
  });
  assert.equal(res.status, 201);

  // User B tries to read User A's profiles/habits/checkins -> sees only own rows / empty
  for (const resource of ["habits", "habit_checkins"]) {
    const r = await fetch(`${env.apiUrl}/rest/v1/${resource}?select=*`, {
      headers: { apikey: env.anonKey, authorization: `Bearer ${userB.token}` },
    });
    assert.equal(r.status, 200);
    const rows = await r.json();
    assert.equal(rows.length, 0, `User B unexpectedly read rows from ${resource}`);
  }

  // User B tries to read User A's profile explicitly
  res = await fetch(`${env.apiUrl}/rest/v1/profiles?id=eq.${userA.id}`, {
    headers: { apikey: env.anonKey, authorization: `Bearer ${userB.token}` },
  });
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), []);

  // User B tries to delete User A's habit -> RLS prevents effect
  res = await fetch(`${env.apiUrl}/rest/v1/habits?id=eq.${habitA.id}`, {
    method: "DELETE",
    headers: { apikey: env.anonKey, authorization: `Bearer ${userB.token}` },
  });
  assert.equal(res.status, 204);

  // Confirm User A's habit still exists
  res = await fetch(`${env.apiUrl}/rest/v1/habits?id=eq.${habitA.id}`, {
    headers: { apikey: env.anonKey, authorization: `Bearer ${userA.token}` },
  });
  const checkA = await res.json();
  assert.equal(checkA.length, 1);

  // User B tries to forge a check-in pointing at User A's habit_id while passing user_id = userB.id
  res = await fetch(`${env.apiUrl}/rest/v1/habit_checkins`, {
    method: "POST",
    headers: {
      apikey: env.anonKey,
      authorization: `Bearer ${userB.token}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({ habit_id: habitA.id, user_id: userB.id, checkin_date: "2026-12-19" }),
  });
  assert.equal(res.status, 409, `Cross-user FK hijack must fail with 409, got ${res.status}`);
  const fkErr = await res.json();
  assert.equal(fkErr.code, "23503", `Expected SQLSTATE 23503, got ${JSON.stringify(fkErr)}`);
});

test("spoofing user_metadata role cannot bypass app_metadata operator policy & internal schema stays hidden", async () => {
  const userC = await signupUser(`attacker.${runSuffix}@example.test`);

  // Attempt to self-assign role='feed_operator' in user_metadata via standard /auth/v1/user endpoint
  let res = await fetch(`${env.apiUrl}/auth/v1/user`, {
    method: "PUT",
    headers: {
      apikey: env.anonKey,
      authorization: `Bearer ${userC.token}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({ data: { role: "feed_operator" } }),
  });
  assert.equal(res.status, 200);

  // Re-login to obtain refreshed JWT containing user_metadata.role = 'feed_operator'
  res = await fetch(`${env.apiUrl}/auth/v1/token?grant_type=password`, {
    method: "POST",
    headers: { apikey: env.anonKey, "content-type": "application/json" },
    body: JSON.stringify({ email: userC.email, password: userC.password }),
  });
  const refreshed = await res.json();
  assert.equal(refreshed.user.user_metadata.role, "feed_operator");

  // Try inserting a partner using spoofed JWT -> MUST fail RLS check
  res = await fetch(`${env.apiUrl}/rest/v1/partners`, {
    method: "POST",
    headers: {
      apikey: env.anonKey,
      authorization: `Bearer ${refreshed.access_token}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({ slug: `evil-${runSuffix}`, name: "Evil", country: "FR", is_active: true }),
  });
  assert.equal(res.status, 403);

  // Try accessing internal schema over PostgREST header negotiation -> must never return 200
  res = await fetch(`${env.apiUrl}/rest/v1/feed_runs?select=*`, {
    headers: {
      apikey: env.anonKey,
      authorization: `Bearer ${refreshed.access_token}`,
      "accept-profile": "internal",
    },
  });
  assert.equal(res.status, 406, `Internal schema must return HTTP 406 via PostgREST, got ${res.status}`);
  const schemaErr = await res.json();
  assert.equal(schemaErr.code, "PGRST106", `Expected PGRST106, got ${JSON.stringify(schemaErr)}`);

  // Server-assigned app_metadata.role = 'feed_operator' CAN insert/update partners, NOT delete them
  const opRes = await fetch(`${env.apiUrl}/auth/v1/admin/users`, {
    method: "POST",
    headers: {
      apikey: env.serviceRoleKey,
      authorization: `Bearer ${env.serviceRoleKey}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({
      email: `operator.${runSuffix}@example.test`,
      password: "OperatorPassword#2026!",
      email_confirm: true,
      app_metadata: { role: "feed_operator" },
    }),
  });
  const opUser = await opRes.json();
  assert.equal(opRes.status, 200, `Admin user create failed: ${JSON.stringify(opUser)}`);
  createdUserIds.push(opUser.id);

  const opLoginRes = await fetch(`${env.apiUrl}/auth/v1/token?grant_type=password`, {
    method: "POST",
    headers: { apikey: env.anonKey, "content-type": "application/json" },
    body: JSON.stringify({ email: opUser.email, password: "OperatorPassword#2026!" }),
  });
  const opSession = await opLoginRes.json();

  const opSlug = `op-partner-${runSuffix}`;
  res = await fetch(`${env.apiUrl}/rest/v1/partners`, {
    method: "POST",
    headers: {
      apikey: env.anonKey,
      authorization: `Bearer ${opSession.access_token}`,
      "content-type": "application/json",
      prefer: "return=representation",
    },
    body: JSON.stringify({ slug: opSlug, name: "Operator Partner CH", country: "CH", is_active: true }),
  });
  assert.equal(res.status, 201);
  const [opCreatedPartner] = await res.json();
  createdPartnerIds.push(opCreatedPartner.id);

  // Even feed_operator has no DELETE grant on partners (prevents accidental cascade catalog wipe)
  res = await fetch(`${env.apiUrl}/rest/v1/partners?id=eq.${opCreatedPartner.id}`, {
    method: "DELETE",
    headers: {
      apikey: env.anonKey,
      authorization: `Bearer ${opSession.access_token}`,
    },
  });
  assert.equal(res.status, 403);
});

test("catalog_active_products view respects underlying RLS & hides grace/archived/inactive catalog rows", async () => {
  const userD = await signupUser(`catalog.${runSuffix}@example.test`);

  const pActiveRes = await db.query(
    `insert into public.partners (slug, name, country, is_active)
     values ($1, 'Active CH Partner', 'CH', true) returning id`,
    [`active-${runSuffix}`],
  );
  const pInactiveRes = await db.query(
    `insert into public.partners (slug, name, country, is_active)
     values ($1, 'Inactive BE Partner', 'BE', false) returning id`,
    [`inactive-${runSuffix}`],
  );
  const pActiveId = pActiveRes.rows[0].id;
  const pInactiveId = pInactiveRes.rows[0].id;
  createdPartnerIds.push(pActiveId, pInactiveId);

  const validHash = "a".repeat(64);
  await db.query(
    `insert into public.partner_products (
      partner_id, external_id, gtin, title_i18n, category, currency, price_cents, countries_available, content_hash, status
    ) values
      ($1, 'LIVE-1', '0123456789012', '{"fr":"Visible","de":"Sichtbar"}'::jsonb, 'wellness', 'CHF', 1990, array['CH'], $3, 'active'),
      ($1, 'GRACE-1', null, '{"fr":"En pause"}'::jsonb, 'wellness', 'CHF', 1500, array['CH'], $3, 'grace_missing'),
      ($1, 'ARCH-1', null, '{"fr":"Archivé"}'::jsonb, 'wellness', 'CHF', 1200, array['CH'], $3, 'archived'),
      ($2, 'INACTIVE-PARTNER-1', null, '{"fr":"Partenaire inactif"}'::jsonb, 'wellness', 'EUR', 990, array['BE'], $3, 'active')`,
    [pActiveId, pInactiveId, validHash],
  );

  const res = await fetch(
    `${env.apiUrl}/rest/v1/catalog_active_products?partner_id=in.(${pActiveId},${pInactiveId})&select=external_id,partner_slug`,
    {
      headers: { apikey: env.anonKey, authorization: `Bearer ${userD.token}` },
    },
  );
  assert.equal(res.status, 200);
  const rows = await res.json();
  assert.deepEqual(rows, [{ external_id: "LIVE-1", partner_slug: `active-${runSuffix}` }]);
});
