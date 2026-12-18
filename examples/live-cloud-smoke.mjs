#!/usr/bin/env node
/**
 * Black-box verification script against a live hosted Supabase project using two standard user accounts.
 * Requires pre-created non-privileged member credentials (never uses shared hardcoded passwords or public signup abuse):
 *   DEMO_USER_A_EMAIL, DEMO_USER_A_PASS, DEMO_USER_B_EMAIL, DEMO_USER_B_PASS
 */

import assert from "node:assert/strict";

const url = (process.argv[2] || process.env.SUPABASE_API_URL || "").replace(/\/$/, "");
const apiKey = process.argv[3] || process.env.SUPABASE_ANON_KEY || "";
const emailA = process.env.DEMO_USER_A_EMAIL || "";
const passA = process.env.DEMO_USER_A_PASS || "";
const emailB = process.env.DEMO_USER_B_EMAIL || "";
const passB = process.env.DEMO_USER_B_PASS || "";

if (!url || !apiKey || !emailA || !passA || !emailB || !passB) {
  console.error(
    "Usage: DEMO_USER_A_EMAIL=... DEMO_USER_A_PASS=... DEMO_USER_B_EMAIL=... DEMO_USER_B_PASS=... node examples/live-cloud-smoke.mjs <SUPABASE_URL> <ANON_OR_PUBLISHABLE_KEY>",
  );
  process.exit(2);
}

async function timedFetch(targetUrl, options = {}) {
  return fetch(targetUrl, { ...options, signal: AbortSignal.timeout(10000) });
}

async function login(email, password) {
  const r = await timedFetch(`${url}/auth/v1/token?grant_type=password`, {
    method: "POST",
    headers: { apikey: apiKey, "content-type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  const body = await r.json();
  assert.equal(r.status, 200, `Login failed for ${email} (${r.status}): ${body.error_description || body.msg || "unknown"}`);
  assert.ok(body.access_token && body.user?.id, "Missing access_token or user.id");
  return { id: body.user.id, token: body.access_token, email, password };
}

async function main() {
  // 1. Anon denied everywhere
  for (const tbl of ["profiles", "habits", "habit_checkins", "partners", "partner_products", "catalog_active_products"]) {
    const r = await timedFetch(`${url}/rest/v1/${tbl}?select=*`, {
      headers: { apikey: apiKey, authorization: `Bearer ${apiKey}` },
    });
    assert.ok(r.status === 401 || r.status === 403, `Expected 401/403 for anon on ${tbl}, got ${r.status}`);
  }
  console.log("PASS 1/5: anon denied (401/403) across all public tables and views");

  const userA = await login(emailA, passA);
  const userB = await login(emailB, passB);

  const createdHabitIds = [];
  try {
    // Ensure both profiles exist via owner-only policy
    for (const [u, name, loc, cty] of [
      [userA, "Alice Demo", "fr", "CH"],
      [userB, "Bob Demo", "fr", "FR"],
    ]) {
      const r = await timedFetch(`${url}/rest/v1/profiles?on_conflict=id`, {
        method: "POST",
        headers: {
          apikey: apiKey,
          authorization: `Bearer ${u.token}`,
          "content-type": "application/json",
          prefer: "resolution=merge-duplicates",
        },
        body: JSON.stringify({ id: u.id, display_name: name, locale: loc, country: cty }),
      });
      assert.ok(r.status === 200 || r.status === 201, `Profile upsert failed: ${r.status}`);
    }

    const ts = Date.now();
    let res = await timedFetch(`${url}/rest/v1/habits`, {
      method: "POST",
      headers: {
        apikey: apiKey,
        authorization: `Bearer ${userA.token}`,
        "content-type": "application/json",
        prefer: "return=representation",
      },
      body: JSON.stringify({ user_id: userA.id, title: `Hydration ${ts}`, cadence: "daily" }),
    });
    assert.equal(res.status, 201);
    const [habitA] = await res.json();
    createdHabitIds.push(habitA.id);

    // 2. Cross-user isolation & composite FK check (exact SQLSTATE 23503)
    res = await timedFetch(`${url}/rest/v1/habits?id=eq.${habitA.id}`, {
      headers: { apikey: apiKey, authorization: `Bearer ${userB.token}` },
    });
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), []);

    res = await timedFetch(`${url}/rest/v1/habit_checkins`, {
      method: "POST",
      headers: { apikey: apiKey, authorization: `Bearer ${userB.token}`, "content-type": "application/json" },
      body: JSON.stringify({
        habit_id: habitA.id,
        user_id: userB.id,
        checkin_date: new Date().toISOString().slice(0, 10),
      }),
    });
    const fkErr = await res.json();
    assert.equal(res.status, 409, `Expected 409 composite FK violation, got ${res.status}: ${JSON.stringify(fkErr)}`);
    assert.equal(fkErr.code, "23503", `Expected SQLSTATE 23503, got ${JSON.stringify(fkErr)}`);
    console.log("PASS 2/5: cross-user isolation & composite FK (23503) verified live");

    // 3. Self-assigning user_metadata.role = 'feed_operator' rejected by RLS (42501 / 403)
    res = await timedFetch(`${url}/auth/v1/user`, {
      method: "PUT",
      headers: { apikey: apiKey, authorization: `Bearer ${userB.token}`, "content-type": "application/json" },
      body: JSON.stringify({ data: { role: "feed_operator" } }),
    });
    assert.equal(res.status, 200);
    const refreshed = await login(emailB, passB);

    res = await timedFetch(`${url}/rest/v1/partners`, {
      method: "POST",
      headers: { apikey: apiKey, authorization: `Bearer ${refreshed.token}`, "content-type": "application/json" },
      body: JSON.stringify({ slug: `rogue-${ts}`, name: "Rogue", country: "FR" }),
    });
    const rlsErr = await res.json();
    assert.equal(res.status, 403, `Expected 403 RLS denial, got ${res.status}`);
    assert.equal(rlsErr.code, "42501", `Expected SQLSTATE 42501, got ${JSON.stringify(rlsErr)}`);
    console.log("PASS 3/5: user_metadata privilege escalation rejected (403 / 42501)");

    // 4. Internal schema rejected over PostgREST (PGRST106)
    res = await timedFetch(`${url}/rest/v1/feed_runs?select=*`, {
      headers: { apikey: apiKey, authorization: `Bearer ${userA.token}`, "accept-profile": "internal" },
    });
    const schemaErr = await res.json();
    assert.ok(res.status === 406 || res.status === 404, `Expected 406/404 for internal schema, got ${res.status}`);
    assert.equal(schemaErr.code, "PGRST106", `Expected PGRST106, got ${JSON.stringify(schemaErr)}`);
    console.log("PASS 4/5: internal schema rejected over PostgREST (PGRST106)");

    // 5. Active partner catalog readable (and underlying non-active rows inaccessible via view or base table)
    res = await timedFetch(`${url}/rest/v1/catalog_active_products?select=external_id,currency,price_cents,gtin`, {
      headers: { apikey: apiKey, authorization: `Bearer ${userA.token}` },
    });
    assert.equal(res.status, 200);
    const catalog = await res.json();
    assert.ok(catalog.length >= 1, "Expected seeded active products in live catalog view");
    const nonActiveRes = await timedFetch(`${url}/rest/v1/partner_products?status=neq.active&select=external_id`, {
      headers: { apikey: apiKey, authorization: `Bearer ${userA.token}` },
    });
    assert.equal(nonActiveRes.status, 200);
    assert.deepEqual(await nonActiveRes.json(), []);
    console.log(`PASS 5/5: catalog_active_products returned ${catalog.length} active SKUs (non-active hidden by RLS)`);
  } finally {
    for (const hid of createdHabitIds) {
      await timedFetch(`${url}/rest/v1/habits?id=eq.${hid}`, {
        method: "DELETE",
        headers: { apikey: apiKey, authorization: `Bearer ${userA.token}` },
      });
    }
  }
}

main().catch((err) => {
  console.error("LIVE SMOKE FAILED:", err);
  process.exit(1);
});
