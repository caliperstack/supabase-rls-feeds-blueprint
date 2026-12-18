#!/usr/bin/env node
/**
 * Zero-secret verification script against any live Supabase URL + anon/publishable key.
 * Tests anon denial, cross-user RLS & composite FK isolation, user_metadata privilege escalation block,
 * private `internal` schema isolation, and active-only partner catalog visibility.
 */

import assert from "node:assert/strict";

const url = (process.argv[2] || process.env.SUPABASE_API_URL || "").replace(/\/$/, "");
const apiKey = process.argv[3] || process.env.SUPABASE_ANON_KEY || "";

if (!url || !apiKey) {
  console.error("Usage: node examples/live-cloud-smoke.mjs <SUPABASE_URL> <ANON_OR_PUBLISHABLE_KEY>");
  process.exit(2);
}

async function loginOrSignup(email, password) {
  let r = await fetch(`${url}/auth/v1/token?grant_type=password`, {
    method: "POST",
    headers: { apikey: apiKey, "content-type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  if (r.ok) {
    const b = await r.json();
    return { id: b.user.id, token: b.access_token, email, password };
  }
  r = await fetch(`${url}/auth/v1/signup`, {
    method: "POST",
    headers: { apikey: apiKey, "content-type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  const body = await r.json();
  assert.equal(r.status, 200, `Signup status ${r.status}: ${JSON.stringify(body)}`);
  assert.ok(body.access_token, "Signup succeeded without access_token (confirm email or pass DEMO_USER_A/B credentials)");
  return { id: body.user.id, token: body.access_token, email, password };
}

async function main() {
  for (const tbl of ["profiles", "habits", "habit_checkins", "partners", "partner_products", "catalog_active_products"]) {
    const r = await fetch(`${url}/rest/v1/${tbl}?select=*`, {
      headers: { apikey: apiKey, authorization: `Bearer ${apiKey}` },
    });
    assert.ok(r.status === 401 || r.status === 403, `Expected 401/403 for anon on ${tbl}, got ${r.status}`);
  }
  console.log("PASS 1/5: anon denied (401/403) across all public tables and views");

  const ts = Date.now();
  const emailA = process.env.DEMO_USER_A_EMAIL || `smoke.alice.${ts}@example.test`;
  const passA = process.env.DEMO_USER_A_PASS || "SmokeCheck#2026Strong!";
  const emailB = process.env.DEMO_USER_B_EMAIL || `smoke.bob.${ts}@example.test`;
  const passB = process.env.DEMO_USER_B_PASS || "SmokeCheck#2026Strong!";

  const userA = await loginOrSignup(emailA, passA);
  const userB = await loginOrSignup(emailB, passB);

  // Upsert profiles for userA & userB
  for (const [u, name, loc, cty] of [
    [userA, "Alice Demo", "fr", "CH"],
    [userB, "Bob Demo", "fr", "FR"],
  ]) {
    const r = await fetch(`${url}/rest/v1/profiles?on_conflict=id`, {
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

  let res = await fetch(`${url}/rest/v1/habits`, {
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

  // User B must not see User A's habit
  res = await fetch(`${url}/rest/v1/habits?id=eq.${habitA.id}`, {
    headers: { apikey: apiKey, authorization: `Bearer ${userB.token}` },
  });
  assert.deepEqual(await res.json(), []);

  // User B must not attach a check-in to User A's habit UUID (composite FK block)
  res = await fetch(`${url}/rest/v1/habit_checkins`, {
    method: "POST",
    headers: { apikey: apiKey, authorization: `Bearer ${userB.token}`, "content-type": "application/json" },
    body: JSON.stringify({ habit_id: habitA.id, user_id: userB.id, checkin_date: "2026-12-18" }),
  });
  assert.ok(res.status >= 400, "Composite FK must reject cross-user habit_id");
  console.log("PASS 2/5: cross-user isolation & composite FK enforcement verified live");

  // Clean up test habit created by userA
  await fetch(`${url}/rest/v1/habits?id=eq.${habitA.id}`, {
    method: "DELETE",
    headers: { apikey: apiKey, authorization: `Bearer ${userA.token}` },
  });

  // Self-assigning user_metadata.role = 'feed_operator' must still fail partner writes
  res = await fetch(`${url}/auth/v1/user`, {
    method: "PUT",
    headers: { apikey: apiKey, authorization: `Bearer ${userB.token}`, "content-type": "application/json" },
    body: JSON.stringify({ data: { role: "feed_operator" } }),
  });
  assert.equal(res.status, 200);

  res = await fetch(`${url}/auth/v1/token?grant_type=password`, {
    method: "POST",
    headers: { apikey: apiKey, "content-type": "application/json" },
    body: JSON.stringify({ email: emailB, password: passB }),
  });
  const refreshed = await res.json();

  res = await fetch(`${url}/rest/v1/partners`, {
    method: "POST",
    headers: { apikey: apiKey, authorization: `Bearer ${refreshed.access_token}`, "content-type": "application/json" },
    body: JSON.stringify({ slug: `rogue-${ts}`, name: "Rogue", country: "FR" }),
  });
  assert.equal(res.status, 403);
  console.log("PASS 3/5: user_metadata privilege escalation rejected (403)");

  res = await fetch(`${url}/rest/v1/feed_runs?select=*`, {
    headers: { apikey: apiKey, authorization: `Bearer ${userA.token}`, "accept-profile": "internal" },
  });
  assert.ok(res.status >= 400, `Expected internal schema rejection, got ${res.status}`);
  console.log("PASS 4/5: internal schema rejected over PostgREST");

  res = await fetch(`${url}/rest/v1/catalog_active_products?select=external_id,currency,price_cents,gtin`, {
    headers: { apikey: apiKey, authorization: `Bearer ${userA.token}` },
  });
  assert.equal(res.status, 200);
  const catalog = await res.json();
  assert.ok(catalog.length >= 1, "Expected seeded active products in live catalog view");
  assert.ok(!catalog.some((r) => r.external_id.includes("ARCHIVED")), "Archived SKUs must stay hidden");
  console.log(`PASS 5/5: catalog_active_products returned ${catalog.length} active SKUs (archived excluded)`);
}

main().catch((err) => {
  console.error("LIVE SMOKE FAILED:", err);
  process.exit(1);
});
