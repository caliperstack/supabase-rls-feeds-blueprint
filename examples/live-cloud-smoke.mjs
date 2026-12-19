#!/usr/bin/env node
/**
 * Black-box verification script against a live hosted Supabase project using two disposable standard user accounts.
 * Requires pre-created non-privileged member credentials:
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
  return { id: body.user.id, token: body.access_token, email, password, userMetadata: body.user.user_metadata || {} };
}

async function main() {
  // 1. Anon denied via PostgreSQL privilege denial (42501), never masked by invalid-key 401/PGRST301
  for (const tbl of ["profiles", "habits", "habit_checkins", "partners", "partner_products", "catalog_active_products"]) {
    const r = await timedFetch(`${url}/rest/v1/${tbl}?select=*`, {
      headers: { apikey: apiKey, authorization: `Bearer ${apiKey}` },
    });
    const errBody = await r.json().catch(() => ({}));
    assert.ok(r.status === 401 || r.status === 403, `Expected 401/403 for anon on ${tbl}, got ${r.status}`);
    assert.equal(errBody.code, "42501", `Expected SQLSTATE 42501 permission denial for anon on ${tbl}, got ${JSON.stringify(errBody)}`);
  }
  console.log("PASS 1/5: anon denied (42501) across all public tables and views");

  const userA = await login(emailA, passA);
  const userB = await login(emailB, passB);

  const originalProfiles = new Map();
  const createdHabitIds = [];
  let userBMetadataMutated = false;

  try {
    // Snapshot original profiles (if any) so finally restores state cleanly
    for (const u of [userA, userB]) {
      const r = await timedFetch(`${url}/rest/v1/profiles?id=eq.${u.id}&select=id,display_name,locale,country`, {
        headers: { apikey: apiKey, authorization: `Bearer ${u.token}` },
      });
      assert.equal(r.status, 200, `Profile snapshot failed: ${r.status}`);
      const rows = await r.json();
      originalProfiles.set(u.id, rows[0] || null);
    }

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

    // 2. Cross-user isolation & composite FK check (exact 409 / SQLSTATE 23503)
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

    // 3. Self-assigning user_metadata.role = 'feed_operator' rejected by RLS (403 / 42501)
    userBMetadataMutated = true;
    res = await timedFetch(`${url}/auth/v1/user`, {
      method: "PUT",
      headers: { apikey: apiKey, authorization: `Bearer ${userB.token}`, "content-type": "application/json" },
      body: JSON.stringify({ data: { ...userB.userMetadata, role: "feed_operator" } }),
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

    // 4. Internal schema rejected over PostgREST (406 / PGRST106)
    res = await timedFetch(`${url}/rest/v1/feed_runs?select=*`, {
      headers: { apikey: apiKey, authorization: `Bearer ${userA.token}`, "accept-profile": "internal" },
    });
    const schemaErr = await res.json();
    assert.equal(res.status, 406, `Expected 406 for internal schema, got ${res.status}`);
    assert.equal(schemaErr.code, "PGRST106", `Expected PGRST106, got ${JSON.stringify(schemaErr)}`);
    console.log("PASS 4/5: internal schema rejected over PostgREST (406 / PGRST106)");

    // 5. Active partner catalog readable (fetch exact partner IDs referenced by catalog to avoid pagination mismatches)
    res = await timedFetch(`${url}/rest/v1/catalog_active_products?select=partner_id,external_id,currency,price_cents,gtin`, {
      headers: { apikey: apiKey, authorization: `Bearer ${userA.token}` },
    });
    assert.equal(res.status, 200);
    const catalog = await res.json();
    assert.ok(catalog.length >= 1, "Expected seeded active products in live catalog view");
    const catalogPartnerIds = [...new Set(catalog.map((row) => row.partner_id))];
    const partnerCheckRes = await timedFetch(
      `${url}/rest/v1/partners?id=in.(${catalogPartnerIds.join(",")})&select=id,slug,is_active`,
      { headers: { apikey: apiKey, authorization: `Bearer ${userA.token}` } },
    );
    assert.equal(partnerCheckRes.status, 200);
    const visiblePartners = await partnerCheckRes.json();
    assert.equal(visiblePartners.length, catalogPartnerIds.length, "Catalog view leaked product for hidden/inactive partner");
    assert.ok(visiblePartners.every((p) => p.is_active === true), "Inactive partner leaked via RLS");

    const nonActiveRes = await timedFetch(`${url}/rest/v1/partner_products?status=neq.active&select=external_id`, {
      headers: { apikey: apiKey, authorization: `Bearer ${userA.token}` },
    });
    assert.equal(nonActiveRes.status, 200);
    assert.deepEqual(await nonActiveRes.json(), []);
    console.log(`PASS 5/5: catalog_active_products returned ${catalog.length} active SKUs (non-active & inactive partners hidden by RLS)`);
  } finally {
    const cleanupErrors = [];
    for (const hid of createdHabitIds) {
      try {
        const r = await timedFetch(`${url}/rest/v1/habits?id=eq.${hid}`, {
          method: "DELETE",
          headers: { apikey: apiKey, authorization: `Bearer ${userA.token}` },
        });
        if (r.status !== 200 && r.status !== 204) {
          cleanupErrors.push(`Failed deleting habit ${hid}: HTTP ${r.status}`);
        }
      } catch (err) {
        cleanupErrors.push(`Failed deleting habit ${hid}: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    for (const u of [userA, userB]) {
      if (!originalProfiles.has(u.id)) continue;
      const prev = originalProfiles.get(u.id);
      try {
        if (prev) {
          const r = await timedFetch(`${url}/rest/v1/profiles?id=eq.${u.id}`, {
            method: "PATCH",
            headers: { apikey: apiKey, authorization: `Bearer ${u.token}`, "content-type": "application/json" },
            body: JSON.stringify({ display_name: prev.display_name, locale: prev.locale, country: prev.country }),
          });
          if (r.status !== 200 && r.status !== 204) {
            cleanupErrors.push(`Failed restoring profile ${u.id}: HTTP ${r.status}`);
          }
        } else {
          const r = await timedFetch(`${url}/rest/v1/profiles?id=eq.${u.id}`, {
            method: "DELETE",
            headers: { apikey: apiKey, authorization: `Bearer ${u.token}` },
          });
          if (r.status !== 200 && r.status !== 204) {
            cleanupErrors.push(`Failed removing temporary profile ${u.id}: HTTP ${r.status}`);
          }
        }
      } catch (err) {
        cleanupErrors.push(`Failed restoring profile ${u.id}: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    if (userBMetadataMutated) {
      try {
        const restoreRole = Object.prototype.hasOwnProperty.call(userB.userMetadata, "role")
          ? userB.userMetadata.role
          : null;
        const r = await timedFetch(`${url}/auth/v1/user`, {
          method: "PUT",
          headers: { apikey: apiKey, authorization: `Bearer ${userB.token}`, "content-type": "application/json" },
          body: JSON.stringify({ data: { ...userB.userMetadata, role: restoreRole } }),
        });
        if (r.status !== 200) {
          cleanupErrors.push(`Failed restoring userB metadata: HTTP ${r.status}`);
        }
      } catch (err) {
        cleanupErrors.push(`Failed restoring userB metadata: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    if (cleanupErrors.length > 0) {
      throw new Error(`Smoke cleanup failed: ${cleanupErrors.join("; ")}`);
    }
  }
}

main().catch((err) => {
  console.error("LIVE SMOKE FAILED:", err);
  process.exit(1);
});
