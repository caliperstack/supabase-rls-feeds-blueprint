import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { execSync } from "node:child_process";
import crypto from "node:crypto";
import pg from "pg";
import {
  detectFeedFormatFromSource,
  fetchWithBackoff,
  ingestPartnerFeed,
  replayArchivedFeedRun,
} from "../src/feed-importer.mjs";

function loadDbUrl() {
  if (process.env.SUPABASE_DB_URL) return process.env.SUPABASE_DB_URL;
  const raw = execSync("npx --yes supabase status -o json", { encoding: "utf8" });
  const jsonStart = raw.indexOf("{");
  const status = JSON.parse(raw.slice(jsonStart));
  return status.DB_URL || status.db_url;
}

const partnerSlug = `alpine-wellness-${Date.now()}`;
let dbUrl;
let db;
let partnerId;
let batch1RunId;

const BATCH_1_CSV = "\uFEFFexternal_id;gtin;title_fr;title_de;title_it;category;currency;price;countries_available\n" +
  'SKU-1;0123456789012;"Infusion Alpine; Bio";Alpenkräuter;Infuso Alpino;wellness;CHF;"14,90";"CH,FR"\n' +
  "SKU-2;3760000000017;Huile calme;Ruheöl;;sleep;EUR;1 250,50;FR,BE\n" +
  "SKU-3;;Carnet habitudes;Gewohnheitsbuch;;stationery;EUR;19.50;FR,BE,CH\n" +
  "SKU-4;;Masque nuit;Schlafmaske;;sleep;CHF;24,00;CH\n" +
  "SKU-5;;Tisane verveine;Verbenentee;;wellness;EUR;9,90;FR,BE\n" +
  "SKU-6;;Baume lavande;Lavendelbalsam;;wellness;CHF;18,00;CH,FR\n" +
  "BAD-FLOAT;3.76e12;Broken GTIN;;;wellness;EUR;10,00;FR\n" +
  "BAD-USD;;Dollar product;;;wellness;USD;10.00;FR\n" +
  "SKU-1;;Duplicate ext id;;;wellness;CHF;14,90;CH\n";

before(async () => {
  dbUrl = loadDbUrl();
  db = new pg.Client({ connectionString: dbUrl });
  await db.connect();
  const res = await db.query(
    `insert into public.partners (slug, name, country, is_active)
     values ($1, 'Alpine Wellness FR/CH/BE', 'CH', true)
     returning id`,
    [partnerSlug],
  );
  partnerId = res.rows[0].id;
});

after(async () => {
  if (partnerId) {
    await db.query("delete from public.partners where id = $1", [partnerId]);
  }
  if (db) await db.end();
});

test("ingestPartnerFeed parses FR/CH/BE CSV, preserves leading-zero GTINs, and isolates bad rows in quarantine", async () => {
  const result = await ingestPartnerFeed({
    dbUrl,
    partnerSlug,
    rawPayload: BATCH_1_CSV,
    format: "csv",
  });
  batch1RunId = result.runId;

  assert.equal(result.status, "succeeded");
  assert.equal(result.totalRows, 9);
  assert.equal(result.validRows, 6);
  assert.equal(result.quarantinedRows, 3);
  assert.equal(result.inserted, 6);
  assert.equal(result.updated, 0);
  assert.equal(result.graceMissing, 0);
  assert.equal(result.archived, 0);

  const prodRes = await db.query(
    `select external_id, gtin, currency, price_cents, status, missing_streak
     from public.partner_products
     where partner_id = $1
     order by external_id`,
    [partnerId],
  );
  assert.equal(prodRes.rowCount, 6);
  assert.equal(prodRes.rows[0].gtin, "0123456789012");
  assert.equal(prodRes.rows[0].price_cents, 1490);
  assert.equal(prodRes.rows[1].gtin, "3760000000017");
  assert.equal(prodRes.rows[1].price_cents, 125050);

  const qRes = await db.query(
    "select error_code from internal.feed_quarantine where run_id = $1 order by row_num",
    [batch1RunId],
  );
  assert.deepEqual(
    qRes.rows.map((r) => r.error_code),
    ["INVALID_GTIN", "INVALID_CURRENCY", "DUPLICATE_EXTERNAL_ID"],
  );
});

test("re-ingesting unchanged payload short-circuits cleanly as skipped_unchanged", async () => {
  const result = await ingestPartnerFeed({
    dbUrl,
    partnerSlug,
    rawPayload: BATCH_1_CSV,
    format: "csv",
  });
  assert.equal(result.status, "skipped_unchanged");
});

test("differential update moves missing SKUs through grace_missing before archiving", async () => {
  // Missing SKU-6 (1/6 = 16.7% drop, below 30% abort threshold), price update on SKU-1
  const batch2 = JSON.stringify({
    products: [
      {
        external_id: "SKU-1",
        gtin: "0123456789012",
        title_fr: "Infusion Alpine; Bio",
        title_de: "Alpenkräuter",
        title_it: "Infuso Alpino",
        category: "wellness",
        currency: "CHF",
        price: "15,90",
        countries_available: ["CH", "FR"],
      },
      {
        external_id: "SKU-2",
        gtin: "3760000000017",
        title_fr: "Huile calme",
        title_de: "Ruheöl",
        category: "sleep",
        currency: "EUR",
        price: 1250.5,
        countries_available: ["FR", "BE"],
      },
      {
        external_id: "SKU-3",
        title_fr: "Carnet habitudes",
        title_de: "Gewohnheitsbuch",
        category: "stationery",
        currency: "EUR",
        price: "19.50",
        countries_available: ["FR", "BE", "CH"],
      },
      {
        external_id: "SKU-4",
        title_fr: "Masque nuit",
        title_de: "Schlafmaske",
        category: "sleep",
        currency: "CHF",
        price: "24,00",
        countries_available: ["CH"],
      },
      {
        external_id: "SKU-5",
        title_fr: "Tisane verveine",
        title_de: "Verbenentee",
        category: "wellness",
        currency: "EUR",
        price: "9,90",
        countries_available: ["FR", "BE"],
      },
    ],
  });

  const run2 = await ingestPartnerFeed({
    dbUrl,
    partnerSlug,
    rawPayload: batch2,
    format: "json",
    graceMisses: 2,
  });
  assert.equal(run2.status, "succeeded");
  assert.equal(run2.updated, 1);
  assert.equal(run2.unchanged, 4);
  assert.equal(run2.graceMissing, 1);
  assert.equal(run2.archived, 0);

  // Second consecutive identical snapshot archives SKU-6 WITHOUT forceWhenUnchanged
  const run3 = await ingestPartnerFeed({
    dbUrl,
    partnerSlug,
    rawPayload: batch2,
    format: "json",
    deliveryKey: `batch2-day2-${Date.now()}`,
    graceMisses: 2,
  });
  assert.equal(run3.status, "succeeded");
  assert.equal(run3.unchanged, 5);
  assert.equal(run3.archived, 1);

  // Repeating the same deliveryKey short-circuits as skipped_unchanged
  const dupKey = `batch2-day2-${Date.now()}-dup`;
  const run3b = await ingestPartnerFeed({
    dbUrl,
    partnerSlug,
    rawPayload: batch2,
    format: "json",
    deliveryKey: dupKey,
    graceMisses: 2,
  });
  assert.equal(run3b.status, "skipped_unchanged");
  const run3bRetry = await ingestPartnerFeed({
    dbUrl,
    partnerSlug,
    rawPayload: batch2,
    format: "json",
    deliveryKey: dupKey,
    graceMisses: 2,
  });
  assert.equal(run3bRetry.status, "skipped_unchanged");
  assert.match(run3bRetry.skippedReason, /delivery_key/);

  const sku6 = await db.query(
    "select status, missing_streak from public.partner_products where partner_id = $1 and external_id = 'SKU-6'",
    [partnerId],
  );
  assert.equal(sku6.rows[0].status, "archived");
  assert.equal(sku6.rows[0].missing_streak, 2);
});

test("abort_threshold protects catalog from sudden empty or truncated partner feeds", async () => {
  // Currently 5 active items (SKU-1..5); feed with 1 item is 80% drop (> default 30%)
  const truncatedJson = JSON.stringify({
    products: [
      {
        external_id: "SKU-1",
        title_fr: "Only one",
        category: "wellness",
        currency: "CHF",
        price: "15.90",
        countries_available: ["CH"],
      },
    ],
  });
  const aborted = await ingestPartnerFeed({
    dbUrl,
    partnerSlug,
    rawPayload: truncatedJson,
    format: "json",
  });
  assert.equal(aborted.status, "aborted_threshold");
  assert.match(aborted.abortReason, /drop ratio/i);

  const activeCountRes = await db.query(
    "select count(*)::int as cnt from public.partner_products where partner_id = $1 and status = 'active'",
    [partnerId],
  );
  assert.equal(activeCountRes.rows[0].cnt, 5);
});

test("advisory lease rejects overlapping partner ingest jobs and replay restores archived runs", async () => {
  const manualToken = crypto.randomUUID();
  const leaseRes = await db.query("select internal.acquire_feed_lease($1, $2, 60) as ok", [partnerId, manualToken]);
  assert.equal(leaseRes.rows[0].ok, true);

  await assert.rejects(
    () =>
      ingestPartnerFeed({
        dbUrl,
        partnerSlug,
        rawPayload: BATCH_1_CSV,
        format: "csv",
        forceWhenUnchanged: true,
      }),
    /Concurrent feed ingest lease already active/,
  );

  await db.query("select internal.release_feed_lease($1, $2)", [partnerId, manualToken]);

  const replayed = await replayArchivedFeedRun({ dbUrl, runId: batch1RunId });
  assert.equal(replayed.status, "replayed");
  assert.equal(replayed.quarantinedRows, 3);

  const sku6 = await db.query(
    "select status, missing_streak from public.partner_products where partner_id = $1 and external_id = 'SKU-6'",
    [partnerId],
  );
  assert.equal(sku6.rows[0].status, "active");
  assert.equal(sku6.rows[0].missing_streak, 0);

  // Verify A -> B -> A: reverting back to a prior older checksum runs instead of false-skipping
  const csvB = "\uFEFFexternal_id;gtin;title_fr;category;currency;price;countries_available\n" +
    "SKU-1;0123456789012;Infusion B;wellness;CHF;16,90;CH,FR\n" +
    "SKU-2;3760000000017;Huile B;sleep;EUR;1250,50;FR,BE\n" +
    "SKU-3;;Carnet B;stationery;EUR;19.50;FR,BE,CH\n" +
    "SKU-4;;Masque B;sleep;CHF;24,00;CH\n" +
    "SKU-5;;Tisane B;wellness;EUR;9,90;FR,BE\n" +
    "SKU-6;;Baume B;wellness;CHF;18,00;CH,FR\n";
  const runB = await ingestPartnerFeed({ dbUrl, partnerSlug, rawPayload: csvB, format: "csv" });
  assert.equal(runB.status, "succeeded");
  const runBackToA = await ingestPartnerFeed({ dbUrl, partnerSlug, rawPayload: BATCH_1_CSV, format: "csv" });
  assert.equal(runBackToA.status, "succeeded");
  assert.ok(runBackToA.updated >= 1);

  // Verify malformed payload persists `status = 'failed'` & preserves raw archive for forensics
  await assert.rejects(
    () =>
      ingestPartnerFeed({
        dbUrl,
        partnerSlug,
        rawPayload: "{broken-json",
        format: "json",
      }),
    /JSON/,
  );
  const failedRunRes = await db.query(
    `select fr.id, fr.status, a.raw_payload
     from internal.feed_runs fr
     join internal.feed_raw_archives a on a.run_id = fr.id
     where fr.partner_id = $1 and fr.status = 'failed'
     order by fr.started_at desc limit 1`,
    [partnerId],
  );
  assert.equal(failedRunRes.rowCount, 1);
  assert.equal(failedRunRes.rows[0].raw_payload, "{broken-json");
});

test("fetchWithBackoff retries 429/5xx with backoff and fails immediately on 404", async () => {
  let calls = 0;
  const body = await fetchWithBackoff("https://partner.example.test/feed.csv", {
    sleepFn: async () => {},
    baseDelayMs: 1,
    fetchImpl: async () => {
      calls++;
      if (calls === 1) return new Response("busy", { status: 503 });
      if (calls === 2) return new Response("rate limit", { status: 429 });
      return new Response("ok-csv", { status: 200 });
    },
  });
  assert.equal(body, "ok-csv");
  assert.equal(calls, 3);

  let notFoundCalls = 0;
  await assert.rejects(
    () =>
      fetchWithBackoff("https://partner.example.test/missing.csv", {
        sleepFn: async () => {},
        baseDelayMs: 1,
        fetchImpl: async () => {
          notFoundCalls++;
          return new Response("missing", { status: 404 });
        },
      }),
    /HTTP 404/,
  );
  assert.equal(notFoundCalls, 1);
});

test("quarantined present SKUs keep last-known-good state, NUL rows do not fail batch, and manual price edits heal on replay", async () => {
  // First ensure SKU-1..6 are active by replaying BATCH_1_CSV
  await replayArchivedFeedRun({ dbUrl, runId: batch1RunId });

  // Simulate manual operator drift on SKU-1 without updating content_hash
  await db.query(
    "update public.partner_products set price_cents = 9999 where partner_id = $1 and external_id = 'SKU-1'",
    [partnerId],
  );

  const payload = JSON.stringify({
    products: [
      {
        external_id: "SKU-1",
        gtin: "0123456789012",
        title_fr: "Infusion Alpine; Bio",
        title_de: "Alpenkräuter",
        title_it: "Infuso Alpino",
        category: "wellness",
        currency: "CHF",
        price: "14,90",
        countries_available: ["CH", "FR"],
      },
      // SKU-2 present with invalid price -> must NOT disappear into grace_missing
      {
        external_id: "SKU-2",
        gtin: "3760000000017",
        title_fr: "Huile calme",
        title_de: "Ruheöl",
        category: "sleep",
        currency: "EUR",
        price: "12'50",
        countries_available: ["FR", "BE"],
      },
      // NUL-containing bad row -> must quarantine cleanly without rolling back valid rows
      {
        external_id: "BAD-NUL",
        title_fr: "Bad\u0000Name",
        category: "wellness",
        currency: "EUR",
        price: "5,00",
        countries_available: ["FR"],
      },
      {
        external_id: "SKU-3",
        title_fr: "Carnet habitudes",
        title_de: "Gewohnheitsbuch",
        category: "stationery",
        currency: "EUR",
        price: "19.50",
        countries_available: ["FR", "BE", "CH"],
      },
      {
        external_id: "SKU-4",
        title_fr: "Masque nuit",
        title_de: "Schlafmaske",
        category: "sleep",
        currency: "CHF",
        price: "24,00",
        countries_available: ["CH"],
      },
      {
        external_id: "SKU-5",
        title_fr: "Tisane verveine",
        title_de: "Verbenentee",
        category: "wellness",
        currency: "EUR",
        price: "9,90",
        countries_available: ["FR", "BE"],
      },
      {
        external_id: "SKU-6",
        title_fr: "Baume lavande",
        title_de: "Lavendelbalsam",
        category: "wellness",
        currency: "CHF",
        price: "18,00",
        countries_available: ["CH", "FR"],
      },
    ],
  });

  const run = await ingestPartnerFeed({
    dbUrl,
    partnerSlug,
    rawPayload: payload,
    format: "json",
    forceWhenUnchanged: true,
  });
  assert.equal(run.status, "succeeded");
  assert.equal(run.quarantinedRows, 2);
  assert.equal(run.graceMissing, 0);
  assert.equal(run.archived, 0);

  const check = await db.query(
    `select external_id, price_cents, status from public.partner_products
     where partner_id = $1 and external_id in ('SKU-1', 'SKU-2') order by external_id`,
    [partnerId],
  );
  assert.equal(check.rows[0].price_cents, 1490); // repaired manual drift despite matching hash
  assert.equal(check.rows[1].status, "active"); // SKU-2 stayed active despite malformed price
  assert.equal(check.rows[1].price_cents, 125050);

  const qCheck = await db.query(
    "select error_code, raw_row_escaped from internal.feed_quarantine where run_id = $1 order by row_num",
    [run.runId],
  );
  assert.deepEqual(qCheck.rows.map((r) => r.error_code), ["INVALID_PRICE", "INVALID_ENCODING"]);
  assert.ok(qCheck.rows[1].raw_row_escaped.includes("\\u0000"));

  // Ordinary non-forced import heals manual drift automatically & failed deliveryKey can retry cleanly
  await replayArchivedFeedRun({ dbUrl, runId: batch1RunId });
  await db.query(
    "update public.partner_products set price_cents = 7777 where partner_id = $1 and external_id = 'SKU-1'",
    [partnerId],
  );
  const driftHeal = await ingestPartnerFeed({
    dbUrl,
    partnerSlug,
    rawPayload: BATCH_1_CSV,
    format: "csv",
    deliveryKey: `heal-key-${Date.now()}`,
  });
  assert.equal(driftHeal.status, "succeeded");
  const healedRow = await db.query(
    "select price_cents from public.partner_products where partner_id = $1 and external_id = 'SKU-1'",
    [partnerId],
  );
  assert.equal(healedRow.rows[0].price_cents, 1490);

  const retryKey = `retry-failed-${Date.now()}`;
  await assert.rejects(
    () =>
      ingestPartnerFeed({
        dbUrl,
        partnerSlug,
        rawPayload: "{bad-json",
        format: "json",
        deliveryKey: retryKey,
      }),
    /JSON/,
  );
  const retriedOk = await ingestPartnerFeed({
    dbUrl,
    partnerSlug,
    rawPayload: BATCH_1_CSV,
    format: "csv",
    deliveryKey: retryKey,
    forceWhenUnchanged: true,
  });
  assert.equal(retriedOk.status, "succeeded");

  // Literal NUL byte inside raw CSV payload archives reversibly via raw_payload_b64 and keeps valid rows
  const nulCsv =
    "external_id;title_fr;category;currency;price;countries_available\n" +
    "SKU-NUL;Bad\u0000Title;wellness;EUR;10,00;FR\n" +
    'SKU-1;"Infusion Alpine; Bio";wellness;CHF;14,90;CH,FR\n';
  const nulRun = await ingestPartnerFeed({
    dbUrl,
    partnerSlug,
    rawPayload: nulCsv,
    format: "csv",
    forceWhenUnchanged: true,
  });
  assert.equal(nulRun.status, "aborted_threshold"); // valid=1 vs 6 existing -> safe drop guard ran AFTER successful raw archive!
  const archCheck = await db.query(
    "select raw_payload_b64 is not null as has_b64 from internal.feed_raw_archives where run_id = $1",
    [nulRun.runId],
  );
  assert.equal(archCheck.rows[0].has_b64, true);
});

test("assert_feed_lease_held checks clock_timestamp() after transaction start", async () => {
  const tok = crypto.randomUUID();
  await db.query("select internal.acquire_feed_lease($1, $2, 1)", [partnerId, tok]);
  const client = new pg.Client({ connectionString: dbUrl });
  await client.connect();
  try {
    await client.query("begin");
    // Capture transaction-start now() BEFORE expiry
    await client.query("select pg_catalog.now()");
    await client.query("select pg_catalog.pg_sleep(1.15)");
    await assert.rejects(
      () => client.query("select internal.assert_feed_lease_held($1::uuid, $2::uuid)", [partnerId, tok]),
      /expired fencing lease/i,
    );
    await client.query("rollback");
  } finally {
    await client.end();
    await db.query("select internal.release_feed_lease($1, $2)", [partnerId, tok]);
  }
});

test("detectFeedFormatFromSource strips query strings and fetchWithBackoff enforces streaming maxBytes", async () => {
  assert.equal(detectFeedFormatFromSource("https://partner.example.test/feed.json?token=secret123"), "json");
  assert.equal(detectFeedFormatFromSource("https://partner.example.test/feed.csv?sig=abc"), "csv");

  let pulledChunks = 0;
  let cancelled = false;
  const stream = new ReadableStream({
    pull(controller) {
      pulledChunks++;
      controller.enqueue(new TextEncoder().encode("0123456789")); // 10 bytes per chunk
      if (pulledChunks >= 10) controller.close();
    },
    cancel() {
      cancelled = true;
    },
  });
  await assert.rejects(
    () =>
      fetchWithBackoff("https://partner.example.test/stream.csv", {
        maxBytes: 15,
        sleepFn: async () => {},
        fetchImpl: async () => new Response(stream, { status: 200 }),
      }),
    /exceeds maxBytes/i,
  );
  assert.equal(cancelled, true);
  assert.ok(pulledChunks < 10, `Expected early cancel before 10 chunks, got ${pulledChunks}`);
});
