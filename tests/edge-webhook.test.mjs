import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { execSync } from "node:child_process";
import crypto from "node:crypto";
import pg from "pg";

function loadConfig() {
  let apiUrl = process.env.SUPABASE_API_URL;
  let dbUrl = process.env.SUPABASE_DB_URL;
  if (!apiUrl || !dbUrl) {
    const raw = execSync("npx --yes supabase status -o json", { encoding: "utf8" });
    const status = JSON.parse(raw.slice(raw.indexOf("{")));
    apiUrl = apiUrl || status.API_URL || status.api_url;
    dbUrl = dbUrl || status.DB_URL || status.db_url;
  }
  return {
    edgeUrl: process.env.EDGE_FUNCTION_URL || `${apiUrl}/functions/v1/ingest-partner-feed`,
    dbUrl,
  };
}

function signBytes(secret, tsSec, slug, rawBuffer) {
  const prefix = Buffer.from(`${tsSec}.${slug}.`, "utf8");
  const combined = Buffer.concat([prefix, rawBuffer]);
  return `sha256=${crypto.createHmac("sha256", secret).update(combined).digest("hex")}`;
}

let cfg;
let db;
const activeSlug = `edge-active-${Date.now()}`;
const inactiveSlug = `edge-inactive-${Date.now()}`;
const partnerSecret = crypto.randomBytes(24).toString("hex");
const partnerIds = [];

before(async () => {
  cfg = loadConfig();
  db = new pg.Client({ connectionString: cfg.dbUrl });
  await db.connect();
  const r1 = await db.query(
    "insert into public.partners (slug, name, country, is_active) values ($1, 'Edge Active Partner', 'FR', true) returning id",
    [activeSlug],
  );
  const r2 = await db.query(
    "insert into public.partners (slug, name, country, is_active) values ($1, 'Edge Inactive Partner', 'BE', false) returning id",
    [inactiveSlug],
  );
  partnerIds.push(r1.rows[0].id, r2.rows[0].id);
  await db.query(
    "insert into internal.partner_webhook_credentials (partner_id, hmac_secret, is_active) values ($1, $2, true)",
    [r1.rows[0].id, partnerSecret],
  );
  await db.query(
    "insert into internal.partner_webhook_credentials (partner_id, hmac_secret, is_active) values ($1, $2, true)",
    [r2.rows[0].id, partnerSecret],
  );
});

after(async () => {
  for (const id of partnerIds) {
    await db.query("delete from public.partners where id = $1", [id]);
  }
  if (db) await db.end();
});

test("Edge webhook enforces raw-byte per-partner HMAC, Content-Type, replay dedup, and durable queueing", async () => {
  const getRes = await fetch(cfg.edgeUrl);
  assert.equal(getRes.status, 405);

  const badMimeRes = await fetch(cfg.edgeUrl, {
    method: "POST",
    headers: { "content-type": "text/plain" },
    body: "hello",
  });
  assert.equal(badMimeRes.status, 415);

  const csvBomBuffer = Buffer.from(
    "\uFEFFexternal_id;gtin;title_fr;category;currency;price;countries\nE-1;0123456789012;Thé;nutrition;EUR;14,90;FR\n",
    "utf8",
  );

  // Reject scientific-notation timestamps
  const sciTsRes = await fetch(cfg.edgeUrl, {
    method: "POST",
    headers: {
      "content-type": "text/csv",
      "x-partner-slug": activeSlug,
      "x-feed-timestamp": "1e9",
      "x-partner-signature": "sha256=" + "0".repeat(64),
    },
    body: csvBomBuffer,
  });
  assert.equal(sciTsRes.status, 401);

  const staleTs = Math.floor(Date.now() / 1000) - 900;
  const staleRes = await fetch(cfg.edgeUrl, {
    method: "POST",
    headers: {
      "content-type": "text/csv",
      "x-partner-slug": activeSlug,
      "x-feed-timestamp": String(staleTs),
      "x-partner-signature": signBytes(partnerSecret, staleTs, activeSlug, csvBomBuffer),
    },
    body: csvBomBuffer,
  });
  assert.equal(staleRes.status, 401);

  const nowTs = Math.floor(Date.now() / 1000);
  const badSigRes = await fetch(cfg.edgeUrl, {
    method: "POST",
    headers: {
      "content-type": "text/csv",
      "x-partner-slug": activeSlug,
      "x-feed-timestamp": String(nowTs),
      "x-partner-signature": "sha256=" + "0".repeat(64),
    },
    body: csvBomBuffer,
  });
  assert.equal(badSigRes.status, 401);

  const inactiveRes = await fetch(cfg.edgeUrl, {
    method: "POST",
    headers: {
      "content-type": "text/csv",
      "x-partner-slug": inactiveSlug,
      "x-feed-timestamp": String(nowTs),
      "x-partner-signature": signBytes(partnerSecret, nowTs, inactiveSlug, csvBomBuffer),
    },
    body: csvBomBuffer,
  });
  assert.equal(inactiveRes.status, 404);

  // Valid signed UTF-8 BOM CSV -> persists queued run + archive and returns 202
  const validSig = signBytes(partnerSecret, nowTs, activeSlug, csvBomBuffer);
  const okRes = await fetch(cfg.edgeUrl, {
    method: "POST",
    headers: {
      "content-type": "text/csv; charset=utf-8",
      "x-partner-slug": activeSlug,
      "x-feed-timestamp": String(nowTs),
      "x-partner-signature": validSig,
    },
    body: csvBomBuffer,
  });
  assert.equal(okRes.status, 202);
  const okJson = await okRes.json();
  assert.equal(okJson.accepted, true);
  assert.equal(okJson.queued, true);
  assert.ok(okJson.run_id);
  assert.equal(okJson.checksum, crypto.createHash("sha256").update(csvBomBuffer).digest("hex"));

  const queuedRes = await db.query(
    `select fr.status, a.raw_payload
     from internal.feed_runs fr
     join internal.feed_raw_archives a on a.run_id = fr.id
     where fr.id = $1`,
    [okJson.run_id],
  );
  assert.equal(queuedRes.rowCount, 1);
  assert.equal(queuedRes.rows[0].status, "queued");
  assert.equal(queuedRes.rows[0].raw_payload.startsWith("\uFEFF"), true);

  // Exact same signed request replayed within ±300s MUST be rejected with 409 Conflict
  const replayRes = await fetch(cfg.edgeUrl, {
    method: "POST",
    headers: {
      "content-type": "text/csv; charset=utf-8",
      "x-partner-slug": activeSlug,
      "x-feed-timestamp": String(nowTs),
      "x-partner-signature": validSig,
    },
    body: csvBomBuffer,
  });
  assert.equal(replayRes.status, 409);
});
