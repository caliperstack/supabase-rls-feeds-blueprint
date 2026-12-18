import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import pg from "pg";
import { normalizeFeedRecords, parseFeedPayload } from "./feed-normalizer.mjs";

export async function fetchWithBackoff(
  url,
  { fetchImpl = fetch, maxAttempts = 4, baseDelayMs = 250, timeoutMs = 15000, maxBytes = 5_000_000, sleepFn } = {},
) {
  const sleep = sleepFn || ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
  const safeEndpoint = (() => {
    try {
      const parsed = new URL(url);
      return `${parsed.origin}${parsed.pathname}`;
    } catch {
      return "<invalid-url>";
    }
  })();

  let lastErr = null;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      const resp = await fetchImpl(url, { signal: AbortSignal.timeout(timeoutMs) });
      if (resp.ok) {
        const contentLen = Number(resp.headers?.get("content-length") || 0);
        if (contentLen > maxBytes) {
          const sizeErr = new Error(`Feed payload from ${safeEndpoint} exceeds maxBytes (${contentLen})`);
          sizeErr.nonRetryable = true;
          throw sizeErr;
        }
        const rawText = await resp.text();
        if (Buffer.byteLength(rawText, "utf8") > maxBytes) {
          const sizeErr = new Error(`Feed payload from ${safeEndpoint} exceeds maxBytes`);
          sizeErr.nonRetryable = true;
          throw sizeErr;
        }
        return rawText;
      }
      const retryable = resp.status === 429 || resp.status >= 500;
      const httpErr = new Error(`HTTP ${resp.status} fetching ${safeEndpoint}`);
      httpErr.httpStatus = resp.status;
      httpErr.nonRetryable = !retryable;
      lastErr = httpErr;
      if (!retryable || attempt === maxAttempts) {
        throw httpErr;
      }
    } catch (err) {
      lastErr = err;
      if (attempt === maxAttempts || (err instanceof Error && err.nonRetryable)) {
        throw err;
      }
    }
    const jitter = Math.floor(Math.random() * Math.max(25, baseDelayMs / 2));
    const waitMs = baseDelayMs * 2 ** (attempt - 1) + jitter;
    await sleep(waitMs);
  }
  throw lastErr;
}

export async function ingestPartnerFeed({
  dbUrl,
  partnerSlug,
  rawPayload,
  format = "csv",
  isReplay = false,
  replayedFromRunId = null,
  forceWhenUnchanged = false,
  abortDropRatio = 0.3,
  graceMisses = 2,
  leaseTtlSeconds = 300,
}) {
  if (!dbUrl) throw new Error("dbUrl is required");
  if (!partnerSlug) throw new Error("partnerSlug is required");
  if (typeof rawPayload !== "string") throw new Error("rawPayload must be a string");

  const sourceChecksum = crypto.createHash("sha256").update(rawPayload, "utf8").digest("hex");
  const leaseToken = crypto.randomUUID();
  const client = new pg.Client({ connectionString: dbUrl });
  await client.connect();

  let partnerId = null;
  let leaseHeld = false;
  let runId = null;

  try {
    const partnerRes = await client.query("select id, is_active from public.partners where slug = $1", [partnerSlug]);
    if (partnerRes.rowCount === 0) {
      throw new Error(`Unknown partner slug: ${partnerSlug}`);
    }
    partnerId = partnerRes.rows[0].id;
    if (!partnerRes.rows[0].is_active) {
      throw new Error(`Partner '${partnerSlug}' is inactive`);
    }

    const leaseRes = await client.query("select internal.acquire_feed_lease($1, $2, $3) as acquired", [
      partnerId,
      leaseToken,
      leaseTtlSeconds,
    ]);
    leaseHeld = Boolean(leaseRes.rows[0]?.acquired);
    if (!leaseHeld) {
      throw new Error(`Concurrent feed ingest lease already active for partner '${partnerSlug}'`);
    }

    if (!isReplay && !forceWhenUnchanged) {
      // Compare ONLY against the latest completed/replayed run (handles A -> B -> A reversions cleanly).
      const latestRes = await client.query(
        `select id, source_checksum
         from internal.feed_runs
         where partner_id = $1 and status in ('succeeded', 'replayed')
         order by finished_at desc nulls last, started_at desc
         limit 1`,
        [partnerId],
      );
      if (latestRes.rowCount > 0 && latestRes.rows[0].source_checksum === sourceChecksum) {
        const skipInsert = await client.query(
          `insert into internal.feed_runs (
            partner_id, source_checksum, source_format, status, finished_at
          ) values ($1, $2, $3, 'skipped_unchanged', pg_catalog.now())
          returning id`,
          [partnerId, sourceChecksum, format],
        );
        return {
          runId: skipInsert.rows[0].id,
          status: "skipped_unchanged",
          sourceChecksum,
          skippedReason: `Matches latest completed run ${latestRes.rows[0].id}`,
        };
      }
    }

    // Persist audit run + raw archive in committed state BEFORE opening merge transaction,
    // so downstream failures update this run row cleanly rather than vanishing on ROLLBACK.
    const runRes = await client.query(
      `insert into internal.feed_runs (
        partner_id, source_checksum, source_format, status, is_replay, replayed_from_run_id
      ) values ($1, $2, $3, 'running', $4, $5)
      returning id`,
      [partnerId, sourceChecksum, format, isReplay, replayedFromRunId],
    );
    runId = runRes.rows[0].id;

    await client.query(
      `insert into internal.feed_raw_archives (run_id, partner_id, source_format, raw_payload)
       values ($1, $2, $3, $4)`,
      [runId, partnerId, format, rawPayload],
    );

    const records = parseFeedPayload(rawPayload, format);
    const { valid, quarantined } = normalizeFeedRecords(records);

    await client.query("begin");
    await client.query(
      "update internal.feed_runs set total_rows = $2, quarantined_rows = $3 where id = $1",
      [runId, records.length, quarantined.length],
    );

    if (quarantined.length > 0) {
      for (const q of quarantined) {
        await client.query(
          `insert into internal.feed_quarantine (run_id, partner_id, row_num, raw_row, error_code, error_detail)
           values ($1, $2, $3, $4::jsonb, $5, $6)`,
          [runId, partnerId, q.row_num, JSON.stringify(q.raw_row), q.error_code, q.error_detail],
        );
      }
    }

    if (valid.length > 0) {
      const rowNums = valid.map((r) => r.row_num);
      const extIds = valid.map((r) => r.external_id);
      const gtins = valid.map((r) => r.gtin);
      const titles = valid.map((r) => JSON.stringify(r.title_i18n));
      const cats = valid.map((r) => r.category);
      const currencies = valid.map((r) => r.currency);
      const prices = valid.map((r) => r.price_cents);
      const countriesJson = valid.map((r) => JSON.stringify(r.countries_available));
      const hashes = valid.map((r) => r.content_hash);

      await client.query(
        `insert into internal.feed_staging (
          run_id, row_num, external_id, gtin, title_i18n, category, currency, price_cents, countries_available, content_hash
        )
        select
          $1::uuid,
          u.row_num,
          u.external_id,
          u.gtin,
          u.title_i18n::jsonb,
          u.category,
          u.currency,
          u.price_cents,
          array(select jsonb_array_elements_text(u.countries_json::jsonb)),
          u.content_hash
        from unnest(
          $2::int[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::int[], $9::text[], $10::text[]
        ) as u(row_num, external_id, gtin, title_i18n, category, currency, price_cents, countries_json, content_hash)`,
        [runId, rowNums, extIds, gtins, titles, cats, currencies, prices, countriesJson, hashes],
      );
    }

    const mergeRes = await client.query(
      "select * from internal.merge_partner_feed($1::uuid, $2::uuid, $3::uuid, $4::numeric, $5::int)",
      [runId, partnerId, leaseToken, abortDropRatio, graceMisses],
    );
    await client.query("commit");

    const stats = mergeRes.rows[0];
    return {
      runId,
      partnerSlug,
      sourceChecksum,
      totalRows: records.length,
      validRows: valid.length,
      quarantinedRows: quarantined.length,
      status: stats.run_status,
      inserted: stats.inserted_count,
      updated: stats.updated_count,
      unchanged: stats.unchanged_count,
      graceMissing: stats.grace_missing_count,
      archived: stats.archived_count,
      abortReason: stats.abort_reason,
    };
  } catch (err) {
    try {
      await client.query("rollback");
    } catch {
      // ignore if no active txn
    }
    if (runId) {
      await client.query(
        "update internal.feed_runs set status = 'failed', abort_reason = $2, finished_at = pg_catalog.now() where id = $1",
        [runId, err instanceof Error ? err.message.slice(0, 500) : String(err)],
      );
    }
    throw err;
  } finally {
    if (leaseHeld && partnerId) {
      try {
        await client.query("select internal.release_feed_lease($1, $2)", [partnerId, leaseToken]);
      } catch {
        // TTL guarantees cleanup even on abrupt disconnect
      }
    }
    await client.end();
  }
}

export async function replayArchivedFeedRun({ dbUrl, runId, abortDropRatio = 0.3, graceMisses = 2 }) {
  const client = new pg.Client({ connectionString: dbUrl });
  await client.connect();
  let row;
  try {
    const res = await client.query(
      `select a.raw_payload, a.source_format, p.slug as partner_slug
       from internal.feed_raw_archives a
       join public.partners p on p.id = a.partner_id
       where a.run_id = $1`,
      [runId],
    );
    if (res.rowCount === 0) {
      throw new Error(`No archived payload found for run_id=${runId}`);
    }
    row = res.rows[0];
  } finally {
    await client.end();
  }

  return ingestPartnerFeed({
    dbUrl,
    partnerSlug: row.partner_slug,
    rawPayload: row.raw_payload,
    format: row.source_format,
    isReplay: true,
    replayedFromRunId: runId,
    abortDropRatio,
    graceMisses,
  });
}

async function main() {
  const args = process.argv.slice(2);
  const dbUrl = process.env.SUPABASE_DB_URL;
  if (!dbUrl) {
    console.error("Set SUPABASE_DB_URL before running feed-importer CLI");
    process.exit(2);
  }

  if (args[0] === "replay" && args[1]) {
    const summary = await replayArchivedFeedRun({ dbUrl, runId: args[1] });
    console.log(JSON.stringify(summary, null, 2));
    return;
  }

  const partnerIdx = args.indexOf("--partner");
  const fileIdx = args.indexOf("--file");
  const urlIdx = args.indexOf("--url");
  const formatIdx = args.indexOf("--format");

  const partnerSlug = partnerIdx !== -1 ? args[partnerIdx + 1] : null;
  if (!partnerSlug || (fileIdx === -1 && urlIdx === -1)) {
    console.error("Usage: node src/feed-importer.mjs --partner <slug> (--file <path> | --url <http_url>) [--format csv|json]");
    console.error("   or: node src/feed-importer.mjs replay <run_id>");
    process.exit(2);
  }

  let rawPayload;
  let format = formatIdx !== -1 ? args[formatIdx + 1] : null;
  if (fileIdx !== -1) {
    const filePath = path.resolve(args[fileIdx + 1]);
    rawPayload = fs.readFileSync(filePath, "utf8");
    if (!format) format = filePath.endsWith(".json") ? "json" : "csv";
  } else {
    const url = args[urlIdx + 1];
    rawPayload = await fetchWithBackoff(url);
    if (!format) format = url.endsWith(".json") ? "json" : "csv";
  }

  const summary = await ingestPartnerFeed({ dbUrl, partnerSlug, rawPayload, format });
  console.log(JSON.stringify(summary, null, 2));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error("INGEST ERROR:", err);
    process.exit(1);
  });
}
