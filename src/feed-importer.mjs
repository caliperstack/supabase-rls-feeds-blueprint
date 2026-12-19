import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import pg from "pg";
import { hasPgUnsafeUnicode, normalizeFeedRecords, parseFeedPayload, sanitizeStringForPg } from "./feed-normalizer.mjs";

async function readResponseTextBounded(resp, maxBytes, safeEndpoint) {
  const contentLen = Number(resp.headers?.get("content-length") || 0);
  if (Number.isFinite(contentLen) && contentLen > maxBytes) {
    await resp.body?.cancel?.().catch(() => {});
    const sizeErr = new Error(`Feed payload from ${safeEndpoint} exceeds maxBytes (${contentLen})`);
    sizeErr.nonRetryable = true;
    throw sizeErr;
  }

  if (resp.body && typeof resp.body.getReader === "function") {
    const reader = resp.body.getReader();
    const chunks = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
        totalBytes += chunk.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel("maxBytes exceeded").catch(() => {});
          const sizeErr = new Error(`Feed payload from ${safeEndpoint} exceeds maxBytes`);
          sizeErr.nonRetryable = true;
          throw sizeErr;
        }
        chunks.push(chunk);
      }
    } finally {
      reader.releaseLock?.();
    }
    const combined = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return new TextDecoder("utf-8", { fatal: false }).decode(combined);
  }

  const rawText = await resp.text();
  if (Buffer.byteLength(rawText, "utf8") > maxBytes) {
    const sizeErr = new Error(`Feed payload from ${safeEndpoint} exceeds maxBytes`);
    sizeErr.nonRetryable = true;
    throw sizeErr;
  }
  return rawText;
}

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
        return await readResponseTextBounded(resp, maxBytes, safeEndpoint);
      }
      await resp.body?.cancel?.().catch(() => {});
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

export function detectFeedFormatFromSource(sourceRef, explicitFormat = null) {
  if (explicitFormat) return explicitFormat;
  if (/^https?:\/\//i.test(sourceRef)) {
    try {
      const parsed = new URL(sourceRef);
      return parsed.pathname.toLowerCase().endsWith(".json") ? "json" : "csv";
    } catch {
      return "csv";
    }
  }
  return sourceRef.toLowerCase().endsWith(".json") ? "json" : "csv";
}

export async function ingestPartnerFeed({
  dbUrl,
  partnerSlug,
  rawPayload,
  format = "csv",
  deliveryKey = null,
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
  const normalizedDeliveryKey = typeof deliveryKey === "string" && deliveryKey.trim() !== "" ? deliveryKey.trim() : null;
  const storedDeliveryKey = !isReplay && !forceWhenUnchanged ? normalizedDeliveryKey : null;
  const leaseToken = crypto.randomUUID();
  const client = new pg.Client({ connectionString: dbUrl });
  await client.connect();

  let partnerId = null;
  let leaseHeld = false;
  let runId = null;
  let committedRun = false;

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

    // Serialize delivery/checksum decision AND run+archive persistence under the same advisory lock + FOR UPDATE lease check.
    await client.query("begin");
    await client.query("select internal.assert_feed_lease_held($1::uuid, $2::uuid)", [partnerId, leaseToken]);

    if (!isReplay && !forceWhenUnchanged) {
      if (normalizedDeliveryKey) {
        const dupRes = await client.query(
          `select id from internal.feed_runs
           where partner_id = $1
             and delivery_key = $2
             and status in ('succeeded', 'replayed', 'skipped_unchanged')
           limit 1`,
          [partnerId, normalizedDeliveryKey],
        );
        if (dupRes.rowCount > 0) {
          await client.query("commit");
          return {
            runId: dupRes.rows[0].id,
            status: "skipped_unchanged",
            sourceChecksum,
            skippedReason: `Duplicate delivery_key '${normalizedDeliveryKey}' already completed`,
          };
        }
      }

      // Compare against latest completed/replayed run under lock (handles A -> B -> A reversions without stale races).
      // Only skip when there are no grace_missing rows AND no catalog row was modified after the latest completed run
      // (ensures manual operator drift is reconciled on the next regular import).
      const latestRes = await client.query(
        `select id, source_checksum, finished_at
         from internal.feed_runs
         where partner_id = $1 and status in ('succeeded', 'replayed')
         order by finished_at desc nulls last, started_at desc
         limit 1`,
        [partnerId],
      );
      if (latestRes.rowCount > 0 && latestRes.rows[0].source_checksum === sourceChecksum) {
        const stateRes = await client.query(
          `select
             exists (
               select 1 from public.partner_products
               where partner_id = $1 and status = 'grace_missing'
             ) as has_pending_missing,
             exists (
               select 1 from public.partner_products
               where partner_id = $1 and updated_at > $2
             ) as has_catalog_drift`,
          [partnerId, latestRes.rows[0].finished_at],
        );
        if (!stateRes.rows[0]?.has_pending_missing && !stateRes.rows[0]?.has_catalog_drift) {
          await client.query(
            `update public.partner_products
             set last_seen_at = pg_catalog.clock_timestamp()
             where partner_id = $1 and status = 'active'`,
            [partnerId],
          );
          const skipInsert = await client.query(
            `insert into internal.feed_runs (
              partner_id, source_checksum, source_format, status, delivery_key, finished_at
            ) values ($1, $2, $3, 'skipped_unchanged', $4, pg_catalog.clock_timestamp())
            returning id`,
            [partnerId, sourceChecksum, format, storedDeliveryKey],
          );
          await client.query("commit");
          return {
            runId: skipInsert.rows[0].id,
            status: "skipped_unchanged",
            sourceChecksum,
            skippedReason: `Matches latest completed run ${latestRes.rows[0].id}`,
          };
        }
      }
    }

    // Persist audit run + raw archive atomically in one committed transaction BEFORE parsing/merging,
    // so downstream failures update this committed run row cleanly instead of vanishing or leaving orphans.
    const needsEscapedArchive = hasPgUnsafeUnicode(rawPayload);
    const archivedText = needsEscapedArchive ? sanitizeStringForPg(rawPayload) : rawPayload;
    const archivedB64 = needsEscapedArchive ? Buffer.from(rawPayload, "utf8").toString("base64") : null;

    const runRes = await client.query(
      `insert into internal.feed_runs (
        partner_id, source_checksum, source_format, status, delivery_key, is_replay, replayed_from_run_id
      ) values ($1, $2, $3, 'running', $4, $5, $6)
      returning id`,
      [partnerId, sourceChecksum, format, storedDeliveryKey, isReplay, replayedFromRunId],
    );
    runId = runRes.rows[0].id;

    await client.query(
      `insert into internal.feed_raw_archives (run_id, partner_id, source_format, raw_payload, raw_payload_b64)
       values ($1, $2, $3, $4, $5)`,
      [runId, partnerId, format, archivedText, archivedB64],
    );
    await client.query("commit");
    committedRun = true;

    const records = parseFeedPayload(rawPayload, format);
    const { valid, quarantined } = normalizeFeedRecords(records);
    const observedIds = [
      ...new Set([
        ...valid.map((r) => r.external_id),
        ...quarantined.map((q) => q.observed_external_id).filter(Boolean),
      ]),
    ];

    await client.query("begin");
    await client.query("select internal.assert_feed_lease_held($1::uuid, $2::uuid)", [partnerId, leaseToken]);
    await client.query(
      "update internal.feed_runs set total_rows = $2, quarantined_rows = $3 where id = $1",
      [runId, records.length, quarantined.length],
    );

    if (quarantined.length > 0) {
      const qRowNums = quarantined.map((q) => q.row_num);
      const qRawRows = quarantined.map((q) => JSON.stringify(q.raw_row));
      const qRawEscaped = quarantined.map((q) => q.raw_row_escaped);
      const qCodes = quarantined.map((q) => q.error_code);
      const qDetails = quarantined.map((q) => q.error_detail);
      await client.query(
        `insert into internal.feed_quarantine (
          run_id, partner_id, row_num, raw_row, raw_row_escaped, error_code, error_detail
        )
        select
          $1::uuid,
          $2::uuid,
          u.row_num,
          u.raw_row::jsonb,
          u.raw_row_escaped,
          u.error_code,
          u.error_detail
        from unnest($3::int[], $4::text[], $5::text[], $6::text[], $7::text[])
          as u(row_num, raw_row, raw_row_escaped, error_code, error_detail)`,
        [runId, partnerId, qRowNums, qRawRows, qRawEscaped, qCodes, qDetails],
      );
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
      "select * from internal.merge_partner_feed($1::uuid, $2::uuid, $3::uuid, $4::numeric, $5::int, $6::text[])",
      [runId, partnerId, leaseToken, abortDropRatio, graceMisses, observedIds],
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
    if (committedRun && runId) {
      await client.query(
        "update internal.feed_runs set status = 'failed', abort_reason = $2, finished_at = pg_catalog.clock_timestamp() where id = $1 and status = 'running'",
        [runId, err instanceof Error ? err.message.slice(0, 500) : String(err)],
      ).catch(() => {});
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
      `select a.raw_payload, a.raw_payload_b64, a.source_format, p.slug as partner_slug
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

  const decodedPayload = row.raw_payload_b64
    ? Buffer.from(row.raw_payload_b64, "base64").toString("utf8")
    : row.raw_payload;

  return ingestPartnerFeed({
    dbUrl,
    partnerSlug: row.partner_slug,
    rawPayload: decodedPayload,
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
    format = detectFeedFormatFromSource(filePath, format);
  } else {
    const url = args[urlIdx + 1];
    rawPayload = await fetchWithBackoff(url);
    format = detectFeedFormatFromSource(url, format);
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
