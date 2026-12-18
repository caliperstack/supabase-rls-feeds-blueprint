// Supabase Edge Function (Deno) handling partner feed webhook ingestion.
// Enforces:
//  1. Content-Type allowlist (`application/json`, `text/csv`, `application/csv`).
//  2. Streaming 2 MB hard limit BEFORE full-body buffering (`Content-Length` + stream byte counter).
//  3. Per-partner HMAC-SHA256 verification over raw bytes (`X-Partner-Signature: sha256=<hex>`),
//     strict integer timestamp window (`±300s`), and durable replay deduplication in Postgres.
//  4. Atomic queueing into `internal.feed_runs` (`queued`) + `internal.feed_raw_archives` before returning 202.

import { createClient } from "https://esm.sh/@supabase/supabase-js@2.49.1";

const MAX_SKEW_SECONDS = 300;
const MAX_PAYLOAD_BYTES = 2_000_000;

function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function computeHmacHexOverBytes(secret: string, prefix: string, payloadBytes: Uint8Array): Promise<string> {
  const enc = new TextEncoder();
  const prefixBytes = enc.encode(prefix);
  const combined = new Uint8Array(prefixBytes.length + payloadBytes.length);
  combined.set(prefixBytes, 0);
  combined.set(payloadBytes, prefixBytes.length);

  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, combined);
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function readBoundedBytes(req: Request, maxBytes: number): Promise<Uint8Array | null> {
  const clHeader = req.headers.get("content-length");
  if (clHeader !== null) {
    if (!/^\d+$/.test(clHeader) || Number(clHeader) > maxBytes) {
      return null;
    }
  }
  if (!req.body) return new Uint8Array(0);
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

function detectFormat(contentType: string): "json" | "csv" | null {
  const mime = contentType.split(";")[0].trim().toLowerCase();
  if (mime === "application/json" || mime.endsWith("+json")) return "json";
  if (mime === "text/csv" || mime === "application/csv") return "csv";
  return null;
}

Deno.serve(async (req: Request): Promise<Response> => {
  if (req.method !== "POST") {
    return Response.json({ error: "Method not allowed" }, { status: 405 });
  }

  const format = detectFormat(req.headers.get("content-type") ?? "");
  if (!format) {
    return Response.json({ error: "Unsupported Content-Type (expected application/json or text/csv)" }, { status: 415 });
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!supabaseUrl || !serviceRoleKey) {
    return Response.json({ error: "Ingest service misconfigured" }, { status: 500 });
  }

  const tsHeader = (req.headers.get("x-feed-timestamp") ?? "").trim();
  const sigHeader = (req.headers.get("x-partner-signature") ?? "").trim();
  const partnerSlug = (req.headers.get("x-partner-slug") ?? "").trim().toLowerCase();

  if (!/^[a-z0-9-]{2,64}$/.test(partnerSlug)) {
    return Response.json({ error: "Invalid x-partner-slug" }, { status: 400 });
  }
  if (!/^\d{10,12}$/.test(tsHeader)) {
    return Response.json({ error: "Invalid x-feed-timestamp" }, { status: 401 });
  }

  const tsSec = Number(tsHeader);
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - tsSec) > MAX_SKEW_SECONDS) {
    return Response.json({ error: "Stale x-feed-timestamp" }, { status: 401 });
  }

  const rawBytes = await readBoundedBytes(req, MAX_PAYLOAD_BYTES);
  if (rawBytes === null) {
    return Response.json({ error: "Payload too large" }, { status: 413 });
  }
  if (rawBytes.byteLength === 0) {
    return Response.json({ error: "Empty request body" }, { status: 400 });
  }

  const admin = createClient(supabaseUrl, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  // Fetch active partner & per-partner HMAC credential via service_role-only RPC.
  const { data: creds, error: credErr } = await admin.rpc("get_partner_webhook_secret", {
    p_partner_slug: partnerSlug,
  });
  if (credErr) {
    return Response.json({ error: "Internal ingest dependency failure" }, { status: 500 });
  }
  const credential = Array.isArray(creds) ? creds[0] : creds;
  if (!credential?.hmac_secret) {
    return Response.json({ error: "Unknown partner or inactive webhook credential" }, { status: 404 });
  }

  const expectedHex = await computeHmacHexOverBytes(
    credential.hmac_secret,
    `${tsSec}.${partnerSlug}.`,
    rawBytes,
  );
  const providedHex = sigHeader.startsWith("sha256=") ? sigHeader.slice(7).toLowerCase() : "";
  if (!/^[0-9a-f]{64}$/.test(providedHex) || !timingSafeEqualHex(expectedHex, providedHex)) {
    return Response.json({ error: "Invalid webhook signature" }, { status: 401 });
  }

  let decodedText: string;
  try {
    decodedText = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(rawBytes);
  } catch {
    return Response.json({ error: "Invalid UTF-8 payload encoding" }, { status: 400 });
  }

  const payloadHashBuf = await crypto.subtle.digest("SHA-256", rawBytes);
  const checksum = Array.from(new Uint8Array(payloadHashBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  const { data: enqueueRows, error: enqueueErr } = await admin.rpc("enqueue_partner_webhook_feed", {
    p_partner_slug: partnerSlug,
    p_delivery_hash: providedHex,
    p_source_checksum: checksum,
    p_source_format: format,
    p_raw_payload: decodedText,
  });
  if (enqueueErr) {
    return Response.json({ error: "Failed to persist webhook delivery" }, { status: 500 });
  }

  const result = Array.isArray(enqueueRows) ? enqueueRows[0] : enqueueRows;
  if (result?.is_duplicate) {
    return Response.json({ error: "Duplicate webhook delivery rejected" }, { status: 409 });
  }

  return Response.json(
    {
      accepted: true,
      queued: true,
      run_id: result?.run_id ?? null,
      partner_slug: partnerSlug,
      format,
      checksum,
    },
    { status: 202 },
  );
});
