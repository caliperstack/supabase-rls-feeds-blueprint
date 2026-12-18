import crypto from "node:crypto";

const ALLOWED_CURRENCIES = new Set(["EUR", "CHF"]);
const ALLOWED_COUNTRIES = new Set(["FR", "CH", "BE"]);
const SUPPORTED_LOCALES = ["fr", "de", "nl", "it", "en"];

export function stripBom(text) {
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

const INT4_MAX = 2_147_483_647;

export function isValidGtinCheckDigit(gtin) {
  if (typeof gtin !== "string" || !/^(?:\d{8}|\d{12}|\d{13}|\d{14})$/.test(gtin)) return false;
  if (/^0+$/.test(gtin)) return false;
  const digits = gtin.split("").map(Number);
  const check = digits.pop();
  let sum = 0;
  // GS1 standard: walk from rightmost payload digit leftwards, alternating weight 3, 1, 3, 1...
  for (let i = digits.length - 1, pos = 0; i >= 0; i--, pos++) {
    sum += digits[i] * (pos % 2 === 0 ? 3 : 1);
  }
  const expected = (10 - (sum % 10)) % 10;
  return check === expected;
}

export function parsePriceToCents(raw) {
  let text;
  if (typeof raw === "number") {
    if (!Number.isFinite(raw) || raw < 0) return null;
    text = raw.toString();
  } else if (typeof raw === "string") {
    text = raw;
  } else {
    return null;
  }

  let cleaned = text.trim().replace(/[\s\u00A0\u202F'’]/g, "");
  if (!cleaned || /[eE]/.test(cleaned)) return null;

  // Validate unambiguous European (1.250,50) vs US/CH (1,250.50) grouping; reject ambiguous hybrids like "1,2.3".
  if (cleaned.includes(",") && cleaned.includes(".")) {
    if (/^\d{1,3}(?:\.\d{3})+(?:,\d{1,2})?$/.test(cleaned)) {
      cleaned = cleaned.replace(/\./g, "").replace(",", ".");
    } else if (/^\d{1,3}(?:,\d{3})+(?:\.\d{1,2})?$/.test(cleaned)) {
      cleaned = cleaned.replace(/,/g, "");
    } else {
      return null;
    }
  } else if (cleaned.includes(",")) {
    if (/^\d{1,3}(?:,\d{3})+$/.test(cleaned) && cleaned.length > 4) {
      return null; // Reject ambiguous "1,250" without explicit decimals when comma could mean decimal
    }
    const parts = cleaned.split(",");
    if (parts.length !== 2 || parts[1].length > 2 || parts[1].length === 0) return null;
    cleaned = `${parts[0]}.${parts[1]}`;
  }

  if (!/^\d+(?:\.\d{1,2})?$/.test(cleaned)) return null;
  const [whole, frac = ""] = cleaned.split(".");
  const cents = Number(whole) * 100 + Number(frac.padEnd(2, "0"));
  if (!Number.isSafeInteger(cents) || cents > INT4_MAX) return null;
  return cents;
}

function countDelimiterOutsideQuotes(line, delim) {
  let count = 0;
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"' && line[i + 1] === '"') {
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === delim) {
      count++;
    }
  }
  return count;
}

export function parseCsv(rawText) {
  const text = stripBom(rawText).replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const lines = text.split("\n");
  const firstNonEmpty = lines.find((l) => l.trim().length > 0);
  if (!firstNonEmpty) return [];

  // Auto-detect delimiter from header line outside quoted tokens (semicolon common in FR/CH Excel exports)
  const semiCount = countDelimiterOutsideQuotes(firstNonEmpty, ";");
  const commaCount = countDelimiterOutsideQuotes(firstNonEmpty, ",");
  const delimiter = semiCount > commaCount ? ";" : ",";

  const rows = [];
  let currentRow = [];
  let field = "";
  let inQuotes = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"' && text[i + 1] === '"') {
        field += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        field += ch;
      }
    } else if (ch === '"' && field.trim() === "") {
      field = "";
      inQuotes = true;
    } else if (ch === delimiter) {
      currentRow.push(field);
      field = "";
    } else if (ch === "\n") {
      currentRow.push(field);
      if (currentRow.some((cell) => cell.trim() !== "")) {
        rows.push(currentRow);
      }
      currentRow = [];
      field = "";
    } else {
      field += ch;
    }
  }
  if (inQuotes) {
    throw new Error("Malformed CSV: unterminated quoted field at EOF");
  }
  currentRow.push(field);
  if (currentRow.some((cell) => cell.trim() !== "")) {
    rows.push(currentRow);
  }
  if (rows.length < 2) return [];

  const headers = rows[0].map((h) => h.trim().toLowerCase());
  const seenHeaders = new Set();
  for (const h of headers) {
    if (!h) continue;
    if (seenHeaders.has(h)) {
      throw new Error(`Malformed CSV: duplicate column header '${h}'`);
    }
    seenHeaders.add(h);
  }

  return rows.slice(1).map((cols) => {
    const obj = {};
    headers.forEach((h, idx) => {
      if (h) obj[h] = (cols[idx] ?? "").trim();
    });
    return obj;
  });
}

export function parseFeedPayload(rawText, format = "csv") {
  const clean = stripBom(rawText);
  if (format === "csv") {
    return parseCsv(clean);
  }
  if (format === "json") {
    const parsed = JSON.parse(clean);
    if (Array.isArray(parsed)) return parsed;
    if (parsed && Array.isArray(parsed.products)) return parsed.products;
    if (parsed && Array.isArray(parsed.items)) return parsed.items;
    throw new Error("Unsupported JSON feed root: expected array, .products, or .items");
  }
  throw new Error(`Unsupported feed format: ${format}`);
}

export function computeContentHash(normalized) {
  const canonical = JSON.stringify({
    external_id: normalized.external_id,
    gtin: normalized.gtin,
    title_i18n: Object.keys(normalized.title_i18n)
      .sort()
      .reduce((acc, k) => {
        acc[k] = normalized.title_i18n[k];
        return acc;
      }, {}),
    category: normalized.category,
    currency: normalized.currency,
    price_cents: normalized.price_cents,
    countries_available: [...normalized.countries_available].sort(),
  });
  return crypto.createHash("sha256").update(canonical).digest("hex");
}

export function normalizeFeedRecords(rawRecords) {
  const valid = [];
  const quarantined = [];
  const seenExternalIds = new Set();

  rawRecords.forEach((raw, idx) => {
    const rowNum = idx + 1;
    const reject = (code, detail) => {
      quarantined.push({ row_num: rowNum, raw_row: raw, error_code: code, error_detail: detail });
    };

    if (!raw || typeof raw !== "object") {
      return reject("INVALID_ROW", "Record is not an object");
    }

    const externalId = String(raw.external_id ?? raw.sku ?? raw.id ?? "").normalize("NFC").trim();
    if (!externalId || externalId.length > 128) {
      return reject("MISSING_EXTERNAL_ID", "external_id is empty or exceeds 128 chars");
    }
    if (externalId.includes("\uFFFD")) {
      return reject("INVALID_ENCODING", "external_id contains UTF-8 replacement characters");
    }
    if (seenExternalIds.has(externalId)) {
      return reject("DUPLICATE_EXTERNAL_ID", `Duplicate external_id '${externalId}' within the same feed batch`);
    }

    let gtin = null;
    if (raw.gtin !== undefined && raw.gtin !== null && raw.gtin !== "") {
      if (typeof raw.gtin !== "string") {
        return reject("INVALID_GTIN", "GTIN must be provided as text so leading zeros are never stripped");
      }
      const trimmedGtin = raw.gtin.normalize("NFC").trim();
      if (trimmedGtin !== "") {
        if (!isValidGtinCheckDigit(trimmedGtin)) {
          return reject("INVALID_GTIN", `Invalid GTIN '${trimmedGtin}' (expected 8/12/13/14 digits with valid GS1 check digit)`);
        }
        gtin = trimmedGtin;
      }
    }

    const titleI18n = {};
    if (raw.title_i18n && typeof raw.title_i18n === "object") {
      for (const loc of SUPPORTED_LOCALES) {
        const val = String(raw.title_i18n[loc] ?? "").normalize("NFC").trim();
        if (val.includes("\uFFFD")) {
          return reject("INVALID_ENCODING", `Localized title_${loc} contains invalid UTF-8 replacement character`);
        }
        if (val) titleI18n[loc] = val;
      }
    }
    for (const loc of SUPPORTED_LOCALES) {
      const val = String(raw[`title_${loc}`] ?? "").normalize("NFC").trim();
      if (val.includes("\uFFFD")) {
        return reject("INVALID_ENCODING", `Localized title_${loc} contains invalid UTF-8 replacement character`);
      }
      if (val) titleI18n[loc] = val;
    }
    if (Object.keys(titleI18n).length === 0 && raw.title) {
      const fallback = String(raw.title).normalize("NFC").trim();
      if (fallback.includes("\uFFFD")) {
        return reject("INVALID_ENCODING", "Product title contains invalid UTF-8 replacement character");
      }
      if (fallback) titleI18n.fr = fallback;
    }
    if (Object.keys(titleI18n).length === 0) {
      return reject("MISSING_TITLE", "At least one localized product title is required");
    }

    const category = String(raw.category ?? "").normalize("NFC").trim();
    if (!category || category.length > 80) {
      return reject("MISSING_CATEGORY", "category is empty or exceeds 80 chars");
    }
    if (category.includes("\uFFFD")) {
      return reject("INVALID_ENCODING", "category contains invalid UTF-8 replacement character");
    }

    const currency = String(raw.currency ?? "").trim().toUpperCase();
    if (!ALLOWED_CURRENCIES.has(currency)) {
      return reject("INVALID_CURRENCY", `Unsupported currency '${currency}' (allowed: EUR, CHF)`);
    }

    let priceCents = null;
    if (raw.price_cents !== undefined && raw.price_cents !== null && raw.price_cents !== "") {
      if (
        typeof raw.price_cents === "number" &&
        Number.isSafeInteger(raw.price_cents) &&
        raw.price_cents >= 0 &&
        raw.price_cents <= INT4_MAX
      ) {
        priceCents = raw.price_cents;
      } else if (typeof raw.price_cents === "string" && /^\d{1,10}$/.test(raw.price_cents.trim())) {
        const parsed = Number(raw.price_cents.trim());
        if (Number.isSafeInteger(parsed) && parsed <= INT4_MAX) priceCents = parsed;
      }
    } else {
      priceCents = parsePriceToCents(raw.price);
    }
    if (priceCents === null) {
      return reject("INVALID_PRICE", `Unparseable price '${raw.price ?? raw.price_cents}'`);
    }

    let rawCountries = raw.countries_available ?? raw.countries ?? [];
    if (typeof rawCountries === "string") {
      rawCountries = rawCountries
        .split(/[,;|/]/)
        .map((c) => c.trim().toUpperCase())
        .filter(Boolean);
    } else if (Array.isArray(rawCountries)) {
      rawCountries = rawCountries.map((c) => String(c).trim().toUpperCase()).filter(Boolean);
    } else {
      rawCountries = [];
    }
    const countries = [...new Set(rawCountries)].filter((c) => ALLOWED_COUNTRIES.has(c)).sort();
    if (countries.length === 0 || countries.length !== [...new Set(rawCountries)].length) {
      return reject(
        "INVALID_COUNTRIES",
        `Countries must be a non-empty subset of FR, CH, BE (got: ${JSON.stringify(raw.countries ?? raw.countries_available)})`,
      );
    }

    seenExternalIds.add(externalId);
    const record = {
      row_num: rowNum,
      external_id: externalId,
      gtin,
      title_i18n: titleI18n,
      category,
      currency,
      price_cents: priceCents,
      countries_available: countries,
    };
    record.content_hash = computeContentHash(record);
    valid.push(record);
  });

  return { valid, quarantined };
}
