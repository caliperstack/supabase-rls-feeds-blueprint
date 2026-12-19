import crypto from "node:crypto";

const ALLOWED_CURRENCIES = new Set(["EUR", "CHF"]);
const ALLOWED_COUNTRIES = new Set(["FR", "CH", "BE"]);
const SUPPORTED_LOCALES = ["fr", "de", "nl", "it", "en"];
const CSV_META_SYMBOL = Symbol("csvMeta");
const UNPAIRED_SURROGATE_RE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const UNSAFE_WS_RE = /[\r\n\t\v\f]/;

export function stripBom(text) {
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

const INT4_MAX = 2_147_483_647;

export function hasPgUnsafeUnicode(value) {
  return typeof value === "string" && (value.includes("\u0000") || value.includes("\uFFFD") || UNPAIRED_SURROGATE_RE.test(value));
}

export function sanitizeStringForPg(str) {
  let out = "";
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code === 0) {
      out += "\\u0000";
    } else if (code >= 0xd800 && code <= 0xdbff) {
      const next = str.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        out += str[i] + str[i + 1];
        i++;
      } else {
        out += `\\u${code.toString(16).toUpperCase().padStart(4, "0")}`;
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      out += `\\u${code.toString(16).toUpperCase().padStart(4, "0")}`;
    } else {
      out += str[i];
    }
  }
  return out;
}

const MAX_SANITIZE_DEPTH = 16;
const MAX_SANITIZE_NODES = 1000;

export function sanitizeJsonValueForPg(value, maxDepth = MAX_SANITIZE_DEPTH, maxNodes = MAX_SANITIZE_NODES) {
  let visitedCount = 0;
  const seen = new WeakSet();

  function walk(val, depth) {
    visitedCount++;
    if (visitedCount > maxNodes) return "[Truncated: node limit]";
    if (typeof val === "string") return sanitizeStringForPg(val);
    if (val === null || typeof val === "boolean") return val;
    if (typeof val === "number") return Number.isFinite(val) ? val : String(val);
    if (val === undefined) return null;
    if (typeof val !== "object") return sanitizeStringForPg(Object.prototype.toString.call(val));
    if (depth >= maxDepth) return Array.isArray(val) ? "[Truncated: max depth]" : "[Truncated: max depth]";
    if (seen.has(val)) return "[Circular]";
    seen.add(val);
    try {
      if (Array.isArray(val)) {
        const arr = [];
        for (let i = 0; i < val.length; i++) {
          if (visitedCount >= maxNodes) {
            arr.push("[Truncated: node limit]");
            break;
          }
          arr.push(walk(val[i], depth + 1));
        }
        return arr;
      }
      const out = {};
      for (const key of Object.keys(val)) {
        if (visitedCount >= maxNodes) {
          out._truncated = true;
          break;
        }
        out[sanitizeStringForPg(key)] = walk(val[key], depth + 1);
      }
      return out;
    } finally {
      seen.delete(val);
    }
  }

  try {
    return walk(value, 0);
  } catch {
    return { _truncated: true, reason: "Unable to sanitize raw row" };
  }
}

export function serializeRawRowEscaped(value) {
  try {
    const json = JSON.stringify(value);
    if (typeof json === "string") {
      return sanitizeStringForPg(json.length > 16384 ? `${json.slice(0, 16384)}...[truncated]` : json);
    }
  } catch {
    // Fall through to bounded sanitizer
  }
  try {
    return sanitizeStringForPg(JSON.stringify(sanitizeJsonValueForPg(value)));
  } catch {
    return '{"_truncated":true}';
  }
}

function asStrictOptionalString(value) {
  if (value === undefined || value === null) return { ok: true, value: "" };
  if (typeof value === "string") return { ok: true, value };
  return { ok: false, value: "" };
}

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

function validateAndStripGrouping(wholePart) {
  if (!wholePart || !/^\d/.test(wholePart)) return null;
  const hasSpace = /[ \u00A0\u202F]/.test(wholePart);
  const hasApos = /['’]/.test(wholePart);
  const hasDot = wholePart.includes(".");
  const hasComma = wholePart.includes(",");

  const groupKinds = [hasSpace, hasApos, hasDot, hasComma].filter(Boolean).length;
  if (groupKinds > 1) return null;
  if (groupKinds === 0) return /^\d+$/.test(wholePart) ? wholePart : null;

  if (hasSpace) {
    if (!/^\d{1,3}(?:[ \u00A0\u202F]\d{3})+$/.test(wholePart)) return null;
    return wholePart.replace(/[ \u00A0\u202F]/g, "");
  }
  if (hasApos) {
    if (!/^\d{1,3}(?:['’]\d{3})+$/.test(wholePart)) return null;
    return wholePart.replace(/['’]/g, "");
  }
  if (hasDot) {
    if (!/^\d{1,3}(?:\.\d{3})+$/.test(wholePart)) return null;
    return wholePart.replace(/\./g, "");
  }
  if (hasComma) {
    if (!/^\d{1,3}(?:,\d{3})+$/.test(wholePart)) return null;
    return wholePart.replace(/,/g, "");
  }
  return null;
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

  // Reject embedded line breaks / tabs / control whitespace rather than stripping them into valid digits.
  if (UNSAFE_WS_RE.test(text) || hasPgUnsafeUnicode(text)) return null;
  const trimmed = text.trim();
  if (!trimmed || /[eE]/.test(trimmed)) return null;

  let wholeRaw = trimmed;
  let fracRaw = "";

  const lastComma = trimmed.lastIndexOf(",");
  const lastDot = trimmed.lastIndexOf(".");

  if (lastComma !== -1 && lastDot !== -1) {
    if (lastComma > lastDot) {
      // European format: 1.250,50 (only dots allowed as thousands separator)
      wholeRaw = trimmed.slice(0, lastComma);
      fracRaw = trimmed.slice(lastComma + 1);
      if (/[ \u00A0\u202F'’]/.test(wholeRaw) || !/^\d{1,3}(?:\.\d{3})+$/.test(wholeRaw)) return null;
    } else {
      // US/CH format: 1,250.50 (only commas allowed as thousands separator)
      wholeRaw = trimmed.slice(0, lastDot);
      fracRaw = trimmed.slice(lastDot + 1);
      if (/[ \u00A0\u202F'’]/.test(wholeRaw) || !/^\d{1,3}(?:,\d{3})+$/.test(wholeRaw)) return null;
    }
    if (!/^\d{1,2}$/.test(fracRaw)) return null;
  } else if (lastComma !== -1) {
    const commaCount = (trimmed.match(/,/g) || []).length;
    if (commaCount > 1) return null;
    const after = trimmed.slice(lastComma + 1);
    const before = trimmed.slice(0, lastComma);
    if (after.length === 3 && /^\d{1,3}$/.test(before)) return null; // Reject ambiguous "1,250"
    if (!/^\d{1,2}$/.test(after)) return null;
    wholeRaw = before;
    fracRaw = after;
  } else if (lastDot !== -1) {
    const dotCount = (trimmed.match(/\./g) || []).length;
    if (dotCount === 1) {
      const after = trimmed.slice(lastDot + 1);
      const before = trimmed.slice(0, lastDot);
      if (/^\d{1,2}$/.test(after)) {
        wholeRaw = before;
        fracRaw = after;
      } else {
        // Not a 1-2 digit decimal part -> reject (never accept "1.250" blindly as decimal or thousands)
        return null;
      }
    } else {
      // Multiple dots without decimal comma -> ambiguous/malformed
      return null;
    }
  }

  const normalizedWhole = validateAndStripGrouping(wholeRaw);
  if (normalizedWhole === null) return null;

  const cents = Number(normalizedWhole) * 100 + Number(fracRaw.padEnd(2, "0"));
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
    if (cols.length !== headers.length) {
      Object.defineProperty(obj, CSV_META_SYMBOL, {
        enumerable: false,
        value: {
          expectedColumns: headers.length,
          actualColumns: cols.length,
          rawCells: cols.map((c) => c.trim()),
        },
      });
    }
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

function extractSafeCandidateId(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const candidate = raw.external_id ?? raw.sku ?? raw.id;
  if (typeof candidate !== "string") return null;
  if (hasPgUnsafeUnicode(candidate)) return null;
  const normalized = candidate.normalize("NFC").trim();
  if (!normalized || normalized.length > 128) return null;
  return normalized;
}

export function normalizeFeedRecords(rawRecords) {
  const valid = [];
  const quarantined = [];
  const seenExternalIds = new Set();

  rawRecords.forEach((raw, idx) => {
    const rowNum = idx + 1;
    let candidateExternalId = null;

    const reject = (code, detail, observedId = candidateExternalId) => {
      const safeRawRow = sanitizeJsonValueForPg(raw);
      const rawRowEscaped = serializeRawRowEscaped(raw);
      const csvMeta = raw && typeof raw === "object" ? raw[CSV_META_SYMBOL] : null;
      const persistedRow = csvMeta
        ? { ...safeRawRow, _csv_columns_expected: csvMeta.expectedColumns, _csv_columns_actual: csvMeta.actualColumns, _raw_cells: sanitizeJsonValueForPg(csvMeta.rawCells) }
        : safeRawRow;
      quarantined.push({
        row_num: rowNum,
        raw_row: persistedRow && typeof persistedRow === "object" && !Array.isArray(persistedRow)
          ? persistedRow
          : { value: persistedRow },
        raw_row_escaped: csvMeta ? serializeRawRowEscaped({ ...persistedRow }) : rawRowEscaped,
        error_code: code,
        error_detail: sanitizeStringForPg(String(detail)),
        observed_external_id: observedId || null,
      });
    };

    try {
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
        return reject("INVALID_ROW", "Record is not a plain object", null);
      }

      // Check CSV column-count mismatch before accepting fields (prevents unquoted FR decimal "12,50" -> 1200 cents).
      const csvMeta = raw[CSV_META_SYMBOL];
      if (csvMeta) {
        const maybeId = extractSafeCandidateId(raw);
        return reject(
          "CSV_COLUMN_MISMATCH",
          `CSV row has ${csvMeta.actualColumns} column(s), expected ${csvMeta.expectedColumns}`,
          maybeId,
        );
      }

      const rawIdCandidate = raw.external_id ?? raw.sku ?? raw.id;
      const idCheck = asStrictOptionalString(rawIdCandidate);
      if (!idCheck.ok) {
        return reject("INVALID_EXTERNAL_ID", "external_id must be a string", null);
      }
      if (hasPgUnsafeUnicode(idCheck.value)) {
        return reject("INVALID_ENCODING", "external_id contains invalid Unicode (NUL, surrogate, or U+FFFD)", null);
      }
      const externalId = idCheck.value.normalize("NFC").trim();
      if (!externalId || externalId.length > 128) {
        return reject("MISSING_EXTERNAL_ID", "external_id is empty or exceeds 128 chars", null);
      }
      candidateExternalId = externalId;

      if (seenExternalIds.has(externalId)) {
        return reject("DUPLICATE_EXTERNAL_ID", `Duplicate external_id '${externalId}' within the same feed batch`, externalId);
      }

      let gtin = null;
      if (raw.gtin !== undefined && raw.gtin !== null && raw.gtin !== "") {
        if (typeof raw.gtin !== "string") {
          return reject("INVALID_GTIN", "GTIN must be provided as text so leading zeros are never stripped");
        }
        if (hasPgUnsafeUnicode(raw.gtin)) {
          return reject("INVALID_ENCODING", "gtin contains invalid Unicode (NUL, surrogate, or U+FFFD)");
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
      if (raw.title_i18n !== undefined && raw.title_i18n !== null) {
        if (typeof raw.title_i18n !== "object" || Array.isArray(raw.title_i18n)) {
          return reject("INVALID_TITLE", "title_i18n must be an object of locale -> string");
        }
        for (const loc of SUPPORTED_LOCALES) {
          const check = asStrictOptionalString(raw.title_i18n[loc]);
          if (!check.ok) {
            return reject("INVALID_TITLE", `Localized title_${loc} must be a string`);
          }
          if (hasPgUnsafeUnicode(check.value)) {
            return reject("INVALID_ENCODING", `Localized title_${loc} contains invalid Unicode`);
          }
          const val = check.value.normalize("NFC").trim();
          if (val) titleI18n[loc] = val;
        }
      }
      for (const loc of SUPPORTED_LOCALES) {
        const check = asStrictOptionalString(raw[`title_${loc}`]);
        if (!check.ok) {
          return reject("INVALID_TITLE", `Localized title_${loc} must be a string`);
        }
        if (hasPgUnsafeUnicode(check.value)) {
          return reject("INVALID_ENCODING", `Localized title_${loc} contains invalid Unicode`);
        }
        const val = check.value.normalize("NFC").trim();
        if (val) titleI18n[loc] = val;
      }
      if (Object.keys(titleI18n).length === 0 && raw.title !== undefined && raw.title !== null && raw.title !== "") {
        if (typeof raw.title !== "string") {
          return reject("INVALID_TITLE", "Product title must be a string");
        }
        if (hasPgUnsafeUnicode(raw.title)) {
          return reject("INVALID_ENCODING", "Product title contains invalid Unicode");
        }
        const fallback = raw.title.normalize("NFC").trim();
        if (fallback) titleI18n.fr = fallback;
      }
      if (Object.keys(titleI18n).length === 0) {
        return reject("MISSING_TITLE", "At least one localized product title is required");
      }

      const categoryCheck = asStrictOptionalString(raw.category);
      if (!categoryCheck.ok) {
        return reject("INVALID_CATEGORY", "category must be a string");
      }
      if (hasPgUnsafeUnicode(categoryCheck.value)) {
        return reject("INVALID_ENCODING", "category contains invalid Unicode");
      }
      const category = categoryCheck.value.normalize("NFC").trim();
      if (!category || category.length > 80) {
        return reject("MISSING_CATEGORY", "category is empty or exceeds 80 chars");
      }

      const currencyCheck = asStrictOptionalString(raw.currency);
      if (!currencyCheck.ok || hasPgUnsafeUnicode(currencyCheck.value)) {
        return reject("INVALID_CURRENCY", "currency must be a valid string (EUR or CHF)");
      }
      const currency = currencyCheck.value.trim().toUpperCase();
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
        } else if (
          typeof raw.price_cents === "string" &&
          !hasPgUnsafeUnicode(raw.price_cents) &&
          /^\d{1,10}$/.test(raw.price_cents.trim())
        ) {
          const parsed = Number(raw.price_cents.trim());
          if (Number.isSafeInteger(parsed) && parsed <= INT4_MAX) priceCents = parsed;
        }
      } else {
        priceCents = parsePriceToCents(raw.price);
      }
      if (priceCents === null) {
        return reject("INVALID_PRICE", `Unparseable price '${sanitizeStringForPg(String(raw.price ?? raw.price_cents))}'`);
      }

      let rawCountries = raw.countries_available ?? raw.countries ?? [];
      if (typeof rawCountries === "string") {
        if (hasPgUnsafeUnicode(rawCountries)) {
          return reject("INVALID_ENCODING", "countries contains invalid Unicode");
        }
        rawCountries = rawCountries
          .split(/[,;|/]/)
          .map((c) => c.trim().toUpperCase())
          .filter(Boolean);
      } else if (Array.isArray(rawCountries)) {
        const mapped = [];
        for (const entry of rawCountries) {
          if (typeof entry !== "string" || hasPgUnsafeUnicode(entry)) {
            return reject("INVALID_COUNTRIES", "Each country entry must be a valid string in FR, CH, BE");
          }
          const code = entry.trim().toUpperCase();
          if (code) mapped.push(code);
        }
        rawCountries = mapped;
      } else {
        return reject("INVALID_COUNTRIES", "Countries must be a string or array containing FR, CH, BE");
      }
      const uniqueCountries = [...new Set(rawCountries)];
      const countries = uniqueCountries.filter((c) => ALLOWED_COUNTRIES.has(c)).sort();
      if (countries.length === 0 || countries.length !== uniqueCountries.length) {
        return reject(
          "INVALID_COUNTRIES",
          `Countries must be a non-empty subset of FR, CH, BE (got: ${sanitizeStringForPg(JSON.stringify(sanitizeJsonValueForPg(raw.countries ?? raw.countries_available)))})`,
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
    } catch (err) {
      reject("NORMALIZATION_ERROR", err instanceof Error ? err.message : String(err), candidateExternalId);
    }
  });

  return { valid, quarantined };
}
