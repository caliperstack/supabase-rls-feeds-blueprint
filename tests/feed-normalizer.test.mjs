import test from "node:test";
import assert from "node:assert/strict";
import {
  computeContentHash,
  isValidGtinCheckDigit,
  normalizeFeedRecords,
  parseCsv,
  parseFeedPayload,
  parsePriceToCents,
} from "../src/feed-normalizer.mjs";

test("parsePriceToCents handles FR/CH decimal commas, spaces, and dot decimals exactly", () => {
  assert.equal(parsePriceToCents("19,90"), 1990);
  assert.equal(parsePriceToCents("1 250,50"), 125050);
  assert.equal(parsePriceToCents("1'250.50"), 125050);
  assert.equal(parsePriceToCents("19.99"), 1999);
  assert.equal(parsePriceToCents(19.99), 1999);
  assert.equal(parsePriceToCents("0"), 0);
  assert.equal(parsePriceToCents("1.250,05"), 125005);
  assert.equal(parsePriceToCents("1,2.3"), null);
  assert.equal(parsePriceToCents("99999999.99"), null); // > INT4_MAX cents
  assert.equal(parsePriceToCents("-5.00"), null);
  assert.equal(parsePriceToCents("3.76e12"), null);
  assert.equal(parsePriceToCents("EUR 19.90"), null);
});

test("isValidGtinCheckDigit preserves leading zeros and verifies GS1 check digits", () => {
  assert.equal(isValidGtinCheckDigit("0123456789012"), true); // valid EAN-13 with leading zero
  assert.equal(isValidGtinCheckDigit("3760000000017"), true); // valid French GS1 prefix 376
  assert.equal(isValidGtinCheckDigit("3760000000019"), false); // bad check digit
  assert.equal(isValidGtinCheckDigit("00000000"), false); // all zeros invalid
  assert.equal(isValidGtinCheckDigit(123456789012), false); // numeric GTIN rejected
  assert.equal(isValidGtinCheckDigit("12345"), false); // wrong length
});

test("parseCsv strips UTF-8 BOM, handles bare inch quotes safely, and rejects unclosed quotes", () => {
  const csv = "\uFEFFexternal_id;gtin;title_fr;title_de;category;currency;price;countries\n" +
    'SKU-1;0123456789012;"Thé vert bio; menthe";Grüntee;nutrition;EUR;"14,90";"FR,BE"\n' +
    'SKU-2;;Écran 24" bien-être;Monitor;tech;CHF;"1\'250.50";"CH"\n';
  const rows = parseCsv(csv);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].external_id, "SKU-1");
  assert.equal(rows[0].gtin, "0123456789012");
  assert.equal(rows[0].title_fr, "Thé vert bio; menthe");
  assert.equal(rows[0].price, "14,90");
  assert.equal(rows[1].title_fr, 'Écran 24" bien-être');

  assert.throws(() => parseCsv('a;b\n"unclosed;1'), /unterminated quoted field/i);
});

test("normalizeFeedRecords quarantines bad rows & duplicate external_ids without failing valid items", () => {
  const payload = parseFeedPayload(
    JSON.stringify({
      products: [
        {
          external_id: "CH-01",
          gtin: "0123456789012",
          title_fr: "Baume alpin",
          title_de: "Alpenbalsam",
          title_it: "Balsamo alpino",
          category: "wellness",
          currency: "CHF",
          price: "29,50",
          countries_available: ["CH", "FR"],
        },
        {
          external_id: "CH-01", // duplicate external_id in same batch
          title_fr: "Duplicate",
          category: "wellness",
          currency: "CHF",
          price: "10.00",
          countries_available: ["CH"],
        },
        {
          external_id: "BAD-GTIN",
          gtin: "3.76E+12",
          title_fr: "Broken float GTIN",
          category: "wellness",
          currency: "EUR",
          price: "12,00",
          countries_available: ["FR"],
        },
        {
          external_id: "BAD-CURR",
          title_fr: "Dollar item",
          category: "wellness",
          currency: "USD",
          price: "15.00",
          countries_available: ["FR"],
        },
      ],
    }),
    "json",
  );

  const { valid, quarantined } = normalizeFeedRecords(payload);
  assert.equal(valid.length, 1);
  assert.equal(valid[0].external_id, "CH-01");
  assert.equal(valid[0].gtin, "0123456789012");
  assert.equal(valid[0].price_cents, 2950);
  assert.deepEqual(valid[0].countries_available, ["CH", "FR"]);
  assert.equal(quarantined.length, 3);
  assert.deepEqual(
    quarantined.map((q) => q.error_code),
    ["DUPLICATE_EXTERNAL_ID", "INVALID_GTIN", "INVALID_CURRENCY"],
  );
});

test("computeContentHash is deterministic regardless of key/country ordering", () => {
  const h1 = computeContentHash({
    external_id: "A",
    gtin: null,
    title_i18n: { fr: "Bonjour", de: "Hallo" },
    category: "sleep",
    currency: "EUR",
    price_cents: 1000,
    countries_available: ["FR", "BE"],
  });
  const h2 = computeContentHash({
    external_id: "A",
    gtin: null,
    title_i18n: { de: "Hallo", fr: "Bonjour" },
    category: "sleep",
    currency: "EUR",
    price_cents: 1000,
    countries_available: ["BE", "FR"],
  });
  assert.equal(h1, h2);
});

test("normalizeFeedRecords rejects numeric GTINs, null/float price_cents, encoding corruption, and keeps valid rows after bad duplicates", () => {
  const { valid, quarantined } = normalizeFeedRecords([
    {
      external_id: "REC-1",
      title_fr: "Bad first",
      category: "wellness",
      currency: "USD",
      price_cents: null,
      countries_available: ["FR"],
    },
    {
      external_id: "REC-1",
      gtin: "0123456789012",
      title_fr: "Valid second",
      category: "wellness",
      currency: "EUR",
      price_cents: 1200,
      countries_available: ["FR"],
    },
    {
      external_id: "NUM-GTIN",
      gtin: 123456789012,
      title_fr: "Num gtin",
      category: "wellness",
      currency: "EUR",
      price_cents: 1200,
      countries_available: ["FR"],
    },
    {
      external_id: "BAD-CENTS",
      title_fr: "Null cents",
      category: "wellness",
      currency: "EUR",
      price_cents: null,
      countries_available: ["FR"],
    },
    {
      external_id: "BAD-UTF8",
      title_fr: "Th\uFFFD vert",
      category: "wellness",
      currency: "EUR",
      price_cents: 500,
      countries_available: ["FR"],
    },
  ]);

  assert.equal(valid.length, 1);
  assert.equal(valid[0].external_id, "REC-1");
  assert.deepEqual(
    quarantined.map((q) => q.error_code),
    ["INVALID_CURRENCY", "INVALID_GTIN", "INVALID_PRICE", "INVALID_ENCODING"],
  );
});

test("parseCsv quarantines column-count mismatches instead of silently dropping FR decimal cents", () => {
  const csv =
    "external_id,title,category,currency,countries,price\n" +
    "BAD-DEC,Tea,food,EUR,FR,12,50\n" +
    'GOOD-1,Coffee,food,EUR,FR,"12,50"\n';
  const rows = parseCsv(csv);
  const { valid, quarantined } = normalizeFeedRecords(rows);
  assert.equal(valid.length, 1);
  assert.equal(valid[0].external_id, "GOOD-1");
  assert.equal(valid[0].price_cents, 1250);
  assert.equal(quarantined.length, 1);
  assert.equal(quarantined[0].error_code, "CSV_COLUMN_MISMATCH");
  assert.equal(quarantined[0].observed_external_id, "BAD-DEC");
});

test("parsePriceToCents rejects malformed thousands grouping and embedded line breaks", () => {
  assert.equal(parsePriceToCents("1 2,50"), null);
  assert.equal(parsePriceToCents("12'50"), null);
  assert.equal(parsePriceToCents("12\n50"), null);
  assert.equal(parsePriceToCents("12\t50"), null);
  assert.equal(parsePriceToCents("1.250"), null);
  assert.equal(parsePriceToCents("1 2345,00"), null);
});

test("normalizeFeedRecords rejects non-string coercion traps and PG-unsafe Unicode safely", () => {
  const { valid, quarantined } = normalizeFeedRecords([
    {
      external_id: { a: 1 },
      title_fr: "Obj id",
      category: "wellness",
      currency: "EUR",
      price: "10.00",
      countries_available: ["FR"],
    },
    {
      external_id: { toString: 0 },
      title_fr: "Crash id",
      category: "wellness",
      currency: "EUR",
      price: "10.00",
      countries_available: ["FR"],
    },
    {
      external_id: "NUL-ROW",
      title_fr: "Bad\u0000Title",
      category: "wellness",
      currency: "EUR",
      price: "10.00",
      countries_available: ["FR"],
    },
    {
      external_id: "SURR-ROW",
      title_fr: "Bad\uD800Surrogate",
      category: "wellness",
      currency: "EUR",
      price: "10.00",
      countries_available: ["FR"],
    },
    {
      external_id: "OK-AFTER",
      title_fr: "Still processed",
      category: "wellness",
      currency: "EUR",
      price: "10,00",
      countries_available: ["FR"],
    },
  ]);

  assert.equal(valid.length, 1);
  assert.equal(valid[0].external_id, "OK-AFTER");
  assert.deepEqual(
    quarantined.map((q) => q.error_code),
    ["INVALID_EXTERNAL_ID", "INVALID_EXTERNAL_ID", "INVALID_ENCODING", "INVALID_ENCODING"],
  );
  // Ensure sanitized JSONB payload contains zero NUL or unpaired surrogates
  assert.equal(JSON.stringify(quarantined[2].raw_row).includes("\u0000"), false);
  assert.ok(quarantined[2].raw_row_escaped.includes("\\u0000"));
  assert.equal(quarantined[3].raw_row.title_fr.includes("\uD800"), false);
  assert.match(quarantined[3].raw_row_escaped, /\\ud800/i);
});

test("normalizeFeedRecords handles deeply nested JSON payloads without stack overflow", () => {
  const deep = JSON.parse("[".repeat(5000) + "0" + "]".repeat(5000));
  const { valid, quarantined } = normalizeFeedRecords([
    {
      external_id: "DEEP-BAD",
      title_fr: "Deep row",
      category: "wellness",
      currency: "USD",
      price: "10.00",
      countries_available: ["FR"],
      extra: deep,
    },
    {
      external_id: "VALID-AFTER-DEEP",
      title_fr: "Still ok",
      category: "wellness",
      currency: "EUR",
      price: "10,00",
      countries_available: ["FR"],
    },
  ]);
  assert.equal(valid.length, 1);
  assert.equal(valid[0].external_id, "VALID-AFTER-DEEP");
  assert.equal(quarantined.length, 1);
  assert.equal(quarantined[0].error_code, "INVALID_CURRENCY");
});
