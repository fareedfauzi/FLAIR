/**
 * Tests for the dependency-free JSON Schema subset used to validate Stage 3
 * exports (P5-004).
 *
 * The validator exists so the app can prove an export is readable without pulling
 * in an npm schema library, and so the same code path runs in the reference reader
 * and in the app. It only needs to cover the keywords the FLAIR schemas use.
 */

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");

const { validateSchema, formatErrors, stableStringify, resolveRef, typeOf } = require("../electron/export/schema-validator");
const { ExportError } = require("../electron/export/contract");
const { loadSchema } = require("../electron/export/stage3-reader");

const SCHEMA_DIR = path.join(__dirname, "..", "electron", "export", "schemas");

function codes(schema, value) {
  return validateSchema(value, schema).errors.map((error) => error.keyword);
}

test("type, format and required are enforced", () => {
  const schema = {
    type: "object",
    required: ["id", "when"],
    additionalProperties: false,
    properties: {
      id: { type: "string", format: "uuid" },
      when: { type: ["string", "null"], format: "date-time" },
      count: { type: "integer", minimum: 0 },
    },
  };

  const valid = { id: "11111111-1111-7111-8111-111111111111", when: "2026-01-01T00:00:00.000Z", count: 2 };
  assert.equal(validateSchema(valid, schema).valid, true);

  assert.deepEqual(codes(schema, { id: "not-a-uuid", when: null }), ["format"]);
  assert.deepEqual(codes(schema, { when: null }), ["required"]);
  assert.deepEqual(codes(schema, { id: valid.id, when: "2026-01-01 00:00:00" }), ["format"]);
  assert.deepEqual(codes(schema, { id: valid.id, when: null, count: 1.5 }), ["type"]);
  assert.deepEqual(codes(schema, { id: valid.id, when: null, extra: true }), ["additionalProperties"]);
});

test("a redaction marker satisfies any declared scalar type", () => {
  // §9.7: redacted values become `{redacted:true, policy}` markers, so a schema
  // must accept the marker wherever it expected the hidden scalar.
  const marker = { redacted: true, policy: "flair.redaction/credentials@1" };
  const schema = { type: "object", properties: { message: { type: "string" } } };
  assert.equal(validateSchema({ message: marker }, schema).valid, true);

  const notAMarker = { redacted: false, policy: "x" };
  assert.equal(validateSchema({ message: notAMarker }, schema).valid, false);

  const leakyMarker = { redacted: true, policy: "x", secret: "still here" };
  assert.equal(validateSchema({ message: leakyMarker }, schema).valid, false);
});

test("unknown optional keys are ignored, unknown required shapes are not", () => {
  // Forward compatibility: a minor-version schema may add fields, and a reader
  // must not reject them unless the schema forbids additional properties.
  const open = { type: "object", properties: { a: { type: "string" } } };
  assert.equal(validateSchema({ a: "x", future: 1 }, open).valid, true);

  const closed = { type: "object", properties: { a: { type: "string" } }, additionalProperties: false };
  assert.equal(validateSchema({ a: "x", future: 1 }, closed).valid, false);
});

test("oneOf, const, enum and uniqueItems behave", () => {
  const schema = {
    type: "object",
    properties: {
      kind: { const: "note" },
      severity: { enum: ["low", "high"] },
      shape: {
        oneOf: [
          { type: "object", required: ["body"], properties: { body: { type: "string" } }, additionalProperties: true },
          { type: "object", required: ["title"], properties: { title: { type: "string" } }, additionalProperties: true },
        ],
      },
      tags: { type: "array", uniqueItems: true, items: { type: "string" } },
    },
  };

  assert.equal(validateSchema({ kind: "note", severity: "high", shape: { body: "b" }, tags: ["a"] }, schema).valid, true);
  assert.deepEqual(codes(schema, { kind: "finding" }), ["const"]);
  assert.deepEqual(codes(schema, { kind: "note", severity: "medium" }), ["enum"]);
  // Matches both shapes: exactly one is required.
  assert.deepEqual(codes(schema, { kind: "note", shape: { body: "b", title: "t" } }), ["oneOf"]);
  assert.deepEqual(codes(schema, { kind: "note", tags: ["a", "a"] }), ["uniqueItems"]);
});

test("$ref resolution is local-only and fails loudly when unresolvable", () => {
  const schema = {
    $defs: { id: { type: "string", format: "uuid" } },
    type: "object",
    properties: { id: { $ref: "#/$defs/id" } },
  };
  assert.equal(validateSchema({ id: "11111111-1111-7111-8111-111111111111" }, schema).valid, true);
  assert.deepEqual(codes(schema, { id: "nope" }), ["format"]);

  assert.throws(() => resolveRef("#/$defs/missing", schema), (error) => error instanceof ExportError);
  assert.throws(() => resolveRef("https://example.com/schema.json", schema), (error) => error.code === "E_SCHEMA_REF");
});

test("stableStringify is key-order independent and typeOf classifies values", () => {
  assert.equal(stableStringify({ b: 1, a: [2, { d: 4, c: 3 }] }), stableStringify({ a: [2, { c: 3, d: 4 }], b: 1 }));
  assert.equal(typeOf(null), "null");
  assert.equal(typeOf([]), "array");
  assert.equal(typeOf(1), "integer");
  assert.equal(typeOf(1.5), "number");
  assert.equal(typeOf("x"), "string");
});

test("formatErrors renders a bounded, readable summary", () => {
  const errors = Array.from({ length: 7 }, (_unused, index) => ({ path: `f${index}`, keyword: "type", message: "bad" }));
  const text = formatErrors(errors, 3);
  assert.equal(text.split("; ").length, 3);
  assert.match(text, /^f0: bad/);
});

test("every shipped schema is valid JSON and self-consistent", async () => {
  const names = fs.readdirSync(SCHEMA_DIR).filter((name) => name.endsWith(".schema.json")).sort();
  assert.equal(names.length, 7, `expected the 7 Stage 3 schemas, found ${names.join(", ")}`);
  for (const name of names) {
    const schema = loadSchema(name.replace(/\.schema\.json$/, ""));
    assert.equal(schema.type, "object", `${name} must describe an object`);
    assert.equal(validateSchema({}, schema).valid, false, `${name} must not accept an empty object`);
  }

  // The manifest schema is the one the reader loads by name.
  const manifestSchema = loadSchema("manifest-1.0.0");
  assert.equal(validateSchema({ contract: "flair.stage3" }, manifestSchema).valid, false);
});
