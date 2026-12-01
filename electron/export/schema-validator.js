/**
 * electron/export/schema-validator.js — a strict, dependency-free JSON Schema
 * subset validator.
 *
 * The Stage 3 contract needs a validator that (a) enforces the fields FLAIR
 * promises, and (b) *ignores* unknown optional fields so a 1.x minor addition
 * never breaks an older reader (§9.1). A full JSON Schema implementation is not
 * required for that; the subset below is, and it is small enough to audit.
 *
 * Supported keywords: $ref (local only), $defs, type, properties, required,
 * additionalProperties, patternProperties, items, additionalItems, enum, const,
 * pattern, minLength, maxLength, minimum, maximum, exclusiveMinimum,
 * exclusiveMaximum, minItems, maxItems, uniqueItems, oneOf, anyOf, allOf, not,
 * format (uuid, date-time, uri, as assertions), and the usual annotations.
 * Unknown keywords are ignored by design.
 */

const { ExportError } = require("./contract");

const FORMAT_CHECKS = {
  uuid: (value) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value),
  "date-time": (value) => /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/.test(value),
  uri: (value) => /^[a-z][a-z0-9+.-]*:/i.test(value),
  "uri-reference": () => true,
};

function typeOf(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  if (typeof value === "number") return Number.isInteger(value) ? "integer" : "number";
  return typeof value;
}

function matchesType(value, expected) {
  const actual = typeOf(value);
  if (expected === "number") return actual === "number" || actual === "integer";
  if (expected === "integer") return actual === "integer";
  return actual === expected;
}

/**
 * A redaction marker replaces the field it hides (§9.7):
 * `{ redacted: true, policy: "flair.redaction/<name>@<version>" }`.
 *
 * Markers are allowed wherever a scalar was expected, because the alternative –
 * teaching every schema which fields a profile may touch – would let a new policy
 * silently fail validation.
 */
function isRedactionMarker(value) {
  return Boolean(value)
    && typeof value === "object"
    && !Array.isArray(value)
    && value.redacted === true
    && typeof value.policy === "string"
    && Object.keys(value).every((key) => key === "redacted" || key === "policy" || key === "reason");
}

function resolveRef(ref, root) {
  if (!ref.startsWith("#/")) throw new ExportError(`Only local $ref is supported: ${ref}`, "E_SCHEMA_REF");
  const segments = ref.slice(2).split("/").map((segment) => segment.replaceAll("~1", "/").replaceAll("~0", "~"));
  let node = root;
  for (const segment of segments) {
    if (!node || typeof node !== "object" || !(segment in node)) {
      throw new ExportError(`Unresolvable $ref: ${ref}`, "E_SCHEMA_REF");
    }
    node = node[segment];
  }
  return node;
}

function stableStringify(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${stableStringify(value[key])}`).join(",")}}`;
}

function validateNode(value, schema, root, path, errors, depth) {
  if (depth > 64) throw new ExportError("Schema recursion limit exceeded", "E_SCHEMA_DEPTH");
  if (schema === true || schema === undefined) return;
  if (schema === false) {
    errors.push({ path, keyword: "false", message: "no value is allowed here" });
    return;
  }
  if (typeof schema !== "object") throw new ExportError("Malformed schema node", "E_SCHEMA");

  if (schema.$ref) {
    validateNode(value, resolveRef(schema.$ref, root), root, path, errors, depth + 1);
  }

  const marker = isRedactionMarker(value);

  if (!marker && schema.type !== undefined) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.some((expected) => matchesType(value, expected))) {
      errors.push({ path, keyword: "type", message: `expected ${types.join("|")}, got ${typeOf(value)}` });
      return;
    }
  }

  if (schema.const !== undefined && stableStringify(value) !== stableStringify(schema.const)) {
    errors.push({ path, keyword: "const", message: `expected const ${stableStringify(schema.const)}` });
  }

  if (schema.enum !== undefined && !schema.enum.some((option) => stableStringify(option) === stableStringify(value))) {
    errors.push({ path, keyword: "enum", message: `expected one of ${schema.enum.map((v) => JSON.stringify(v)).join(", ")}` });
  }

  if (typeof value === "string") {
    if (schema.minLength !== undefined && value.length < schema.minLength) {
      errors.push({ path, keyword: "minLength", message: `shorter than ${schema.minLength}` });
    }
    if (schema.maxLength !== undefined && value.length > schema.maxLength) {
      errors.push({ path, keyword: "maxLength", message: `longer than ${schema.maxLength}` });
    }
    if (schema.pattern !== undefined && !new RegExp(schema.pattern, "u").test(value)) {
      errors.push({ path, keyword: "pattern", message: `does not match ${schema.pattern}` });
    }
    if (schema.format !== undefined && FORMAT_CHECKS[schema.format] && !FORMAT_CHECKS[schema.format](value)) {
      errors.push({ path, keyword: "format", message: `not a valid ${schema.format}` });
    }
  }

  if (typeof value === "number") {
    if (schema.minimum !== undefined && value < schema.minimum) errors.push({ path, keyword: "minimum", message: `< ${schema.minimum}` });
    if (schema.maximum !== undefined && value > schema.maximum) errors.push({ path, keyword: "maximum", message: `> ${schema.maximum}` });
    if (schema.exclusiveMinimum !== undefined && value <= schema.exclusiveMinimum) {
      errors.push({ path, keyword: "exclusiveMinimum", message: `<= ${schema.exclusiveMinimum}` });
    }
    if (schema.exclusiveMaximum !== undefined && value >= schema.exclusiveMaximum) {
      errors.push({ path, keyword: "exclusiveMaximum", message: `>= ${schema.exclusiveMaximum}` });
    }
  }

  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) {
      errors.push({ path, keyword: "minItems", message: `fewer than ${schema.minItems} items` });
    }
    if (schema.maxItems !== undefined && value.length > schema.maxItems) {
      errors.push({ path, keyword: "maxItems", message: `more than ${schema.maxItems} items` });
    }
    if (schema.uniqueItems === true) {
      const seen = new Set();
      for (const item of value) {
        const key = stableStringify(item);
        if (seen.has(key)) errors.push({ path, keyword: "uniqueItems", message: "duplicate item" });
        seen.add(key);
      }
    }
    if (Array.isArray(schema.items)) {
      schema.items.forEach((itemSchema, index) => {
        if (index < value.length) validateNode(value[index], itemSchema, root, `${path}[${index}]`, errors, depth + 1);
      });
      if (schema.additionalItems === false && value.length > schema.items.length) {
        errors.push({ path, keyword: "additionalItems", message: "extra items are not allowed" });
      }
    } else if (schema.items !== undefined) {
      value.forEach((item, index) => validateNode(item, schema.items, root, `${path}[${index}]`, errors, depth + 1));
    }
  }

  if (typeOf(value) === "object") {
    const properties = schema.properties || {};
    if (Array.isArray(schema.required)) {
      for (const key of schema.required) {
        if (!(key in value)) errors.push({ path: `${path}.${key}`, keyword: "required", message: "is required" });
      }
    }
    for (const [key, child] of Object.entries(properties)) {
      if (key in value) validateNode(value[key], child, root, path ? `${path}.${key}` : key, errors, depth + 1);
    }
    const patternProperties = schema.patternProperties || {};
    for (const [key, child] of Object.entries(value)) {
      if (key in properties) continue;
      let matched = false;
      for (const [pattern, patternSchema] of Object.entries(patternProperties)) {
        if (new RegExp(pattern, "u").test(key)) {
          matched = true;
          validateNode(child, patternSchema, root, `${path}.${key}`, errors, depth + 1);
        }
      }
      if (matched) continue;
      if (schema.additionalProperties === false) {
        errors.push({ path: `${path}.${key}`, keyword: "additionalProperties", message: "unknown field" });
      } else if (schema.additionalProperties && typeof schema.additionalProperties === "object") {
        validateNode(child, schema.additionalProperties, root, `${path}.${key}`, errors, depth + 1);
      }
      // additionalProperties === undefined or true: unknown optional fields are ignored.
    }
  }

  if (Array.isArray(schema.allOf)) {
    for (const child of schema.allOf) validateNode(value, child, root, path, errors, depth + 1);
  }
  if (Array.isArray(schema.anyOf)) {
    const passed = schema.anyOf.some((child) => {
      const scratch = [];
      validateNode(value, child, root, path, scratch, depth + 1);
      return scratch.length === 0;
    });
    if (!passed) errors.push({ path, keyword: "anyOf", message: "does not match any allowed shape" });
  }
  if (Array.isArray(schema.oneOf)) {
    let matches = 0;
    for (const child of schema.oneOf) {
      const scratch = [];
      validateNode(value, child, root, path, scratch, depth + 1);
      if (scratch.length === 0) matches += 1;
    }
    if (matches !== 1) errors.push({ path, keyword: "oneOf", message: `matched ${matches} of ${schema.oneOf.length} shapes` });
  }
  if (schema.not !== undefined) {
    const scratch = [];
    validateNode(value, schema.not, root, path, scratch, depth + 1);
    if (scratch.length === 0) errors.push({ path, keyword: "not", message: "matches a forbidden shape" });
  }
}

/**
 * Validate a value against a schema document.
 * @returns {{valid: boolean, errors: Array<{path: string, keyword: string, message: string}>}}
 */
function validateSchema(value, schema) {
  const errors = [];
  validateNode(value, schema, schema, "", errors, 0);
  return { valid: errors.length === 0, errors };
}

function formatErrors(errors, limit = 5) {
  return errors
    .slice(0, limit)
    .map((error) => `${error.path || "$"}: ${error.message}`)
    .join("; ");
}

module.exports = { validateSchema, formatErrors, stableStringify, resolveRef, typeOf };
