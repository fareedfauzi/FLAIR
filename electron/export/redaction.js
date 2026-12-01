/**
 * electron/export/redaction.js — versioned, non-destructive redaction profiles.
 *
 * Rules from §9.7:
 *  - redaction produces a new export with a named, versioned policy;
 *  - it never changes the case database or the native source;
 *  - redacted values become structured markers `{redacted: true, policy: "..."}`
 *    rather than empty strings, so a consumer can tell "removed" from "empty".
 *
 * A profile is data, not code: `{ id, version, description, rules: [{ recordTypes, paths }] }`.
 * Paths are dot-separated and may use `*` for one level (array index or key).
 */

const { ExportError } = require("./contract");

const PROFILE_ID_PATTERN = /^flair\.redaction\/[a-z0-9][a-z0-9._-]*$/;

class RedactionProfileError extends ExportError {
  constructor(message) {
    super(message, "E_REDACTION_PROFILE");
    this.name = "RedactionProfileError";
  }
}

const BUILTIN_PROFILES = Object.freeze({
  "flair.redaction/credentials@1": Object.freeze({
    id: "flair.redaction/credentials",
    version: 1,
    description: "Removes credential-shaped fields from events and their raw records.",
    rules: [
      { recordTypes: ["event"], paths: ["facets.process.command_line", "facets.registry.value_data", "facets.authentication.source_account", "facets.authentication.target_account"] },
      { recordTypes: ["event"], paths: ["raw_record.command_line", "raw_record.CommandLine", "raw_record.password", "raw_record.Password"] },
      { recordTypes: ["finding", "note"], paths: ["description", "body_markdown"] },
    ],
  }),
  "flair.redaction/personal-data@1": Object.freeze({
    id: "flair.redaction/personal-data",
    version: 1,
    description: "Removes user identifiers and free-text content that may contain personal data.",
    rules: [
      { recordTypes: ["event"], paths: ["user", "facets.authentication.source_account", "facets.authentication.target_account", "message", "summary"] },
      { recordTypes: ["finding", "note"], paths: ["description", "body_markdown", "author"] },
    ],
  }),
});

function freezeProfile(profile) {
  return Object.freeze({
    id: profile.id,
    version: profile.version,
    description: profile.description || "",
    rules: Object.freeze(profile.rules.map((rule) => Object.freeze({
      recordTypes: Object.freeze([...rule.recordTypes]),
      paths: Object.freeze([...rule.paths]),
    }))),
  });
}

function normalizeProfile(input) {
  if (!input || typeof input !== "object") throw new RedactionProfileError("Redaction profile must be an object");
  const id = String(input.id || "");
  if (!PROFILE_ID_PATTERN.test(id)) throw new RedactionProfileError(`Redaction profile id must look like flair.redaction/<name>: ${id || "(missing)"}`);
  const version = Number(input.version);
  if (!Number.isInteger(version) || version < 1) throw new RedactionProfileError("Redaction profile version must be a positive integer");
  if (!Array.isArray(input.rules) || input.rules.length === 0) throw new RedactionProfileError("Redaction profile needs at least one rule");
  const rules = input.rules.map((rule, index) => {
    if (!rule || typeof rule !== "object") throw new RedactionProfileError(`Rule ${index} must be an object`);
    const recordTypes = rule.recordTypes;
    if (!Array.isArray(recordTypes) || recordTypes.length === 0) throw new RedactionProfileError(`Rule ${index} needs recordTypes`);
    if (!Array.isArray(rule.paths) || rule.paths.length === 0) throw new RedactionProfileError(`Rule ${index} needs paths`);
    for (const path of rule.paths) {
      if (typeof path !== "string" || !path.trim()) throw new RedactionProfileError(`Rule ${index} has an empty path`);
      for (const segment of path.split(".")) {
        if (!segment || segment === ".." || /\s/.test(segment)) throw new RedactionProfileError(`Rule ${index} has an invalid path: ${path}`);
      }
    }
    return { recordTypes: [...recordTypes], paths: [...rule.paths] };
  });
  return freezeProfile({ id, version, description: String(input.description || ""), rules });
}

function profileMarker(profile) {
  return `${profile.id}@${profile.version}`;
}

function describeProfile(profile) {
  return { id: profile.id, version: profile.version, description: profile.description, policy: profileMarker(profile) };
}

function cloneJson(value) {
  if (value === undefined) return undefined;
  return JSON.parse(JSON.stringify(value));
}

function applyPath(record, segments, marker, redactions, trail = []) {
  if (segments.length === 0) return;
  const [head, ...rest] = segments;
  if (head === "*") {
    if (Array.isArray(record)) {
      record.forEach((item, index) => applyPath(item, rest, marker, redactions, [...trail, String(index)]));
      return;
    }
    if (record && typeof record === "object") {
      for (const key of Object.keys(record)) applyPath(record[key], rest, marker, redactions, [...trail, key]);
    }
    return;
  }
  if (!record || typeof record !== "object" || !(head in record)) return;
  if (rest.length === 0) {
    if (record[head] === null || record[head] === undefined) return;
    record[head] = { redacted: true, policy: marker };
    redactions.push({ path: [...trail, head].join("."), policy: marker });
    return;
  }
  applyPath(record[head], rest, marker, redactions, [...trail, head]);
}

/**
 * Return a redacted deep copy plus the list of redactions performed.
 * The input record is never mutated.
 */
function applyRedaction(record, profile) {
  if (!record || typeof record !== "object") throw new RedactionProfileError("Record must be an object");
  const normalized = profile && profile.rules ? profile : normalizeProfile(profile);
  const clone = cloneJson(record);
  const marker = profileMarker(normalized);
  const redactions = [];
  for (const rule of normalized.rules) {
    if (!rule.recordTypes.includes(record.record_type) && !rule.recordTypes.includes("*")) continue;
    for (const path of rule.paths) applyPath(clone, path.split("."), marker, redactions);
  }
  return { record: clone, redactions };
}

/** Redact a whole stream, returning records only (used by the exporter). */
/**
 * Accept either a profile object or a built-in profile id.
 *
 * The IPC layer already resolves ids, but the exporter is also called from tests
 * and scripts, so a bare `"credentials"` must not silently disable redaction.
 */
function resolveProfile(value) {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value === "string") {
    // Accept "credentials", "flair.redaction/credentials" and the pinned
    // "flair.redaction/credentials@1" form; the pinned form is what the manifest
    // records, so a consumer can tell exactly which policy ran.
    const key = value.includes("@")
      ? value
      : `${value.startsWith("flair.redaction/") ? value : `flair.redaction/${value}`}@1`;
    const builtin = BUILTIN_PROFILES[key];
    if (!builtin) throw new RedactionProfileError(`Unknown redaction profile: ${value}`);
    return normalizeProfile(builtin);
  }
  return value.rules ? value : normalizeProfile(value);
}

function redactRecordFactory(profile) {
  const normalized = resolveProfile(profile);
  if (!normalized) return { profile: null, redact: (record) => ({ record, redactions: [] }) };
  return {
    profile: describeProfile(normalized),
    redact: (record) => applyRedaction(record, normalized),
  };
}

module.exports = {
  BUILTIN_PROFILES,
  RedactionProfileError,
  normalizeProfile,
  describeProfile,
  profileMarker,
  applyRedaction,
  redactRecordFactory,
  resolveProfile,
};
