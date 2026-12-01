/**
 * electron/export/timesketch.js — P5-015 Timesketch-compatible projection.
 *
 * Timesketch's timeline importer reads JSONL with `message`, `datetime` and
 * `timestamp_desc`; everything else is stored as attributes. The projection keeps
 * the FLAIR identifiers so every projected row resolves back to its canonical
 * source record, and it is written by the exporter — never uploaded (§9.2).
 */

const { RECORD_TYPES, SCHEMA_VERSION } = require("./contract");

const TIMESKETCH_PROJECTION = Object.freeze({
  id: "timesketch-1",
  version: "1",
  target: "Timesketch timeline JSONL import (message/datetime/timestamp_desc)",
  lossy: Object.freeze([
    "typed facets are flattened into attribute strings",
    "raw_record is not projected",
    "timestamp.original offset text is projected as a string attribute, not a timezone",
    "detections and analyst records are not projected",
  ]),
});

function flatten(value, prefix, out) {
  if (value === null || value === undefined) return;
  if (typeof value === "object") {
    for (const [key, child] of Object.entries(value)) flatten(child, prefix ? `${prefix}.${key}` : key, out);
    return;
  }
  out[prefix] = String(value);
}

/**
 * Project one canonical event record to a Timesketch row.
 * `message` and `datetime` are always present; a record with no timestamp keeps
 * its null `datetime` (Timesketch can still import it) instead of inventing one.
 */
function toTimesketchRecord(event) {
  const attributes = {};
  flatten(event.facets, "facet", attributes);
  attributes.flair_record_type = RECORD_TYPES.EVENT;
  attributes.flair_schema_version = SCHEMA_VERSION;
  attributes.flair_case_id = event.case_id ?? "";
  attributes.flair_evidence_id = event.evidence_id ?? "";
  attributes.flair_asset_id = event.asset_id ?? "";
  attributes.flair_source_locator = event.provenance?.source_locator ?? "";
  attributes.flair_source_record_key = event.provenance?.source_record_key ?? "";
  attributes.flair_parser = event.provenance?.parser ? `${event.provenance.parser.id}/${event.provenance.parser.version}` : "";
  attributes.flair_category = event.category ?? "";
  attributes.flair_action = event.action ?? "";
  attributes.flair_host = event.host ?? "";
  attributes.flair_user = event.user ?? "";
  attributes.flair_timestamp_status = event.timestamp?.status ?? "";
  if (event.timestamp?.original) attributes.flair_timestamp_original = String(event.timestamp.original);

  const descriptionParts = [event.category, event.action, event.source?.provider, event.source?.event_code]
    .filter((part) => part !== null && part !== undefined && part !== "");
  return {
    message: String(event.summary || event.message || `${event.category} event`),
    datetime: event.timestamp?.utc ?? null,
    timestamp_desc: `FLAIR ${descriptionParts.join(" ") || "event"}`.trim(),
    flair_record_id: event.record_id,
    ...attributes,
  };
}

module.exports = { TIMESKETCH_PROJECTION, toTimesketchRecord };
