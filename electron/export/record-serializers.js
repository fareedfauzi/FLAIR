/**
 * electron/export/record-serializers.js — canonical rows to Stage 3 records.
 *
 * Shapes follow docs/FLAIR_DATA_MODEL.md §9.4–9.6. Each serializer is pure: it
 * never mutates its input, so the same row can be serialized for a full export
 * and for a redacted export in the same process.
 *
 * Timestamps are normalized at this single boundary because DuckDB hands back
 * TIMESTAMP values as `{micros: bigint}` and COUNT(*) as bigint.
 */

const { CONTRACT, SCHEMA_VERSION, RECORD_TYPES } = require("./contract");
const { toIsoTimestamp, normalizeResultRows } = require("../db/case-query-service");

const TIMESTAMP_STATUSES = new Set(["parsed", "missing", "invalid", "ambiguous", "derived"]);

function timestampEnvelope(row, { utcField = "timestamp_utc", originalField = "timestamp_original", offsetField = "timezone_original", precisionField = "timestamp_precision", statusField = "timestamp_status" } = {}) {
  const rawStatus = row?.[statusField];
  const status = TIMESTAMP_STATUSES.has(rawStatus) ? rawStatus : "missing";
  const utcValue = row?.[utcField] ?? null;
  let utc = null;
  if (utcValue !== null && utcValue !== undefined) {
    try {
      utc = typeof utcValue === "string" ? utcValue : toIsoTimestamp(utcValue);
    } catch {
      utc = null;
    }
  }
  // Never coerce a missing/invalid timestamp into an epoch: the status and the
  // original text carry the truth, and `utc` stays null (§5.1).
  if ((status === "missing" || status === "invalid") && utcValue === null) utc = null;
  return {
    utc: utc === null ? null : utc,
    original: row?.[originalField] ?? null,
    offset: row?.[offsetField] ?? null,
    precision: row?.[precisionField] ?? null,
    status,
  };
}

function parseJsonValue(value, fallback = null) {
  if (value === null || value === undefined) return fallback;
  if (typeof value !== "string") return value;
  const text = value.trim();
  if (!text) return fallback;
  if (!(text.startsWith("{") || text.startsWith("[") || text.startsWith('"') || text === "null" || text === "true" || text === "false" || /^-?\d/.test(text))) {
    return value;
  }
  try {
    return JSON.parse(text);
  } catch {
    return value;
  }
}

function num(value) {
  if (typeof value === "bigint") return Number(value);
  return value === undefined ? null : value;
}

/**
 * Read one typed facet.
 *
 * The exporter passes already-structured facet objects (`process_facet`), while
 * older call sites pass the raw DuckDB JSON column (`process_facet_json`). Both
 * are accepted so the serializers stay usable from either side.
 */
function parseFacetJson(row, field) {
  if (!row) return null;
  // A missing JSON column must fall through to the structured column, so test the
  // raw value: `parseJsonValue(value, undefined)` would return the *default* null
  // because an explicit `undefined` argument triggers the default parameter.
  const raw = row[field];
  const parsed = raw === undefined || raw === null
    ? parseJsonValue(row[field.replace(/_json$/, "")], null)
    : parseJsonValue(raw, null);
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return parsed;
  if ("record_id" in parsed) delete parsed.record_id;
  return parsed;
}

function serializeCase(caseRow) {
  return {
    contract: CONTRACT,
    schema_version: SCHEMA_VERSION,
    case: {
      case_id: caseRow.case_id,
      name: caseRow.name,
      description: caseRow.description ?? null,
      status: caseRow.status,
      created_at_utc: toIso(caseRow.created_at_utc),
      updated_at_utc: toIso(caseRow.updated_at_utc),
      default_timezone: caseRow.default_timezone,
      workspace_format_version: num(caseRow.workspace_format_version),
      archived_at_utc: caseRow.archived_at_utc ? toIso(caseRow.archived_at_utc) : null,
    },
  };
}

function toIso(value) {
  if (value === null || value === undefined) return null;
  if (typeof value === "string") return value;
  try {
    return toIsoTimestamp(value);
  } catch {
    return null;
  }
}

function serializeAsset(row) {
  return {
    record_type: RECORD_TYPES.ASSET,
    schema_version: SCHEMA_VERSION,
    asset_id: row.asset_id,
    case_id: row.case_id,
    asset_type: row.asset_type,
    display_name: row.display_name,
    created_at_utc: toIso(row.created_at_utc),
    updated_at_utc: toIso(row.updated_at_utc),
    metadata: parseJsonValue(row.metadata_json, {}),
  };
}

function serializeEvidence(row) {
  return {
    record_type: RECORD_TYPES.EVIDENCE,
    schema_version: SCHEMA_VERSION,
    evidence_id: row.evidence_id,
    collection_id: row.collection_id,
    case_id: row.case_id ?? null,
    asset_id: row.asset_id ?? null,
    parent_evidence_id: row.parent_evidence_id ?? null,
    artifact_type: row.artifact_type,
    original_path: row.original_path,
    current_path: row.current_path ?? null,
    relative_path: row.relative_path ?? null,
    volume_id: row.volume_id ?? null,
    file_id: row.file_id ?? null,
    size_bytes: num(row.size_bytes),
    mtime_utc: row.mtime_utc ? toIso(row.mtime_utc) : null,
    availability: row.availability,
    provenance_reason: row.discovery_reason ?? null,
    created_at_utc: toIso(row.created_at_utc),
    updated_at_utc: toIso(row.updated_at_utc),
  };
}

function serializeJob(row) {
  return {
    record_type: RECORD_TYPES.JOB,
    schema_version: SCHEMA_VERSION,
    job_id: row.job_id,
    case_id: row.case_id,
    adapter_id: row.adapter_id,
    adapter_version: row.adapter_version,
    state: row.state,
    priority: num(row.priority),
    input: parseJsonValue(row.input_json, {}),
    config: parseJsonValue(row.config_json, {}),
    progress: parseJsonValue(row.progress_json, {}),
    error: parseJsonValue(row.error_json, null),
    created_at_utc: toIso(row.created_at_utc),
    updated_at_utc: toIso(row.updated_at_utc),
    completed_at_utc: row.completed_at_utc ? toIso(row.completed_at_utc) : null,
  };
}

function serializeToolExecution(row) {
  return {
    record_type: RECORD_TYPES.TOOL_EXECUTION,
    schema_version: SCHEMA_VERSION,
    execution_id: row.execution_id,
    attempt_id: row.attempt_id,
    tool_id: row.tool_id,
    tool_version: row.tool_version ?? null,
    executable_sha256: row.executable_sha256,
    argv: parseJsonValue(row.argv_json, []),
    working_directory: row.working_directory,
    rules_sha256: row.rules_sha256 ?? null,
    started_at_utc: toIso(row.started_at_utc),
    ended_at_utc: row.ended_at_utc ? toIso(row.ended_at_utc) : null,
    exit_code: row.exit_code ?? null,
  };
}

function serializeEvent(row, { includeRaw = true } = {}) {
  return {
    record_type: RECORD_TYPES.EVENT,
    schema_version: SCHEMA_VERSION,
    record_id: row.record_id,
    case_id: row.case_id,
    asset_id: row.asset_id ?? null,
    evidence_id: row.evidence_id,
    collection_id: row.collection_id ?? null,
    timestamp: timestampEnvelope(row),
    category: row.category,
    action: row.action ?? null,
    outcome: row.outcome ?? null,
    source: {
      provider: row.source_product ?? null,
      channel: row.source_channel ?? null,
      event_code: row.source_event_code == null ? null : String(row.source_event_code),
    },
    severity: row.severity ?? null,
    user: row.user_name ?? null,
    host: row.computer_name ?? null,
    summary: row.summary ?? null,
    message: row.message ?? null,
    facets: {
      process: parseFacetJson(row, "process_facet_json"),
      file: parseFacetJson(row, "file_facet_json"),
      network: parseFacetJson(row, "network_facet_json"),
      registry: parseFacetJson(row, "registry_facet_json"),
      authentication: parseFacetJson(row, "authentication_facet_json"),
    },
    provenance: {
      source_locator: row.source_locator,
      source_record_key: row.source_record_key,
      parser: { id: row.parser_id, version: row.parser_version },
      import_batch_id: row.import_batch_id,
      job_id: row.job_id ?? null,
      tool_execution_id: row.tool_execution_id ?? null,
      native_output_id: row.native_output_id ?? null,
    },
    raw_record: includeRaw ? parseJsonValue(row.raw_record_json, null) : null,
  };
}

function serializeArtifact(row) {
  return {
    record_type: RECORD_TYPES.ARTIFACT,
    schema_version: SCHEMA_VERSION,
    artifact_record_id: row.artifact_record_id,
    artifact_type: row.artifact_type,
    artifact_schema_version: row.artifact_schema_version,
    case_id: row.case_id,
    asset_id: row.asset_id ?? null,
    evidence_id: row.evidence_id,
    primary_timestamp: timestampEnvelope(row, {
      utcField: "primary_timestamp_utc",
      originalField: "timestamp_original",
      offsetField: "timezone_original",
      precisionField: "timestamp_precision",
      statusField: "timestamp_status",
    }),
    payload: parseJsonValue(row.payload_json, null),
    provenance: {
      source_locator: row.source_locator,
      source_record_key: row.source_record_key ?? null,
      parser: { id: row.parser_id, version: row.parser_version },
      import_batch_id: row.import_batch_id,
    },
  };
}

function serializeDetection({ hit, rule, links = [] }) {
  return {
    record_type: RECORD_TYPES.DETECTION,
    schema_version: SCHEMA_VERSION,
    detection_hit_id: hit.detection_hit_id,
    case_id: hit.case_id,
    asset_id: hit.asset_id ?? null,
    evidence_id: hit.evidence_id ?? null,
    rule: {
      rule_key: hit.rule_key,
      rule_sha256: hit.rule_sha256,
      rule_id: rule?.rule_id ?? null,
      title: rule?.title ?? hit.title,
      level: rule?.level ?? null,
      namespace: rule?.namespace ?? null,
      ruleset_name: rule?.ruleset_name ?? null,
      rule_version: rule?.rule_version ?? null,
    },
    tool_execution_id: hit.tool_execution_id,
    native_output_id: hit.native_output_id ?? null,
    native_hit_key: hit.native_hit_key,
    timestamp: timestampEnvelope(hit),
    severity: hit.severity ?? null,
    title: hit.title,
    source_locator: hit.source_locator,
    details: parseJsonValue(hit.details_json, null),
    evidence_links: links.map((link) => ({
      record_type: link.record_type,
      record_id: link.record_id,
      relationship: link.relationship,
    })),
  };
}

function serializeNote(row) {
  return {
    record_type: RECORD_TYPES.NOTE,
    schema_version: SCHEMA_VERSION,
    note_id: row.note_id,
    case_id: row.case_id,
    title: row.title,
    body_markdown: row.body_markdown ?? null,
    author: row.created_by ?? row.author ?? null,
    revision: num(row.revision) ?? 0,
    created_at_utc: toIso(row.created_at_utc),
    modified_at_utc: toIso(row.modified_at_utc ?? row.created_at_utc),
    deleted_at_utc: row.deleted_at_utc ? toIso(row.deleted_at_utc) : null,
  };
}

function serializeFinding(row) {
  return {
    record_type: RECORD_TYPES.FINDING,
    schema_version: SCHEMA_VERSION,
    finding_id: row.finding_id,
    case_id: row.case_id,
    title: row.title,
    description: row.summary ?? row.description ?? null,
    severity: row.severity,
    status: row.status,
    confidence: row.confidence ?? null,
    disposition: row.disposition ?? null,
    assigned_to: row.assigned_to ?? null,
    author: row.created_by ?? row.author ?? null,
    revision: num(row.revision) ?? 0,
    created_at_utc: toIso(row.created_at_utc),
    modified_at_utc: toIso(row.modified_at_utc),
    deleted_at_utc: row.deleted_at_utc ? toIso(row.deleted_at_utc) : null,
  };
}

function serializeBookmark(row) {
  return {
    record_type: RECORD_TYPES.BOOKMARK,
    schema_version: SCHEMA_VERSION,
    bookmark_id: row.bookmark_id,
    case_id: row.case_id,
    // A bookmark in the metadata plane points at a record id; the target type is
    // not stored, so the export says `record` rather than guessing.
    target_type: row.target_type ?? "record",
    target_id: row.record_id ?? row.target_id,
    note: row.label ?? row.note ?? null,
    created_by: row.created_by ?? null,
    created_at_utc: toIso(row.created_at_utc),
  };
}

function serializeTag(row, assignments = []) {
  return {
    record_type: RECORD_TYPES.TAG,
    schema_version: SCHEMA_VERSION,
    tag_id: row.tag_id,
    case_id: row.case_id,
    name: row.normalized_name ?? row.name,
    display_name: row.display_name ?? row.name,
    color: row.color ?? null,
    created_by: row.created_by ?? null,
    created_at_utc: toIso(row.created_at_utc),
    assignments: assignments.map((assignment) => ({
      target_type: assignment.target_type,
      target_id: assignment.target_id,
      assigned_by: assignment.created_by ?? null,
      assigned_at_utc: assignment.created_at_utc ? toIso(assignment.created_at_utc) : null,
    })),
  };
}

function serializeRelationship(row) {
  return {
    record_type: RECORD_TYPES.RELATIONSHIP,
    schema_version: SCHEMA_VERSION,
    link_id: row.link_id,
    case_id: row.case_id,
    subject_type: row.subject_type,
    subject_id: row.subject_id,
    object_type: row.object_type,
    object_id: row.object_id,
    relationship: row.relationship,
    rationale: row.rationale ?? null,
    created_at_utc: toIso(row.created_at_utc),
    created_by: row.created_by ?? null,
  };
}

function serializeCoverage(row) {
  return {
    record_type: RECORD_TYPES.COVERAGE,
    schema_version: SCHEMA_VERSION,
    coverage_id: row.coverage_id,
    case_id: row.case_id,
    evidence_id: row.evidence_id ?? null,
    artifact_type: row.artifact_type,
    adapter: row.adapter,
    status: row.status,
    input: { count: num(row.input_count) ?? null, bytes: num(row.input_bytes) ?? null },
    output: { count: num(row.output_count) ?? null },
    warnings: Array.isArray(row.warnings) ? row.warnings : [],
    failure_code: row.failure_code ?? null,
    job_id: row.job_id ?? null,
    range: row.range_start_utc || row.range_end_utc
      ? { start_utc: toIso(row.range_start_utc), end_utc: toIso(row.range_end_utc) }
      : null,
  };
}

/** Normalize a DuckDB row set to ISO timestamps and JS numbers at one boundary. */
function normalizeRows(rows) {
  return normalizeResultRows(rows);
}

module.exports = {
  timestampEnvelope,
  parseJsonValue,
  normalizeRows,
  serializeCase,
  serializeAsset,
  serializeEvidence,
  serializeJob,
  serializeToolExecution,
  serializeEvent,
  serializeArtifact,
  serializeDetection,
  serializeNote,
  serializeFinding,
  serializeBookmark,
  serializeTag,
  serializeRelationship,
  serializeCoverage,
};
