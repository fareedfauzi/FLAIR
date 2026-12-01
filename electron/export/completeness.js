/**
 * electron/export/completeness.js — P5-005 coverage and completeness.
 *
 * §9.6: every gap must be explicit, and `completeness.status` must never be
 * inferred from file counts alone. Coverage records are derived from durable
 * processing state (jobs, evidence availability, catalogued native outputs), so
 * the export describes what the case actually did — not what the exporter wished
 * had happened.
 */

const { COVERAGE_STATUSES, GAP_STATUSES, ExportError } = require("./contract");
const { parseJsonValue } = require("./record-serializers");

const MISSING_AVAILABILITY = new Set(["missing", "unavailable", "offline", "deleted"]);

function jobProgress(job) {
  const progress = parseJsonValue(job.progress_json ?? job.progress, {}) || {};
  return {
    input: toCount(progress.inputCount ?? progress.input_count ?? progress.input),
    output: toCount(progress.outputCount ?? progress.output_count ?? progress.recordsOut ?? progress.records_out),
    warnings: Array.isArray(progress.warnings) ? progress.warnings.filter((item) => typeof item === "string") : [],
    range: progress.range && typeof progress.range === "object" ? progress.range : null,
  };
}

function toCount(value) {
  if (value === null || value === undefined) return null;
  const numeric = Number(value);
  return Number.isFinite(numeric) ? numeric : null;
}

function jobInput(job) {
  return parseJsonValue(job.input_json ?? job.input, {}) || {};
}

/** Map a durable job state to a coverage status (§9.6 vocabulary). */
function coverageStatusForJob(job) {
  const error = parseJsonValue(job.error_json ?? job.error, null) || {};
  const failureCode = String(error.code || job.failure_code || "").toUpperCase();
  switch (job.state) {
    case "completed":
      return "processed";
    case "failed":
      return failureCode.includes("UNSUPPORTED") ? "unsupported" : "failed";
    case "cancelled":
    case "interrupted":
      return "failed";
    case "cancelling":
    case "running":
      return "partial";
    case "queued":
    case "blocked":
      return "not-selected";
    default:
      return "failed";
  }
}

function coverageRecordForJob({ caseId, job }) {
  const input = jobInput(job);
  const progress = jobProgress(job);
  const error = parseJsonValue(job.error_json ?? job.error, null) || {};
  const status = coverageStatusForJob(job);
  return {
    coverage_id: `job:${job.job_id}`,
    case_id: caseId,
    evidence_id: input.evidenceId ?? input.evidence_id ?? null,
    artifact_type: String(input.artifactType ?? input.artifact_type ?? job.adapter_id),
    adapter: `${job.adapter_id}/${job.adapter_version}`,
    status,
    input_count: progress.input,
    input_bytes: toCount(input.sizeBytes ?? input.size_bytes),
    output_count: progress.output,
    warnings: progress.warnings,
    failure_code: status === "failed" || status === "unsupported" ? (error.code || job.state.toUpperCase()) : null,
    job_id: job.job_id,
    range_start_utc: progress.range?.startUtc ?? progress.range?.start_utc ?? null,
    range_end_utc: progress.range?.endUtc ?? progress.range?.end_utc ?? null,
  };
}

/**
 * Build the mandatory processing/coverage.jsonl population.
 *
 * One record per job, plus one per evidence item that has no job at all (so an
 * unprocessed piece of evidence cannot vanish from the export narrative).
 */
function buildCoverageRecords({ caseId, jobs = [], evidence = [] }) {
  const records = [];
  const covered = new Set();
  for (const job of jobs) {
    const input = jobInput(job);
    const evidenceId = input.evidenceId ?? input.evidence_id ?? null;
    if (evidenceId) covered.add(evidenceId);
    records.push(coverageRecordForJob({ caseId, job }));
  }
  for (const item of evidence) {
    if (covered.has(item.evidence_id)) continue;
    const missing = MISSING_AVAILABILITY.has(String(item.availability || "").toLowerCase());
    records.push({
      coverage_id: `evidence:${item.evidence_id}`,
      case_id: caseId,
      evidence_id: item.evidence_id,
      artifact_type: item.artifact_type,
      adapter: item.parser_id || "none",
      status: missing ? "missing" : "not-selected",
      input_count: null,
      input_bytes: typeof item.size_bytes === "bigint" ? Number(item.size_bytes) : item.size_bytes ?? null,
      output_count: null,
      warnings: missing ? [`Evidence is ${item.availability}`] : [],
      failure_code: missing ? "EVIDENCE_MISSING" : null,
      job_id: null,
      range_start_utc: null,
      range_end_utc: null,
    });
  }
  for (const record of records) {
    if (!COVERAGE_STATUSES.includes(record.status)) throw new ExportError(`Unknown coverage status: ${record.status}`, "E_COVERAGE_STATUS");
  }
  return records;
}

/**
 * Decide the manifest completeness status and collect the explicit gap lists.
 *
 * `incomplete` means the exporter could not account for records it expected to
 * write — that is a failure, not a gap. `complete-with-gaps` means every missing
 * thing is explained by a job/evidence state that the coverage file records.
 */
function decideCompleteness({ coverage = [], expectedCounts = {}, exportedCounts = {}, warnings = [] }) {
  const failed = [];
  const skipped = [];
  const missingEvidence = [];
  const gapWarnings = [];

  for (const record of coverage) {
    if (record.status === "failed" || record.status === "partial") {
      if (record.job_id) failed.push(record.job_id);
      gapWarnings.push(`${record.artifact_type}${record.evidence_id ? ` (${record.evidence_id})` : ""}: ${record.status}${record.failure_code ? ` [${record.failure_code}]` : ""}`);
    } else if (record.status === "unsupported") {
      gapWarnings.push(`${record.artifact_type}: unsupported by ${record.adapter}`);
    } else if (record.status === "not-selected") {
      if (record.job_id) skipped.push(record.job_id);
    } else if (record.status === "missing") {
      if (record.evidence_id) missingEvidence.push(record.evidence_id);
    }
  }

  const countKeys = new Set([...Object.keys(expectedCounts), ...Object.keys(exportedCounts)]);
  const shortfalls = [];
  for (const key of countKeys) {
    const expected = Number(expectedCounts[key] ?? 0);
    const exported = Number(exportedCounts[key] ?? 0);
    if (exported < expected) shortfalls.push(`${key}: expected ${expected}, exported ${exported}`);
  }

  const hasGaps = failed.length > 0 || missingEvidence.length > 0 || skipped.length > 0
    || coverage.some((record) => GAP_STATUSES.has(record.status));

  const status = shortfalls.length > 0 ? "incomplete" : hasGaps ? "complete-with-gaps" : "complete";

  return {
    status,
    expected_record_counts: expectedCounts,
    exported_record_counts: exportedCounts,
    failed_job_ids: [...new Set(failed)].sort(),
    skipped_job_ids: [...new Set(skipped)].sort(),
    missing_evidence_ids: [...new Set(missingEvidence)].sort(),
    warnings: [...new Set([...warnings, ...gapWarnings])].sort(),
    shortfalls,
  };
}

module.exports = {
  buildCoverageRecords,
  decideCompleteness,
  coverageStatusForJob,
  jobProgress,
  MISSING_AVAILABILITY,
};
