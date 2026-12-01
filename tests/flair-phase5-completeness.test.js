/**
 * Tests for coverage records and the completeness decision (P5-005, §9.6).
 *
 * The rule under test: a gap may exist, but it may never be implicit. A shortfall
 * in expected-vs-exported records is a failure (`incomplete`); a job that failed or
 * evidence that was never collected is a documented gap (`complete-with-gaps`).
 */

const test = require("node:test");
const assert = require("node:assert/strict");

const {
  buildCoverageRecords,
  decideCompleteness,
  coverageStatusForJob,
  jobProgress,
} = require("../electron/export/completeness");
const { validateSchema } = require("../electron/export/schema-validator");
const { serializeCoverage } = require("../electron/export/record-serializers");
const { COVERAGE_STATUSES } = require("../electron/export/contract");
const { loadSchema } = require("../electron/export/stage3-reader");

const CASE_ID = "11111111-1111-7111-8111-111111111111";

test("job states map to the §9.6 coverage vocabulary", () => {
  assert.equal(coverageStatusForJob({ state: "completed" }), "processed");
  assert.equal(coverageStatusForJob({ state: "failed", error_json: '{"code":"UNSUPPORTED_FORMAT"}' }), "unsupported");
  assert.equal(coverageStatusForJob({ state: "failed", error_json: '{"code":"TOOL_CRASH"}' }), "failed");
  assert.equal(coverageStatusForJob({ state: "cancelled" }), "failed");
  assert.equal(coverageStatusForJob({ state: "interrupted" }), "failed");
  assert.equal(coverageStatusForJob({ state: "running" }), "partial");
  assert.equal(coverageStatusForJob({ state: "queued" }), "not-selected");
  assert.equal(coverageStatusForJob({ state: "something-new" }), "failed");
});

test("a coverage record carries counts, range and failure code", () => {
  const record = buildCoverageRecords({
    caseId: CASE_ID,
    jobs: [{
      job_id: "job-1",
      adapter_id: "yamato.hayabusa",
      adapter_version: "1.0.0",
      state: "failed",
      input_json: JSON.stringify({ evidenceId: "ev-1", artifactType: "evtx", sizeBytes: 4096 }),
      progress_json: JSON.stringify({ inputCount: 10, outputCount: 4, warnings: ["truncated"], range: { startUtc: "2026-01-01T00:00:00.000Z", endUtc: "2026-01-02T00:00:00.000Z" } }),
      error_json: JSON.stringify({ code: "TOOL_CRASH" }),
    }],
  })[0];

  assert.equal(record.coverage_id, "job:job-1");
  assert.equal(record.status, "failed");
  assert.equal(record.input_count, 10);
  assert.equal(record.output_count, 4);
  assert.equal(record.input_bytes, 4096);
  assert.equal(record.failure_code, "TOOL_CRASH");
  assert.deepEqual(record.warnings, ["truncated"]);
  assert.deepEqual(record.range_start_utc, "2026-01-01T00:00:00.000Z");

  // The exported form carries the Stage 3 envelope, so validate the serialized record.
  const schema = loadSchema("coverage-1.0.0");
  const validated = validateSchema(serializeCoverage(record, { caseId: CASE_ID }), schema);
  assert.deepEqual(validated.errors, []);
});

test("evidence with no job at all still appears in the coverage file", () => {
  const records = buildCoverageRecords({
    caseId: CASE_ID,
    jobs: [],
    evidence: [
      { evidence_id: "ev-1", artifact_type: "evtx", availability: "available", size_bytes: 100 },
      { evidence_id: "ev-2", artifact_type: "hive", availability: "missing", size_bytes: 200 },
    ],
  });
  assert.deepEqual(records.map((record) => record.status), ["not-selected", "missing"]);
  assert.equal(records[1].failure_code, "EVIDENCE_MISSING");
  assert.deepEqual(records[1].warnings, ["Evidence is missing"]);
});

test("evidence consumed by a job is not double-counted as unprocessed", () => {
  const records = buildCoverageRecords({
    caseId: CASE_ID,
    jobs: [{ job_id: "job-1", adapter_id: "yamato.ez", adapter_version: "1", state: "completed", input_json: '{"evidenceId":"ev-1","artifactType":"evtx"}' }],
    evidence: [{ evidence_id: "ev-1", artifact_type: "evtx", availability: "available" }],
  });
  assert.equal(records.length, 1);
  assert.equal(records[0].coverage_id, "job:job-1");
});

test("every state maps into the declared coverage vocabulary", () => {
  const states = ["completed", "failed", "cancelled", "interrupted", "running", "cancelling", "queued", "blocked", "unknown-state"];
  for (const state of states) {
    const status = coverageStatusForJob({ state });
    assert.ok(COVERAGE_STATUSES.includes(status), `${state} mapped to ${status}, which is not a coverage status`);
  }
  // An unmapped state is treated as failed, never as processed.
  assert.equal(coverageStatusForJob({ state: "unknown-state" }), "failed");
});

test("completeness is complete only when nothing is missing", () => {
  const decision = decideCompleteness({
    coverage: [buildCoverageRecords({ caseId: CASE_ID, jobs: [{ job_id: "j1", adapter_id: "a", adapter_version: "1", state: "completed", input_json: "{}" }] })[0]],
    expectedCounts: { events: 3 },
    exportedCounts: { events: 3 },
  });
  assert.equal(decision.status, "complete");
  assert.deepEqual(decision.shortfalls, []);
  assert.deepEqual(decision.failed_job_ids, []);
});

test("a failed job makes the export complete-with-gaps, and says which", () => {
  const coverage = buildCoverageRecords({
    caseId: CASE_ID,
    jobs: [
      { job_id: "j1", adapter_id: "a", adapter_version: "1", state: "completed", input_json: '{"evidenceId":"ev-1"}' },
      { job_id: "j2", adapter_id: "b", adapter_version: "1", state: "failed", input_json: '{"evidenceId":"ev-2","artifactType":"hive"}', error_json: '{"code":"TOOL_CRASH"}' },
      { job_id: "j3", adapter_id: "c", adapter_version: "1", state: "queued", input_json: '{"evidenceId":"ev-3"}' },
    ],
    evidence: [{ evidence_id: "ev-4", artifact_type: "pcap", availability: "unavailable" }],
  });
  const decision = decideCompleteness({ coverage, expectedCounts: { events: 1 }, exportedCounts: { events: 1 } });

  assert.equal(decision.status, "complete-with-gaps");
  assert.deepEqual(decision.failed_job_ids, ["j2"]);
  assert.deepEqual(decision.skipped_job_ids, ["j3"]);
  assert.deepEqual(decision.missing_evidence_ids, ["ev-4"]);
  assert.ok(decision.warnings.some((warning) => warning.includes("TOOL_CRASH")));
  assert.ok(decision.warnings.some((warning) => warning.includes("unsupported") === false));
});

test("fewer exported records than expected is a failure, not a gap", () => {
  const decision = decideCompleteness({
    coverage: [],
    expectedCounts: { events: 10, detections: 2 },
    exportedCounts: { events: 9, detections: 2 },
  });
  assert.equal(decision.status, "incomplete");
  assert.deepEqual(decision.shortfalls, ["events: expected 10, exported 9"]);
});

test("jobProgress tolerates both camelCase and snake_case progress blobs", () => {
  assert.deepEqual(jobProgress({ progress_json: '{"input_count":5,"records_out":2}' }).output, 2);
  assert.deepEqual(jobProgress({ progress: { inputCount: 7 } }).input, 7);
  assert.deepEqual(jobProgress({ progress_json: "not json" }), { input: null, output: null, warnings: [], range: null });
});
