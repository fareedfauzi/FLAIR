const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");

const {
  auditManifest, compareCompletedResults, measureParser, normalizeTimestamp,
  summarizeRows, validateManifest,
} = require("../electron/qualification/parser-parity");
const junteiContracts = require("../electron/juntei-templates.json");

const manifestPath = path.join(__dirname, "..", "qualification", "parser-qualification-manifest.json");
const SOURCE_HASH = "a".repeat(64);

test("qualification manifest has unique IDs and explicit evidence states", () => {
  const manifest = validateManifest(JSON.parse(fs.readFileSync(manifestPath, "utf8")));
  assert.equal(manifest.artifacts.length, 6);
  assert.equal(manifest.cases.length, 6);
  assert.throws(() => validateManifest({ ...manifest, artifacts: [...manifest.artifacts, manifest.artifacts[0]] }), /Duplicate artifact ID/);
});

test("qualification audit blocks stale Juntei contracts and reports missing parity cells", () => {
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const audit = auditManifest(manifest, { junteiContractVersion: junteiContracts.junteiVersion });
  assert.equal(audit.state, "blocked");
  assert.equal(audit.blockers[0].id, "juntei-contract-version-drift");
  assert.match(audit.blockers[0].message, /1\.0\.0/);
  assert.match(audit.blockers[0].message, /1\.1\.0/);
  assert.ok(audit.warnings.some((warning) => warning.id === "no-parity:windows.evtx"));
});

test("row summaries measure counts, field coverage and timestamp quality without assuming local time", () => {
  const summary = summarizeRows([
    { id: "1", timestamp: "2026-11-22T03:00:00+08:00" },
    { id: "2", timestamp: "2026-11-22 03:00:00" },
    { id: "", timestamp: "bad" },
    { id: "4", timestamp: "" },
  ], { requiredFields: ["id"], timestampFields: ["timestamp"] });
  assert.equal(summary.rowCount, 4);
  assert.equal(summary.fieldCoverage.id, 3);
  assert.deepEqual(summary.timestamps.timestamp, {
    valid: 1, empty: 1, ambiguous: 1, invalid: 1,
    minUtc: "2026-11-21T19:00:00.000Z", maxUtc: "2026-11-21T19:00:00.000Z",
  });
  assert.equal(normalizeTimestamp("2026-11-22 03:00:00").state, "ambiguous");
});

test("measured parser results include duration and bounded memory observations", async () => {
  const result = await measureParser({
    caseId: "fixture-1", artifactId: "windows.evtx", parserId: "fixture.parser", parserVersion: "1",
    sourceSha256: SOURCE_HASH,
    run: async () => [{ id: 1 }], summarize: (rows) => ({ rowCount: rows.length }),
  });
  assert.equal(result.state, "completed");
  assert.equal(result.summary.rowCount, 1);
  assert.ok(result.durationMs >= 0);
  assert.ok(result.memory.peakRss >= result.memory.rssBefore);
  const failed = await measureParser({
    caseId: "fixture-1", artifactId: "windows.evtx", parserId: "fixture.failure", parserVersion: "1",
    sourceSha256: SOURCE_HASH,
    run: async () => { throw new Error("malformed fixture"); },
  });
  assert.equal(failed.state, "failed");
  assert.equal(failed.error.message, "malformed fixture");
});

test("parity comparison refuses one-sided evidence and exposes material differences", () => {
  const base = {
    caseId: "same", artifactId: "ntfs.mft", parserId: "a", state: "completed",
    sourceSha256: SOURCE_HASH,
    summary: summarizeRows([{ path: "a", timestamp: "2026-11-22T00:00:00Z" }], { requiredFields: ["path"], timestampFields: ["timestamp"] }),
  };
  assert.equal(compareCompletedResults([base]).state, "blocked");
  const equivalent = { ...base, parserId: "b", summary: JSON.parse(JSON.stringify(base.summary)) };
  assert.equal(compareCompletedResults([base, equivalent], { requiredFields: ["path"], timestampFields: ["timestamp"] }).state, "equivalent");
  const different = { ...equivalent, parserId: "c", summary: { ...equivalent.summary, rowCount: 2 } };
  const comparison = compareCompletedResults([base, different], { requiredFields: ["path"], timestampFields: ["timestamp"] });
  assert.equal(comparison.state, "different");
  assert.equal(comparison.differences[0].metric, "rowCount");
  assert.throws(() => compareCompletedResults([base, { ...equivalent, sourceSha256: "b".repeat(64) }]), /same source SHA-256/);
});
