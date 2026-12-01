/**
 * Tests for the Timesketch projection (P5-015).
 *
 * The projection is a convenience view for a third-party tool. It is explicitly
 * lossy and never replaces the canonical record sets, so the test pins both the
 * Timesketch contract (message/datetime/timestamp_desc) and the round-trip keys.
 */

const test = require("node:test");
const assert = require("node:assert/strict");

const { TIMESKETCH_PROJECTION, toTimesketchRecord } = require("../electron/export/timesketch");

const EVENT = {
  record_type: "event",
  schema_version: "1.0.0",
  record_id: "11111111-1111-7111-8111-111111111111",
  case_id: "22222222-2222-7222-8222-222222222222",
  asset_id: "33333333-3333-7333-8333-333333333333",
  evidence_id: "44444444-4444-7444-8444-444444444444",
  timestamp: { utc: "2026-01-01T10:00:00.000Z", original: "2026-01-01 18:00:00 +0800", status: "parsed", offset: 480 },
  category: "process",
  action: "create",
  host: "WS01",
  user: "CORP\\alice",
  message: "powershell -nop",
  summary: "Suspicious PowerShell",
  source: { provider: "windows", channel: "Security", event_code: 4688 },
  facets: {
    process: { image: "powershell.exe", parent_process_id: 4000 },
    network: null,
  },
  provenance: {
    source_locator: "evtx/1",
    source_record_key: "record:1",
    parser: { id: "irflow.evtx", version: "1" },
  },
};

test("a projected row satisfies the Timesketch importer contract", () => {
  const row = toTimesketchRecord(EVENT);
  assert.equal(row.message, "Suspicious PowerShell");
  assert.equal(row.datetime, "2026-01-01T10:00:00.000Z");
  assert.match(row.timestamp_desc, /^FLAIR process create windows 4688$/);
});

test("identifiers survive so every row resolves back to its record", () => {
  const row = toTimesketchRecord(EVENT);
  assert.equal(row.flair_record_id, EVENT.record_id);
  assert.equal(row.flair_case_id, EVENT.case_id);
  assert.equal(row.flair_evidence_id, EVENT.evidence_id);
  assert.equal(row.flair_source_locator, "evtx/1");
  assert.equal(row.flair_source_record_key, "record:1");
  assert.equal(row.flair_parser, "irflow.evtx/1");
  assert.equal(row.flair_record_type, "event");
  assert.equal(row.flair_schema_version, "1.0.0");
});

test("facets flatten to attribute strings and keep their path", () => {
  const row = toTimesketchRecord(EVENT);
  assert.equal(row["facet.process.image"], "powershell.exe");
  assert.equal(row["facet.process.parent_process_id"], "4000");
  // A null facet contributes nothing rather than an empty string.
  assert.equal(Object.keys(row).some((key) => key.startsWith("facet.network")), false);
});

test("a record without a timestamp keeps a null datetime instead of inventing one", () => {
  const row = toTimesketchRecord({
    ...EVENT,
    timestamp: { utc: null, original: null, status: "missing", offset: null },
    summary: null,
    message: null,
  });
  assert.equal(row.datetime, null);
  assert.equal(row.flair_timestamp_status, "missing");
  assert.equal(row.message, "process event", "message falls back to a description, never to empty");
});

test("the projection declares its lossy behaviour", () => {
  assert.equal(TIMESKETCH_PROJECTION.id, "timesketch-1");
  assert.ok(TIMESKETCH_PROJECTION.lossy.length >= 3);
  assert.ok(TIMESKETCH_PROJECTION.lossy.some((item) => item.includes("raw_record")));
  assert.equal(Object.isFrozen(TIMESKETCH_PROJECTION), true);
});
