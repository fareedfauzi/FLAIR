"use strict";

/**
 * FLAIR-P5-011 — recovery suite: disk-full and short-write fault injection.
 *
 * The plan asks for a failure a filesystem produces, not one a test helper throws.
 * These tests inject an `fs` wrapper that fails the way a full volume does:
 *
 *   - ENOSPC raised from `writeSync` / `openSync`, and
 *   - a zero-byte short write — the failure mode that turns a naive append loop
 *     into an infinite loop.
 *
 * What must hold afterwards:
 *   - the run surfaces an error instead of reporting success;
 *   - the export ledger records `failed`, never `completed`;
 *   - nothing is finalized: no `manifest.json`, no final `FLAIR-…` directory;
 *   - partial output stays inside exactly one `.incomplete` directory;
 *   - a later export to the same destination succeeds, so the failure does not
 *     poison the workspace.
 */

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { DuckDBInstance } = require("@duckdb/node-api");
const { migrateAnalytics } = require("../electron/storage/analytics-migrations");
const { migrateMetadata } = require("../electron/storage/metadata-migrations");
const { openSqlite } = require("../electron/storage/sqlite");
const { Stage3Exporter } = require("../electron/export/stage3-exporter");
const { PartitionWriter, writeJsonlFile } = require("../electron/export/partition-writer");

const CASE_ID = "11111111-1111-7111-8111-111111111111";
const ASSET_ID = "22222222-2222-7222-8222-222222222222";
const COLLECTION_ID = "33333333-3333-7333-8333-333333333333";
const EVIDENCE_ID = "55555555-5555-7555-8555-555555555555";

/**
 * Wrap `fs` so the Nth write of an export file fails.
 * `mode`: "enospc" (throw) | "short-write" (return 0) | "open-fails".
 */
function failingFs({ failAtWrite, mode = "enospc" }) {
  let writes = 0;
  const wrapped = Object.create(fs);
  wrapped.writeSync = (...args) => {
    writes += 1;
    if (writes === failAtWrite) {
      if (mode === "short-write") return 0;
      const err = new Error("ENOSPC: no space left on device, write");
      err.code = "ENOSPC";
      err.errno = -28;
      throw err;
    }
    return fs.writeSync(...args);
  };
  if (mode === "open-fails") {
    wrapped.openSync = (...args) => {
      if (writes >= failAtWrite) {
        const err = new Error("ENOSPC: no space left on device, open");
        err.code = "ENOSPC";
        err.errno = -28;
        throw err;
      }
      return fs.openSync(...args);
    };
  }
  return { fsModule: wrapped, writes: () => writes };
}

async function buildWorkspace(label) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), `flair-recovery-${label}-`));
  const workspacePath = path.join(root, "Case-WS01");
  fs.mkdirSync(workspacePath, { recursive: true });

  const dbPath = path.join(workspacePath, "metadata.sqlite");
  migrateMetadata(dbPath);
  const metadataDb = openSqlite(dbPath);

  const instance = await DuckDBInstance.create(":memory:");
  const analytics = await instance.connect();
  await migrateAnalytics(analytics);

  metadataDb.prepare(
    `INSERT INTO cases(case_id, name, status, created_at_utc, updated_at_utc, default_timezone, workspace_format_version)
     VALUES (?, 'Recovery case', 'open', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', 'UTC', 1)`,
  ).run(CASE_ID);
  metadataDb.prepare(
    `INSERT INTO assets(asset_id, case_id, asset_type, display_name, created_at_utc, updated_at_utc, metadata_json)
     VALUES (?, ?, 'workstation', 'WS01', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', '{}')`,
  ).run(ASSET_ID, CASE_ID);

  metadataDb.prepare(
    `INSERT INTO evidence_collections(collection_id, case_id, name, collector, acquired_at_utc, imported_at_utc, source_timezone, metadata_json)
     VALUES (?, ?, 'Triage', 'KAPE', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', 'UTC', '{}')`,
  ).run(COLLECTION_ID, CASE_ID);
  metadataDb.prepare(
    `INSERT INTO evidence_items(evidence_id, collection_id, asset_id, artifact_type, original_path, current_path, relative_path,
       size_bytes, availability, metadata_json, created_at_utc, updated_at_utc)
     VALUES (?, ?, ?, 'evtx', 'C:/triage/Security.evtx', ?, 'Security.evtx', 4096, 'available', '{}',
       '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')`,
  ).run(EVIDENCE_ID, COLLECTION_ID, ASSET_ID, path.join(workspacePath, "Security.evtx"));

  // Enough events that the export needs several writes before it would finalize.
  const columns = [
    "record_id", "case_id", "asset_id", "evidence_id", "collection_id", "import_batch_id", "timestamp_utc", "timestamp_original", "timezone_original",
    "timestamp_status", "category", "action", "severity", "summary", "source_locator",
    "source_record_key", "parser_id", "parser_version", "created_at_utc",
  ];
  for (let i = 0; i < 12; i += 1) {
    const id = crypto.randomUUID();
    await analytics.run(
      `INSERT INTO forensic_events(${columns.join(", ")}) VALUES (${columns.map(() => "?").join(", ")})`,
      [
        id, CASE_ID, ASSET_ID, EVIDENCE_ID, COLLECTION_ID, "batch-1", "2026-01-01 10:00:00", "2026-01-01 10:00:00", "UTC",
        "parsed", "process", "start", "info", `event ${i}`, `evtx#record=${i}`,
        `record:${i}`, "irflow.evtx", "1", "2026-01-01T10:00:05.000Z",
      ],
    );
  }

  return {
    workspacePath,
    metadataDb,
    analytics,
    async cleanup() {
      try { metadataDb.close(); } catch { /* already closed */ }
      try { analytics.closeSync(); } catch { /* already closed */ }
      try { instance.closeSync(); } catch { /* already closed */ }
      fs.rmSync(root, { recursive: true, force: true });
    },
  };
}

/** A record large enough to force a buffered flush inside one write() call. */
function bigRecord(id) {
  return { record_type: "event", record_id: id, filler: "x".repeat(300 * 1024) };
}

test("partition writer: a zero-byte short write is an error, not an endless loop", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-short-write-"));
  const { fsModule } = failingFs({ failAtWrite: 1, mode: "short-write" });
  const writer = new PartitionWriter({
    root,
    relativeDir: "data/events/year=2026/month=01",
    schemaId: "event-1.0.0",
    fsModule,
  });
  // The record exceeds the flush threshold, so the syscall happens inside write().
  assert.throws(() => writer.write(bigRecord(crypto.randomUUID()), { recordId: "x" }), (err) => err.code === "ENOSPC");
  fs.rmSync(root, { recursive: true, force: true });
});

test("partition writer: ENOSPC while appending propagates and no part is reported closed", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-enospc-"));
  const { fsModule } = failingFs({ failAtWrite: 2, mode: "enospc" });
  const writer = new PartitionWriter({
    root,
    relativeDir: "data/events/year=2026/month=02",
    schemaId: "event-1.0.0",
    fsModule,
  });
  writer.write(bigRecord("a"), { recordId: "a" }); // flush #1 succeeds
  assert.throws(() => writer.write(bigRecord("b"), { recordId: "b" }), (err) => err.code === "ENOSPC"); // flush #2 fails
  assert.equal(writer.files.length, 0, "an unwritable part must not be listed as written");
  // close() must not swallow the failure, and must not publish the abandoned record.
  assert.throws(() => writer.close(), (err) => err.code === "ENOSPC");
  const parts = fs.readdirSync(path.join(root, "data/events/year=2026/month=02"));
  const written = parts.map((name) => fs.readFileSync(path.join(root, "data/events/year=2026/month=02", name), "utf8")).join("");
  assert.equal(written.includes('"record_id":"b"'), false, "a record whose write failed must not appear later");
  fs.rmSync(root, { recursive: true, force: true });
});

test("partition writer: buffered writes hash and order exactly like per-record writes", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-buffered-"));
  const writer = new PartitionWriter({ root, relativeDir: "data/events/year=2026/month=03", schemaId: "event-1.0.0" });
  const expected = [];
  // More records than FLUSH_RECORDS so several flushes happen, then a rotation.
  for (let i = 0; i < 9000; i += 1) {
    const record = { record_type: "event", record_id: `r${i}`, n: i };
    expected.push(`${JSON.stringify(record)}\n`);
    writer.write(record, { recordId: `r${i}`, timestamp: "2026-03-01T00:00:00.000Z" });
  }
  const files = writer.close();
  const onDisk = files.map((file) => fs.readFileSync(path.join(root, file.path))).map((buffer) => buffer.toString("utf8")).join("");
  assert.equal(onDisk, expected.join(""));
  for (const file of files) {
    const buffer = fs.readFileSync(path.join(root, file.path));
    assert.equal(crypto.createHash("sha256").update(buffer).digest("hex"), file.sha256);
    assert.equal(file.bytes, buffer.length);
  }
  assert.equal(files.reduce((total, file) => total + file.records, 0), 9000);
  fs.rmSync(root, { recursive: true, force: true });
});

test("partition writer: a bigint field still serializes, via the slow path", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-bigint-"));
  const writer = new PartitionWriter({ root, relativeDir: "data/events/year=2026/month=04", schemaId: "event-1.0.0" });
  writer.write({ record_type: "event", record_id: "b", bytes: 42n }, { recordId: "b" });
  const [file] = writer.close();
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(root, file.path), "utf8").trim()), {
    record_type: "event",
    record_id: "b",
    bytes: 42,
  });
  fs.rmSync(root, { recursive: true, force: true });
});

test("jsonl writer: ENOSPC surfaces instead of yielding a half-written file entry", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-jsonl-enospc-"));
  const { fsModule } = failingFs({ failAtWrite: 2, mode: "enospc" });
  assert.throws(
    () => writeJsonlFile({
      root,
      relativePath: "analyst/notes.jsonl",
      records: [{ note_id: "a" }, { note_id: "b" }],
      fsModule,
    }),
    (err) => err.code === "ENOSPC",
  );
  fs.rmSync(root, { recursive: true, force: true });
});

test("exporter: a disk that fills mid-run is recorded as failed, unpublished and recoverable", async () => {
  const harness = await buildWorkspace("diskfull");
  const destinationDirectory = path.join(harness.workspacePath, "exports");
  try {
    const { fsModule } = failingFs({ failAtWrite: 6, mode: "enospc" });
    const exporter = new Stage3Exporter({
      metadataDb: harness.metadataDb,
      analyticsConnection: harness.analytics,
      caseId: CASE_ID,
      workspacePath: harness.workspacePath,
      generator: { name: "FLAIR", version: "test" },
      fsModule,
    });

    await assert.rejects(
      () => exporter.run({ destinationDirectory }),
      (err) => err.code === "ENOSPC" || /ENOSPC/.test(String(err.message)),
    );

    const ledger = harness.metadataDb
      .prepare("SELECT status, manifest_sha256, root_hash, error_json FROM export_snapshots WHERE case_id=?")
      .all(CASE_ID);
    assert.equal(ledger.length, 1, "the failed run must still leave a ledger row");
    assert.equal(ledger[0].status, "failed");
    assert.equal(ledger[0].manifest_sha256, null);
    assert.equal(ledger[0].root_hash, null);
    assert.ok(ledger[0].error_json, "the failure reason must be recorded");

    const entries = fs.readdirSync(destinationDirectory);
    const incomplete = entries.filter((name) => name.startsWith(".") && name.endsWith(".incomplete"));
    const finalized = entries.filter((name) => name.startsWith("FLAIR-"));
    assert.equal(incomplete.length, 1, "partial output stays in exactly one .incomplete directory");
    assert.equal(finalized.length, 0, "a failed export must never appear under its final name");
    assert.equal(fs.existsSync(path.join(destinationDirectory, incomplete[0], "manifest.json")), false);

    // ── recovery: same destination, healthy filesystem.
    const healthy = new Stage3Exporter({
      metadataDb: harness.metadataDb,
      analyticsConnection: harness.analytics,
      caseId: CASE_ID,
      workspacePath: harness.workspacePath,
      generator: { name: "FLAIR", version: "test" },
    });
    const result = await healthy.run({ destinationDirectory });
    // `status` is the completeness verdict (complete / complete-with-gaps / incomplete);
    // publication is proven by the directory and manifest existing.
    assert.match(result.status, /^complete/);
    assert.ok(fs.existsSync(path.join(result.directory, "manifest.json")));

    const statuses = harness.metadataDb
      .prepare("SELECT status FROM export_snapshots WHERE case_id=? ORDER BY started_at_utc ASC")
      .all(CASE_ID)
      .map((row) => row.status);
    assert.deepEqual(statuses, ["failed", "completed"]);
  } finally {
    await harness.cleanup();
  }
});

test("exporter: a destination that cannot even create its first file still records the failure", async () => {
  const harness = await buildWorkspace("open-fails");
  const destinationDirectory = path.join(harness.workspacePath, "exports");
  try {
    const { fsModule } = failingFs({ failAtWrite: 1, mode: "open-fails" });
    const exporter = new Stage3Exporter({
      metadataDb: harness.metadataDb,
      analyticsConnection: harness.analytics,
      caseId: CASE_ID,
      workspacePath: harness.workspacePath,
      generator: { name: "FLAIR", version: "test" },
      fsModule,
    });

    await assert.rejects(() => exporter.run({ destinationDirectory }), (err) => err.code === "ENOSPC");
    const row = harness.metadataDb.prepare("SELECT status, destination_path FROM export_snapshots WHERE case_id=?").get(CASE_ID);
    assert.equal(row.status, "failed");
    assert.equal(row.destination_path, null, "a failed export has no published destination");
  } finally {
    await harness.cleanup();
  }
});
