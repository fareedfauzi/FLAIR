/**
 * FLAIR-P4-001 / P4-011 — canonical writer.
 *
 * A schema nobody writes to is decoration. These tests hold the writer to the
 * properties an import pipeline needs: re-import is a no-op, a parser correction
 * replaces a facet instead of doubling it, two tools matching one event stay two
 * hits, and the logon graph is rebuilt from canon rather than patched.
 */
const test = require("node:test");
const assert = require("node:assert/strict");

const { DuckDBInstance } = require("@duckdb/node-api");
const { migrateAnalytics } = require("../electron/storage/analytics-migrations");
const { CanonicalWriter, CanonicalWriterError } = require("../electron/db/canonical-writer");
const { CaseQueryService } = require("../electron/db/case-query-service");

const CASE_ID = "case-w";
const FIXED_NOW = () => "2026-01-02T00:00:00.000Z";

async function setup(t) {
  const instance = await DuckDBInstance.create(":memory:");
  const connection = await instance.connect();
  await migrateAnalytics(connection);
  t.after(() => {
    try { connection.closeSync(); } catch {}
    try { instance.closeSync(); } catch {}
  });
  const count = async (table, where = "1=1", params = []) => {
    const result = await connection.runAndReadAll(`SELECT COUNT(*) AS c FROM ${table} WHERE ${where}`, params);
    return Number(result.getRowObjects()[0].c);
  };
  return {
    connection,
    count,
    writer: new CanonicalWriter({ connect: () => connection, caseId: CASE_ID, now: FIXED_NOW }),
  };
}

function event(overrides = {}) {
  return {
    evidenceId: "ev-1",
    parserId: "irflow.evtx",
    parserVersion: "1",
    sourceRecordKey: "record:7",
    importBatchId: "batch-1",
    timestampUtc: "2026-01-01 10:00:00",
    category: "process",
    action: "created",
    sourceLocator: "evtx/Security.evtx#7",
    computerName: "WS01",
    userName: "alice",
    ...overrides,
  };
}

test("re-importing the same native record keeps one event with the same id", async (t) => {
  const { writer, count, connection } = await setup(t);
  const first = await writer.writeEvent(event());
  const second = await writer.writeEvent(event({ importBatchId: "batch-2" }));
  assert.equal(first.inserted, true);
  assert.equal(second.inserted, false);
  assert.equal(second.recordId, first.recordId);
  assert.equal(await count("forensic_events"), 1);

  // A different native record is a different event, even from the same file.
  const other = await writer.writeEvent(event({ sourceRecordKey: "record:8" }));
  assert.notEqual(other.recordId, first.recordId);
  assert.equal(await count("forensic_events"), 2);

  const row = await connection.runAndReadAll("SELECT case_id, timestamp_status, created_at_utc FROM forensic_events WHERE record_id = ?", [first.recordId]);
  assert.equal(row.getRowObjects()[0].case_id, CASE_ID);
  assert.equal(row.getRowObjects()[0].timestamp_status, "parsed");
});

test("an unparsed timestamp is stored as invalid/missing, never as epoch zero", async (t) => {
  const { writer, count, connection } = await setup(t);
  // An explicitly "parsed" status without a timestamp is a parser bug, not a row.
  await assert.rejects(() => writer.writeEvent(event({ timestampUtc: null, timestampStatus: "parsed" })), /a parsed timestamp requires timestampUtc/);
  await assert.rejects(() => writer.writeEvent(event({ timestampStatus: "probably" })), /not one of/);

  // Omitting the timestamp entirely infers "missing" rather than silently claiming a parse.
  const missing = await writer.writeEvent(event({ timestampUtc: null, sourceRecordKey: "record:missing" }));
  assert.equal(await count("forensic_events", "record_id = ? AND timestamp_status = 'missing'", [missing.recordId]), 1);
  const invalid = await writer.writeEvent(event({ timestampUtc: null, timestampStatus: "invalid", timestampOriginal: "garbage", sourceRecordKey: "record:invalid" }));
  assert.ok(missing.inserted && invalid.inserted);
  assert.equal(await count("forensic_events", "timestamp_utc IS NULL"), 2);
  const statuses = await connection.runAndReadAll("SELECT DISTINCT timestamp_status FROM forensic_events ORDER BY 1");
  assert.deepEqual(statuses.getRowObjects().map((row) => row.timestamp_status), ["invalid", "missing"]);
});

test("facets are replaced per record, not accumulated", async (t) => {
  const { writer, count, connection } = await setup(t);
  const { recordId } = await writer.writeEvent(event());
  assert.deepEqual(await writer.writeFacets(recordId, { process: { image: "cmd.exe", process_id: 42 } }), ["process_facets"]);
  // A parser correction for the same record overwrites the facet.
  await writer.writeFacets(recordId, { process: { image: "powershell.exe", process_id: 42 } });
  assert.equal(await count("process_facets"), 1);
  const image = await connection.runAndReadAll("SELECT image FROM process_facets WHERE record_id = ?", [recordId]);
  assert.equal(image.getRowObjects()[0].image, "powershell.exe");
  // An empty facet object writes nothing at all.
  assert.deepEqual(await writer.writeFacets(recordId, { file: {} }), []);
  await assert.rejects(() => writer.writeFacets(recordId, { banana: { x: 1 } }), /unknown facet/);
});

test("two tools matching one event stay two hits on one event", async (t) => {
  const { writer, count } = await setup(t);
  const { recordId } = await writer.writeEvent(event());
  await writer.writeDetectionRule({ ruleKey: "susp-pwsh", ruleSha256: "sha-a", title: "Suspicious PowerShell", level: "high" });

  const hayabusa = await writer.writeDetectionHit({
    toolExecutionId: "exec-hayabusa",
    nativeHitKey: "hayabusa:1",
    ruleKey: "susp-pwsh",
    ruleSha256: "sha-a",
    title: "Suspicious PowerShell",
    sourceLocator: "out/hayabusa/hits.json#1",
    severity: "high",
    timestampUtc: "2026-01-01 10:00:00",
  });
  const chainsaw = await writer.writeDetectionHit({
    toolExecutionId: "exec-chainsaw",
    nativeHitKey: "chainsaw:1",
    ruleKey: "susp-pwsh",
    ruleSha256: "sha-a",
    title: "Suspicious PowerShell",
    sourceLocator: "out/chainsaw/hits.json#1",
    severity: "high",
  });
  assert.ok(hayabusa.inserted && chainsaw.inserted);
  assert.notEqual(hayabusa.detectionHitId, chainsaw.detectionHitId);

  // Re-running either tool is idempotent per (tool execution, native hit key).
  const replay = await writer.writeDetectionHit({
    toolExecutionId: "exec-hayabusa",
    nativeHitKey: "hayabusa:1",
    ruleKey: "susp-pwsh",
    ruleSha256: "sha-a",
    title: "Suspicious PowerShell",
    sourceLocator: "out/hayabusa/hits.json#1",
  });
  assert.equal(replay.inserted, false);
  assert.equal(replay.detectionHitId, hayabusa.detectionHitId);

  for (const hit of [hayabusa, chainsaw]) {
    await writer.linkDetectionEvidence({ detectionHitId: hit.detectionHitId, recordType: "forensic_event", recordId });
  }
  await writer.linkDetectionEvidence({ detectionHitId: hayabusa.detectionHitId, recordType: "forensic_event", recordId });
  assert.equal(await count("detection_hits"), 2);
  assert.equal(await count("detection_evidence"), 2);
  assert.equal(await count("forensic_events"), 1);
});

test("parsed artifacts and observations are appended once per import batch", async (t) => {
  const { writer, count } = await setup(t);
  const artifact = await writer.writeParsedArtifact({
    evidenceId: "ev-1",
    parserId: "irflow.registry",
    sourceRecordKey: "key:run",
    importBatchId: "batch-1",
    artifactType: "run_key",
    sourceLocator: "NTUSER.DAT#Run",
    payload: { name: "updater", command: "updater.exe /silent" },
  });
  assert.equal(artifact.inserted, true);
  assert.equal((await writer.writeParsedArtifact({
    evidenceId: "ev-1",
    parserId: "irflow.registry",
    sourceRecordKey: "key:run",
    importBatchId: "batch-2",
    artifactType: "run_key",
    sourceLocator: "NTUSER.DAT#Run",
    payload: {},
  })).inserted, false);
  assert.equal(await count("parsed_artifacts"), 1);

  assert.equal((await writer.recordObservation({ recordId: "rec-1", importBatchId: "batch-1" })).inserted, true);
  assert.equal((await writer.recordObservation({ recordId: "rec-1", importBatchId: "batch-1" })).inserted, false);
  assert.equal((await writer.recordObservation({ recordId: "rec-1", importBatchId: "batch-2" })).inserted, true);
  assert.equal(await count("record_observations"), 2);
});

test("the logon graph rebuilds from canon and records how it was built", async (t) => {
  const { writer, count, connection } = await setup(t);

  const logon = async (key, { account, target, host, targetHost, outcome = "success", ts = "2026-01-01 10:00:00" }) => {
    const { recordId } = await writer.writeEvent(event({
      sourceRecordKey: key,
      timestampUtc: ts,
      category: "authentication",
      action: "logon",
      outcome,
      sourceEventCode: "4624",
    }));
    await writer.writeFacets(recordId, { authentication: { source_account: account, target_account: target, source_host: host, target_host: targetHost, logon_type: "3" } });
    return recordId;
  };

  await logon("rec:a", { account: "alice", target: "bob", host: "WS00", targetHost: "WS01" });
  await logon("rec:b", { account: "alice", target: "bob", host: "WS00", targetHost: "WS01", outcome: "failure", ts: "2026-01-01 10:05:00" });
  await logon("rec:c", { account: "svc-backup", target: "admin", host: "WS02", targetHost: "DC01" });

  const graph = await writer.rebuildAuthenticationGraph({ algorithmVersion: "1", parameters: { window: "24h" } });
  assert.equal(graph.entityCount, 8, "four accounts and four hosts, from both sides of a logon");
  assert.equal(graph.edgeCount, 4, "two edge types per logon pair");
  assert.equal(await count("authentication_edge_events"), 6);

  const rows = await connection.runAndReadAll(
    `SELECT edge_type, event_count, success_count, failure_count, algorithm_version, parameters_json
     FROM authentication_edges WHERE auth_edge_id = 'edge:acct->host:alice->ws01'`,
  );
  const edge = rows.getRowObjects()[0];
  assert.equal(edge.edge_type, "account_logged_on_host");
  assert.equal(Number(edge.event_count), 2);
  assert.equal(Number(edge.success_count), 1);
  assert.equal(Number(edge.failure_count), 1);
  assert.equal(edge.algorithm_version, "1");
  assert.match(String(edge.parameters_json), /24h/);

  // Rebuilding is idempotent: no duplicate entities, edges or memberships.
  const again = await writer.rebuildAuthenticationGraph({ algorithmVersion: "1", parameters: { window: "24h" } });
  assert.equal(again.entityCount, 8);
  assert.equal(again.edgeCount, 4);
  assert.equal(await count("authentication_edge_events"), 6);

  // The graph is readable through the same canonical query service the UI uses.
  const query = new CaseQueryService({ connect: () => connection, caseId: CASE_ID });
  const readGraph = await query.authGraph({ minEventCount: 2 });
  assert.equal(readGraph.entities.length, 8);
  assert.equal(readGraph.edges.length, 2, "only the two alice/WS00 edges have two events");
  const aliceEdge = readGraph.edges.find((row) => row.auth_edge_id === "edge:acct->host:alice->ws01");
  assert.equal(aliceEdge.source_display, "alice");
  assert.equal(aliceEdge.target_display, "WS01");
  const supporting = await query.authEdgeEvents(aliceEdge.auth_edge_id);
  assert.equal(supporting.length, 2);
  assert.ok(supporting.every((row) => row.relationship === "supports"));
  await assert.rejects(() => query.authGraph({ entityType: "group" }), /entityType/);

  // A threshold prunes thin edges rather than deleting their supporting events.
  const pruned = await writer.rebuildAuthenticationGraph({ algorithmVersion: "2", parameters: {}, minEvents: 2 });
  assert.equal(pruned.edgeCount, 2);
  assert.equal(await count("forensic_events"), 3);
});
