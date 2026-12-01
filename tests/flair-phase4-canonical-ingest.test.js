/**
 * FLAIR-P4-001 — the import path into the canonical plane.
 *
 * The point of these tests is the wiring, not the SQL: before them, `CanonicalWriter`
 * was reachable only from its own test, so a real case had an empty canonical plane
 * and every case-wide query returned nothing. Each test therefore imports a *finished
 * legacy tab* and asks the case-wide query service what it can see.
 */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");

const { DuckDBInstance } = require("@duckdb/node-api");
const { migrateAnalytics } = require("../electron/storage/analytics-migrations");
const { openSqlite } = require("../electron/storage/sqlite");
const { migrateMetadata } = require("../electron/storage/metadata-migrations");
const { createCaseWorkspace, openCaseWorkspace } = require("../electron/cases/workspace");
const { CaseService } = require("../electron/cases/case-service");
const { CaseQueryService } = require("../electron/db/case-query-service");
const {
  CanonicalIngest, CanonicalIngestError, PARSER_IDS, parserIdForSource, parserIdForFile,
  mapEvtxRow, mapMftRow, mapUsnRow, __test__,
} = require("../electron/db/canonical-ingest");

const EVTX_HEADERS = ["datetime", "RecordId", "EventID", "Provider", "Level", "Channel", "Computer", "Message",
  "TargetUserName", "TargetDomainName", "LogonType", "IpAddress", "WorkstationName", "TargetLogonId", "SubjectUserName"];

function evtxRow({ recordId, eventId, timestamp, user = "alice", logonType = 3, ip = "10.0.0.5" }) {
  return [timestamp, recordId, eventId, "Microsoft-Windows-Security-Auditing", "Information", "Security", "WS01",
    `Event ${eventId} for ${user}`, user, "ACME", logonType, ip, "JUMP01", "0x1a2b", "SYSTEM"];
}

/** A legacy-style tab database: same `data` table the importers fill. */
async function createTabDb(dir, name, headers, rows) {
  const dbPath = path.join(dir, name);
  const instance = await DuckDBInstance.create(dbPath);
  const connection = await instance.connect();
  const columns = headers.map((header) => `"${header}" VARCHAR`).join(", ");
  await connection.run(`CREATE TABLE data (rowid BIGINT, ${columns})`);
  const placeholders = `(${headers.map(() => "?").join(", ")})`;
  for (let index = 0; index < rows.length; index += 1) {
    await connection.run(`INSERT INTO data VALUES (?, ${headers.map(() => "?").join(", ")})`, [index, ...rows[index]]);
  }
  connection.closeSync();
  instance.closeSync();
  return dbPath;
}

async function setup(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-ingest-"));
  t.after(() => { try { fs.rmSync(root, { recursive: true, force: true }); } catch {} });
  const workspace = createCaseWorkspace({ parentDirectory: root, directoryName: "case", name: "Ingest case" });
  const opened = openCaseWorkspace(workspace.workspacePath);
  const metadata = openSqlite(opened.metadataPath);
  t.after(() => { try { metadata.close(); } catch {} });

  const instance = await DuckDBInstance.create(":memory:");
  const connection = await instance.connect();
  await migrateAnalytics(connection);
  t.after(() => {
    try { connection.closeSync(); } catch {}
    try { instance.closeSync(); } catch {}
  });

  const caseId = opened.manifest.case_id;
  const collection = crypto.randomUUID();
  const evidenceId = crypto.randomUUID();
  metadata.prepare(
    "INSERT INTO evidence_collections(collection_id, case_id, name, collector, imported_at_utc) VALUES (?, ?, 'test', 'unit', ?)",
  ).run(collection, caseId, new Date().toISOString());
  const now = new Date().toISOString();
  metadata.prepare(
    `INSERT INTO evidence_items(evidence_id, collection_id, artifact_type, original_path, current_path, discovery_reason, created_at_utc, updated_at_utc)
     VALUES (?, ?, 'evtx', ?, ?, 'unit-test', ?, ?)`,
  ).run(evidenceId, collection, "/evidence/Security.evtx", "/evidence/Security.evtx", now, now);

  const ingest = new CanonicalIngest({ connect: () => connection, metadata, caseId, clock: () => 1767225600000 });
  const query = new CaseQueryService({ connect: () => connection, caseId });
  return { root, metadata, connection, caseId, collection, evidenceId, ingest, query, workspace };
}

async function count(connection, table, where = "1=1", params = []) {
  const result = await connection.runAndReadAll(`SELECT COUNT(*) AS c FROM ${table} WHERE ${where}`, params);
  return Number(result.getRowObjects()[0].c);
}

test("an imported EVTX tab populates the canonical plane and is queryable case-wide", async (t) => {
  const { root, ingest, query, evidenceId, metadata, connection } = await setup(t);
  const dbPath = await createTabDb(root, "security.db", EVTX_HEADERS, [
    evtxRow({ recordId: "1", eventId: 4624, timestamp: "2026-01-01 10:00:00", user: "alice" }),
    evtxRow({ recordId: "2", eventId: 4625, timestamp: "2026-01-01 10:05:00", user: "bob", logonType: 10 }),
    evtxRow({ recordId: "3", eventId: 4634, timestamp: "2026-01-01 10:10:00", user: "alice" }),
  ]);

  const summary = await ingest.ingestTab({
    tabId: "tab_1", dbPath, filePath: "/evidence/Security.evtx",
    headers: EVTX_HEADERS, tsColumns: ["datetime"], evidenceId, parserId: PARSER_IDS.evtx,
  });

  assert.equal(summary.staged, 3);
  assert.equal(summary.inserted, 3);
  assert.equal(summary.facets, 3, "each authentication event gets a facet");

  const page = await query.page({ limit: 10 });
  assert.equal(page.rows.length, 3);
  assert.equal(page.rows[0].category, "authentication");
  assert.equal(page.rows[0].source_event_code, "4624");
  assert.equal(page.rows[0].computer_name, "WS01");

  const facets = await query.facets({}, { keys: ["category", "computer_name"] });
  assert.equal(facets.category.length, 1, "all three events share one category facet");
  assert.equal(facets.category[0].value, "authentication");
  assert.equal(Number(facets.category[0].count), 3);
  assert.equal(facets.computer_name[0].value, "WS01");

  const logonTypes = (await connection.runAndReadAll(
    "SELECT logon_type FROM authentication_facets ORDER BY logon_type",
  )).getRowObjects().map((row) => row.logon_type);
  assert.deepEqual(logonTypes.sort(), ["network (3)", "network (3)", "remote-interactive (10)"],
    "logon types are normalised to readable names in the facet table");

  const batch = metadata.prepare("SELECT state, staged_record_count, committed_record_count FROM import_batches").get();
  assert.equal(batch.state, "committed");
  assert.equal(Number(batch.staged_record_count), 3);
  assert.equal(Number(batch.committed_record_count), 3);
  const outbox = metadata.prepare("SELECT state FROM analytics_outbox").get();
  assert.equal(outbox.state, "committed");
});

test("re-importing the same evidence adds observations, not duplicate events", async (t) => {
  const { root, ingest, query, evidenceId, connection } = await setup(t);
  const dbPath = await createTabDb(root, "security.db", EVTX_HEADERS, [
    evtxRow({ recordId: "1", eventId: 4624, timestamp: "2026-01-01 10:00:00" }),
    evtxRow({ recordId: "2", eventId: 4624, timestamp: "2026-01-01 10:01:00" }),
  ]);
  const args = { tabId: "tab_1", dbPath, filePath: "/evidence/Security.evtx", headers: EVTX_HEADERS, evidenceId, parserId: PARSER_IDS.evtx };

  const first = await ingest.ingestTab(args);
  const second = await ingest.ingestTab(args);

  assert.equal(first.inserted, 2);
  assert.equal(second.staged, 2);
  assert.equal(second.inserted, 0, "the second import inserts nothing new");
  assert.equal(await count(connection, "forensic_events"), 2);
  assert.equal(await count(connection, "record_observations"), 4, "both imports are recorded as observations");
  assert.equal((await query.page({ limit: 10 })).rows.length, 2);
});

test("a record whose timestamp cannot be parsed is kept as missing, not dropped", async (t) => {
  const { root, ingest, query, evidenceId } = await setup(t);
  const dbPath = await createTabDb(root, "security.db", EVTX_HEADERS, [
    evtxRow({ recordId: "9", eventId: 4624, timestamp: "not-a-date" }),
  ]);
  await ingest.ingestTab({ tabId: "tab_1", dbPath, filePath: "/evidence/Security.evtx", headers: EVTX_HEADERS, evidenceId, parserId: PARSER_IDS.evtx });

  const page = await query.page({ limit: 10 });
  assert.equal(page.rows.length, 1, "the event is still evidence even without a usable time");
  assert.equal(page.rows[0].timestamp_status, "invalid");
});

test("an import that stages nothing is recorded as committed-with-zero, never as a success", async (t) => {
  const { root, ingest, evidenceId, metadata } = await setup(t);
  const dbPath = await createTabDb(root, "empty.db", EVTX_HEADERS, []);
  const summary = await ingest.ingestTab({
    tabId: "tab_empty", dbPath, filePath: "/evidence/Empty.evtx", headers: EVTX_HEADERS, evidenceId, parserId: PARSER_IDS.evtx,
  });

  assert.equal(summary.staged, 0);
  assert.equal(summary.inserted, 0);
  const batch = metadata.prepare("SELECT state, committed_record_count, details_json FROM import_batches").get();
  assert.equal(batch.state, "committed");
  assert.equal(Number(batch.committed_record_count), 0);
  assert.match(batch.details_json, /"observations":0/);
});

test("an unknown evidence id fails the batch instead of writing orphan rows", async (t) => {
  const { root, ingest } = await setup(t);
  const dbPath = await createTabDb(root, "security.db", EVTX_HEADERS, [evtxRow({ recordId: "1", eventId: 4624, timestamp: "2026-01-01 10:00:00" })]);
  await assert.rejects(
    () => ingest.ingestTab({ tabId: "tab_1", dbPath, filePath: "/x.evtx", headers: EVTX_HEADERS, evidenceId: "no-such-evidence", parserId: PARSER_IDS.evtx }),
    (error) => error instanceof CanonicalIngestError && error.code === "E_UNKNOWN_EVIDENCE",
  );
});

test("a tab database that is not there is reported, not silently skipped", async (t) => {
  const { ingest, evidenceId } = await setup(t);
  await assert.rejects(
    () => ingest.ingestTab({ tabId: "tab_missing", dbPath: "/nonexistent/tab.db", filePath: "/x.csv", headers: ["a"], evidenceId, parserId: PARSER_IDS.csv }),
    (error) => error instanceof CanonicalIngestError && error.code === "E_TAB_DB_MISSING",
  );
});

test("EVTX rows map to typed facets by event code", () => {
  const headerIndex = new Map(EVTX_HEADERS.map((header) => [__test__.normalizeKey(header), header]));
  const auth = mapEvtxRow(Object.fromEntries(EVTX_HEADERS.map((header, index) => [header, evtxRow({ recordId: "1", eventId: 4624, timestamp: "2026-01-01 10:00:00" })[index]])), { headerIndex });
  assert.equal(auth.category, "authentication");
  assert.equal(auth.facetKind, "authentication");
  assert.equal(auth.facet.logon_type, "network (3)");
  assert.equal(auth.facet.source_ip, "10.0.0.5");
  assert.equal(auth.outcome, "success");
  assert.equal(auth.sourceRecordKey, "1");

  const processHeaders = ["datetime", "RecordId", "EventID", "Provider", "Image", "CommandLine", "NewProcessId", "ProcessId", "Computer", "Message"];
  const processIndex = new Map(processHeaders.map((header) => [__test__.normalizeKey(header), header]));
  const proc = mapEvtxRow({
    datetime: "2026-01-01 11:00:00", RecordId: "42", EventID: "4688", Provider: "Microsoft-Windows-Security-Auditing",
    Image: "C:\\Windows\\System32\\cmd.exe", CommandLine: "cmd.exe /c whoami", NewProcessId: "0x1f4", ProcessId: "0x1a0",
    Computer: "WS01", Message: "A new process has been created.",
  }, { headerIndex: processIndex });
  assert.equal(proc.category, "process");
  assert.equal(proc.facetKind, "process");
  assert.equal(proc.facet.image, "C:\\Windows\\System32\\cmd.exe");
  assert.equal(proc.facet.process_id, 500);
  assert.equal(proc.facet.parent_process_id, 416);
});

test("MFT and USN rows keep their file identity", () => {
  const mftHeaders = ["Full Path", "Entry", "Sequence", "Created0x10", "Modified0x10", "Size", "InUse"];
  const mftIndex = new Map(mftHeaders.map((header) => [__test__.normalizeKey(header), header]));
  const mft = mapMftRow({ "Full Path": "Evidence\\Windows\\System32\\evil.exe", Entry: "1234", Sequence: "3", Created0x10: "2026-01-01 09:00:00", Modified0x10: "2026-01-01 09:30:00", Size: "4096", InUse: "true" }, { headerIndex: mftIndex });
  assert.equal(mft.sourceRecordKey, "entry=1234;seq=3");
  assert.equal(mft.facet.file_name, "evil.exe");
  assert.equal(mft.facet.extension, ".exe");
  assert.equal(mft.timestampUtc, "2026-01-01T09:00:00.000Z");

  const usnHeaders = ["USN", "Timestamp", "FileName", "Reason"];
  const usnIndex = new Map(usnHeaders.map((header) => [__test__.normalizeKey(header), header]));
  const usn = mapUsnRow({ USN: "555", Timestamp: "2026-01-01 12:00:00", FileName: "C:\\temp\\note.txt", Reason: "FileCreate" }, { headerIndex: usnIndex });
  assert.equal(usn.sourceRecordKey, "usn=555");
  assert.equal(usn.action, "filecreate");
  assert.equal(usn.facet.path, "C:\\temp\\note.txt");
});

test("parser selection prefers the importer's format over the file extension", () => {
  assert.equal(parserIdForSource({ sourceFormat: "raw-evtx" }), PARSER_IDS.evtx);
  assert.equal(parserIdForSource({ sourceFormat: "raw-mft" }), PARSER_IDS.mft);
  assert.equal(parserIdForSource({ sourceFormat: "raw-usnjrnl" }), PARSER_IDS.usn);
  assert.equal(parserIdForSource({ sourceFormat: "ai-history-codex", filePath: "a.jsonl" }), PARSER_IDS.csv);
  assert.equal(parserIdForSource({ filePath: "/x/Plaso.timeline" }), PARSER_IDS.plaso);
  assert.equal(parserIdForFile("/x/unknown.bin"), PARSER_IDS.csv);
});

test("timestamps cross the DuckDB boundary in both directions", () => {
  assert.equal(__test__.toIso({ micros: 1767225600000000n }), "2026-01-01T00:00:00.000Z");
  assert.equal(__test__.toIso({ days: 20454 }), "2026-01-01T00:00:00.000Z");
  assert.equal(__test__.toIso("2026-01-01 10:00:00"), "2026-01-01T10:00:00.000Z");
  assert.equal(__test__.toIso("nonsense"), null);
  assert.equal(__test__.sqlTimestamp("2026-01-01T10:00:00.000Z"), "2026-01-01 10:00:00.000");
});

test("CaseService exposes the ingest path and the batch ledger", async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-ingest-svc-"));
  t.after(() => { try { fs.rmSync(root, { recursive: true, force: true }); } catch {} });
  createCaseWorkspace({ parentDirectory: root, directoryName: "case", name: "Service case" });
  const service = new CaseService({ userDataPath: root });
  service.openCase(path.join(root, "case"));
  t.after(() => { try { service.closeCase(); } catch {} });

  assert.equal(typeof service.ingestTabCanonical, "function");
  assert.equal(typeof service.getCanonicalIngest, "function");
  assert.deepEqual(service.listImportBatches(), []);

  const filePath = path.join(root, "sample.csv");
  fs.writeFileSync(filePath, "datetime,message\n2026-01-01 10:00:00,hello\n");
  const dbPath = await createTabDb(root, "csv.db", ["datetime", "message"], [["2026-01-01 10:00:00", "hello"]]);

  const summary = await service.ingestTabCanonical({
    tabId: "tab_csv", dbPath, filePath, headers: ["datetime", "message"], tsColumns: ["datetime"],
  });
  assert.equal(summary.inserted, 1, "a file with no prior evidence row registers its own evidence");

  const batches = service.listImportBatches();
  assert.equal(batches.length, 1);
  assert.equal(batches[0].state, "committed");
  assert.equal(batches[0].parser_id, PARSER_IDS.csv);

  const page = await service.queryEvents({ limit: 10 });
  assert.equal(page.rows.length, 1);
  assert.equal(page.rows[0].message, "hello");
});

test("Linux and cloud logons reach the canonical plane and the authentication graph", async (t) => {
  const { root, ingest, query, evidenceId, connection } = await setup(t);

  // A parsed Linux auth.log tab, exactly as parsers/platform-logs.js produces it.
  const headers = ["Time", "Time Note", "Host", "Program", "PID", "Event Type", "User", "Source IP", "Outcome", "Severity", "Message", "Source"];
  const rows = [
    ["2026-01-05 08:14:22.000", "year from file time", "web01", "sshd", "2101", "ssh-accept", "deploy", "203.0.113.44", "success", "", "Accepted publickey for deploy from 203.0.113.44 port 51234 ssh2", "auth.log"],
    ["2026-01-05 08:16:10.000", "year from file time", "web01", "sshd", "2244", "ssh-failure", "admin", "198.51.100.9", "failure", "", "Failed password for invalid user admin from 198.51.100.9 port 40022 ssh2", "auth.log"],
    ["2026-01-05 08:14:25.000", "year from file time", "web01", "sudo", "", "sudo-command", "alice", "", "success", "", "alice : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/apt update", "auth.log"],
  ];
  const dbPath = await createTabDb(root, "auth-log.db", headers, rows);

  const summary = await ingest.ingestTab({
    tabId: "tab_linux", dbPath, filePath: "/evidence/auth.log",
    headers, tsColumns: ["Time"], evidenceId,
    parserId: parserIdForSource({ sourceFormat: "linux-syslog", filePath: "/evidence/auth.log" }),
  });

  assert.equal(summary.parserId, PARSER_IDS.linuxSyslog, "the platform parser is recorded, not the CSV fallback");
  assert.equal(summary.inserted, 3);
  assert.equal(summary.facets, 3, "ssh accept, ssh failure and sudo all produce auth facets");

  const page = await query.page({ limit: 10, sortDirection: "asc" });
  assert.equal(page.rows.length, 3);
  assert.equal(page.rows[0].category, "authentication");
  assert.equal(page.rows[0].action, "logon");
  assert.equal(page.rows[0].computer_name, "web01");
  assert.equal(page.rows[0].user_name, "deploy");
  assert.equal(page.rows[1].action, "privilege-use", "sudo is a privilege use, not a logon");
  assert.equal(page.rows[2].action, "logon-failed");

  // A derived timestamp is recorded as derived, not as if the file stated the year.
  assert.equal(page.rows[0].timestamp_status, "derived");

  const authFacets = (await connection.runAndReadAll(
    "SELECT source_account, source_ip, logon_type FROM authentication_facets ORDER BY logon_type",
  )).getRowObjects();
  assert.equal(authFacets.length, 3);
  // An empty source IP becomes NULL in the facet table, never an empty string that would
  // later join to nothing.
  assert.deepEqual(authFacets.map((row) => row.source_ip).sort(), ["198.51.100.9", "203.0.113.44", null]);

  // The logon graph is rebuilt from those facets; before this mapper it only ever held
  // Windows 4624s and a Linux case showed an empty graph.
  const graph = await query.authGraph({ limit: 50 });
  assert.ok(graph.edges.length >= 1, `expected logon edges, got ${JSON.stringify(graph)}`);
  assert.ok(graph.edges.some((edge) => edge.event_count >= 1));
});
