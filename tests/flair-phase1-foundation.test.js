const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");

const { uuidV7 } = require("../electron/cases/ids");
const { CaseCatalog } = require("../electron/cases/catalog");
const { createCaseWorkspace, openCaseWorkspace } = require("../electron/cases/workspace");
const { openSqlite } = require("../electron/storage/sqlite");
const { migrateMetadata } = require("../electron/storage/metadata-migrations");
const { CaseRepository } = require("../electron/cases/case-repository");
const { EvidenceRepository } = require("../electron/evidence/evidence-repository");
const { hashFileReadOnly } = require("../electron/evidence/hash-service");
const { resolveRelocation } = require("../electron/evidence/relocation");
const { forensicProfileStatus, assertNetworkAllowed } = require("../electron/security/forensic-profile");
const { migrateAnalytics } = require("../electron/storage/analytics-migrations");
const { CaseService } = require("../electron/cases/case-service");
const { sourceRecordId } = require("../electron/normalize/provenance");

function tempRoot(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-p1-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

test("UUIDv7 values carry the correct version and preserve timestamp ordering", () => {
  const first = uuidV7(1_700_000_000_000, Buffer.alloc(10, 0));
  const second = uuidV7(1_700_000_000_001, Buffer.alloc(10, 0));
  assert.match(first, /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.ok(first < second);
});

test("source record IDs are deterministic and provenance-sensitive", () => {
  const input = {
    caseId: "019aac39-0000-7000-8000-000000000001",
    evidenceId: "019aac39-0000-7000-8000-000000000002",
    parserId: "irflow.evtx",
    parserIdentityVersion: "1",
    sourceRecordKey: "record:42",
  };
  assert.equal(sourceRecordId(input), sourceRecordId(input));
  assert.notEqual(sourceRecordId(input), sourceRecordId({ ...input, sourceRecordKey: "record:43" }));
});

test("case workspace creation is durable, lock-aware, and catalog-rebuildable", (t) => {
  const root = tempRoot(t);
  const created = createCaseWorkspace({ parentDirectory: root, directoryName: "case-a", name: "Case A" });
  assert.ok(fs.existsSync(path.join(created.workspacePath, "case.json")));
  assert.ok(fs.existsSync(path.join(created.workspacePath, "metadata.sqlite")));
  for (const directory of ["evidence-manifest", "native-outputs", "logs", "scratch", "exports", "backups"]) {
    assert.ok(fs.statSync(path.join(created.workspacePath, directory)).isDirectory());
  }

  const first = openCaseWorkspace(created.workspacePath);
  assert.equal(first.lock.mode, "read-write");
  const second = openCaseWorkspace(created.workspacePath);
  assert.equal(second.lock.mode, "read-only");
  second.lock.release();
  first.lock.release();

  const catalog = new CaseCatalog(path.join(root, "catalog.sqlite"));
  const found = catalog.rebuildFromRoots([root]);
  assert.equal(found.length, 1);
  assert.equal(catalog.listCases()[0].case_id, created.manifest.case_id);
  catalog.close();
});

test("metadata migrations reject a database newer than the application", (t) => {
  const root = tempRoot(t);
  const dbPath = path.join(root, "metadata.sqlite");
  migrateMetadata(dbPath);
  const db = openSqlite(dbPath);
  db.prepare("INSERT INTO schema_migrations(version, name, applied_at_utc) VALUES (?, ?, ?)").run(99, "future", new Date().toISOString());
  db.close();
  assert.throws(() => migrateMetadata(dbPath), /newer than supported/);
  const restored = openSqlite(dbPath, { readonly: true });
  assert.equal(restored.prepare("SELECT MAX(version) AS version FROM schema_migrations").get().version, 99);
  restored.close();
});

test("a corrupt global catalog is quarantined and can be rebuilt from case workspaces", (t) => {
  const root = tempRoot(t);
  const created = createCaseWorkspace({ parentDirectory: root, directoryName: "case-recovery", name: "Recovered Case" });
  const catalogPath = path.join(root, "catalog.sqlite");
  fs.writeFileSync(catalogPath, "not a sqlite database", "utf8");
  const catalog = new CaseCatalog(catalogPath);
  assert.ok(catalog.recoveredCatalogPath);
  assert.ok(fs.existsSync(catalog.recoveredCatalogPath));
  assert.equal(catalog.rebuildFromRoots([root])[0].caseId, created.manifest.case_id);
  catalog.close();
});

test("DuckDB migration registry applies ordered migrations transactionally", async () => {
  const calls = [];
  const connection = {
    async run(sql, params) { calls.push({ sql, params }); },
    async runAndReadAll() { return { getRowObjects: () => [] }; },
  };
  const result = await migrateAnalytics(connection);
  assert.equal(result.version, 4);
  // v2 adds the canonical Phase 4 investigation schema on top of the control plane,
  // v3 adds the per-case analytics revision recorded in a Stage 3 manifest snapshot.
  assert.ok(calls.some((call) => call.sql.includes("CREATE TABLE IF NOT EXISTS forensic_events")));
  assert.ok(calls.some((call) => call.sql.includes("CREATE TABLE IF NOT EXISTS case_state")));
  // v4 adds the ingest staging table the canonical import path merges from.
  assert.ok(calls.some((call) => call.sql.includes("CREATE TABLE IF NOT EXISTS ingest_staging_events")));
  assert.ok(calls.some((call) => call.sql === "BEGIN TRANSACTION"));
  assert.ok(calls.some((call) => call.sql.includes("CREATE TABLE IF NOT EXISTS analytics_batches")));
  assert.ok(calls.some((call) => call.sql === "COMMIT"));
});

test("asset aliases and evidence inventory persist with audit and provenance fields", (t) => {
  const root = tempRoot(t);
  const source = path.join(root, "Security.evtx");
  fs.writeFileSync(source, "synthetic-evidence", "utf8");
  const created = createCaseWorkspace({ parentDirectory: root, directoryName: "case-b", name: "Case B" });
  const db = openSqlite(path.join(created.workspacePath, "metadata.sqlite"));
  const cases = new CaseRepository(db);
  const evidence = new EvidenceRepository(db);
  const assetId = cases.addAsset({ caseId: created.manifest.case_id, displayName: "HOST-01" });
  cases.addAlias({ caseId: created.manifest.case_id, assetId, aliasType: "hostname", aliasValue: "HOST-01" });
  const collectionId = evidence.createCollection({ caseId: created.manifest.case_id, name: "KAPE 2026-11-22", collector: "KAPE" });
  const evidenceId = evidence.addItem({ collectionId, assetId, artifactType: "evtx", originalPath: source, discoveryReason: "collection-profile" });
  const hashed = fs.readFileSync(source);
  const digest = require("crypto").createHash("sha256").update(hashed).digest("hex");
  evidence.recordHash({ evidenceId, algorithm: "sha256", digestHex: digest, sizeBytes: hashed.length, pathAtVerification: source });
  const inventory = evidence.listInventory(created.manifest.case_id);
  assert.equal(inventory.length, 1);
  assert.equal(inventory[0].asset_name, "HOST-01");
  assert.equal(inventory[0].sha256, digest);
  assert.equal(cases.listAssets(created.manifest.case_id)[0].aliases.length, 1);
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM audit_events").get().count, 2);
  db.close();
});

test("hashing is read-only, bounded by chunk size, and relocation requires identity or SHA-256", async (t) => {
  const root = tempRoot(t);
  const oldRoot = path.join(root, "old");
  const newRoot = path.join(root, "new");
  fs.mkdirSync(oldRoot); fs.mkdirSync(newRoot);
  const original = path.join(oldRoot, "artifact.bin");
  const relocated = path.join(newRoot, "artifact.bin");
  fs.writeFileSync(original, Buffer.alloc(100_000, 0x41));
  const progress = [];
  const hashed = await hashFileReadOnly(original, { chunkSize: 4096, onProgress: (item) => progress.push(item.bytesRead) });
  assert.equal(hashed.sizeBytes, 100_000);
  assert.ok(progress.length > 1);
  fs.copyFileSync(original, relocated);
  fs.unlinkSync(original);
  const result = await resolveRelocation({
    current_path: original,
    original_path: original,
    relative_path: "artifact.bin",
    size_bytes: 100_000,
    volume_id: "unmatched",
    file_id: "unmatched",
  }, { selectedRoots: [newRoot], expectedSha256: hashed.digestHex });
  assert.equal(result.path, relocated);
  assert.equal(result.verifiedBy, "sha256");
});

test("case evidence verification detects changed bytes without accepting a new baseline", async (t) => {
  const root = tempRoot(t);
  const source = path.join(root, "evidence.bin");
  fs.writeFileSync(source, "original", "utf8");
  const service = new CaseService({ userDataPath: path.join(root, "user-data") });
  const active = service.createCase({ parentDirectory: root, directoryName: "case-verify", name: "Verify" });
  const evidenceId = service.registerImportedFile(source, { artifactType: "binary" });
  const first = await service.verifyEvidence(evidenceId);
  assert.equal(first.state, "available");
  fs.writeFileSync(source, "tampered", "utf8");
  const second = await service.verifyEvidence(evidenceId);
  assert.equal(second.state, "changed");
  assert.notEqual(second.digestHex, second.expectedDigestHex);
  assert.equal(service.listEvidence()[0].sha256, first.digestHex);
  assert.equal(service.listEvidence()[0].availability, "changed");
  assert.equal(active.mode, "read-write");
  service.close();
});

test("forensic profile denies network capabilities by default", () => {
  assert.deepEqual(forensicProfileStatus({}), { enabled: true, networkAllowed: false, updatesAllowed: false, enrichmentAllowed: false });
  assert.throws(() => assertNetworkAllowed("updates", {}), /disabled by forensic profile/);
  assert.doesNotThrow(() => assertNetworkAllowed("updates", { FLAIR_FORENSIC_PROFILE: "0" }));
});
