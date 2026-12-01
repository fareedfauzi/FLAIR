const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { createCaseWorkspace } = require("../electron/cases/workspace");
const { openSqlite } = require("../electron/storage/sqlite");
const { EvidenceRepository } = require("../electron/evidence/evidence-repository");
const { hashFileReadOnly } = require("../electron/evidence/hash-service");
const { loadMemProcFsOutputContract, preserveMemProcFsOutputs } = require("../electron/memory/memprocfs-output-contract");
const { MemProcFsNormalizer, normalizeAddress, normalizeMemProcFsUtc } = require("../electron/memory/memprocfs-normalizer");

const SHA_A = "a".repeat(64);
const SHA_B = "b".repeat(64);
const SHA_C = "c".repeat(64);

function csvValue(value) {
  const text = String(value ?? "");
  return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

function writeOutput(filePath, specification, rows) {
  const columns = [...specification.columns, "FutureField"];
  const lines = [columns.map(csvValue).join(",")];
  for (const row of rows) lines.push(columns.map((column) => csvValue(row[column])).join(","));
  fs.writeFileSync(filePath, `${lines.join("\n")}\n`);
}

async function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-memory-normalizer-"));
  const created = createCaseWorkspace({ parentDirectory: root, directoryName: "case", name: "Memory normalizer" });
  const db = openSqlite(path.join(created.workspacePath, "metadata.sqlite"));
  t.after(() => { try { db.close(); } catch {} fs.rmSync(root, { recursive: true, force: true }); });
  const imagePath = path.join(created.workspacePath, "evidence-manifest", "memory.raw");
  fs.writeFileSync(imagePath, Buffer.from("synthetic-memory-image"));
  const evidence = new EvidenceRepository(db);
  const collectionId = evidence.createCollection({ caseId: created.manifest.case_id, name: "Memory", collector: "test" });
  const evidenceId = evidence.addItem({ collectionId, artifactType: "memory-image", originalPath: imagePath });
  const imageHash = await hashFileReadOnly(imagePath);
  evidence.recordHash({ evidenceId, algorithm: "sha256", digestHex: imageHash.digestHex, sizeBytes: imageHash.sizeBytes, pathAtVerification: imagePath });

  const contract = loadMemProcFsOutputContract();
  const mountRoot = path.join(root, "mount");
  const csvRoot = path.join(mountRoot, "forensic", "csv");
  fs.mkdirSync(csvRoot, { recursive: true });
  const rows = {
    "process.csv": [
      { PID: "100", PPID: "4", State: "1", ShortName: "cmd.exe", Name: "cmd.exe", IntegrityLevel: "High", User: "S-1-5-21-1000", CreateTime: "2026-11-23 10:20:30", ExitTime: "", Wow64: "0", EPROCESS: "0xffff800000001000", PEB: "0x1000", PEB32: "0x0", DTB: "0x2000", UserDTB: "0x2000", UserPath: "C:\\Windows\\System32\\cmd.exe", KernelPath: "\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe", CommandLine: "cmd.exe /c whoami", Flag: "", FutureField: "process-extra" },
    ],
    "modules.csv": [
      { PID: "100", Process: "cmd.exe", Name: "kernel32.dll", Wow64: "0", Size: "0x2000", Start: "0x7ffb0000", End: "0x7ffb2000", Path: "C:\\Windows\\System32\\kernel32.dll", FutureField: "module-extra" },
      { PID: "999", Process: "gone.exe", Name: "orphan.dll", Wow64: "0", Size: "0x1000", Start: "0x500000", End: "0x501000", Path: "C:\\orphan.dll", FutureField: "orphan-extra" },
    ],
    "handles.csv": [
      { PID: "100", Handle: "0x44", Object: "0xffff9000", Access: "1f0003", Type: "File", Tag: "File", HandleCount: "1", Device: "HarddiskVolume3", Description: "\\Windows\\Temp\\a.txt", FutureField: "handle-extra" },
    ],
    "net.csv": [
      { Proto: "TCPv4", State: "ESTABLISHED", SrcAddr: "10.0.0.5", SrcPort: "49152", DstAddr: "203.0.113.10", DstPort: "443", Time: "2026-11-23 10:21:00", Object: "0xffffa000", PID: "100", Process: "cmd.exe", ProcessPath: "C:\\Windows\\System32\\cmd.exe", FutureField: "net-extra" },
    ],
  };
  for (const specification of contract.files) writeOutput(path.join(csvRoot, specification.name), specification, rows[specification.name]);
  const jsonRoot = path.join(mountRoot, "forensic", "json");
  fs.mkdirSync(jsonRoot, { recursive: true });
  const general = [
    { class: "GEN", ver: "5.19", sys: "fixture", type: "systeminformation", i: 0, desc: "host" },
    { class: "GEN", ver: "5.19", sys: "fixture", type: "vad", pid: 100, proc: "cmd.exe", i: 7, obj: "ffff80000000a000", addr: "1000", addr2: "2fff", size: 8192, hex: "2", hex2: "1", desc: "Heap", desc2: "p-rw-- HEAP-01", future: "region-extra" },
    { class: "GEN", ver: "5.19", sys: "fixture", type: "vad", pid: 999, proc: "gone.exe", i: 8, obj: "ffff80000000b000", addr: "4000", addr2: "4fff", size: 4096, hex: "1", hex2: "0", desc: "File", desc2: "--r--- \\Windows\\orphan.dll" },
    { class: "GEN", ver: "5.19", sys: "fixture", type: "vad", pid: 100, proc: "cmd.exe", i: 9, obj: "ffff80000000c000", addr: "8000", addr2: "8fff", size: 1, hex: "1", hex2: "0", desc: "Pf", desc2: "--r---" },
  ];
  fs.writeFileSync(path.join(jsonRoot, "general.json"), `${general.map((record) => JSON.stringify(record)).join("\n")}\n`);
  const packagePath = path.join(created.workspacePath, "native-outputs", "memory", "package-1");
  await preserveMemProcFsOutputs({ mountRoot, destinationRoot: packagePath, contract });
  return { root, created, db, evidenceId, packagePath, contract };
}

test("schema v7 retains typed memory tables and adds investigation records", async (t) => {
  const value = await fixture(t);
  assert.equal(value.db.prepare("SELECT MAX(version) AS version FROM schema_migrations").get().version, 10);
  for (const table of ["memory_images", "memory_analysis_runs", "memory_source_files", "memory_processes", "memory_modules", "memory_handles", "memory_network", "memory_regions", "memory_findings", "memory_recovered_artifacts", "tool_profile_imports"]) {
    assert.ok(value.db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name=?").get(table));
  }
});

test("MemProcFS v5.19 preserved outputs normalize into typed records with stable provenance", async (t) => {
  const value = await fixture(t);
  const normalizer = new MemProcFsNormalizer({ db: value.db, caseId: value.created.manifest.case_id, workspacePath: value.created.workspacePath, contract: value.contract });
  const result = await normalizer.importPackage({
    packagePath: value.packagePath, evidenceId: value.evidenceId,
    engineSha256: SHA_A, enginePackageManifestSha256: SHA_B, configurationSha256: SHA_C,
    architecture: "x64", osVersion: "Windows 11", buildNumber: "26100",
  });
  assert.deepEqual(result.counts, { processes: 1, modules: 2, handles: 1, network: 1, regions: 2 });
  assert.equal(result.coverage.orphanModules, 1);
  assert.equal(result.coverage.orphanRegions, 1);
  assert.equal(result.coverage.invalidRegions, 1);
  assert.equal(result.coverage.ignoredGeneralRecords, 1);
  assert.equal(value.db.prepare("SELECT COUNT(*) AS count FROM memory_source_files WHERE memory_run_id=?").get(result.memoryRunId).count, 5);
  const process = value.db.prepare("SELECT * FROM memory_processes WHERE memory_run_id=?").get(result.memoryRunId);
  assert.equal(process.process_object_address, "0xffff800000001000");
  assert.equal(process.create_time_utc, "2026-11-23T10:20:30.000Z");
  assert.equal(process.image_path, "C:\\Windows\\System32\\cmd.exe");
  assert.equal(JSON.parse(process.unmapped_json).FutureField, "process-extra");
  const linkedModule = value.db.prepare("SELECT * FROM memory_modules WHERE memory_run_id=? AND source_pid=100").get(result.memoryRunId);
  assert.equal(linkedModule.memory_process_id, process.memory_process_id);
  assert.equal(linkedModule.size_bytes, 8192);
  assert.equal(JSON.parse(linkedModule.raw_fields_json).VerFileVersion, "");
  const network = value.db.prepare("SELECT * FROM memory_network WHERE memory_run_id=?").get(result.memoryRunId);
  assert.equal(network.remote_port, 443);
  assert.equal(network.create_time_utc, "2026-11-23T10:21:00.000Z");
  assert.match(network.source_locator, /net\.csv#row=2$/);
  const region = value.db.prepare("SELECT * FROM memory_regions WHERE memory_run_id=? AND source_pid=100").get(result.memoryRunId);
  assert.equal(region.memory_process_id, process.memory_process_id);
  assert.equal(region.start_address, "0x1000");
  assert.equal(region.end_address, "0x2fff");
  assert.equal(region.size_bytes, 8192);
  assert.equal(region.protection, "p-rw--");
  assert.equal(region.region_type, "Heap");
  assert.equal(region.mapped_path, "HEAP-01");
  assert.equal(region.commit_charge, 1);
  assert.equal(region.page_count, 2);
  assert.equal(JSON.parse(region.unmapped_json).future, "region-extra");
  assert.match(region.source_locator, /general\.json#line=2$/);

  const repeated = await normalizer.importPackage({ packagePath: value.packagePath, evidenceId: value.evidenceId, engineSha256: SHA_A, enginePackageManifestSha256: SHA_B, configurationSha256: SHA_C });
  assert.equal(repeated.reused, true);
  assert.equal(repeated.memoryRunId, result.memoryRunId);
  assert.equal(value.db.prepare("SELECT COUNT(*) AS count FROM memory_analysis_runs").get().count, 1);
});

test("mutated preserved output is rejected before a memory run is created", async (t) => {
  const value = await fixture(t);
  fs.chmodSync(path.join(value.packagePath, "net.csv"), 0o666);
  fs.appendFileSync(path.join(value.packagePath, "net.csv"), "changed\n");
  const normalizer = new MemProcFsNormalizer({ db: value.db, caseId: value.created.manifest.case_id, workspacePath: value.created.workspacePath, contract: value.contract });
  await assert.rejects(() => normalizer.importPackage({ packagePath: value.packagePath, evidenceId: value.evidenceId, engineSha256: SHA_A, enginePackageManifestSha256: SHA_B, configurationSha256: SHA_C }), (error) => error.code === "PACKAGE_HASH_MISMATCH");
  assert.equal(value.db.prepare("SELECT COUNT(*) AS count FROM memory_analysis_runs").get().count, 0);
});

test("preserved package inventory rejects undeclared files", async (t) => {
  const value = await fixture(t);
  fs.writeFileSync(path.join(value.packagePath, "unexpected.txt"), "not part of the contract");
  const normalizer = new MemProcFsNormalizer({ db: value.db, caseId: value.created.manifest.case_id, workspacePath: value.created.workspacePath, contract: value.contract });
  await assert.rejects(() => normalizer.importPackage({ packagePath: value.packagePath, evidenceId: value.evidenceId, engineSha256: SHA_A, enginePackageManifestSha256: SHA_B, configurationSha256: SHA_C }), (error) => error.code === "PACKAGE_INVENTORY_MISMATCH");
  assert.equal(value.db.prepare("SELECT COUNT(*) AS count FROM memory_analysis_runs").get().count, 0);
});

test("cancelled normalization records a failed run but removes partial typed rows", async (t) => {
  const value = await fixture(t);
  const normalizer = new MemProcFsNormalizer({ db: value.db, caseId: value.created.manifest.case_id, workspacePath: value.created.workspacePath, contract: value.contract });
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(() => normalizer.importPackage({ packagePath: value.packagePath, evidenceId: value.evidenceId, engineSha256: SHA_A, enginePackageManifestSha256: SHA_B, configurationSha256: SHA_C, signal: controller.signal }), /cancelled/);
  assert.equal(value.db.prepare("SELECT status FROM memory_analysis_runs").get().status, "failed");
  assert.equal(value.db.prepare("SELECT COUNT(*) AS count FROM memory_processes").get().count, 0);
  assert.equal(value.db.prepare("SELECT COUNT(*) AS count FROM memory_regions").get().count, 0);
  assert.equal(value.db.prepare("SELECT COUNT(*) AS count FROM memory_source_files").get().count, 0);
});

test("normalization helpers preserve 64-bit addresses and accept only documented UTC CSV time", () => {
  assert.equal(normalizeAddress("0x0000FFFF800000001000"), "0xffff800000001000");
  assert.equal(normalizeMemProcFsUtc("2026-11-23 10:20:30"), "2026-11-23T10:20:30.000Z");
  assert.equal(normalizeMemProcFsUtc("11/23/2026 10:20:30"), null);
});
