const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { createCaseWorkspace } = require("../electron/cases/workspace");
const { openSqlite } = require("../electron/storage/sqlite");
const { EvidenceRepository } = require("../electron/evidence/evidence-repository");
const { loadProfileCatalog, getToolProfile } = require("../electron/tools/phase3-profile-catalog");
const { buildPhase3CommandPlan } = require("../electron/tools/adapters/phase3-command-plans");
const { inspectToolProfileSource, recordToolProfileImport } = require("../electron/imports/tool-profile-importer");
const { analyzeMemoryRun, deriveProcessTree, listMemoryInvestigation } = require("../electron/memory/memory-analytics");
const { classifyRecoveredArtifact, createRecoveredArtifactRoute } = require("../electron/memory/recovered-artifact-router");
const { buildMemoryYaraPlan } = require("../electron/memory/memory-yara-policy");

test("Phase 3 catalog covers every requested integration with explicit offline governance", () => {
  const catalog = loadProfileCatalog();
  const tasks = new Set(catalog.profiles.flatMap((profile) => profile.taskId.split("/")));
  for (const task of ["P3-004", "P3-005", "P3-007", "P3-008g", "P3-010", "P3-011", "P3-013", "P3-014", "P3-015", "P3-016"]) assert.ok(tasks.has(task), task);
  assert.ok(catalog.profiles.every((profile) => profile.network === false && profile.license && profile.redistribution));
  assert.equal(getToolProfile("unknown.registry-hunter").mode, "profile-only");
});

test("managed command plans use argv arrays, stay offline and reject import-only execution", () => {
  const exe = path.resolve("C:/Tools/tool.exe");
  const input = path.resolve("C:/Evidence/input.raw");
  const output = path.resolve("C:/Case/output");
  const chainsaw = buildPhase3CommandPlan("withsecure.chainsaw-v2", { executablePath: exe, inputPath: input, outputPath: output, rulesPath: path.resolve("C:/Rules") });
  assert.equal(chainsaw.shell, false); assert.equal(chainsaw.network, false); assert.ok(chainsaw.args.includes("--json"));
  const volatility = buildPhase3CommandPlan("volatilityfoundation.volatility3", { executablePath: exe, inputPath: input, outputPath: output, symbolsPath: path.resolve("C:/Symbols"), plugin: "windows.pslist.PsList" });
  assert.ok(volatility.args.includes("--symbol-dirs"));
  const bulk = buildPhase3CommandPlan("simsong.bulk-extractor", { executablePath: exe, inputPath: input, outputPath: output, scanners: ["email", "net"] });
  assert.equal(bulk.args.includes("-Z"), false);
  assert.throws(() => buildPhase3CommandPlan("nextron.thor-json-v2", { executablePath: exe, inputPath: input, outputPath: output }), /may not execute/);
});

test("profiled import inspection applies a tool contract and preserves unknown columns", async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-profile-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const source = path.join(root, "THOR-results.jsonl");
  fs.writeFileSync(source, `${JSON.stringify({ timestamp: "2026-11-23T00:00:00Z", level: "high", module: "Filescan", message: "hit", vendorFuture: 7 })}\n`);
  const result = await inspectToolProfileSource("nextron.thor-json-v2", source);
  assert.equal(result.format, "jsonl");
  assert.equal(result.suggestedMapping.title, "module");
  assert.equal(result.samples[0].vendorFuture, 7);
  assert.equal(result.qualificationState, "contract-implemented-fixture-qualification-pending");
  await assert.rejects(() => inspectToolProfileSource("unknown.registry-hunter", source), /blocked/);
});

function memoryFixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-memory-investigation-"));
  const created = createCaseWorkspace({ parentDirectory: root, directoryName: "case", name: "Memory" });
  const db = openSqlite(path.join(created.workspacePath, "metadata.sqlite"));
  t.after(() => { db.close(); fs.rmSync(root, { recursive: true, force: true }); });
  const evidence = new EvidenceRepository(db);
  const collectionId = evidence.createCollection({ caseId: created.manifest.case_id, name: "Memory" });
  const image = path.join(root, "memory.raw"); fs.writeFileSync(image, "fixture");
  const evidenceId = evidence.addItem({ collectionId, artifactType: "memory-image", originalPath: image });
  db.prepare("INSERT INTO memory_images(memory_image_id,case_id,evidence_id,image_format,os_family,image_sha256,size_bytes,created_at_utc) VALUES ('img',?,?, 'raw','Windows',?,7,?)").run(created.manifest.case_id, evidenceId, "a".repeat(64), new Date().toISOString());
  db.prepare("INSERT INTO memory_analysis_runs(memory_run_id,memory_image_id,engine_id,engine_version,engine_sha256,execution_mode,engine_package_manifest_sha256,output_contract_id,configuration_sha256,preserved_output_root,started_at_utc,status) VALUES ('run','img','fixture','1',?,'import',?,'fixture.v1',?,'native/memory',?,'completed')").run("b".repeat(64), "c".repeat(64), "d".repeat(64), new Date().toISOString());
  const insert = db.prepare("INSERT INTO memory_processes(memory_process_id,memory_run_id,process_object_address,pid,parent_pid,create_time_utc,image_name,source_locator,raw_fields_json) VALUES (?,?,?,?,?,?,?,?, '{}')");
  insert.run("p1", "run", "0x1", 100, 999, "2026-11-23T00:00:00Z", "cmd.exe", "process.csv#2");
  insert.run("p2", "run", "0x2", 200, 100, "2026-11-22T23:00:00Z", "child.exe", "process.csv#3");
  db.prepare("INSERT INTO memory_regions(memory_region_id,memory_run_id,memory_process_id,source_pid,start_address,end_address,size_bytes,protection,source_locator,raw_fields_json) VALUES ('v1','run','p1',100,'0x1000','0x1fff',4096,'PAGE_EXECUTE_READWRITE','general.json#1','{}')").run();
  db.prepare("INSERT INTO memory_network(memory_network_id,memory_run_id,memory_process_id,source_pid,protocol,remote_address,remote_port,source_locator,raw_fields_json) VALUES ('n1','run','p1',100,'TCP','203.0.113.8',443,'net.csv#2','{}')").run();
  return { root, created, db };
}

test("memory analytics build a process tree and persist explainable, reproducible findings", (t) => {
  const value = memoryFixture(t);
  const result = analyzeMemoryRun(value.db, "run");
  assert.equal(result.processCount, 2);
  assert.ok(result.findingCount >= 4);
  const rules = value.db.prepare("SELECT rule_id FROM memory_findings ORDER BY rule_id").all().map((row) => row.rule_id);
  assert.ok(rules.includes("memory.process.orphan-parent"));
  assert.ok(rules.includes("memory.process.parent-after-child"));
  assert.ok(rules.includes("memory.region.unbacked-executable"));
  analyzeMemoryRun(value.db, "run");
  assert.equal(value.db.prepare("SELECT COUNT(*) count FROM memory_findings").get().count, result.findingCount);
  const workspace = listMemoryInvestigation(value.db, value.created.manifest.case_id);
  assert.equal(workspace.processes.length, 2); assert.equal(workspace.coverage.regions, 1);
  assert.equal(deriveProcessTree(workspace.processes).find((item) => item.pid === 200).parentResolved, true);
});

test("memory recovery and YARA policies are allowlisted, provenance-bound and opt-in", () => {
  assert.equal(classifyRecoveredArtifact("x.evtx").parserId, "flair.evtx");
  assert.equal(classifyRecoveredArtifact("payload.exe").routingState, "unsupported");
  const root = path.resolve("C:/Case/native/memory");
  const route = createRecoveredArtifactRoute({ filePath: path.join(root, "files", "a.pf"), preservedRoot: root, sourceLocator: "M:/forensic/files/a.pf", memoryRunId: "run" });
  assert.equal(route.routingState, "queued"); assert.equal(route.parserId, "flair.prefetch");
  assert.throws(() => createRecoveredArtifactRoute({ filePath: path.resolve("C:/outside.evtx"), preservedRoot: root, sourceLocator: "x", memoryRunId: "run" }), /outside/);
  assert.deepEqual(buildMemoryYaraPlan(), { enabled: false, reason: "managed-memory-yara-disabled-by-default" });
  assert.throws(() => buildMemoryYaraPlan({ enabled: true }), /approval/);
  const plan = buildMemoryYaraPlan({ enabled: true, analystApproved: true, rulesPath: path.resolve("C:/Rules/memory.yar"), rulesSha256: "f".repeat(64), rulesLicense: "internal" });
  assert.equal(plan.network, false); assert.equal(plan.limits.maxMatches, 10000);
});
