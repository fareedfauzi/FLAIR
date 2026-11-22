const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");

const { createCaseWorkspace } = require("../electron/cases/workspace");
const { openSqlite } = require("../electron/storage/sqlite");
const { JobStore } = require("../electron/orchestrator/job-store");
const { ResourceScheduler } = require("../electron/orchestrator/resource-scheduler");
const { runSupervisedProcess } = require("../electron/orchestrator/subprocess-supervisor");
const { NativeOutputStore } = require("../electron/orchestrator/native-output-store");
const { ToolTrustService } = require("../electron/tools/tool-trust-service");
const { validateAdapterContract } = require("../electron/tools/contracts/adapter-contract");
const { hayabusaAdapter } = require("../electron/tools/adapters/hayabusa");
const { takajoAdapter } = require("../electron/tools/adapters/takajo");
const { DurableOrchestrator } = require("../electron/orchestrator/orchestrator");
const { normalizeHayabusaJsonl } = require("../electron/normalize/hayabusa-normalizer");

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-p2-"));
  const created = createCaseWorkspace({ parentDirectory: root, directoryName: "case", name: "Phase 2" });
  const db = openSqlite(path.join(created.workspacePath, "metadata.sqlite"));
  t.after(() => { try { db.close(); } catch {} try { fs.rmSync(root, { recursive: true, force: true }); } catch {} });
  return { root, created, db, store: new JobStore(db, created.manifest.case_id) };
}

test("adapter contracts cover Hayabusa and dependent Takajo without network", () => {
  assert.equal(validateAdapterContract(hayabusaAdapter.contract).execution.network, false);
  assert.equal(validateAdapterContract(takajoAdapter.contract).inputs[0].kind, "hayabusa-jsonl");
  assert.throws(() => validateAdapterContract({ ...hayabusaAdapter.contract, execution: { kind: "subprocess", timeoutMs: 1000, network: true } }), /may not require network/);
});

test("Hayabusa normalization preserves detections and reports unresolved source coverage", async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-hayabusa-normalize-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const input = path.join(root, "timeline.jsonl");
  const output = path.join(root, "normalized.jsonl");
  const coveragePath = path.join(root, "coverage.json");
  fs.writeFileSync(input, [
    JSON.stringify({ Timestamp: "2026-01-01T00:00:00Z", Computer: "HOST", Channel: "Security", EventID: 4624, RecordID: 42, EvtxFile: "C:\\evidence\\Security.evtx", RuleID: "rule-1", RuleTitle: "Logon" }),
    JSON.stringify({ Timestamp: "2026-01-01T00:01:00Z", RuleID: "rule-2", RuleTitle: "Unmapped" }),
    "{bad-json",
  ].join("\n") + "\n", "utf8");
  const coverage = await normalizeHayabusaJsonl({
    inputPath: input, outputPath: output, coveragePath,
    caseId: "019aac39-0000-7000-8000-000000000001", jobId: "019aac39-0000-7000-8000-000000000099",
    evidenceByFile: { "security.evtx": { evidenceId: "019aac39-0000-7000-8000-000000000002" } },
  });
  assert.equal(coverage.detectionRecords, 2);
  assert.equal(coverage.resolvedSourceRecords, 1);
  assert.equal(coverage.unresolvedSourceRecords, 1);
  assert.equal(coverage.malformedLines, 1);
  const records = fs.readFileSync(output, "utf8").trim().split(/\r?\n/).map(JSON.parse);
  assert.equal(records[0].source_link_state, "resolved");
  assert.equal(records[1].source_link_state, "unresolved");
  assert.equal(JSON.parse(fs.readFileSync(coveragePath, "utf8")).detectionRecords, 2);
});

test("durable job transitions, immutable attempts, dependencies and retry are enforced", (t) => {
  const { store, db } = fixture(t);
  const parent = store.createJob({ adapterId: "test.parent", adapterVersion: "1", resources: { cpu: 1 }, input: {}, config: {} });
  const child = store.createJob({ adapterId: "test.child", adapterVersion: "1", resources: { cpu: 1 }, input: {}, config: {}, dependencies: [parent.jobId] });
  assert.equal(child.state, "blocked");
  assert.equal(store.runnableJobs().map((job) => job.jobId).includes(child.jobId), false);
  const attempt = store.startAttempt(parent.jobId);
  store.finishAttempt(attempt.attemptId, { state: "completed", exitCode: 0 });
  store.transition(parent.jobId, "completed");
  assert.equal(store.runnableJobs().some((job) => job.jobId === child.jobId), true);
  assert.throws(() => store.finishAttempt(attempt.attemptId, { state: "completed" }), /already terminal/);
  const childAttempt = store.startAttempt(child.jobId);
  store.finishAttempt(childAttempt.attemptId, { state: "failed", exitCode: 2 });
  store.transition(child.jobId, "failed", { error: { message: "fixture" } });
  assert.equal(store.retry(child.jobId).state, "queued");
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM job_attempts WHERE job_id=?").get(parent.jobId).n, 1);
});

test("startup recovery changes running jobs and attempts to interrupted", (t) => {
  const { store, db } = fixture(t);
  const job = store.createJob({ adapterId: "test.recovery", adapterVersion: "1", resources: {}, input: {}, config: {} });
  store.startAttempt(job.jobId);
  assert.equal(store.recoverInterrupted(), 1);
  assert.equal(store.getJob(job.jobId).state, "interrupted");
  assert.equal(db.prepare("SELECT state FROM job_attempts WHERE job_id=?").get(job.jobId).state, "interrupted");
});

test("resource scheduler prevents overcommit and exclusive collisions", () => {
  const scheduler = new ResourceScheduler({ cpu: 4, memory: 3, io: 2 });
  assert.equal(scheduler.reserve("a", { cpu: 3, memory: 1, io: 1, exclusive: ["disk-image"] }), true);
  assert.equal(scheduler.reserve("b", { cpu: 2, memory: 1, io: 1 }), false);
  assert.equal(scheduler.reserve("c", { cpu: 1, memory: 1, io: 1, exclusive: ["disk-image"] }), false);
  assert.equal(scheduler.release("a"), true);
  assert.equal(scheduler.reserve("b", { cpu: 2, memory: 1, io: 1 }), true);
});

test("subprocess supervisor uses explicit argv and captures stdout/stderr", async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-proc-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const stdoutPath = path.join(root, "stdout.log");
  const stderrPath = path.join(root, "stderr.log");
  const result = await runSupervisedProcess({
    executable: process.execPath,
    args: ["-e", "process.stdout.write('out'); process.stderr.write('err')"],
    cwd: root, stdoutPath, stderrPath, timeoutMs: 5000,
  });
  assert.equal(result.exitCode, 0);
  assert.equal(fs.readFileSync(stdoutPath, "utf8"), "out");
  assert.equal(fs.readFileSync(stderrPath, "utf8"), "err");
});

test("subprocess cancellation terminates the descendant process tree", async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-proc-tree-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const marker = path.join(root, "descendant-survived.txt");
  const childScript = `setTimeout(()=>require('fs').writeFileSync(${JSON.stringify(marker)},'alive'),1200)`;
  const parentScript = `require('child_process').spawn(process.execPath,['-e',${JSON.stringify(childScript)}],{stdio:'ignore'});setInterval(()=>{},1000)`;
  const controller = new AbortController();
  setTimeout(() => controller.abort(), 100);
  const result = await runSupervisedProcess({
    executable: process.execPath, args: ["-e", parentScript], cwd: root,
    stdoutPath: path.join(root, "stdout.log"), stderrPath: path.join(root, "stderr.log"), timeoutMs: 5000, signal: controller.signal,
  });
  assert.equal(result.cancelled, true);
  await new Promise((resolve) => setTimeout(resolve, 1400));
  assert.equal(fs.existsSync(marker), false);
});

test("native outputs are hashed, catalogued and detect later mutation", async (t) => {
  const { created, db, store } = fixture(t);
  const job = store.createJob({ adapterId: "test.output", adapterVersion: "1", resources: {}, input: {}, config: {} });
  const attempt = store.startAttempt(job.jobId);
  const outputs = new NativeOutputStore(db, created.workspacePath);
  const root = outputs.outputRoot(job.jobId, attempt.attemptId);
  const file = path.join(root, "result.jsonl");
  fs.writeFileSync(file, '{"ok":true}\n', "utf8");
  const catalogued = await outputs.catalogFile({ jobId: job.jobId, attemptId: attempt.attemptId, filePath: file, mediaType: "application/x-ndjson" });
  assert.equal(catalogued.sizeBytes, 12);
  assert.equal((await outputs.verify(job.jobId))[0].ok, true);
  fs.chmodSync(file, 0o666);
  fs.writeFileSync(file, '{"ok":false}\n', "utf8");
  assert.equal((await outputs.verify(job.jobId))[0].ok, false);
});

test("tool approval is bound to an exact executable hash", async (t) => {
  const { db } = fixture(t);
  const trust = new ToolTrustService(db);
  const probe = await trust.probe({ toolId: "runtime.node", executablePath: process.execPath, versionArgs: ["--version"], licenceId: "Node.js" });
  assert.equal(probe.approvalState, "pending");
  assert.throws(() => trust.assertApproved({ toolId: probe.toolId, executablePath: probe.executablePath, sha256: probe.sha256 }), /not approved/);
  trust.approve({ toolId: probe.toolId, executablePath: probe.executablePath, sha256: probe.sha256 });
  assert.doesNotThrow(() => trust.assertApproved({ toolId: probe.toolId, executablePath: probe.executablePath, sha256: probe.sha256 }));
});

test("durable orchestrator completes a supervised adapter and catalogs its output", async (t) => {
  const { created, db } = fixture(t);
  const orchestrator = new DurableOrchestrator({ db, caseId: created.manifest.case_id, workspacePath: created.workspacePath });
  const contract = validateAdapterContract({
    id: "test.echo", version: "1", displayName: "Test Echo", platforms: ["win32-x64"], capabilities: ["fixture"],
    inputs: [{ kind: "fixture", required: true }], outputs: [{ id: "result", format: "text", required: true, mediaType: "text/plain" }],
    resources: { cpu: 1, memory: 1, io: 1, exclusive: [] }, execution: { kind: "subprocess", timeoutMs: 5000, network: false },
    licence: { id: "test", redistributionReview: "not-bundled" },
  });
  orchestrator.adapters.set(contract.id, {
    contract,
    async run({ executablePath, outputRoot, supervisor }) {
      const output = path.join(outputRoot, "result.txt");
      const result = await supervisor({ executable: executablePath, args: ["-e", "require('fs').writeFileSync(process.argv[1], 'done')", output], cwd: outputRoot });
      return { processResult: result, outputs: [{ filePath: output, mediaType: "text/plain", validate: (file) => fs.readFileSync(file, "utf8") === "done" }] };
    },
  });
  const probe = await orchestrator.tools.probe({ toolId: contract.id, executablePath: process.execPath, versionArgs: ["--version"], licenceId: "test" });
  orchestrator.tools.approve({ toolId: contract.id, executablePath: process.execPath, sha256: probe.sha256 });
  const job = orchestrator.submit({ adapterId: contract.id, input: {}, executablePath: process.execPath, executableSha256: probe.sha256 });
  const deadline = Date.now() + 5000;
  while (!new Set(["completed", "failed"]).has(orchestrator.store.getJob(job.jobId).state) && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 25));
  assert.equal(orchestrator.store.getJob(job.jobId).state, "completed");
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM native_outputs WHERE job_id=?").get(job.jobId).n, 1);
  orchestrator.close();
});
