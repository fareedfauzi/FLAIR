const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { createCaseWorkspace } = require("../electron/cases/workspace");
const { openSqlite } = require("../electron/storage/sqlite");
const { JobStore } = require("../electron/orchestrator/job-store");
const { MountLeaseStore } = require("../electron/memory/mount-lease-store");
const { MemProcFsLifecycle } = require("../electron/memory/memprocfs-lifecycle");

function fixture(t, options = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-memory-lifecycle-"));
  const created = createCaseWorkspace({ parentDirectory: root, directoryName: "case", name: "Memory lifecycle" });
  const db = openSqlite(path.join(created.workspacePath, "metadata.sqlite"));
  t.after(() => { try { db.close(); } catch {} fs.rmSync(root, { recursive: true, force: true }); });
  const present = new Set();
  const leaseStore = new MountLeaseStore(db, created.manifest.case_id, { driveProbe: (letter) => present.has(letter) });
  const job = new JobStore(db, created.manifest.case_id).createJob({ adapterId: "ufrisk.memprocfs", adapterVersion: "1", resources: { cpu: 1, memory: 1, io: 1 } });
  const plan = (mountLetter) => ({
    executable: path.join(root, "MemProcFS.exe"), args: ["-device", path.join(root, "memory.raw"), "-mount", mountLetter],
    cwd: root, containment: "windows-job", jobHostPath: path.join(root, "flair-job-host.exe"),
  });
  const lifecycle = new MemProcFsLifecycle({ leaseStore, driveProbe: (letter) => present.has(letter), pollIntervalMs: 5, mountTimeoutMs: 100, analysisTimeoutMs: 150, unmountTimeoutMs: 50, ...options });
  return { root, db, present, leaseStore, job, plan, lifecycle };
}

test("MemProcFS lifecycle completes only after mount, forensic readiness and unmount", async (t) => {
  let checks = 0;
  const value = fixture(t, { supervisor: ({ args, signal }) => new Promise((resolve) => {
    const letter = args[args.indexOf("-mount") + 1];
    setTimeout(() => value.present.add(letter), 10);
    signal.addEventListener("abort", () => { value.present.delete(letter); resolve({ exitCode: null, cancelled: true, containment: "windows-job" }); }, { once: true });
  }) });
  const phases = [];
  let preservedWhileMounted = false;
  const result = await value.lifecycle.execute({
    jobId: value.job.jobId, preferredLetters: ["Q"], buildRunPlan: value.plan,
    isForensicComplete: async () => ++checks >= 3,
    preserveOutputs: async ({ mountLetter }) => { preservedWhileMounted = value.present.has(mountLetter); return { packageId: "memory-output" }; },
    onProgress: (progress) => phases.push(progress.phase),
  });
  assert.equal(result.completed, true);
  assert.equal(preservedWhileMounted, true);
  assert.deepEqual(result.preservedOutput, { packageId: "memory-output" });
  assert.equal(value.leaseStore.get(result.leaseId).state, "released");
  assert.deepEqual(phases, ["planning", "starting", "mounted", "preserving", "stopping", "completed"]);
});

test("MemProcFS preservation failure aborts the engine and releases the lease", async (t) => {
  let aborted = false;
  const value = fixture(t, { supervisor: ({ args, signal }) => new Promise((resolve) => {
    const letter = args[args.indexOf("-mount") + 1];
    setTimeout(() => value.present.add(letter), 10);
    signal.addEventListener("abort", () => { aborted = true; value.present.delete(letter); resolve({ cancelled: true }); }, { once: true });
  }) });
  await assert.rejects(() => value.lifecycle.execute({
    jobId: value.job.jobId, preferredLetters: ["W"], buildRunPlan: value.plan,
    isForensicComplete: async () => true,
    preserveOutputs: async () => { throw new Error("copy failed"); },
  }), /copy failed/);
  assert.equal(aborted, true);
  assert.equal(value.leaseStore.list()[0].state, "released");
});

test("MemProcFS lifecycle cancellation terminates and releases the lease", async (t) => {
  const value = fixture(t, { supervisor: ({ args, signal }) => new Promise((resolve) => {
    const letter = args[args.indexOf("-mount") + 1];
    setTimeout(() => value.present.add(letter), 10);
    signal.addEventListener("abort", () => { value.present.delete(letter); resolve({ cancelled: true }); }, { once: true });
  }) });
  const controller = new AbortController();
  setTimeout(() => controller.abort(), 35);
  const result = await value.lifecycle.execute({ jobId: value.job.jobId, preferredLetters: ["R"], buildRunPlan: value.plan, isForensicComplete: async () => false, signal: controller.signal });
  assert.equal(result.cancelled, true);
  assert.equal(value.leaseStore.get(result.leaseId).state, "released");
});

test("MemProcFS early engine exit fails and releases an absent mount", async (t) => {
  const value = fixture(t, { supervisor: async () => ({ exitCode: 23, cancelled: false }) });
  await assert.rejects(() => value.lifecycle.execute({ jobId: value.job.jobId, preferredLetters: ["S"], buildRunPlan: value.plan, isForensicComplete: async () => false }), (error) => error.code === "ENGINE_EXITED_EARLY");
  assert.equal(value.leaseStore.list()[0].state, "released");
});

test("MemProcFS mount timeout aborts the contained engine", async (t) => {
  let aborted = false;
  const value = fixture(t, { mountTimeoutMs: 30, supervisor: ({ signal }) => new Promise((resolve) => signal.addEventListener("abort", () => { aborted = true; resolve({ cancelled: true }); }, { once: true })) });
  await assert.rejects(() => value.lifecycle.execute({ jobId: value.job.jobId, preferredLetters: ["T"], buildRunPlan: value.plan, isForensicComplete: async () => false }), (error) => error.code === "MOUNT_TIMEOUT");
  assert.equal(aborted, true);
  assert.equal(value.leaseStore.list()[0].state, "released");
});

test("MemProcFS crash with a surviving drive quarantines the stale mount", async (t) => {
  const value = fixture(t, { supervisor: ({ args }) => new Promise((resolve) => {
    const letter = args[args.indexOf("-mount") + 1];
    setTimeout(() => { value.present.add(letter); resolve({ exitCode: 9, cancelled: false }); }, 10);
  }) });
  await assert.rejects(() => value.lifecycle.execute({ jobId: value.job.jobId, preferredLetters: ["U"], buildRunPlan: value.plan, isForensicComplete: async () => false }), (error) => error.code === "STALE_MOUNT");
  assert.equal(value.leaseStore.list()[0].state, "stale");
});

test("MemProcFS lifecycle rejects plans that bypass Job Object containment", async (t) => {
  const value = fixture(t, { supervisor: async () => ({}) });
  await assert.rejects(() => value.lifecycle.execute({
    jobId: value.job.jobId, preferredLetters: ["V"],
    buildRunPlan: async (letter) => ({ ...value.plan(letter), containment: "process-tree" }),
    isForensicComplete: async () => true,
  }), (error) => error.code === "CONTAINMENT_REQUIRED");
  assert.equal(value.leaseStore.list()[0].state, "released");
});
