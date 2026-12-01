const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { createCaseWorkspace } = require("../electron/cases/workspace");
const { openSqlite } = require("../electron/storage/sqlite");
const { JobStore } = require("../electron/orchestrator/job-store");
const { MountLeaseStore } = require("../electron/memory/mount-lease-store");

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-mount-lease-"));
  const created = createCaseWorkspace({ parentDirectory: root, directoryName: "case", name: "Mount lease" });
  const db = openSqlite(path.join(created.workspacePath, "metadata.sqlite"));
  t.after(() => {
    try { db.close(); } catch {}
    fs.rmSync(root, { recursive: true, force: true });
  });
  const present = new Set();
  let tick = 0;
  const store = new MountLeaseStore(db, created.manifest.case_id, {
    driveProbe: (letter) => present.has(letter),
    ownerPid: 4242,
    clock: () => `2026-11-23T00:00:${String(tick++).padStart(2, "0")}.000Z`,
  });
  return { db, caseId: created.manifest.case_id, present, store };
}

test("schema retains durable v4 memory mount leases after later migrations", (t) => {
  const { db } = fixture(t);
  assert.equal(db.prepare("SELECT MAX(version) AS version FROM schema_migrations").get().version, 10);
  assert.equal(db.prepare("SELECT name FROM schema_migrations WHERE version=4").get().name, "memory-mount-leases");
  assert.ok(db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='memory_mount_leases'").get());
});

test("mount allocation skips occupied drives and active leases", (t) => {
  const { present, store } = fixture(t);
  present.add("D");
  const first = store.acquire({ preferredLetters: ["D", "E", "F"] });
  const second = store.acquire({ preferredLetters: ["D", "E", "F"] });
  assert.equal(first.mountLetter, "E");
  assert.equal(second.mountLetter, "F");
  assert.throws(() => store.acquire({ preferredLetters: ["D", "E", "F"] }), (error) => error.code === "NO_MOUNT_LETTER");
});

test("mount leases are bound to jobs in the same case", (t) => {
  const { db, caseId, store } = fixture(t);
  const jobs = new JobStore(db, caseId);
  const job = jobs.createJob({ adapterId: "ufrisk.memprocfs", adapterVersion: "1", resources: { cpu: 1, memory: 1, io: 1 } });
  const lease = store.acquire({ jobId: job.jobId, preferredLetters: ["Q"] });
  assert.equal(lease.jobId, job.jobId);
  assert.throws(() => store.acquire({ jobId: "missing", preferredLetters: ["R"] }), /active case/);
});

test("mounted drives remain stale until absence is confirmed", (t) => {
  const { present, store } = fixture(t);
  const lease = store.acquire({ preferredLetters: ["Q"] });
  assert.throws(() => store.markMounted(lease.leaseId), /not present/);
  present.add("Q");
  assert.equal(store.markMounted(lease.leaseId).state, "mounted");
  assert.equal(store.beginRelease(lease.leaseId).state, "releasing");
  const stale = store.release(lease.leaseId);
  assert.equal(stale.state, "stale");
  assert.equal(stale.details.staleReason, "MOUNT_STILL_PRESENT");
  assert.throws(() => store.acquire({ preferredLetters: ["Q"] }), (error) => error.code === "NO_MOUNT_LETTER");
  present.delete("Q");
  const released = store.release(lease.leaseId);
  assert.equal(released.state, "released");
  assert.ok(released.releasedAtUtc);
  assert.equal(store.acquire({ preferredLetters: ["Q"] }).mountLetter, "Q");
});

test("startup reconciliation releases absent mounts and quarantines present mounts", (t) => {
  const { present, store } = fixture(t);
  const absent = store.acquire({ preferredLetters: ["R"] });
  const mounted = store.acquire({ preferredLetters: ["S"] });
  present.add("S");
  store.markMounted(mounted.leaseId);
  const reconciled = store.reconcileOnStartup();
  assert.equal(reconciled.length, 2);
  assert.equal(store.get(absent.leaseId).state, "released");
  assert.equal(store.get(absent.leaseId).details.releasedReason, "MOUNT_ABSENT_AFTER_RESTART");
  assert.equal(store.get(mounted.leaseId).state, "stale");
  assert.equal(store.get(mounted.leaseId).details.staleReason, "MOUNT_PRESENT_AFTER_RESTART");
});

test("reserved and malformed mount letters are rejected", (t) => {
  const { store } = fixture(t);
  assert.throws(() => store.acquire({ preferredLetters: ["C"] }), /D through Z/);
  assert.throws(() => store.acquire({ preferredLetters: ["QQ"] }), /D through Z/);
});
