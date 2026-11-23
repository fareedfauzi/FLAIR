const fs = require("fs");
const { uuidV7 } = require("../cases/ids");
const { transaction } = require("../storage/sqlite");

const ACTIVE_STATES = Object.freeze(["leased", "mounted", "releasing", "stale"]);
const DEFAULT_LETTERS = Object.freeze(Array.from({ length: 23 }, (_, index) => String.fromCharCode("D".charCodeAt(0) + index)));

function nowUtc() { return new Date().toISOString(); }
function parseJson(value) { try { return JSON.parse(value || "{}"); } catch { return {}; } }
function defaultDriveProbe(letter) { return process.platform === "win32" && fs.existsSync(`${letter}:\\`); }

function validateLetter(value) {
  const letter = String(value || "").toUpperCase();
  if (!/^[D-Z]$/.test(letter)) throw new Error("Mount letter must be one letter from D through Z");
  return letter;
}

class MountLeaseStore {
  constructor(db, caseId, { driveProbe = defaultDriveProbe, ownerPid = process.pid, clock = nowUtc } = {}) {
    this.db = db;
    this.caseId = caseId;
    this.driveProbe = driveProbe;
    this.ownerPid = ownerPid;
    this.clock = clock;
  }

  deserialize(row) {
    return row ? {
      leaseId: row.lease_id,
      caseId: row.case_id,
      jobId: row.job_id,
      mountLetter: row.mount_letter,
      state: row.state,
      ownerPid: row.owner_pid,
      acquiredAtUtc: row.acquired_at_utc,
      updatedAtUtc: row.updated_at_utc,
      releasedAtUtc: row.released_at_utc,
      details: parseJson(row.details_json),
    } : null;
  }

  get(leaseId) {
    return this.deserialize(this.db.prepare("SELECT * FROM memory_mount_leases WHERE lease_id=? AND case_id=?").get(leaseId, this.caseId));
  }

  list() {
    return this.db.prepare("SELECT * FROM memory_mount_leases WHERE case_id=? ORDER BY acquired_at_utc DESC, lease_id DESC")
      .all(this.caseId).map((row) => this.deserialize(row));
  }

  assertJob(jobId) {
    if (!jobId) return;
    const job = this.db.prepare("SELECT case_id FROM processing_jobs WHERE job_id=?").get(jobId);
    if (!job || job.case_id !== this.caseId) throw new Error("Mount lease job must belong to the active case");
  }

  acquire({ jobId = null, preferredLetters = DEFAULT_LETTERS, details = {} } = {}) {
    this.assertJob(jobId);
    if (!Array.isArray(preferredLetters) || !preferredLetters.length) throw new Error("At least one mount letter is required");
    const letters = [...new Set(preferredLetters.map(validateLetter))];
    const active = new Set(this.db.prepare(`SELECT mount_letter FROM memory_mount_leases WHERE state IN ('leased','mounted','releasing','stale')`)
      .all().map((row) => row.mount_letter));
    const mountLetter = letters.find((letter) => !active.has(letter) && !this.driveProbe(letter));
    if (!mountLetter) throw Object.assign(new Error("No collision-free MemProcFS mount letter is available"), { code: "NO_MOUNT_LETTER" });
    const leaseId = uuidV7();
    const now = this.clock();
    transaction(this.db, () => {
      // Recheck the database while holding the write lock. The drive probe is repeated
      // immediately before insertion; the runner must probe once more before spawn.
      const conflict = this.db.prepare(`SELECT lease_id FROM memory_mount_leases
        WHERE mount_letter=? AND state IN ('leased','mounted','releasing','stale')`).get(mountLetter);
      if (conflict || this.driveProbe(mountLetter)) throw Object.assign(new Error(`Mount letter ${mountLetter}: is no longer available`), { code: "MOUNT_LETTER_RACE" });
      this.db.prepare(`INSERT INTO memory_mount_leases(lease_id, case_id, job_id, mount_letter, state, owner_pid,
        acquired_at_utc, updated_at_utc, details_json) VALUES (?, ?, ?, ?, 'leased', ?, ?, ?, ?)`)
        .run(leaseId, this.caseId, jobId, mountLetter, this.ownerPid, now, now, JSON.stringify(details || {}));
    });
    return this.get(leaseId);
  }

  markMounted(leaseId, details = {}) {
    const lease = this.get(leaseId);
    if (!lease || lease.state !== "leased") throw new Error("Only a leased mount can become mounted");
    if (!this.driveProbe(lease.mountLetter)) throw new Error(`MemProcFS mount ${lease.mountLetter}: is not present`);
    const now = this.clock();
    const merged = { ...lease.details, ...details, mountedAtUtc: now };
    this.db.prepare("UPDATE memory_mount_leases SET state='mounted', updated_at_utc=?, details_json=? WHERE lease_id=? AND case_id=? AND state='leased'")
      .run(now, JSON.stringify(merged), leaseId, this.caseId);
    return this.get(leaseId);
  }

  beginRelease(leaseId, details = {}) {
    const lease = this.get(leaseId);
    if (!lease || !["leased", "mounted", "stale"].includes(lease.state)) throw new Error("Mount lease is not releasable");
    const now = this.clock();
    this.db.prepare("UPDATE memory_mount_leases SET state='releasing', updated_at_utc=?, details_json=? WHERE lease_id=? AND case_id=?")
      .run(now, JSON.stringify({ ...lease.details, ...details, releaseStartedAtUtc: now }), leaseId, this.caseId);
    return this.get(leaseId);
  }

  release(leaseId, details = {}) {
    const lease = this.get(leaseId);
    if (!lease || !ACTIVE_STATES.includes(lease.state)) throw new Error("Mount lease is not active");
    const now = this.clock();
    if (this.driveProbe(lease.mountLetter)) {
      const staleDetails = { ...lease.details, ...details, staleReason: "MOUNT_STILL_PRESENT", reconciledAtUtc: now };
      this.db.prepare("UPDATE memory_mount_leases SET state='stale', updated_at_utc=?, details_json=? WHERE lease_id=? AND case_id=?")
        .run(now, JSON.stringify(staleDetails), leaseId, this.caseId);
      return this.get(leaseId);
    }
    this.db.prepare(`UPDATE memory_mount_leases SET state='released', updated_at_utc=?, released_at_utc=?,
      details_json=? WHERE lease_id=? AND case_id=?`)
      .run(now, now, JSON.stringify({ ...lease.details, ...details, releasedAtUtc: now }), leaseId, this.caseId);
    return this.get(leaseId);
  }

  reconcileOnStartup() {
    const active = this.db.prepare(`SELECT * FROM memory_mount_leases WHERE case_id=?
      AND state IN ('leased','mounted','releasing','stale') ORDER BY acquired_at_utc, lease_id`).all(this.caseId);
    const results = [];
    for (const row of active) {
      const lease = this.deserialize(row);
      const now = this.clock();
      if (this.driveProbe(lease.mountLetter)) {
        this.db.prepare("UPDATE memory_mount_leases SET state='stale', updated_at_utc=?, details_json=? WHERE lease_id=?")
          .run(now, JSON.stringify({ ...lease.details, staleReason: "MOUNT_PRESENT_AFTER_RESTART", reconciledAtUtc: now }), lease.leaseId);
      } else {
        this.db.prepare(`UPDATE memory_mount_leases SET state='released', updated_at_utc=?, released_at_utc=?,
          details_json=? WHERE lease_id=?`)
          .run(now, now, JSON.stringify({ ...lease.details, releasedReason: "MOUNT_ABSENT_AFTER_RESTART", reconciledAtUtc: now }), lease.leaseId);
      }
      results.push(this.get(lease.leaseId));
    }
    return results;
  }
}

module.exports = { MountLeaseStore, ACTIVE_STATES, DEFAULT_LETTERS, validateLetter, defaultDriveProbe };
