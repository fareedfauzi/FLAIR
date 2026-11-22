const { uuidV7 } = require("../cases/ids");
const { transaction } = require("../storage/sqlite");

const TERMINAL = new Set(["completed", "failed", "cancelled"]);
const TRANSITIONS = Object.freeze({
  queued: new Set(["blocked", "running", "cancelled"]),
  blocked: new Set(["queued", "cancelled"]),
  running: new Set(["cancelling", "completed", "failed", "interrupted"]),
  cancelling: new Set(["cancelled", "failed", "interrupted"]),
  interrupted: new Set(["queued", "cancelled"]),
  failed: new Set(["queued"]),
  cancelled: new Set(["queued"]),
  completed: new Set(),
});

function nowUtc() { return new Date().toISOString(); }
function json(value) { return JSON.stringify(value ?? {}); }
function parse(value, fallback = {}) { try { return JSON.parse(value); } catch { return fallback; } }

class JobStore {
  constructor(db, caseId) { this.db = db; this.caseId = caseId; }

  createJob({ adapterId, adapterVersion, input = {}, config = {}, resources, priority = 0, dependencies = [] }) {
    const jobId = uuidV7();
    const now = nowUtc();
    transaction(this.db, () => {
      this.db.prepare(`INSERT INTO processing_jobs(job_id, case_id, adapter_id, adapter_version, state, priority,
        resource_json, input_json, config_json, created_at_utc, updated_at_utc)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
        .run(jobId, this.caseId, adapterId, adapterVersion, dependencies.length ? "blocked" : "queued", priority, json(resources), json(input), json(config), now, now);
      const insert = this.db.prepare("INSERT INTO job_dependencies(job_id, depends_on_job_id) VALUES (?, ?)");
      for (const dependencyId of dependencies) {
        const dependency = this.db.prepare("SELECT case_id FROM processing_jobs WHERE job_id=?").get(dependencyId);
        if (!dependency || dependency.case_id !== this.caseId) throw new Error(`Invalid job dependency: ${dependencyId}`);
        insert.run(jobId, dependencyId);
      }
    });
    return this.getJob(jobId);
  }

  getJob(jobId) {
    const row = this.db.prepare("SELECT * FROM processing_jobs WHERE job_id=? AND case_id=?").get(jobId, this.caseId);
    return row ? this.deserialize(row) : null;
  }

  listJobs() {
    return this.db.prepare("SELECT * FROM processing_jobs WHERE case_id=? ORDER BY created_at_utc DESC, job_id DESC").all(this.caseId).map((row) => this.deserialize(row));
  }

  runnableJobs() {
    const rows = this.db.prepare(`SELECT j.* FROM processing_jobs j
      WHERE j.case_id=? AND j.state IN ('queued','blocked')
      ORDER BY j.priority DESC, j.created_at_utc ASC, j.job_id ASC`).all(this.caseId);
    const runnable = [];
    for (const row of rows) {
      const deps = this.dependencyStates(row.job_id);
      if (deps.some((item) => ["failed", "cancelled"].includes(item.state))) continue;
      if (deps.every((item) => item.state === "completed")) {
        if (row.state === "blocked") this.transition(row.job_id, "queued");
        runnable.push(this.getJob(row.job_id));
      }
    }
    return runnable;
  }

  dependencyStates(jobId) {
    return this.db.prepare(`SELECT d.depends_on_job_id AS job_id, j.state FROM job_dependencies d
      JOIN processing_jobs j ON j.job_id=d.depends_on_job_id WHERE d.job_id=? ORDER BY d.depends_on_job_id`).all(jobId);
  }

  transition(jobId, nextState, fields = {}) {
    const current = this.getJob(jobId);
    if (!current) throw new Error("Job not found");
    if (!TRANSITIONS[current.state]?.has(nextState)) throw new Error(`Invalid job transition: ${current.state} -> ${nextState}`);
    const completedAt = TERMINAL.has(nextState) ? nowUtc() : null;
    this.db.prepare(`UPDATE processing_jobs SET state=?, progress_json=?, error_json=?, updated_at_utc=?, completed_at_utc=? WHERE job_id=?`)
      .run(nextState, json(fields.progress || current.progress), fields.error ? json(fields.error) : null, nowUtc(), completedAt, jobId);
    return this.getJob(jobId);
  }

  updateProgress(jobId, progress) {
    const current = this.getJob(jobId);
    if (!current || !["running", "cancelling"].includes(current.state)) return false;
    this.db.prepare("UPDATE processing_jobs SET progress_json=?, updated_at_utc=? WHERE job_id=?").run(json(progress), nowUtc(), jobId);
    return true;
  }

  startAttempt(jobId, details = {}) {
    const current = this.getJob(jobId);
    if (!current || current.state !== "queued") throw new Error("Only queued jobs can start");
    const number = Number(this.db.prepare("SELECT COALESCE(MAX(attempt_number),0)+1 AS n FROM job_attempts WHERE job_id=?").get(jobId).n);
    const attemptId = uuidV7();
    transaction(this.db, () => {
      this.transition(jobId, "running");
      this.db.prepare(`INSERT INTO job_attempts(attempt_id, job_id, attempt_number, state, started_at_utc, stdout_path, stderr_path)
        VALUES (?, ?, ?, 'running', ?, ?, ?)`)
        .run(attemptId, jobId, number, nowUtc(), details.stdoutPath || null, details.stderrPath || null);
    });
    return { attemptId, attemptNumber: number };
  }

  setAttemptProcess(attemptId, processId) {
    this.db.prepare("UPDATE job_attempts SET process_id=? WHERE attempt_id=? AND state='running'").run(processId, attemptId);
  }

  finishAttempt(attemptId, { state, exitCode = null, signal = null, error = null }) {
    if (!["completed", "failed", "cancelled", "interrupted"].includes(state)) throw new Error("Invalid terminal attempt state");
    const result = this.db.prepare(`UPDATE job_attempts SET state=?, ended_at_utc=?, exit_code=?, signal=?, error_json=?
      WHERE attempt_id=? AND state='running'`).run(state, nowUtc(), exitCode, signal, error ? json(error) : null, attemptId);
    if (!result.changes) throw new Error("Attempt is missing or already terminal");
  }

  recoverInterrupted() {
    const running = this.db.prepare("SELECT job_id FROM processing_jobs WHERE case_id=? AND state IN ('running','cancelling')").all(this.caseId);
    transaction(this.db, () => {
      for (const { job_id: jobId } of running) {
        this.db.prepare("UPDATE processing_jobs SET state='interrupted', updated_at_utc=?, error_json=? WHERE job_id=?")
          .run(nowUtc(), json({ code: "APP_RESTART", message: "Application exited before the job reached a terminal state" }), jobId);
        this.db.prepare("UPDATE job_attempts SET state='interrupted', ended_at_utc=?, error_json=? WHERE job_id=? AND state='running'")
          .run(nowUtc(), json({ code: "APP_RESTART" }), jobId);
      }
    });
    return running.length;
  }

  retry(jobId) {
    const job = this.getJob(jobId);
    if (!job || !["failed", "cancelled", "interrupted"].includes(job.state)) throw new Error("Job is not retryable");
    return this.transition(jobId, "queued", { progress: {} });
  }

  deserialize(row) {
    return {
      jobId: row.job_id, caseId: row.case_id, adapterId: row.adapter_id, adapterVersion: row.adapter_version,
      state: row.state, priority: row.priority, resources: parse(row.resource_json), input: parse(row.input_json),
      config: parse(row.config_json), progress: parse(row.progress_json), error: row.error_json ? parse(row.error_json) : null,
      createdAtUtc: row.created_at_utc, updatedAtUtc: row.updated_at_utc, completedAtUtc: row.completed_at_utc,
      dependencies: this.dependencyStates(row.job_id),
    };
  }
}

module.exports = { JobStore, TRANSITIONS, TERMINAL };
