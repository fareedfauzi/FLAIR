const fs = require("fs");
const path = require("path");
const { JobStore } = require("./job-store");
const { ResourceScheduler } = require("./resource-scheduler");
const { runSupervisedProcess } = require("./subprocess-supervisor");
const { NativeOutputStore } = require("./native-output-store");
const { ToolTrustService } = require("../tools/tool-trust-service");
const { hayabusaAdapter } = require("../tools/adapters/hayabusa");
const { takajoAdapter } = require("../tools/adapters/takajo");
const { uuidV7 } = require("../cases/ids");
const { MountLeaseStore } = require("../memory/mount-lease-store");

class DurableOrchestrator {
  constructor({ db, caseId, workspacePath, onChange = () => {}, capacity }) {
    this.db = db;
    this.caseId = caseId;
    this.workspacePath = workspacePath;
    this.store = new JobStore(db, caseId);
    this.scheduler = new ResourceScheduler(capacity);
    this.outputs = new NativeOutputStore(db, workspacePath);
    this.tools = new ToolTrustService(db);
    this.mountLeases = new MountLeaseStore(db, caseId);
    this.adapters = new Map([[hayabusaAdapter.contract.id, hayabusaAdapter], [takajoAdapter.contract.id, takajoAdapter]]);
    this.running = new Map();
    this.onChange = onChange;
    this.store.recoverInterrupted();
    this.mountLeases.reconcileOnStartup();
  }

  submit({ adapterId, input, config = {}, executablePath, executableSha256, dependencies = [], priority = 0 }) {
    const adapter = this.adapters.get(adapterId);
    if (!adapter) throw new Error(`Unknown adapter: ${adapterId}`);
    this.tools.assertApproved({ toolId: adapterId, executablePath, sha256: executableSha256 });
    if (adapterId === "yamato.takajo") this.assertTakajoHandoff(input, dependencies);
    const job = this.store.createJob({
      adapterId, adapterVersion: adapter.contract.version,
      input: { ...input, executablePath, executableSha256 }, config,
      resources: adapter.contract.resources, dependencies, priority,
    });
    this.emit();
    queueMicrotask(() => this.drain());
    return job;
  }

  assertTakajoHandoff(input, dependencies) {
    const source = this.store.getJob(input?.sourceJobId);
    if (!source || source.adapterId !== "yamato.hayabusa" || source.state !== "completed") throw new Error("Takajo requires a completed Hayabusa source job");
    if (!dependencies.includes(source.jobId)) throw new Error("Takajo must declare its Hayabusa job dependency");
    const relative = path.relative(this.workspacePath, path.resolve(input.timelinePath)).replaceAll("\\", "/");
    const output = this.db.prepare("SELECT native_output_id FROM native_outputs WHERE job_id=? AND relative_path=? AND validation_state='valid'").get(source.jobId, relative);
    if (!output) throw new Error("Takajo timeline is not a catalogued output of the source Hayabusa job");
  }

  list() { return this.store.listJobs(); }
  metrics() { return { resources: this.scheduler.snapshot(), running: this.running.size }; }

  retry(jobId) { const job = this.store.retry(jobId); this.emit(); queueMicrotask(() => this.drain()); return job; }

  cancel(jobId) {
    const job = this.store.getJob(jobId);
    if (!job) return { ok: false, error: "Job not found" };
    if (["queued", "blocked"].includes(job.state)) { this.store.transition(jobId, "cancelled"); this.emit(); return { ok: true }; }
    const running = this.running.get(jobId);
    if (!running || job.state !== "running") return { ok: false, state: job.state };
    this.store.transition(jobId, "cancelling");
    running.controller.abort();
    this.emit();
    return { ok: true };
  }

  async drain() {
    for (const job of this.store.runnableJobs()) {
      if (this.running.has(job.jobId) || !this.scheduler.reserve(job.jobId, job.resources)) continue;
      void this.run(job).finally(() => { this.scheduler.release(job.jobId); this.running.delete(job.jobId); this.emit(); queueMicrotask(() => this.drain()); });
    }
  }

  async run(job) {
    const adapter = this.adapters.get(job.adapterId);
    const controller = new AbortController();
    this.running.set(job.jobId, { controller });
    const logRoot = path.join(this.workspacePath, "logs", job.jobId);
    fs.mkdirSync(logRoot, { recursive: true });
    const attemptPreview = Number(this.db.prepare("SELECT COALESCE(MAX(attempt_number),0)+1 AS n FROM job_attempts WHERE job_id=?").get(job.jobId).n);
    const stdoutPath = path.join(logRoot, `attempt-${attemptPreview}.stdout.log`);
    const stderrPath = path.join(logRoot, `attempt-${attemptPreview}.stderr.log`);
    const attempt = this.store.startAttempt(job.jobId, { stdoutPath, stderrPath });
    const outputRoot = this.outputs.outputRoot(job.jobId, attempt.attemptId);
    const supervisor = async (options) => {
      const executionId = uuidV7();
      this.db.prepare(`INSERT INTO tool_executions(execution_id, attempt_id, tool_id, tool_version, executable_path,
        executable_sha256, argv_json, working_directory, rules_sha256, started_at_utc)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
        .run(executionId, attempt.attemptId, job.adapterId, job.config.toolVersion || null, job.input.executablePath,
          job.input.executableSha256, JSON.stringify(options.args || []), options.cwd, job.config.rulesSha256 || null, new Date().toISOString());
      const processResult = await runSupervisedProcess({
        ...options, stdoutPath, stderrPath, timeoutMs: adapter.contract.execution.timeoutMs, signal: controller.signal,
        onStart: (pid) => this.store.setAttemptProcess(attempt.attemptId, pid),
        onProgress: (progress) => { this.store.updateProgress(job.jobId, progress); this.emit(); },
      });
      this.db.prepare("UPDATE tool_executions SET ended_at_utc=?, exit_code=? WHERE execution_id=?")
        .run(new Date().toISOString(), processResult.exitCode, executionId);
      return processResult;
    };
    try {
      const result = await adapter.run({
        input: job.input, config: job.config, executablePath: job.input.executablePath,
        outputRoot, supervisor, signal: controller.signal, caseId: this.caseId, jobId: job.jobId,
      });
      if (result.cancelled || controller.signal.aborted) {
        this.store.finishAttempt(attempt.attemptId, { state: "cancelled", exitCode: result.processResult?.exitCode, signal: result.processResult?.signal });
        this.store.transition(job.jobId, "cancelled");
        return;
      }
      for (const output of result.outputs || []) await this.outputs.catalogFile({ jobId: job.jobId, attemptId: attempt.attemptId, ...output });
      this.store.finishAttempt(attempt.attemptId, { state: "completed", exitCode: result.processResult?.exitCode ?? 0 });
      this.store.transition(job.jobId, "completed", { progress: { phase: "completed", percent: 100 } });
    } catch (error) {
      const state = controller.signal.aborted ? "cancelled" : "failed";
      try { this.store.finishAttempt(attempt.attemptId, { state, exitCode: error.processResult?.exitCode, signal: error.processResult?.signal, error: { message: error.message, stack: error.stack } }); } catch {}
      const current = this.store.getJob(job.jobId);
      const target = current.state === "cancelling" ? "cancelled" : "failed";
      this.store.transition(job.jobId, target, { error: { message: error.message } });
    }
  }

  emit() { this.onChange({ jobs: this.list(), metrics: this.metrics() }); }
  close() { for (const { controller } of this.running.values()) controller.abort(); }
}

module.exports = { DurableOrchestrator };
