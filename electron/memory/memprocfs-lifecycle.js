class MemProcFsLifecycleError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.name = "MemProcFsLifecycleError";
    this.code = code;
    this.details = details;
  }
}

function delay(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

function assertRunPlan(plan, mountLetter) {
  if (!plan || plan.containment !== "windows-job" || !plan.jobHostPath) {
    throw new MemProcFsLifecycleError("CONTAINMENT_REQUIRED", "MemProcFS lifecycle requires Windows Job Object containment");
  }
  const mountIndex = plan.args?.indexOf("-mount") ?? -1;
  if (mountIndex < 0 || plan.args[mountIndex + 1] !== mountLetter) {
    throw new MemProcFsLifecycleError("MOUNT_PLAN_MISMATCH", "MemProcFS run plan does not use the allocated mount letter");
  }
}

class MemProcFsLifecycle {
  constructor({ leaseStore, driveProbe, supervisor, pollIntervalMs = 250, mountTimeoutMs = 30_000, analysisTimeoutMs = 6 * 60 * 60 * 1000, unmountTimeoutMs = 15_000, clock = () => new Date().toISOString() }) {
    if (!leaseStore || typeof leaseStore.acquire !== "function") throw new Error("MemProcFS mount lease store is required");
    if (typeof driveProbe !== "function") throw new Error("MemProcFS drive probe is required");
    if (typeof supervisor !== "function") throw new Error("MemProcFS supervisor is required");
    this.leaseStore = leaseStore;
    this.driveProbe = driveProbe;
    this.supervisor = supervisor;
    this.pollIntervalMs = Math.max(5, pollIntervalMs);
    this.mountTimeoutMs = Math.max(this.pollIntervalMs, mountTimeoutMs);
    this.analysisTimeoutMs = Math.max(this.pollIntervalMs, analysisTimeoutMs);
    this.unmountTimeoutMs = Math.max(this.pollIntervalMs, unmountTimeoutMs);
    this.clock = clock;
  }

  async waitFor({ predicate, timeoutMs, signal, processState, timeoutCode, timeoutMessage }) {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      if (signal?.aborted) return { aborted: true };
      if (await predicate()) return { matched: true };
      if (processState?.settled) {
        if (processState.error) throw processState.error;
        throw new MemProcFsLifecycleError("ENGINE_EXITED_EARLY", "MemProcFS exited before the expected lifecycle state", { processResult: processState.result });
      }
      if (Date.now() >= deadline) throw new MemProcFsLifecycleError(timeoutCode, timeoutMessage);
      await delay(this.pollIntervalMs);
    }
  }

  async cleanupLease(leaseId, mountLetter, details = {}) {
    const current = this.leaseStore.get(leaseId);
    if (!current || current.state === "released") return current;
    if (current.state !== "releasing") this.leaseStore.beginRelease(leaseId, details);
    const deadline = Date.now() + this.unmountTimeoutMs;
    while (this.driveProbe(mountLetter) && Date.now() < deadline) await delay(this.pollIntervalMs);
    const released = this.leaseStore.release(leaseId, details);
    if (released.state === "stale") {
      throw new MemProcFsLifecycleError("STALE_MOUNT", `MemProcFS mount ${mountLetter}: remains present after engine termination`, { lease: released });
    }
    return released;
  }

  async execute({ jobId, preferredLetters, buildRunPlan, isForensicComplete, preserveOutputs, signal, onProgress = () => {} }) {
    if (typeof buildRunPlan !== "function") throw new Error("MemProcFS run-plan builder is required");
    if (typeof isForensicComplete !== "function") throw new Error("MemProcFS completion observer is required");
    const lease = this.leaseStore.acquire({ jobId, preferredLetters, details: { lifecycle: "memprocfs", acquiredBy: "flair" } });
    const mountLetter = lease.mountLetter;
    const controller = new AbortController();
    let externallyCancelled = false;
    let controlledShutdown = false;
    let processPromise = null;
    const processState = { settled: false, result: null, error: null };
    const abort = () => { externallyCancelled = true; controller.abort(); };
    signal?.addEventListener("abort", abort, { once: true });
    if (signal?.aborted) abort();
    try {
      onProgress({ phase: "planning", mountLetter, leaseId: lease.leaseId });
      const plan = await buildRunPlan(mountLetter);
      assertRunPlan(plan, mountLetter);
      if (this.driveProbe(mountLetter)) throw new MemProcFsLifecycleError("MOUNT_COLLISION", `Allocated mount ${mountLetter}: became occupied before launch`);
      if (externallyCancelled) return { cancelled: true, leaseId: lease.leaseId, mountLetter, processResult: null };

      onProgress({ phase: "starting", mountLetter, leaseId: lease.leaseId });
      processPromise = Promise.resolve(this.supervisor({
        executable: plan.executable,
        args: plan.args,
        cwd: plan.cwd,
        containment: plan.containment,
        jobHostPath: plan.jobHostPath,
        signal: controller.signal,
      }));
      processPromise.then((result) => { processState.settled = true; processState.result = result; }, (error) => { processState.settled = true; processState.error = error; });

      const mounted = await this.waitFor({
        predicate: () => this.driveProbe(mountLetter), timeoutMs: this.mountTimeoutMs, signal: controller.signal, processState,
        timeoutCode: "MOUNT_TIMEOUT", timeoutMessage: `MemProcFS did not mount ${mountLetter}: before the readiness timeout`,
      });
      if (mounted.aborted) return { cancelled: true, leaseId: lease.leaseId, mountLetter, processResult: await processPromise };
      this.leaseStore.markMounted(lease.leaseId, { mountedAtUtc: this.clock() });
      onProgress({ phase: "mounted", mountLetter, leaseId: lease.leaseId });

      const completed = await this.waitFor({
        predicate: () => isForensicComplete({ mountLetter, mountRoot: `${mountLetter}:\\`, signal: controller.signal }),
        timeoutMs: this.analysisTimeoutMs, signal: controller.signal, processState,
        timeoutCode: "ANALYSIS_TIMEOUT", timeoutMessage: "MemProcFS forensic processing did not complete before the timeout",
      });
      if (completed.aborted) return { cancelled: true, leaseId: lease.leaseId, mountLetter, processResult: await processPromise };
      let preservedOutput = null;
      if (preserveOutputs) {
        if (typeof preserveOutputs !== "function") throw new Error("MemProcFS output preserver must be a function");
        onProgress({ phase: "preserving", mountLetter, leaseId: lease.leaseId });
        preservedOutput = await preserveOutputs({ mountLetter, mountRoot: `${mountLetter}:\\`, signal: controller.signal });
      }
      controlledShutdown = true;
      onProgress({ phase: "stopping", mountLetter, leaseId: lease.leaseId });
      controller.abort();
      const processResult = await processPromise;
      await this.cleanupLease(lease.leaseId, mountLetter, { controlledShutdown: true, processEndedAtUtc: this.clock() });
      onProgress({ phase: "completed", mountLetter, leaseId: lease.leaseId });
      return { cancelled: false, completed: true, leaseId: lease.leaseId, mountLetter, processResult, preservedOutput };
    } catch (error) {
      controller.abort();
      if (processPromise && !processState.settled) {
        try { await processPromise; } catch {}
      }
      try { await this.cleanupLease(lease.leaseId, mountLetter, { failed: true, errorCode: error.code || "ERROR" }); }
      catch (cleanupError) {
        if (cleanupError.code === "STALE_MOUNT") throw cleanupError;
      }
      throw error;
    } finally {
      signal?.removeEventListener("abort", abort);
      if ((externallyCancelled || controlledShutdown) && this.leaseStore.get(lease.leaseId)?.state !== "released") {
        try { await this.cleanupLease(lease.leaseId, mountLetter, { cancelled: externallyCancelled }); } catch {}
      }
    }
  }
}

module.exports = { MemProcFsLifecycle, MemProcFsLifecycleError, assertRunPlan };
