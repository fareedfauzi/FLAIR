const { spawn } = require("child_process");
const fs = require("fs");
const path = require("path");

function terminateTree(child, { containment = "process-tree" } = {}) {
  if (!child?.pid) return Promise.resolve();
  if (containment === "windows-job") {
    // flair-job-host owns the Job Object with KILL_ON_JOB_CLOSE. Terminating
    // the host closes that handle in the kernel and kills every assigned process.
    try { child.kill("SIGKILL"); } catch {}
    return Promise.resolve();
  }
  if (process.platform === "win32") {
    return new Promise((resolve) => {
      const killer = spawn("taskkill.exe", ["/pid", String(child.pid), "/t", "/f"], { shell: false, windowsHide: true, stdio: "ignore" });
      killer.once("close", (code) => { if (code !== 0) { try { child.kill("SIGKILL"); } catch {} } resolve(); });
      killer.once("error", () => { try { child.kill("SIGKILL"); } catch {} resolve(); });
    });
  }
  try { process.kill(-child.pid, "SIGTERM"); } catch { try { child.kill("SIGTERM"); } catch {} }
  return Promise.resolve();
}

function buildSpawnSpec({ executable, args, cwd, containment = "process-tree", jobHostPath, platform = process.platform }) {
  if (!new Set(["process-tree", "windows-job"]).has(containment)) throw new Error(`Unsupported process containment: ${containment}`);
  if (containment === "process-tree") {
    return { executable, args, cwd, containment, detached: platform !== "win32" };
  }
  if (platform !== "win32") throw new Error("Windows Job Object containment is available only on Windows");
  if (typeof jobHostPath !== "string" || !path.isAbsolute(jobHostPath)) throw new Error("Windows Job Object host path must be absolute");
  const host = path.resolve(jobHostPath);
  const stat = fs.lstatSync(host);
  if (!stat.isFile() || stat.isSymbolicLink()) throw new Error("Windows Job Object host must be a regular file, not a symbolic link");
  if (typeof cwd !== "string" || !path.isAbsolute(cwd)) throw new Error("Contained process working directory must be absolute");
  return {
    executable: host,
    args: ["--", path.resolve(cwd), executable, ...args],
    cwd: path.resolve(cwd),
    containment,
    detached: false,
  };
}

function runSupervisedProcess({ executable, args = [], cwd, env = {}, stdoutPath, stderrPath, timeoutMs, signal, onStart, onProgress, containment = "process-tree", jobHostPath }) {
  if (!path.isAbsolute(executable)) throw new Error("Supervised executable path must be absolute");
  if (!Array.isArray(args) || args.some((arg) => typeof arg !== "string")) throw new Error("Supervised arguments must be a string array");
  const spawnSpec = buildSpawnSpec({ executable: path.resolve(executable), args, cwd, containment, jobHostPath });
  fs.mkdirSync(path.dirname(stdoutPath), { recursive: true });
  fs.mkdirSync(path.dirname(stderrPath), { recursive: true });
  const stdout = fs.createWriteStream(stdoutPath, { flags: "wx", mode: 0o600 });
  const stderr = fs.createWriteStream(stderrPath, { flags: "wx", mode: 0o600 });
  const startedAt = Date.now();
  return new Promise((resolve, reject) => {
    const child = spawn(spawnSpec.executable, spawnSpec.args, {
      cwd: spawnSpec.cwd, env: { ...process.env, ...env }, shell: false, windowsHide: true,
      detached: spawnSpec.detached, stdio: ["ignore", "pipe", "pipe"],
    });
    let timedOut = false;
    let cancelled = false;
    let settled = false;
    const finish = (fn, value) => { if (settled) return; settled = true; clearTimeout(timer); signal?.removeEventListener("abort", abort); stdout.end(); stderr.end(); fn(value); };
    child.stdout.pipe(stdout);
    child.stderr.pipe(stderr);
    child.stderr.on("data", (chunk) => onProgress?.({ stream: "stderr", bytes: chunk.length, elapsedMs: Date.now() - startedAt }));
    child.stdout.on("data", (chunk) => onProgress?.({ stream: "stdout", bytes: chunk.length, elapsedMs: Date.now() - startedAt }));
    child.once("spawn", () => onStart?.(child.pid));
    child.once("error", (error) => finish(reject, error));
    child.once("close", (exitCode, closeSignal) => finish(resolve, {
      exitCode, signal: closeSignal || null, timedOut, cancelled, pid: child.pid,
      startedAtUtc: new Date(startedAt).toISOString(), endedAtUtc: new Date().toISOString(), stdoutPath, stderrPath, containment,
    }));
    const abort = () => { cancelled = true; void terminateTree(child, { containment }); };
    signal?.addEventListener("abort", abort, { once: true });
    if (signal?.aborted) abort();
    const timer = setTimeout(() => { timedOut = true; void terminateTree(child, { containment }); }, Math.max(1000, timeoutMs || 60 * 60 * 1000));
    timer.unref?.();
  });
}

module.exports = { runSupervisedProcess, terminateTree, buildSpawnSpec };
