const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");
const { hashFileReadOnly } = require("../evidence/hash-service");

const DOKANY_TARGET_VERSION = "2.2.0.1000";
const DOKANY_SERVICE_NAME = "Dokan2";

function parseReport(output, schema) {
  let report;
  try { report = JSON.parse(String(output || "").split(/\r?\n/).find((line) => line.trim().startsWith("{")) || ""); }
  catch { throw new Error(`Native probe returned invalid ${schema} JSON`); }
  if (report.schema !== schema) throw new Error(`Native probe returned unsupported schema: ${report.schema || "missing"}`);
  return report;
}

function runProbe(helperPath, args, timeoutMs = 10_000) {
  return new Promise((resolve, reject) => {
    const child = spawn(helperPath, args, { shell: false, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    let settled = false;
    const finish = (fn, value) => { if (settled) return; settled = true; clearTimeout(timer); fn(value); };
    child.stdout.on("data", (chunk) => { stdout = (stdout + chunk).slice(0, 8192); });
    child.stderr.on("data", (chunk) => { stderr = (stderr + chunk).slice(0, 8192); });
    child.once("error", (error) => finish(reject, error));
    child.once("close", (exitCode) => {
      if (exitCode !== 0) return finish(reject, new Error(`Native runtime probe failed (${exitCode}): ${stderr.trim()}`));
      finish(resolve, stdout.trim());
    });
    const timer = setTimeout(() => { try { child.kill("SIGKILL"); } catch {} finish(reject, new Error("Native runtime probe timed out")); }, Math.max(1000, timeoutMs));
    timer.unref?.();
  });
}

async function createDokanyProbe({ helperPath, expectedHelperSha256, platform = process.platform }) {
  if (platform !== "win32") throw new Error("Dokany runtime probing is available only on Windows");
  if (typeof helperPath !== "string" || !path.isAbsolute(helperPath)) throw new Error("Dokany probe helper path must be absolute");
  if (!/^[a-f0-9]{64}$/.test(expectedHelperSha256 || "")) throw new Error("Dokany probe helper SHA-256 is required");
  const resolved = path.resolve(helperPath);
  const stat = fs.lstatSync(resolved);
  if (!stat.isFile() || stat.isSymbolicLink()) throw new Error("Dokany probe helper must be a regular file, not a symbolic link");
  const hash = await hashFileReadOnly(resolved);
  if (hash.digestHex !== expectedHelperSha256) throw new Error("Dokany probe helper SHA-256 does not match the trusted release manifest");
  return Object.freeze({
    helperPath: resolved,
    helperSha256: hash.digestHex,
    async fileVersion(filePath) { return parseReport(await runProbe(resolved, ["--file-version", filePath]), "flair.file-version/1"); },
    async serviceStatus() { return parseReport(await runProbe(resolved, ["--service-status", DOKANY_SERVICE_NAME]), "flair.service-status/1"); },
    async elevationStatus() { return parseReport(await runProbe(resolved, ["--elevation-status"]), "flair.elevation/1"); },
  });
}

async function qualifyDokanyRuntime({ windowsRoot, probe, verifySignature, expectedVersion = DOKANY_TARGET_VERSION }) {
  if (typeof windowsRoot !== "string" || !path.isAbsolute(windowsRoot)) throw new Error("Windows root must be absolute");
  if (!probe || typeof probe.fileVersion !== "function" || typeof probe.serviceStatus !== "function" || typeof probe.elevationStatus !== "function") throw new Error("Dokany native probe is required");
  if (typeof verifySignature !== "function") throw new Error("Dokany Authenticode verifier is required");
  const files = [
    { id: "dokan.user-library", path: path.join(windowsRoot, "System32", "dokan2.dll") },
    { id: "dokan.kernel-driver", path: path.join(windowsRoot, "System32", "drivers", "dokan2.sys") },
  ];
  const observed = [];
  for (const file of files) {
    let stat;
    try { stat = fs.lstatSync(file.path); } catch { stat = null; }
    if (!stat || !stat.isFile() || stat.isSymbolicLink()) observed.push({ ...file, state: "missing" });
    else observed.push({ ...file, state: "present" });
  }
  const elevation = await probe.elevationStatus();
  const service = await probe.serviceStatus();
  if (observed.some((item) => item.state === "missing")) return Object.freeze({ status: "missing", expectedVersion, service, elevation, files: observed });

  for (const file of observed) {
    const version = await probe.fileVersion(file.path);
    const hash = await hashFileReadOnly(file.path);
    const signature = await verifySignature(file.path);
    file.version = version.version;
    file.sha256 = hash.digestHex;
    file.signature = signature.status;
    if (signature.targetSha256 !== hash.digestHex) throw new Error(`Dokany file changed during signature verification: ${file.id}`);
  }
  let status = "ready-for-mount-test";
  if (observed.some((item) => item.version !== expectedVersion)) status = "version-mismatch";
  else if (observed.some((item) => item.signature !== "valid")) status = "signature-failed";
  else if (service.state === "access-denied") status = "service-query-denied";
  else if (!service.installed || service.state !== "running") status = "service-not-running";
  return Object.freeze({ status, expectedVersion, service, elevation, files: observed.map((item) => Object.freeze(item)) });
}

module.exports = { DOKANY_TARGET_VERSION, DOKANY_SERVICE_NAME, createDokanyProbe, qualifyDokanyRuntime, parseReport };
