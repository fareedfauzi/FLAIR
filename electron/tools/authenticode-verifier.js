const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");
const { hashFileReadOnly } = require("../evidence/hash-service");

const AUTHENTICODE_SCHEMA = "flair.authenticode/1";

function requireRegularAbsoluteFile(value, label) {
  if (typeof value !== "string" || !path.isAbsolute(value)) throw new Error(`${label} must be an absolute path`);
  const resolved = path.resolve(value);
  const stat = fs.lstatSync(resolved);
  if (!stat.isFile() || stat.isSymbolicLink()) throw new Error(`${label} must be a regular file, not a symbolic link`);
  return resolved;
}

function runVerifier(helperPath, targetPath, timeoutMs) {
  return new Promise((resolve, reject) => {
    const child = spawn(helperPath, ["--verify-signature", targetPath], {
      shell: false,
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    let settled = false;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn(value);
    };
    child.stdout.on("data", (chunk) => { stdout = (stdout + chunk).slice(0, 8192); });
    child.stderr.on("data", (chunk) => { stderr = (stderr + chunk).slice(0, 8192); });
    child.once("error", (error) => finish(reject, error));
    child.once("close", (exitCode) => finish(resolve, { exitCode, stdout: stdout.trim(), stderr: stderr.trim() }));
    const timer = setTimeout(() => {
      try { child.kill("SIGKILL"); } catch {}
      finish(reject, new Error("Authenticode verification timed out"));
    }, Math.max(1000, timeoutMs));
    timer.unref?.();
  });
}

async function verifyAuthenticode({ helperPath, expectedHelperSha256, targetPath, timeoutMs = 10_000, platform = process.platform }) {
  if (platform !== "win32") throw new Error("Authenticode verification is available only on Windows");
  if (!/^[a-f0-9]{64}$/.test(expectedHelperSha256 || "")) throw new Error("Expected Job Object host SHA-256 is required");
  const helper = requireRegularAbsoluteFile(helperPath, "Authenticode verifier");
  const target = requireRegularAbsoluteFile(targetPath, "Authenticode target");
  const helperHash = await hashFileReadOnly(helper);
  if (helperHash.digestHex !== expectedHelperSha256) throw new Error("Authenticode verifier SHA-256 does not match the trusted release manifest");
  const targetHash = await hashFileReadOnly(target);
  const execution = await runVerifier(helper, target, timeoutMs);
  let report;
  try { report = JSON.parse(execution.stdout.split(/\r?\n/).find((line) => line.trim().startsWith("{")) || ""); }
  catch { throw new Error(`Authenticode verifier returned an invalid report${execution.stderr ? `: ${execution.stderr}` : ""}`); }
  if (report.schema !== AUTHENTICODE_SCHEMA || !new Set(["valid", "unsigned", "invalid"]).has(report.status)) {
    throw new Error("Authenticode verifier returned an unsupported report");
  }
  if (report.status === "valid" && execution.exitCode !== 0) throw new Error("Authenticode verifier status and exit code disagree");
  if (report.status !== "valid" && execution.exitCode === 0) throw new Error("Authenticode verifier status and exit code disagree");
  return Object.freeze({
    schema: AUTHENTICODE_SCHEMA,
    status: report.status,
    trustStatus: Number(report.trust_status),
    targetPath: target,
    targetSha256: targetHash.digestHex,
    helperPath: helper,
    helperSha256: helperHash.digestHex,
    offline: true,
  });
}

module.exports = { AUTHENTICODE_SCHEMA, verifyAuthenticode, requireRegularAbsoluteFile };
