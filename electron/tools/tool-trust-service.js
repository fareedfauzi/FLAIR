const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");
const { hashFileReadOnly } = require("../evidence/hash-service");

function probeVersion(executablePath, args = ["--version"], timeoutMs = 5000) {
  return new Promise((resolve) => {
    const child = spawn(executablePath, args, { shell: false, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    let output = "";
    child.stdout.on("data", (chunk) => { output = (output + chunk).slice(0, 4096); });
    child.stderr.on("data", (chunk) => { output = (output + chunk).slice(0, 4096); });
    const timer = setTimeout(() => { try { child.kill(); } catch {} resolve({ ok: false, error: "Version probe timed out" }); }, timeoutMs);
    child.once("error", (error) => { clearTimeout(timer); resolve({ ok: false, error: error.message }); });
    child.once("close", (code) => { clearTimeout(timer); resolve({ ok: code === 0, exitCode: code, output: output.trim() }); });
  });
}

class ToolTrustService {
  constructor(db) { this.db = db; }

  async probe({ toolId, executablePath, versionArgs, licenceId }) {
    const resolved = path.resolve(executablePath);
    const stat = fs.statSync(resolved);
    if (!stat.isFile()) throw new Error("Tool path is not a file");
    const hash = await hashFileReadOnly(resolved);
    const versionProbe = await probeVersion(resolved, versionArgs);
    const existing = this.db.prepare("SELECT approval_state FROM tool_trust WHERE tool_id=? AND executable_path=? AND executable_sha256=?")
      .get(toolId, resolved, hash.digestHex);
    const state = existing?.approval_state || "pending";
    this.db.prepare(`INSERT INTO tool_trust(tool_id, executable_path, executable_sha256, version, signer, licence_id,
      approval_state, approved_at_utc, last_probe_at_utc, probe_json) VALUES (?, ?, ?, ?, NULL, ?, ?, NULL, ?, ?)
      ON CONFLICT(tool_id, executable_path, executable_sha256) DO UPDATE SET version=excluded.version,
      licence_id=excluded.licence_id, last_probe_at_utc=excluded.last_probe_at_utc, probe_json=excluded.probe_json`)
      .run(toolId, resolved, hash.digestHex, versionProbe.output?.split(/\r?\n/, 1)[0] || null, licenceId, state, new Date().toISOString(), JSON.stringify(versionProbe));
    return { toolId, executablePath: resolved, sha256: hash.digestHex, version: versionProbe.output || null, approvalState: state, probe: versionProbe };
  }

  approve({ toolId, executablePath, sha256 }) {
    const result = this.db.prepare("UPDATE tool_trust SET approval_state='approved', approved_at_utc=? WHERE tool_id=? AND executable_path=? AND executable_sha256=?")
      .run(new Date().toISOString(), toolId, path.resolve(executablePath), sha256);
    if (!result.changes) throw new Error("Tool probe not found");
  }

  assertApproved({ toolId, executablePath, sha256 }) {
    const row = this.db.prepare("SELECT approval_state FROM tool_trust WHERE tool_id=? AND executable_path=? AND executable_sha256=?")
      .get(toolId, path.resolve(executablePath), sha256);
    if (row?.approval_state !== "approved") throw new Error(`Tool is not approved: ${toolId}`);
  }

  list() { return this.db.prepare("SELECT * FROM tool_trust ORDER BY tool_id, executable_path").all(); }
}

module.exports = { ToolTrustService, probeVersion };
