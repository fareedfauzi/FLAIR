const fs = require("fs");
const path = require("path");
const os = require("os");
const crypto = require("crypto");

function processExists(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; } catch (error) { return error.code === "EPERM"; }
}

function acquireWorkspaceLock(workspacePath) {
  const lockDir = path.join(workspacePath, ".flair");
  const lockPath = path.join(lockDir, "write.lock");
  fs.mkdirSync(lockDir, { recursive: true });
  const payload = { token: crypto.randomUUID(), pid: process.pid, hostname: os.hostname(), acquired_at_utc: new Date().toISOString() };
  const attempt = () => {
    const handle = fs.openSync(lockPath, "wx", 0o600);
    fs.writeFileSync(handle, JSON.stringify(payload, null, 2), "utf8");
    fs.closeSync(handle);
    return {
      mode: "read-write",
      lockPath,
      release() {
        try {
          const current = JSON.parse(fs.readFileSync(lockPath, "utf8"));
          if (current.token === payload.token) fs.unlinkSync(lockPath);
        } catch {}
      },
    };
  };
  try { return attempt(); } catch (error) {
    if (error.code !== "EEXIST") throw error;
    let existing = null;
    try { existing = JSON.parse(fs.readFileSync(lockPath, "utf8")); } catch {}
    if (existing?.hostname === os.hostname() && !processExists(Number(existing.pid))) {
      try { fs.renameSync(lockPath, `${lockPath}.stale-${Date.now()}`); return attempt(); } catch {}
    }
    return { mode: "read-only", lockPath, owner: existing, release() {} };
  }
}

module.exports = { acquireWorkspaceLock, processExists };
