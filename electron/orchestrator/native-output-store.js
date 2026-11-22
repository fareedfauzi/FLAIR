const fs = require("fs");
const path = require("path");
const { uuidV7 } = require("../cases/ids");
const { hashFileReadOnly } = require("../evidence/hash-service");

class NativeOutputStore {
  constructor(db, workspacePath) { this.db = db; this.workspacePath = workspacePath; }

  outputRoot(jobId, attemptId) {
    const root = path.resolve(this.workspacePath, "native-outputs", jobId, attemptId);
    const allowed = path.resolve(this.workspacePath, "native-outputs") + path.sep;
    if (!root.startsWith(allowed)) throw new Error("Native output path escaped the case workspace");
    fs.mkdirSync(root, { recursive: true });
    return root;
  }

  async catalogFile({ jobId, attemptId, filePath, mediaType = "application/octet-stream", validate = () => true }) {
    const root = this.outputRoot(jobId, attemptId);
    const resolved = path.resolve(filePath);
    if (!(resolved === root || resolved.startsWith(root + path.sep))) throw new Error("Only files inside the attempt output root may be catalogued");
    if (!validate(resolved)) throw new Error(`Native output validation failed: ${path.basename(resolved)}`);
    const hashed = await hashFileReadOnly(resolved);
    const relativePath = path.relative(path.resolve(this.workspacePath), resolved).replaceAll("\\", "/");
    const id = uuidV7();
    this.db.prepare(`INSERT INTO native_outputs(native_output_id, job_id, attempt_id, relative_path, media_type, size_bytes,
      sha256, validation_state, immutable_at_utc) VALUES (?, ?, ?, ?, ?, ?, ?, 'valid', ?)`)
      .run(id, jobId, attemptId, relativePath, mediaType, hashed.sizeBytes, hashed.digestHex, new Date().toISOString());
    try { fs.chmodSync(resolved, 0o444); } catch {}
    return { nativeOutputId: id, relativePath, sha256: hashed.digestHex, sizeBytes: hashed.sizeBytes };
  }

  async verify(jobId) {
    const rows = this.db.prepare("SELECT * FROM native_outputs WHERE job_id=? ORDER BY relative_path").all(jobId);
    const results = [];
    for (const row of rows) {
      const filePath = path.resolve(this.workspacePath, row.relative_path);
      try {
        const hash = await hashFileReadOnly(filePath);
        results.push({ nativeOutputId: row.native_output_id, ok: hash.digestHex === row.sha256, expected: row.sha256, actual: hash.digestHex });
      } catch (error) { results.push({ nativeOutputId: row.native_output_id, ok: false, error: error.message }); }
    }
    return results;
  }
}

module.exports = { NativeOutputStore };
