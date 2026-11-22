const fs = require("fs");
const path = require("path");
const { hashFileReadOnly } = require("./hash-service");

function statIdentity(filePath) {
  try {
    const stat = fs.statSync(filePath, { bigint: true });
    return { exists: true, volumeId: String(stat.dev), fileId: String(stat.ino), sizeBytes: Number(stat.size) };
  } catch { return { exists: false }; }
}

function buildRelocationCandidates(item, selectedRoots = []) {
  const candidates = [];
  if (item.current_path) candidates.push({ path: path.resolve(item.current_path), method: "exact-path", priority: 1 });
  if (item.original_path && item.original_path !== item.current_path) candidates.push({ path: path.resolve(item.original_path), method: "original-path", priority: 2 });
  if (item.relative_path) {
    for (const root of selectedRoots) candidates.push({ path: path.resolve(root, item.relative_path), method: "selected-root-relative", priority: 4 });
  }
  const seen = new Set();
  return candidates.filter((candidate) => {
    const key = candidate.path.toLowerCase();
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  }).sort((a, b) => a.priority - b.priority);
}

async function resolveRelocation(item, { selectedRoots = [], expectedSha256 = null, signal } = {}) {
  const candidates = buildRelocationCandidates(item, selectedRoots);
  for (const candidate of candidates) {
    const identity = statIdentity(candidate.path);
    if (!identity.exists || (item.size_bytes != null && identity.sizeBytes !== Number(item.size_bytes))) continue;
    const sameFileId = item.volume_id && item.file_id && identity.volumeId === item.volume_id && identity.fileId === item.file_id;
    if (sameFileId) return { ...candidate, state: "available", verifiedBy: "volume-file-id" };
    if (!expectedSha256) continue;
    const hashed = await hashFileReadOnly(candidate.path, { signal });
    if (hashed.digestHex.toLowerCase() === expectedSha256.toLowerCase()) {
      return { ...candidate, state: "available", verifiedBy: "sha256", digestHex: hashed.digestHex };
    }
  }
  return { state: "missing", path: null, verifiedBy: null };
}

module.exports = { buildRelocationCandidates, resolveRelocation, statIdentity };
