const fs = require("fs");
const path = require("path");
const { uuidV7 } = require("../cases/ids");

function nowUtc() { return new Date().toISOString(); }
function json(value) { return JSON.stringify(value || {}); }
function statTime(stat) { return stat?.mtime ? stat.mtime.toISOString() : null; }

class EvidenceRepository {
  constructor(db) { this.db = db; }

  createCollection({ caseId, name, collector = null, acquiredAtUtc = null, sourceTimezone = null, metadata = {} }) {
    const collectionId = uuidV7();
    this.db.prepare(`INSERT INTO evidence_collections(collection_id, case_id, name, collector, acquired_at_utc, imported_at_utc, source_timezone, metadata_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(collectionId, caseId, name, collector, acquiredAtUtc, nowUtc(), sourceTimezone, json(metadata));
    return collectionId;
  }

  addItem({ collectionId, assetId = null, parentEvidenceId = null, artifactType, originalPath, currentPath = originalPath, relativePath = null, discoveryReason = null, metadata = {} }) {
    const evidenceId = uuidV7();
    const resolved = currentPath ? path.resolve(currentPath) : null;
    let stat = null;
    try { stat = fs.statSync(resolved, { bigint: true }); } catch {}
    const now = nowUtc();
    this.db.prepare(`INSERT INTO evidence_items(
      evidence_id, collection_id, asset_id, parent_evidence_id, artifact_type, original_path, current_path,
      relative_path, volume_id, file_id, size_bytes, mtime_utc, availability, discovery_reason, metadata_json,
      created_at_utc, updated_at_utc
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(
        evidenceId, collectionId, assetId, parentEvidenceId, artifactType, originalPath, resolved,
        relativePath, stat ? String(stat.dev) : null, stat ? String(stat.ino) : null,
        stat ? Number(stat.size) : null, statTime(stat), stat ? "available" : "missing",
        discoveryReason, json(metadata), now, now,
      );
    return evidenceId;
  }

  recordHash({ evidenceId, algorithm, digestHex, sizeBytes, pathAtVerification }) {
    const id = uuidV7();
    this.db.prepare(`INSERT OR IGNORE INTO evidence_hashes(evidence_hash_id, evidence_id, algorithm, digest_hex, size_bytes, computed_at_utc, path_at_verification)
      VALUES (?, ?, ?, ?, ?, ?, ?)`)
      .run(id, evidenceId, algorithm.toLowerCase(), digestHex.toLowerCase(), sizeBytes, nowUtc(), path.resolve(pathAtVerification));
    return id;
  }

  recordVerification({ evidenceId, state, pathChecked = null, observedSizeBytes = null, observedMtimeUtc = null, expectedDigestHex = null, observedDigestHex = null, details = {} }) {
    const id = uuidV7();
    this.db.prepare(`INSERT INTO verification_runs(verification_id, evidence_id, checked_at_utc, state, path_checked,
      observed_size_bytes, observed_mtime_utc, expected_digest_hex, observed_digest_hex, details_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(id, evidenceId, nowUtc(), state, pathChecked, observedSizeBytes, observedMtimeUtc, expectedDigestHex, observedDigestHex, json(details));
    this.db.prepare("UPDATE evidence_items SET availability = ?, updated_at_utc = ? WHERE evidence_id = ?")
      .run(state, nowUtc(), evidenceId);
    return id;
  }

  updateLocation(evidenceId, newPath, state = "available") {
    const resolved = path.resolve(newPath);
    const stat = fs.statSync(resolved, { bigint: true });
    this.db.prepare(`UPDATE evidence_items SET current_path=?, volume_id=?, file_id=?, size_bytes=?, mtime_utc=?, availability=?, updated_at_utc=?
      WHERE evidence_id=?`)
      .run(resolved, String(stat.dev), String(stat.ino), Number(stat.size), statTime(stat), state, nowUtc(), evidenceId);
  }

  getItem(evidenceId) { return this.db.prepare("SELECT * FROM evidence_items WHERE evidence_id = ?").get(evidenceId); }

  listInventory(caseId) {
    return this.db.prepare(`SELECT i.*, c.name AS collection_name, a.display_name AS asset_name,
      (SELECT digest_hex FROM evidence_hashes h WHERE h.evidence_id=i.evidence_id AND h.algorithm='sha256' ORDER BY computed_at_utc DESC LIMIT 1) AS sha256
      FROM evidence_items i JOIN evidence_collections c ON c.collection_id=i.collection_id
      LEFT JOIN assets a ON a.asset_id=i.asset_id WHERE c.case_id=? ORDER BY i.created_at_utc, i.evidence_id`).all(caseId);
  }
}

module.exports = { EvidenceRepository };
