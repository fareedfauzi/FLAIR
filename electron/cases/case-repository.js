const { uuidV7 } = require("./ids");
const { transaction } = require("../storage/sqlite");

function nowUtc() { return new Date().toISOString(); }
function json(value) { return JSON.stringify(value || {}); }

class CaseRepository {
  constructor(db) { this.db = db; }

  addAsset({ caseId, assetType = "computer", displayName, metadata = {} }) {
    const assetId = uuidV7();
    const now = nowUtc();
    this.db.prepare(`INSERT INTO assets(asset_id, case_id, asset_type, display_name, created_at_utc, updated_at_utc, metadata_json)
      VALUES (?, ?, ?, ?, ?, ?, ?)`)
      .run(assetId, caseId, assetType, displayName, now, now, json(metadata));
    this.audit(caseId, "asset.created", "asset", assetId, { assetType, displayName });
    return assetId;
  }

  addAlias({ caseId, assetId, aliasType, aliasValue, sourceEvidenceId = null }) {
    const aliasId = uuidV7();
    const now = nowUtc();
    this.db.prepare(`INSERT INTO asset_aliases(alias_id, asset_id, alias_type, alias_value, source_evidence_id, created_at_utc)
      VALUES (?, ?, ?, ?, ?, ?)`)
      .run(aliasId, assetId, aliasType, aliasValue, sourceEvidenceId, now);
    this.audit(caseId, "asset.alias-added", "asset", assetId, { aliasId, aliasType, aliasValue, sourceEvidenceId });
    return aliasId;
  }

  retireAlias({ caseId, aliasId, reason }) {
    const alias = this.db.prepare("SELECT asset_id, alias_type, alias_value FROM asset_aliases WHERE alias_id = ? AND retired_at_utc IS NULL").get(aliasId);
    if (!alias) throw new Error("Active alias not found");
    this.db.prepare("UPDATE asset_aliases SET retired_at_utc = ? WHERE alias_id = ?").run(nowUtc(), aliasId);
    this.audit(caseId, "asset.alias-retired", "asset", alias.asset_id, { aliasId, reason, aliasType: alias.alias_type, aliasValue: alias.alias_value });
  }

  mergeAssets({ caseId, sourceAssetId, targetAssetId, reason }) {
    if (sourceAssetId === targetAssetId) throw new Error("Cannot merge an asset into itself");
    transaction(this.db, () => {
      this.db.prepare("UPDATE asset_aliases SET asset_id = ? WHERE asset_id = ?").run(targetAssetId, sourceAssetId);
      this.db.prepare("UPDATE evidence_items SET asset_id = ? WHERE asset_id = ?").run(targetAssetId, sourceAssetId);
      this.db.prepare("UPDATE assets SET metadata_json = json_set(metadata_json, '$.merged_into', ?), updated_at_utc = ? WHERE asset_id = ?")
        .run(targetAssetId, nowUtc(), sourceAssetId);
      this.audit(caseId, "asset.merged", "asset", sourceAssetId, { targetAssetId, reason });
    });
  }

  splitAsset({ caseId, sourceAssetId, displayName, aliasIds = [], evidenceIds = [], reason }) {
    return transaction(this.db, () => {
      const source = this.db.prepare("SELECT asset_type FROM assets WHERE asset_id=? AND case_id=?").get(sourceAssetId, caseId);
      if (!source) throw new Error("Source asset not found");
      const targetAssetId = this.addAsset({ caseId, assetType: source.asset_type, displayName, metadata: { split_from: sourceAssetId } });
      const moveAlias = this.db.prepare("UPDATE asset_aliases SET asset_id=? WHERE alias_id=? AND asset_id=?");
      for (const aliasId of aliasIds) moveAlias.run(targetAssetId, aliasId, sourceAssetId);
      const moveEvidence = this.db.prepare("UPDATE evidence_items SET asset_id=?, updated_at_utc=? WHERE evidence_id=? AND asset_id=?");
      for (const evidenceId of evidenceIds) moveEvidence.run(targetAssetId, nowUtc(), evidenceId, sourceAssetId);
      this.audit(caseId, "asset.split", "asset", sourceAssetId, { targetAssetId, aliasIds, evidenceIds, reason });
      return targetAssetId;
    });
  }

  listAssets(caseId) {
    const assets = this.db.prepare("SELECT * FROM assets WHERE case_id = ? ORDER BY display_name COLLATE NOCASE").all(caseId);
    const aliases = this.db.prepare("SELECT * FROM asset_aliases WHERE retired_at_utc IS NULL ORDER BY alias_type, alias_value").all();
    return assets.map((asset) => ({ ...asset, aliases: aliases.filter((item) => item.asset_id === asset.asset_id) }));
  }

  audit(caseId, action, entityType, entityId, details) {
    this.db.prepare(`INSERT INTO audit_events(audit_id, case_id, occurred_at_utc, action, entity_type, entity_id, details_json)
      VALUES (?, ?, ?, ?, ?, ?, ?)`)
      .run(uuidV7(), caseId, nowUtc(), action, entityType, entityId, json(details));
  }
}

module.exports = { CaseRepository };
