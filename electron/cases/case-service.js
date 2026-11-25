const path = require("path");
const { CaseCatalog } = require("./catalog");
const { createCaseWorkspace, openCaseWorkspace } = require("./workspace");
const { openSqlite } = require("../storage/sqlite");
const { CaseRepository } = require("./case-repository");
const { EvidenceRepository } = require("../evidence/evidence-repository");
const { hashFileReadOnly } = require("../evidence/hash-service");
const { resolveRelocation } = require("../evidence/relocation");
const { DurableOrchestrator } = require("../orchestrator/orchestrator");
const { JobStore } = require("../orchestrator/job-store");
const { ToolTrustService } = require("../tools/tool-trust-service");
const { ScannerResultImporter, inspectScannerSource } = require("../imports/scanner-result-importer");
const { discoverJunteiPackage, preserveJunteiPackage } = require("../imports/juntei-package-importer");
const { inspectToolProfileSource, listToolProfiles, recordToolProfileImport } = require("../imports/tool-profile-importer");
const { analyzeMemoryRun, listMemoryInvestigation } = require("../memory/memory-analytics");

class CaseService {
  constructor({ userDataPath, onProcessingChange = () => {} }) {
    this.catalog = new CaseCatalog(path.join(userDataPath, "flair-catalog.sqlite"));
    this.active = null;
    this.db = null;
    this.orchestrator = null;
    this.onProcessingChange = onProcessingChange;
  }

  listCases() { return this.catalog.listCases(); }

  createCase(options) {
    const created = createCaseWorkspace(options);
    this.catalog.upsertCase({ caseId: created.manifest.case_id, name: created.manifest.name, workspacePath: created.workspacePath, state: "available" });
    return this.openCase(created.workspacePath);
  }

  openCase(workspacePath) {
    this.closeCase();
    const active = openCaseWorkspace(workspacePath);
    this.db = openSqlite(active.metadataPath, { readonly: active.lock.mode === "read-only" });
    this.active = active;
    if (active.lock.mode === "read-write") {
      this.orchestrator = new DurableOrchestrator({
        db: this.db, caseId: active.manifest.case_id, workspacePath: active.workspacePath,
        onChange: this.onProcessingChange,
      });
      queueMicrotask(() => this.orchestrator.drain());
    }
    this.catalog.upsertCase({
      caseId: active.manifest.case_id,
      name: active.manifest.name,
      workspacePath: active.workspacePath,
      state: active.lock.mode === "read-only" ? "read-only" : "available",
      lastOpenedAt: new Date().toISOString(),
    });
    return this.getActiveCase();
  }

  closeCase() {
    try { this.orchestrator?.close(); } catch {}
    this.orchestrator = null;
    try { this.db?.close(); } catch {}
    try { this.active?.lock?.release(); } catch {}
    this.db = null;
    this.active = null;
  }

  listProcessingJobs() {
    if (!this.db || !this.active) return [];
    return this.orchestrator?.list() || new JobStore(this.db, this.active.manifest.case_id).listJobs();
  }

  processingMetrics() { return this.orchestrator?.metrics() || { resources: null, running: 0 }; }

  submitProcessingJob(payload) {
    this.requireWritable();
    if (!this.orchestrator) throw new Error("Processing orchestrator is unavailable");
    const enriched = { ...payload, input: { ...(payload.input || {}) } };
    if (payload.adapterId === "yamato.hayabusa" && payload.input?.evtxDirectory) {
      const root = path.resolve(payload.input.evtxDirectory).toLowerCase();
      const candidates = this.listEvidence().filter((item) => item.current_path && path.extname(item.current_path).toLowerCase() === ".evtx" && path.resolve(item.current_path).toLowerCase().startsWith(root + path.sep));
      const basenameCounts = new Map();
      for (const item of candidates) basenameCounts.set(path.basename(item.current_path).toLowerCase(), (basenameCounts.get(path.basename(item.current_path).toLowerCase()) || 0) + 1);
      enriched.input.evidenceByFile = Object.fromEntries(candidates.flatMap((item) => {
        const entries = [[path.resolve(item.current_path), { evidenceId: item.evidence_id }]];
        const base = path.basename(item.current_path).toLowerCase();
        if (basenameCounts.get(base) === 1) entries.push([base, { evidenceId: item.evidence_id }]);
        return entries;
      }));
    }
    return this.orchestrator.submit(enriched);
  }

  cancelProcessingJob(jobId) { this.requireWritable(); return this.orchestrator.cancel(jobId); }
  retryProcessingJob(jobId) { this.requireWritable(); return this.orchestrator.retry(jobId); }

  async probeTool(payload) { this.requireWritable(); return new ToolTrustService(this.db).probe(payload); }
  approveTool(payload) { this.requireWritable(); new ToolTrustService(this.db).approve(payload); return { ok: true }; }
  listTools() { return this.db ? new ToolTrustService(this.db).list() : []; }

  getActiveCase() {
    if (!this.active) return null;
    return {
      caseId: this.active.manifest.case_id,
      name: this.active.manifest.name,
      description: this.active.manifest.description,
      workspacePath: this.active.workspacePath,
      mode: this.active.lock.mode,
      workspaceFormatVersion: this.active.manifest.workspace_format_version,
    };
  }

  requireWritable() {
    if (!this.active || !this.db) throw new Error("No case is open");
    if (this.active.lock.mode !== "read-write") throw new Error("Case is open read-only");
  }

  getDashboard() {
    if (!this.active || !this.db) return null;
    const caseId = this.active.manifest.case_id;
    const scalar = (sql) => Number(this.db.prepare(sql).get(caseId)?.count || 0);
    return {
      ...this.getActiveCase(),
      assetCount: scalar("SELECT COUNT(*) AS count FROM assets WHERE case_id = ?"),
      collectionCount: scalar("SELECT COUNT(*) AS count FROM evidence_collections WHERE case_id = ?"),
      evidenceCount: scalar("SELECT COUNT(*) AS count FROM evidence_items i JOIN evidence_collections c ON c.collection_id=i.collection_id WHERE c.case_id = ?"),
      missingEvidenceCount: scalar("SELECT COUNT(*) AS count FROM evidence_items i JOIN evidence_collections c ON c.collection_id=i.collection_id WHERE c.case_id = ? AND i.availability <> 'available'"),
    };
  }

  listEvidence() {
    if (!this.active || !this.db) return [];
    return new EvidenceRepository(this.db).listInventory(this.active.manifest.case_id);
  }

  async verifyEvidence(evidenceId, { signal, onProgress } = {}) {
    this.requireWritable();
    const evidence = new EvidenceRepository(this.db);
    const item = evidence.getItem(evidenceId);
    if (!item) throw new Error("Evidence item not found");
    if (!item.current_path) {
      evidence.recordVerification({ evidenceId, state: "missing", details: { reason: "no-current-path" } });
      return { state: "missing" };
    }
    const expected = this.db.prepare("SELECT digest_hex FROM evidence_hashes WHERE evidence_id=? AND algorithm='sha256' ORDER BY computed_at_utc DESC LIMIT 1").get(evidenceId)?.digest_hex || null;
    try {
      const result = await hashFileReadOnly(item.current_path, { signal, onProgress });
      const state = expected && expected !== result.digestHex ? "changed" : "available";
      if (state === "available") evidence.recordHash({ evidenceId, algorithm: "sha256", digestHex: result.digestHex, sizeBytes: result.sizeBytes, pathAtVerification: item.current_path });
      evidence.recordVerification({
        evidenceId, state, pathChecked: item.current_path, observedSizeBytes: result.sizeBytes,
        observedMtimeUtc: result.stat.mtime.toISOString(), expectedDigestHex: expected, observedDigestHex: result.digestHex,
      });
      return { state, algorithm: "sha256", digestHex: result.digestHex, expectedDigestHex: expected, sizeBytes: result.sizeBytes };
    } catch (error) {
      if (error.code === "ENOENT") {
        evidence.recordVerification({ evidenceId, state: "missing", pathChecked: item.current_path, details: { error: error.message } });
        return { state: "missing" };
      }
      throw error;
    }
  }

  async reconnectEvidence(evidenceId, selectedRoots, { signal } = {}) {
    this.requireWritable();
    const evidence = new EvidenceRepository(this.db);
    const item = evidence.getItem(evidenceId);
    if (!item) throw new Error("Evidence item not found");
    const expected = this.db.prepare("SELECT digest_hex FROM evidence_hashes WHERE evidence_id=? AND algorithm='sha256' ORDER BY computed_at_utc DESC LIMIT 1").get(evidenceId)?.digest_hex || null;
    const result = await resolveRelocation(item, { selectedRoots, expectedSha256: expected, signal });
    if (result.state !== "available") {
      evidence.recordVerification({ evidenceId, state: "missing", details: { selectedRoots } });
      return result;
    }
    evidence.updateLocation(evidenceId, result.path, "available");
    evidence.recordVerification({ evidenceId, state: "available", pathChecked: result.path, expectedDigestHex: expected, observedDigestHex: result.digestHex || expected, details: { relocationMethod: result.method, verifiedBy: result.verifiedBy } });
    return result;
  }

  registerImportedFile(filePath, { artifactType = "unknown", discoveryReason = "direct-import", collectionName = "Direct imports" } = {}) {
    this.requireWritable();
    const caseId = this.active.manifest.case_id;
    const evidence = new EvidenceRepository(this.db);
    let collection = this.db.prepare("SELECT collection_id FROM evidence_collections WHERE case_id=? AND name=? ORDER BY imported_at_utc LIMIT 1").get(caseId, collectionName);
    if (!collection) collection = { collection_id: evidence.createCollection({ caseId, name: collectionName, collector: "FLAIR" }) };
    const existing = this.db.prepare("SELECT evidence_id FROM evidence_items WHERE collection_id=? AND current_path=?").get(collection.collection_id, path.resolve(filePath));
    if (existing) return existing.evidence_id;
    return evidence.addItem({ collectionId: collection.collection_id, artifactType, originalPath: filePath, discoveryReason });
  }

  inspectScannerSource(filePath, options = {}) {
    if (!this.active || !this.db) throw new Error("No case is open");
    return inspectScannerSource(filePath, options);
  }

  async importScannerResults(payload = {}) {
    this.requireWritable();
    if (!String(payload.filePath || "").trim()) throw new Error("Scanner result file is required");
    const filePath = path.resolve(payload.filePath || "");
    const evidenceId = this.registerImportedFile(filePath, {
      artifactType: "scanner-result",
      discoveryReason: `scanner-import:${String(payload.toolName || "unknown")}`,
      collectionName: "Scanner result imports",
    });
    const result = await new ScannerResultImporter({ db: this.db, caseId: this.active.manifest.case_id, workspacePath: this.active.workspacePath })
      .importFile({ ...payload, filePath, evidenceId });
    new EvidenceRepository(this.db).recordHash({
      evidenceId, algorithm: "sha256", digestHex: result.sha256, sizeBytes: result.sizeBytes, pathAtVerification: filePath,
    });
    return result;
  }

  listScannerImports() {
    if (!this.active || !this.db) return [];
    return new ScannerResultImporter({ db: this.db, caseId: this.active.manifest.case_id, workspacePath: this.active.workspacePath }).listImports();
  }

  listScannerRecords(importId, options = {}) {
    if (!this.active || !this.db) return [];
    return new ScannerResultImporter({ db: this.db, caseId: this.active.manifest.case_id, workspacePath: this.active.workspacePath }).listRecords(importId, options);
  }

  listToolProfiles() { return listToolProfiles(); }

  inspectToolProfileSource(profileId, filePath) {
    if (!this.active || !this.db) throw new Error("No case is open");
    return inspectToolProfileSource(profileId, path.resolve(filePath || ""));
  }

  async importToolProfileResults(payload = {}) {
    this.requireWritable();
    const inspection = await this.inspectToolProfileSource(payload.profileId, payload.filePath);
    const result = await this.importScannerResults({
      filePath: payload.filePath, toolName: inspection.profile.name, toolVersion: payload.producerVersion || null,
      format: inspection.format, mapping: payload.mapping || inspection.suggestedMapping,
    });
    const toolProfileImportId = recordToolProfileImport(this.db, {
      caseId: this.active.manifest.case_id, profileId: payload.profileId, producerVersion: payload.producerVersion,
      scannerImportId: result.scannerImportId, qualificationState: inspection.qualificationState,
      details: { taskId: inspection.profile.taskId, sourceSha256: result.sha256 },
    });
    return { ...result, toolProfileImportId, qualificationState: inspection.qualificationState };
  }

  listMemoryInvestigation(options = {}) {
    if (!this.active || !this.db) return { runs: [], selectedRunId: null, processes: [], findings: [], coverage: {} };
    return listMemoryInvestigation(this.db, this.active.manifest.case_id, options);
  }

  analyzeMemoryRun(memoryRunId) { this.requireWritable(); return analyzeMemoryRun(this.db, memoryRunId); }

  inspectJunteiPackage(rootPath, options = {}) {
    if (!this.active || !this.db) throw new Error("No case is open");
    return discoverJunteiPackage(rootPath, options);
  }

  async importJunteiPackage(rootPath, { reportedVersion = null, selectedRelativePaths = [] } = {}) {
    this.requireWritable();
    const discovery = await discoverJunteiPackage(rootPath, { reportedVersion });
    return preserveJunteiPackage({
      db: this.db, caseId: this.active.manifest.case_id, workspacePath: this.active.workspacePath,
      discovery, selectedRelativePaths,
    });
  }

  addAsset(payload) {
    this.requireWritable();
    return new CaseRepository(this.db).addAsset({ ...payload, caseId: this.active.manifest.case_id });
  }

  close() { this.closeCase(); this.catalog.close(); }
}

module.exports = { CaseService };
