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
const { CaseQueryService } = require("../db/case-query-service");
const { CanonicalWriter } = require("../db/canonical-writer");
const { CanonicalIngest } = require("../db/canonical-ingest");
const { AnalystService } = require("./analyst-service");
const { migrateAnalytics } = require("../storage/analytics-migrations");
const { Stage3Exporter } = require("../export/stage3-exporter");
const { ExportError } = require("../export/contract");

class CaseService {
  constructor({ userDataPath, onProcessingChange = () => {} }) {
    this.catalog = new CaseCatalog(path.join(userDataPath, "flair-catalog.sqlite"));
    this.active = null;
    this.db = null;
    this.orchestrator = null;
    this.onProcessingChange = onProcessingChange;
    this.analyticsInstance = null;
    this.analyticsConnection = null;
    this.queryService = null;
    this.queryServiceReady = null;
    this.canonicalWriter = null;
    this.canonicalIngest = null;
    this.activeExport = null;
    // Resolved once so every export in this session reports the same generator.
    try { this.appVersion = require("../../package.json").version; } catch { this.appVersion = "0.0.0"; }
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
      // Only drain the orchestrator that is still the active one: opening then
      // immediately closing a case used to fire this against a nulled orchestrator.
      const orchestrator = this.orchestrator;
      queueMicrotask(() => {
        if (this.orchestrator === orchestrator) orchestrator.drain();
      });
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
    try { this.canonicalWriter?.close(); } catch {}
    this.canonicalWriter = null;
    try { this.queryService?.close(); } catch {}
    this.queryService = null;
    this.queryServiceReady = null;
    try { this.analyticsConnection?.closeSync?.(); } catch {}
    this.analyticsConnection = null;
    try { this.analyticsInstance?.closeSync?.(); } catch {}
    this.analyticsInstance = null;
    try { this.db?.close(); } catch {}
    try { this.active?.lock?.release(); } catch {}
    this.db = null;
    this.active = null;
  }

  // ---------------------------------------------- Phase 4 canonical plane (P4-001/P4-002)

  /**
   * Lazily opens the case's canonical analytics database and applies the analytics
   * migrations. The canonical plane is separate from the legacy per-tab `data`
   * tables, so opening it never rewrites an existing case.
   */
  async getQueryService() {
    if (!this.active) throw new Error("No case is open");
    if (this.queryService) return this.queryService;
    if (!this.queryServiceReady) {
      this.queryServiceReady = (async () => {
        const duck = require("@duckdb/node-api");
        // `default_null_order` is not a DuckDB setting in the bundled build — passing it
        // made DuckDBInstance.create() throw "Failed to set config" on every case. Only
        // keys this build actually knows are set here.
        const options = {
          autoinstall_known_extensions: "false",
          autoload_known_extensions: "false",
        };
        this.analyticsInstance = await duck.DuckDBInstance.create(this.active.analyticsPath, options);
        this.analyticsConnection = await this.analyticsInstance.connect();
        await migrateAnalytics(this.analyticsConnection);
        this.queryService = new CaseQueryService({
          connect: () => this.analyticsConnection,
          caseId: this.active.manifest.case_id,
        });
        return this.queryService;
      })().catch((error) => {
        this.queryServiceReady = null;
        throw error;
      });
    }
    return this.queryServiceReady;
  }

  async queryEvents(spec = {}) {
    const service = await this.getQueryService();
    return service.page(spec);
  }

  async queryFacets(spec = {}, options = {}) {
    const service = await this.getQueryService();
    return service.facets(spec, options);
  }

  async pivotRecord(recordId) {
    const service = await this.getQueryService();
    return service.pivot(recordId);
  }

  /** Write path for importers/normalizers; requires a read-write case lock. */
  async getCanonicalWriter() {
    this.requireWritable();
    const service = await this.getQueryService();
    const connection = await service.connection();
    this.canonicalWriter = new CanonicalWriter({ connect: () => connection, caseId: this.active.manifest.case_id });
    return this.canonicalWriter;
  }

  /**
   * P4-001 import path. `CanonicalIngest` stages and merges one finished tab import;
   * `getCanonicalWriter()` stays the row-at-a-time adapter for analyzers.
   */
  async getCanonicalIngest() {
    this.requireWritable();
    const service = await this.getQueryService();
    const connection = await service.connection();
    if (!this.canonicalIngest) {
      this.canonicalIngest = new CanonicalIngest({
        connect: () => connection,
        metadata: this.db,
        caseId: this.active.manifest.case_id,
      });
    }
    return this.canonicalIngest;
  }

  /**
   * Import one tab into the canonical plane. Returns a summary; a tab with no
   * canonicalisable rows reports `staged: 0` rather than pretending to succeed.
   */
  async ingestTabCanonical({ tabId, dbPath, filePath, headers = [], tsColumns = [], evidenceId = null, parserId = null, onProgress } = {}) {
    if (!this.active || !this.db) throw new Error("No case is open");
    this.requireWritable();
    const resolvedEvidence = evidenceId || (filePath ? this.registerImportedFile(filePath, {
      artifactType: path.extname(String(filePath)).replace(/^\./, "").toLowerCase() || "unknown",
      discoveryReason: "canonical-ingest",
    }) : null);
    if (!resolvedEvidence) throw new Error("Canonical ingest needs an evidence id or a file path");
    const ingest = await this.getCanonicalIngest();
    return ingest.ingestTab({ tabId, dbPath, filePath, headers, tsColumns, evidenceId: resolvedEvidence, parserId, onProgress });
  }

  listImportBatches({ limit = 50 } = {}) {
    if (!this.active || !this.db) return [];
    return this.db.prepare(
      `SELECT import_batch_id, evidence_id, parser_id, parser_version, source_locator, mode, state,
              staged_record_count, committed_record_count, skipped_record_count, details_json, created_at_utc, committed_at_utc
       FROM import_batches WHERE case_id = ? ORDER BY created_at_utc DESC LIMIT ?`,
    ).all(this.active.manifest.case_id, Math.max(1, Math.min(500, Number(limit) || 50)));
  }

  async queryAuthGraph(options = {}) {
    const service = await this.getQueryService();
    return service.authGraph(options);
  }

  async queryAuthEdgeEvents(authEdgeId, options = {}) {
    const service = await this.getQueryService();
    return service.authEdgeEvents(authEdgeId, options);
  }

  async queryDetections(options = {}) {
    const service = await this.getQueryService();
    return service.detections(options);
  }

  async cancelQuery(queryId) {
    if (!this.queryService) return { queryId, cancelled: false };
    return this.queryService.cancel(queryId);
  }

  /**
   * P4-005/006/007/008/009 entry point. Writes go through requireWritable() so a
   * read-only lock (evidence mounted from a second workstation, verified case)
   * cannot gain analyst notes.
   */
  getAnalystService({ write = false } = {}) {
    if (!this.active || !this.db) throw new Error("No case is open");
    if (write) this.requireWritable();
    return new AnalystService({ db: this.db, caseId: this.active.manifest.case_id });
  }

  // ------------------------------------------------ Phase 5 export (P5-001…P5-008)

  /**
   * Produce a Stage 3 export of the open case.
   *
   * Read-only cases may be exported (that is the verified-case workflow), but only
   * one export may run per open case: two runs would compete for snapshot
   * isolation and for the same ledger rows.
   */
  async exportCase(options = {}) {
    if (!this.active || !this.db) throw new Error("No case is open");
    if (this.activeExport) throw new ExportError("An export is already running for this case", "E_EXPORT_IN_PROGRESS");
    const service = await this.getQueryService();
    const connection = await service.connection();
    const exporter = new Stage3Exporter({
      metadataDb: this.db,
      analyticsConnection: connection,
      caseId: this.active.manifest.case_id,
      workspacePath: this.active.workspacePath,
      generator: { name: "FLAIR", version: this.appVersion },
    });
    this.activeExport = exporter;
    try {
      return await exporter.run(options);
    } finally {
      this.activeExport = null;
    }
  }

  cancelExport(exportId) {
    if (!this.activeExport) return { exportId, cancelled: false };
    if (exportId && this.activeExport.exportId && exportId !== this.activeExport.exportId) {
      return { exportId, cancelled: false };
    }
    this.activeExport.cancel();
    return { exportId: this.activeExport.exportId, cancelled: true };
  }

  exportStatus() {
    if (!this.activeExport) return { running: false, exportId: null };
    return { running: true, exportId: this.activeExport.exportId };
  }

  /** The export ledger, newest first. */
  listExports({ limit = 20 } = {}) {
    if (!this.db) return [];
    const rows = this.db.prepare(
      "SELECT export_id, case_id, status, case_revision, analytics_revision, contract, schema_version, destination_path, manifest_sha256, root_hash, started_at_utc, completed_at_utc, error_json FROM export_snapshots WHERE case_id=? ORDER BY started_at_utc DESC LIMIT ?",
    ).all(this.active?.manifest?.case_id, Math.max(1, Math.min(Number(limit) || 20, 200)));
    return rows.map((row) => ({
      ...row,
      error: row.error_json ? (() => { try { return JSON.parse(row.error_json); } catch { return null; } })() : null,
      error_json: undefined,
    }));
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
