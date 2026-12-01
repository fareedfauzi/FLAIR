/**
 * electron/export/stage3-exporter.js — P5-001…P5-007 orchestration.
 *
 * One export run:
 *  1. open a consistent snapshot (SQLite read transaction + DuckDB transaction)
 *  2. stream every entity into JSONL partitions with bounded memory
 *  3. derive coverage/completeness from durable state, never from file counts
 *  4. write manifest + checksums last, fsync, then atomically rename
 *
 * Failure rules (§9.3, §10.10): a cancelled or failed run leaves a clearly named
 * `.incomplete` directory with no manifest and records its status in
 * `export_snapshots`, so it can never look like a valid export.
 */

const fs = require("fs");
const path = require("path");

const { uuidV7 } = require("../cases/ids");
const {
  CONTRACT,
  SCHEMA_VERSION,
  ExportError,
  ExportCancelledError,
  MEDIA_TYPE_JSON,
  exportDirectoryName,
  incompleteDirectoryName,
} = require("./contract");
const { PartitionWriter, writeFileHashed, writeJsonlFile } = require("./partition-writer");
const { buildManifest, writeManifestAndChecksums, finalizeDirectory } = require("./manifest");
const {
  normalizeRows,
  serializeCase,
  serializeAsset,
  serializeEvidence,
  serializeJob,
  serializeToolExecution,
  serializeEvent,
  serializeArtifact,
  serializeDetection,
  serializeNote,
  serializeFinding,
  serializeBookmark,
  serializeTag,
  serializeRelationship,
  serializeCoverage,
} = require("./record-serializers");
const { buildCoverageRecords, decideCompleteness } = require("./completeness");
const { planNativeOutputs, copyPlannedNativeOutputs } = require("./native-output-policy");
const { redactRecordFactory, resolveProfile } = require("./redaction");
const { toTimesketchRecord, TIMESKETCH_PROJECTION } = require("./timesketch");

/**
 * Rows fetched per keyset batch. The cost that matters here is the number of DuckDB
 * round trips (each batch costs one event query plus up to five facet queries), not
 * the row count, so 10k is markedly faster than 2k while staying well inside a
 * couple of hundred megabytes for a row with a raw record attached.
 */
const EVENT_BATCH_SIZE = 10000;
const DEFAULT_PART_MAX_RECORDS = 250000;
const DEFAULT_PART_MAX_BYTES = 256 * 1024 * 1024;
const SCHEMA_DIR = path.join(__dirname, "schemas");

const SCHEMA_FILES = [
  ["manifest-1.0.0.schema.json", "schemas/manifest-1.0.0.schema.json"],
  ["event-1.0.0.schema.json", "schemas/event-1.0.0.schema.json"],
  ["artifact-1.0.0.schema.json", "schemas/artifact-1.0.0.schema.json"],
  ["detection-1.0.0.schema.json", "schemas/detection-1.0.0.schema.json"],
  ["analyst-1.0.0.schema.json", "schemas/analyst-1.0.0.schema.json"],
  ["coverage-1.0.0.schema.json", "schemas/coverage-1.0.0.schema.json"],
  ["case-1.0.0.schema.json", "schemas/case-1.0.0.schema.json"],
];

function partitionSegment(value) {
  const text = String(value ?? "").replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 64);
  return text || "unknown";
}

function quoteIdentPlaceholders(count) {
  return new Array(count).fill("?").join(",");
}

function asRows(result) {
  return normalizeRows(result.getRowObjects ? result.getRowObjects() : result);
}

/** Pinned policy id of the redaction profile in force, if any. */
function redactionProfilePolicy(profile) {
  if (!profile) return null;
  if (typeof profile === "string") return profile;
  const id = profile.id || resolveProfile(profile).id;
  const version = profile.version ?? resolveProfile(profile).version;
  return `${id}@${version}`;
}

class Stage3Exporter {
  /**
   * @param {object} options
   * @param {import('better-sqlite3').Database} options.metadataDb open metadata.sqlite
   * @param {object} options.analyticsConnection DuckDB connection
   * @param {string} options.caseId
   * @param {string} options.workspacePath
   * @param {{name?: string, version?: string, buildSha256?: string}} [options.generator]
   * @param {() => Date} [options.clock]
   * @param {object} [options.fsModule] filesystem implementation; injectable so
   *   disk-full and short-write behaviour can be exercised in tests (P5-011)
   */
  constructor({ metadataDb, analyticsConnection, caseId, workspacePath, generator, clock = () => new Date(), fsModule = fs }) {
    this.fs = fsModule || fs;
    this.metadataDb = metadataDb;
    this.analytics = analyticsConnection;
    this.caseId = caseId;
    this.workspacePath = workspacePath;
    this.generator = generator || { name: "FLAIR", version: "0.0.0" };
    this.clock = clock;
    this.cancelRequested = false;
    this.exportId = null;
    this.tempDirectory = null;
    this.finalDirectory = null;
  }

  cancel() {
    this.cancelRequested = true;
  }

  _checkCancelled() {
    if (this.cancelRequested) throw new ExportCancelledError();
  }

  // ---------------------------------------------------------------- snapshot

  async _openSnapshot() {
    const self = this;
    let metadataTransactional = false;
    let analyticsTransactional = false;
    try {
      this.metadataDb.exec("BEGIN");
      metadataTransactional = true;
    } catch { /* read-only or already in a transaction: fall back to plain reads */ }
    try {
      await this.analytics.run("BEGIN TRANSACTION");
      analyticsTransactional = true;
    } catch { /* analytics unavailable: the export still records consistent:false */ }

    const caseRow = this.metadataDb.prepare("SELECT * FROM cases WHERE case_id=?").get(this.caseId);
    if (!caseRow) throw new ExportError(`Unknown case: ${this.caseId}`, "E_CASE_NOT_FOUND");
    let caseRevision = Number(caseRow.case_revision ?? 0);
    let analyticsRevision = 0;
    try {
      const state = asRows(await this.analytics.runAndReadAll(
        "SELECT revision FROM case_state WHERE case_id = ?",
        [this.caseId],
      ));
      if (state.length > 0) analyticsRevision = Number(state[0].revision ?? 0);
    } catch { /* case_state may not exist on an unmigrated analytics file */ }

    return {
      caseRow,
      caseRevision,
      analyticsRevision,
      consistent: metadataTransactional && analyticsTransactional,
      isolation: [metadataTransactional ? "sqlite-read-tx" : "sqlite-none", analyticsTransactional ? "duckdb-tx" : "duckdb-none"].join("+"),
      async close() {
        if (analyticsTransactional) {
          try { await self.analytics.run("ROLLBACK"); } catch { /* ignore */ }
        }
        if (metadataTransactional) {
          try { self.metadataDb.exec("ROLLBACK"); } catch { /* ignore */ }
        }
      },
    };
  }

  // ------------------------------------------------------------- export rows

  _insertRunningExport({ exportId, options, startedAt }) {
    try {
      this.metadataDb.prepare(
        `INSERT INTO export_snapshots(export_id, case_id, status, case_revision, analytics_revision, contract, schema_version,
           destination_path, options_json, started_at_utc) VALUES (?, ?, 'running', 0, 0, ?, ?, NULL, ?, ?)`,
      ).run(exportId, this.caseId, CONTRACT, SCHEMA_VERSION, JSON.stringify({
        includeNativeOutputs: !!options.includeNativeOutputs,
        includeRawRecords: options.includeRawRecords !== false,
        redactionProfile: redactionProfilePolicy(options.redactionProfile),
        projections: options.projections || [],
      }), startedAt);
    } catch { /* older metadata schema: export still runs, just without the ledger row */ }
  }

  _finishExport({ exportId, status, snapshot, completedAt, destinationPath = null, manifestSha256 = null, rootHash = null, error = null }) {
    try {
      this.metadataDb.prepare(
        `UPDATE export_snapshots SET status=?, case_revision=?, analytics_revision=?, destination_path=?,
           manifest_sha256=?, root_hash=?, completed_at_utc=?, error_json=? WHERE export_id=?`,
      ).run(status, snapshot?.caseRevision ?? 0, snapshot?.analyticsRevision ?? 0, destinationPath,
        manifestSha256, rootHash, completedAt, error ? JSON.stringify({ message: error.message, code: error.code || null }) : null, exportId);
    } catch { /* ledger unavailable */ }
  }

  // --------------------------------------------------------------- main run

  /**
   * @param {object} [options]
   * @param {string} [options.destinationDirectory] default <workspace>/exports
   * @param {boolean} [options.includeNativeOutputs]
   * @param {boolean} [options.includeRawRecords]
   * @param {object} [options.redactionProfile] profile object
   * @param {string[]} [options.projections] e.g. ["timesketch-1"]
   * @param {number} [options.partMaxRecords]
   * @param {number} [options.partMaxBytes]
   * @param {(progress: object) => void} [options.onProgress]
   */
  async run(options = {}) {
    const startedAt = this.clock().toISOString();
    const exportId = uuidV7();
    this.exportId = exportId;
    const destinationRoot = path.resolve(options.destinationDirectory || path.join(this.workspacePath, "exports"));
    this.destinationRoot = destinationRoot;
    this.finalDirectory = path.join(destinationRoot, exportDirectoryName({ caseId: this.caseId, exportId }));
    this.tempDirectory = path.join(destinationRoot, incompleteDirectoryName({ caseId: this.caseId, exportId }));

    const eventBatchSize = Number(options.eventBatchSize) > 0
      ? Math.min(Number(options.eventBatchSize), 100000)
      : EVENT_BATCH_SIZE;
    const partMaxRecords = Number(options.partMaxRecords) > 0 ? Number(options.partMaxRecords) : DEFAULT_PART_MAX_RECORDS;
    const partMaxBytes = Number(options.partMaxBytes) > 0 ? Number(options.partMaxBytes) : DEFAULT_PART_MAX_BYTES;
    const projections = Array.isArray(options.projections) ? options.projections.filter((id) => id === "timesketch-1") : [];
    const redaction = redactRecordFactory(options.redactionProfile || null);

    this._insertRunningExport({ exportId, options, startedAt });

    let snapshot = null;
    try {
      // Directory creation is inside the try so an unwritable destination is
      // recorded in the ledger as a failed export instead of vanishing.
      this.fs.mkdirSync(this.tempDirectory, { recursive: true });
      snapshot = await this._openSnapshot();
      const files = [];
      const warnings = [];
      const exportedCounts = {};

      /**
       * Write a §9.2 fixed-name JSONL file. Redaction is applied per record before
       * the line is serialized, so a redacted export can never leak through a later
       * join and the schema still validates.
       */
      const writeFixed = (relativePath, schemaId, serialized, dataset) => {
        this._checkCancelled();
        const prepared = serialized.map((record) => {
          const { record: redacted } = redaction.redact(record);
          return { record: redacted, recordId: null, timestamp: redacted.timestamp?.utc ?? redacted.primary_timestamp?.utc ?? null };
        });
        const entry = writeJsonlFile({ root: this.tempDirectory, relativePath, records: prepared, schemaId, fsModule: this.fs });
        files.push(entry);
        if (dataset) exportedCounts[dataset] = (exportedCounts[dataset] || 0) + entry.records;
        return entry;
      };

      // — case, assets, evidence
      const caseDescriptor = serializeCase(snapshot.caseRow);
      const caseFile = writeFileHashed({
        root: this.tempDirectory,
        relativePath: "case/case.json",
        content: `${JSON.stringify(caseDescriptor, null, 2)}\n`,
        fsModule: this.fs,
      });
      files.push({ ...caseFile, media_type: MEDIA_TYPE_JSON, schema: "case-1.0.0" });

      const assets = this.metadataDb.prepare("SELECT * FROM assets WHERE case_id=? ORDER BY asset_id").all(this.caseId);
      writeFixed("case/assets.jsonl", null, assets.map(serializeAsset), "assets");
      const evidence = this.metadataDb.prepare(
        `SELECT e.*, c.case_id AS case_id FROM evidence_items e
         JOIN evidence_collections c ON c.collection_id = e.collection_id
         WHERE c.case_id=? ORDER BY e.evidence_id`,
      ).all(this.caseId);
      // case/evidence.jsonl is normative and has no schema id of its own in §9.2;
      // it is a plain JSONL entity list validated by the reference reader.
      writeFixed("case/evidence.jsonl", null, evidence.map(serializeEvidence), "evidence");

      // — processing
      const jobs = this.metadataDb.prepare("SELECT * FROM processing_jobs WHERE case_id=? ORDER BY created_at_utc, job_id").all(this.caseId);
      writeFixed("processing/jobs.jsonl", null, jobs.map(serializeJob), "jobs");
      const executions = this.metadataDb.prepare(
        `SELECT te.* FROM tool_executions te
         JOIN job_attempts ja ON ja.attempt_id = te.attempt_id
         JOIN processing_jobs j ON j.job_id = ja.job_id
         WHERE j.case_id=? ORDER BY te.started_at_utc, te.execution_id`,
      ).all(this.caseId);
      writeFixed("processing/tool-executions.jsonl", null, executions.map(serializeToolExecution), "tool_executions");

      const nativeRows = this.metadataDb.prepare(
        `SELECT n.* FROM native_outputs n JOIN processing_jobs j ON j.job_id = n.job_id
         WHERE j.case_id=? ORDER BY n.relative_path`,
      ).all(this.caseId);
      const nativePlan = planNativeOutputs({
        rows: nativeRows,
        workspacePath: this.workspacePath,
        includeBytes: options.includeNativeOutputs === true,
        maxFileBytes: options.nativeMaxFileBytes,
        maxTotalBytes: options.nativeMaxTotalBytes,
      });
      const nativeCopy = await copyPlannedNativeOutputs({ plan: nativePlan, workspacePath: this.workspacePath, exportRoot: this.tempDirectory });
      files.push(...nativeCopy.files);
      warnings.push(...nativeCopy.warnings);

      const coverageRecords = buildCoverageRecords({ caseId: this.caseId, jobs, evidence });
      writeFixed("processing/coverage.jsonl", "coverage-1.0.0", coverageRecords.map(serializeCoverage), "coverage");

      // — canonical events, partition by UTC year/month (§9.2)
      const expectedCounts = {};
      // Which facet tables hold rows for this case. Probing once avoids five empty
      // round trips per batch, which is the single largest cost in an export of a
      // case whose events carry no typed facets at all.
      const facetTables = await this._facetTablesWithRows();
      const eventPartitions = asRows(await this.analytics.runAndReadAll(
        `SELECT CAST(year(timestamp_utc) AS INTEGER) AS y, CAST(month(timestamp_utc) AS INTEGER) AS m, COUNT(*)::BIGINT AS n
         FROM forensic_events WHERE case_id = ? GROUP BY 1, 2 ORDER BY (y IS NULL), y, m`,
        [this.caseId],
      ));
      expectedCounts.events = eventPartitions.reduce((total, row) => total + Number(row.n), 0);
      // The Timesketch projection is one fixed-name file per §9.2.
      const timesketchRecords = projections.includes("timesketch-1") ? [] : null;
      for (const partition of eventPartitions) {
        this._checkCancelled();
        const year = partition.y === null || partition.y === undefined ? "unknown" : String(partition.y).padStart(4, "0");
        const month = partition.m === null || partition.m === undefined ? "unknown" : String(partition.m).padStart(2, "0");
        const relativeDir = `data/events/year=${year}/month=${month}`;
        const writer = new PartitionWriter({
          root: this.tempDirectory,
          relativeDir,
          schemaId: "event-1.0.0",
          maxRecords: partMaxRecords,
          maxBytes: partMaxBytes,
          clock: this.clock,
          fsModule: this.fs,
        });
        const unknown = year === "unknown";
        let lastTimestamp = null;
        let lastId = null;
        for (;;) {
          this._checkCancelled();
          const rows = await this._readEventBatch({ unknown, year: partition.y, month: partition.m, lastTimestamp, lastId, batchSize: eventBatchSize });
          if (rows.length === 0) break;
          const facets = await this._readFacets(rows.map((row) => row.record_id), facetTables);
          for (const row of rows) {
            const facetSet = facets.get(row.record_id) || {};
            const serialized = serializeEvent({ ...row, ...facetSet }, { includeRaw: options.includeRawRecords !== false });
            const { record } = redaction.redact(serialized);
            writer.write(record, { recordId: record.record_id, timestamp: record.timestamp.utc });
            if (timesketchRecords) timesketchRecords.push({ record: toTimesketchRecord(record), recordId: record.record_id, timestamp: record.timestamp.utc });
          }
          lastId = rows[rows.length - 1].record_id;
          lastTimestamp = rows[rows.length - 1].timestamp_utc ?? null;
          options.onProgress?.({ phase: "events", partition: relativeDir, written: writer.recordCount });
          if (rows.length < eventBatchSize) break;
        }
        const written = writer.close();
        files.push(...written);
        exportedCounts.events = (exportedCounts.events || 0) + written.reduce((total, file) => total + file.records, 0);
      }
      if (timesketchRecords) {
        files.push(writeJsonlFile({
          root: this.tempDirectory,
          relativePath: "interoperability/timesketch-1/events.jsonl",
          records: timesketchRecords,
          mediaType: "application/x-ndjson",
          fsModule: this.fs,
        }));
      }

      // — artifacts by type
      const artifactTypes = asRows(await this.analytics.runAndReadAll(
        `SELECT artifact_type, COUNT(*)::BIGINT AS n FROM parsed_artifacts WHERE case_id = ? GROUP BY 1 ORDER BY 1`,
        [this.caseId],
      ));
      expectedCounts.artifacts = artifactTypes.reduce((total, row) => total + Number(row.n), 0);
      for (const typeRow of artifactTypes) {
        this._checkCancelled();
        const writer = new PartitionWriter({
          root: this.tempDirectory,
          relativeDir: `data/artifacts/type=${partitionSegment(typeRow.artifact_type)}`,
          schemaId: "artifact-1.0.0",
          maxRecords: partMaxRecords,
          maxBytes: partMaxBytes,
          clock: this.clock,
          fsModule: this.fs,
        });
        let lastId = null;
        for (;;) {
          this._checkCancelled();
          const result = await this.analytics.runAndReadAll(
            `SELECT * FROM parsed_artifacts WHERE case_id = ? AND artifact_type = ? AND artifact_record_id > ?
             ORDER BY artifact_record_id ASC LIMIT ?`,
            [this.caseId, typeRow.artifact_type, lastId ?? "", EVENT_BATCH_SIZE],
          );
          const rows = asRows(result);
          if (rows.length === 0) break;
          for (const row of rows) {
            const { record } = redaction.redact(serializeArtifact(row));
            writer.write(record, { recordId: record.artifact_record_id, timestamp: record.primary_timestamp.utc });
          }
          lastId = rows[rows.length - 1].artifact_record_id;
          if (rows.length < eventBatchSize) break;
        }
        const written = writer.close();
        files.push(...written);
        exportedCounts.artifacts = (exportedCounts.artifacts || 0) + written.reduce((total, file) => total + file.records, 0);
      }

      // — detections with evidence links
      expectedCounts.detections = Number(asRows(await this.analytics.runAndReadAll(
        "SELECT COUNT(*)::BIGINT AS n FROM detection_hits WHERE case_id = ?", [this.caseId],
      ))[0].n);
      {
        const writer = new PartitionWriter({
          root: this.tempDirectory,
          relativeDir: "data/detections",
          schemaId: "detection-1.0.0",
          maxRecords: partMaxRecords,
          maxBytes: partMaxBytes,
          clock: this.clock,
          fsModule: this.fs,
        });
        let lastId = "";
        for (;;) {
          this._checkCancelled();
          const rows = asRows(await this.analytics.runAndReadAll(
            `SELECT dh.*, dr.rule_id AS rule_rule_id, dr.title AS rule_title, dr.level AS rule_level,
                    dr.namespace AS rule_namespace, dr.ruleset_name AS rule_ruleset_name, dr.rule_version AS rule_rule_version
             FROM detection_hits dh
             LEFT JOIN detection_rules dr ON dr.rule_key = dh.rule_key AND dr.rule_sha256 = dh.rule_sha256
             WHERE dh.case_id = ? AND dh.detection_hit_id > ?
             ORDER BY dh.detection_hit_id ASC LIMIT ?`,
            [this.caseId, lastId, EVENT_BATCH_SIZE],
          ));
          if (rows.length === 0) break;
          const links = await this._readDetectionLinks(rows.map((row) => row.detection_hit_id));
          for (const row of rows) {
            const { record } = redaction.redact(serializeDetection({
              hit: row,
              rule: { rule_id: row.rule_rule_id, title: row.rule_title, level: row.rule_level, namespace: row.rule_namespace, ruleset_name: row.rule_ruleset_name, rule_version: row.rule_rule_version },
              links: links.get(row.detection_hit_id) || [],
            }));
            writer.write(record, { recordId: record.detection_hit_id, timestamp: record.timestamp.utc });
          }
          lastId = rows[rows.length - 1].detection_hit_id;
          if (rows.length < eventBatchSize) break;
        }
        const written = writer.close();
        files.push(...written);
        exportedCounts.detections = written.reduce((total, file) => total + file.records, 0);
      }

      // — analyst records (metadata plane, already inside the read snapshot)
      const notes = this.metadataDb.prepare("SELECT * FROM notes WHERE case_id=? ORDER BY created_at_utc, note_id").all(this.caseId);
      const findings = this.metadataDb.prepare("SELECT * FROM findings WHERE case_id=? ORDER BY created_at_utc, finding_id").all(this.caseId);
      const bookmarks = this.metadataDb.prepare("SELECT * FROM bookmarks WHERE case_id=? ORDER BY created_at_utc, bookmark_id").all(this.caseId);
      const tags = this.metadataDb.prepare("SELECT * FROM tags WHERE case_id=? ORDER BY created_at_utc, tag_id").all(this.caseId);
      const tagAssignments = this.metadataDb.prepare(
        `SELECT ta.* FROM tag_assignments ta JOIN tags t ON t.tag_id = ta.tag_id WHERE t.case_id=? ORDER BY ta.tag_id, ta.target_type, ta.target_id`,
      ).all(this.caseId);
      const links = this.metadataDb.prepare("SELECT * FROM record_links WHERE case_id=? ORDER BY created_at_utc, link_id").all(this.caseId);

      const assignmentsByTag = new Map();
      for (const assignment of tagAssignments) {
        const list = assignmentsByTag.get(assignment.tag_id) || [];
        list.push(assignment);
        assignmentsByTag.set(assignment.tag_id, list);
      }
      writeFixed("analyst/notes.jsonl", "analyst-1.0.0", notes.map(serializeNote), "notes");
      writeFixed("analyst/findings.jsonl", "analyst-1.0.0", findings.map(serializeFinding), "findings");
      writeFixed("analyst/bookmarks.jsonl", "analyst-1.0.0", bookmarks.map(serializeBookmark), "bookmarks");
      writeFixed("analyst/tags.jsonl", "analyst-1.0.0", tags.map((tag) => serializeTag(tag, assignmentsByTag.get(tag.tag_id) || [])), "tags");
      {
        const writer = new PartitionWriter({
          root: this.tempDirectory,
          relativeDir: "data/relationships",
          schemaId: "analyst-1.0.0",
          maxRecords: partMaxRecords,
          maxBytes: partMaxBytes,
          clock: this.clock,
          fsModule: this.fs,
        });
        for (const link of links.map(serializeRelationship)) {
          this._checkCancelled();
          const { record } = redaction.redact(link);
          writer.write(record, { recordId: record.link_id, timestamp: record.created_at_utc });
        }
        const written = writer.close();
        files.push(...written);
        exportedCounts.relationships = (exportedCounts.relationships || 0) + written.reduce((total, file) => total + file.records, 0);
      }

      // Every dataset the snapshot produced has an expected count, so a truncated
      // writer shows up as `incomplete` instead of passing silently.
      expectedCounts.notes = notes.length;
      expectedCounts.findings = findings.length;
      expectedCounts.bookmarks = bookmarks.length;
      expectedCounts.tags = tags.length;
      expectedCounts.relationships = links.length;
      expectedCounts.coverage = coverageRecords.length;
      expectedCounts.assets = assets.length;
      expectedCounts.evidence = evidence.length;
      expectedCounts.jobs = jobs.length;
      expectedCounts.tool_executions = executions.length;

      // — schemas travel with the export so a consumer can validate offline
      for (const [sourceName, destination] of SCHEMA_FILES) {
        const content = this.fs.readFileSync(path.join(SCHEMA_DIR, sourceName));
        const written = writeFileHashed({ root: this.tempDirectory, relativePath: destination, content, fsModule: this.fs });
        files.push({ ...written, media_type: MEDIA_TYPE_JSON, schema: null });
      }

      this._checkCancelled();

      const completeness = decideCompleteness({
        coverage: coverageRecords,
        expectedCounts,
        exportedCounts,
        warnings,
      });

      const interoperability = [];
      if (projections.includes("timesketch-1")) {
        const count = files
          .filter((file) => file.path.startsWith("interoperability/timesketch-1/"))
          .reduce((total, file) => total + (file.records || 0), 0);
        interoperability.push({
          projection: TIMESKETCH_PROJECTION.id,
          version: TIMESKETCH_PROJECTION.version,
          target: TIMESKETCH_PROJECTION.target,
          records: count,
          lossy: TIMESKETCH_PROJECTION.lossy,
          network_transfer: false,
          path: "interoperability/timesketch-1",
          enabled: true,
        });
      }
      interoperability.push({
        projection: "dfir-iris-1",
        version: "0",
        target: "DFIR-IRIS (disabled until target schema is version-qualified)",
        records: 0,
        lossy: ["not implemented"],
        network_transfer: false,
        path: null,
        enabled: false,
      });

      const completedAt = this.clock().toISOString();
      const manifest = buildManifest({
        exportId,
        caseId: this.caseId,
        createdAtUtc: completedAt,
        generator: this.generator,
        snapshot: {
          case_revision: snapshot.caseRevision,
          analytics_revision: snapshot.analyticsRevision,
          started_at_utc: startedAt,
          completed_at_utc: completedAt,
          consistent: snapshot.consistent,
          isolation: snapshot.isolation,
        },
        options: {
          includeNativeOutputs: options.includeNativeOutputs === true,
          includeRawRecords: options.includeRawRecords !== false,
          redactionProfile: redaction.profile ? { ...redaction.profile, applied: true } : null,
          projections,
          partMaxRecords,
          partMaxBytes,
        },
        completeness,
        files,
        nativeOutputs: nativePlan.entries,
        interoperability,
      });

      const written = writeManifestAndChecksums({ root: this.tempDirectory, manifest });
      // End the read transaction before touching the ledger: the metadata writes
      // below would otherwise be rolled back with the snapshot.
      await snapshot.close();
      snapshot = null;
      const finalPath = finalizeDirectory({ tempDirectory: this.tempDirectory, finalDirectory: this.finalDirectory });
      this.tempDirectory = null;

      this._finishExport({
        exportId,
        status: "completed",
        snapshot: { caseRevision: manifest.snapshot.case_revision, analyticsRevision: manifest.snapshot.analytics_revision },
        completedAt,
        destinationPath: finalPath,
        manifestSha256: written.manifestSha256,
        rootHash: written.rootHash,
      });

      return {
        exportId,
        directory: finalPath,
        manifest,
        manifestSha256: written.manifestSha256,
        rootHash: written.rootHash,
        fileCount: written.fileCount,
        status: completeness.status,
      };
    } catch (error) {
      const cancelled = error instanceof ExportCancelledError || this.cancelRequested;
      const completedAt = this.clock().toISOString();
      // End the snapshot first: a ledger write inside the read transaction would be
      // rolled back and the run would stay stuck at 'running' forever.
      const revisions = { caseRevision: snapshot?.caseRevision ?? 0, analyticsRevision: snapshot?.analyticsRevision ?? 0 };
      if (snapshot) {
        try { await snapshot.close(); } catch { /* ignore */ }
        snapshot = null;
      }
      // A failed or cancelled run keeps its `.incomplete` directory and never gets
      // a manifest, so nothing downstream can mistake it for a valid export.
      this._finishExport({
        exportId,
        status: cancelled ? "cancelled" : "failed",
        snapshot: revisions,
        completedAt,
        error,
      });
      error.exportId = exportId;
      error.incompleteDirectory = this.tempDirectory;
      error.status = cancelled ? "cancelled" : "failed";
      throw error;
    }
  }

  // ------------------------------------------------------------- DB helpers

  async _readEventBatch({ unknown, year, month, lastTimestamp = null, lastId = null, batchSize }) {
    const filters = ["fe.case_id = ?"];
    const params = [this.caseId];
    if (unknown) {
      filters.push("fe.timestamp_utc IS NULL");
      if (lastId !== null) {
        filters.push("fe.record_id > ?");
        params.push(lastId);
      }
    } else {
      filters.push("fe.timestamp_utc >= make_timestamp(?, ?, 1, 0, 0, 0)");
      params.push(year, month);
      filters.push("fe.timestamp_utc < make_timestamp(?, ?, 1, 0, 0, 0)");
      params.push(month === 12 ? year + 1 : year, month === 12 ? 1 : month + 1);
      // Keyset in the same direction as the ORDER BY. Timestamps are never null
      // inside a known partition, so the tie-break on record_id is sufficient.
      if (lastId !== null) {
        filters.push("(fe.timestamp_utc > ? OR (fe.timestamp_utc = ? AND fe.record_id > ?))");
        params.push(lastTimestamp, lastTimestamp, lastId);
      }
    }
    params.push(batchSize);
    const result = await this.analytics.runAndReadAll(
      `SELECT fe.* FROM forensic_events fe WHERE ${filters.join(" AND ")}
       ORDER BY fe.timestamp_utc ASC NULLS LAST, fe.record_id ASC LIMIT ?`,
      params,
    );
    return asRows(result);
  }

  /**
   * Load typed facets for a batch of records.
   *
   * Read as plain columns and assembled here rather than via to_json(): the
   * exporter must not depend on DuckDB JSON rendering, and every facet column is
   * mapped explicitly so a new column never leaks into the export silently.
   */
  /**
   * Which facet tables have at least one row for this case. One query for all five
   * tables, run once per export.
   */
  async _facetTablesWithRows() {
    const specs = [
      ["process_facets", "process_facet"],
      ["file_facets", "file_facet"],
      ["network_facets", "network_facet"],
      ["registry_facets", "registry_facet"],
      ["authentication_facets", "authentication_facet"],
    ];
    const present = new Set();
    try {
      const select = specs.map(([table]) => `EXISTS (SELECT 1 FROM ${table} t JOIN forensic_events fe ON fe.record_id = t.record_id WHERE fe.case_id = ?) AS ${table}`);
      const rows = asRows(await this.analytics.runAndReadAll(`SELECT ${select.join(", ")}`, new Array(specs.length).fill(this.caseId)));
      const row = rows[0] || {};
      for (const [table] of specs) {
        const value = row[table];
        if (value === true || value === 1 || value === 1n || value === "1") present.add(table);
      }
    } catch {
      // If the probe fails, query everything: correctness over speed.
      return null;
    }
    return present;
  }

  async _readFacets(recordIds, tableFilter = null) {
    const facets = new Map();
    if (recordIds.length === 0) return facets;
    const placeholders = quoteIdentPlaceholders(recordIds.length);
    const tables = [
      {
        table: "process_facets",
        key: "process_facet",
        columns: ["process_id", "parent_process_id", "process_guid", "parent_guid", "image", "command_line", "working_directory", "integrity_level"],
        json: ["hashes_json:hashes"],
      },
      {
        table: "file_facets",
        key: "file_facet",
        columns: ["path", "file_name", "extension", "size_bytes", "file_reference", "operation", "entropy"],
        json: ["hashes_json:hashes"],
      },
      {
        table: "network_facets",
        key: "network_facet",
        columns: ["direction", "protocol", "source_ip", "source_port", "destination_ip", "destination_port", "destination_hostname"],
        json: [],
      },
      {
        table: "registry_facets",
        key: "registry_facet",
        columns: ["hive", "key_path", "value_name", "value_type", "value_data"],
        json: [],
      },
      {
        table: "authentication_facets",
        key: "authentication_facet",
        columns: ["logon_id", "logon_type", "source_account", "target_account", "source_host", "target_host", "source_ip"],
        json: [],
      },
    ];
    for (const spec of tables) {
      if (tableFilter && !tableFilter.has(spec.table)) continue;
      const select = ["record_id", ...spec.columns];
      for (const mapping of spec.json) {
        const [column, alias] = mapping.split(":");
        select.push(`${column} AS ${alias}`);
      }
      const rows = asRows(await this.analytics.runAndReadAll(
        `SELECT ${select.join(", ")} FROM ${spec.table} WHERE record_id IN (${placeholders})`,
        recordIds,
      ));
      for (const row of rows) {
        const entry = facets.get(row.record_id) || {};
        const facet = {};
        for (const column of spec.columns) facet[column] = row[column] ?? null;
        for (const mapping of spec.json) {
          const [column, alias] = mapping.split(":");
          let parsed = row[alias];
          if (typeof parsed === "string") {
            try { parsed = JSON.parse(parsed); } catch { /* keep the raw string */ }
          }
          facet[alias] = parsed ?? null;
          void column;
        }
        entry[spec.key] = facet;
        facets.set(row.record_id, entry);
      }
    }
    return facets;
  }

  async _readDetectionLinks(hitIds) {
    const links = new Map();
    if (hitIds.length === 0) return links;
    const rows = asRows(await this.analytics.runAndReadAll(
      `SELECT detection_hit_id, record_type, record_id, relationship FROM detection_evidence
       WHERE detection_hit_id IN (${quoteIdentPlaceholders(hitIds.length)})`,
      hitIds,
    ));
    for (const row of rows) {
      const list = links.get(row.detection_hit_id) || [];
      list.push(row);
      links.set(row.detection_hit_id, list);
    }
    return links;
  }
}

module.exports = { Stage3Exporter, EVENT_BATCH_SIZE, SCHEMA_FILES };
