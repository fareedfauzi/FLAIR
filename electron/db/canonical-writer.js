/**
 * FLAIR-P4-001 / P4-011 — writer for the canonical investigation plane.
 *
 * The schema alone is inert: until imports write canonical rows, the case-wide
 * query service has nothing to read. This module is the single writer adapter and
 * it is deliberately idempotent:
 *
 *  - `record_id` is derived with sourceRecordId() from (case, evidence, parser,
 *    native record key), so re-importing the same evidence produces the same id
 *    instead of a second event.
 *  - Every insert is `ON CONFLICT ... DO NOTHING RETURNING <pk>`: an existing row
 *    reports `inserted: false` and the caller keeps the original id. Re-running an
 *    import is therefore safe and never duplicates a detection.
 *  - Detection hits dedupe on (tool_execution_id, native_hit_key), not on rule id:
 *    Hayabusa and Chainsaw matching one event stay two hits on one event
 *    (docs/FLAIR_DATA_MODEL.md §6).
 *  - Facets are replaced per record, because a parser rewrite for the same native
 *    record should correct the facet rather than leave a stale half.
 */

const { sourceRecordId, uuidV5, FLAIR_RECORD_NAMESPACE } = require("../normalize/provenance");

function stableId(...parts) {
  return uuidV5(FLAIR_RECORD_NAMESPACE, parts.map((part) => String(part)).join("\n"));
}

const FACET_COLUMNS = Object.freeze({
  process_facets: ["process_id", "parent_process_id", "process_guid", "parent_guid", "image", "command_line", "working_directory", "integrity_level", "hashes_json"],
  file_facets: ["path", "file_name", "extension", "size_bytes", "file_reference", "operation", "hashes_json", "entropy"],
  network_facets: ["direction", "protocol", "source_ip", "source_port", "destination_ip", "destination_port", "destination_hostname"],
  registry_facets: ["hive", "key_path", "value_name", "value_type", "value_data"],
  authentication_facets: ["logon_id", "logon_type", "source_account", "target_account", "source_host", "target_host", "source_ip"],
});

class CanonicalWriterError extends Error {
  constructor(message) {
    super(message);
    this.name = "CanonicalWriterError";
    this.code = "E_CANONICAL_WRITE";
  }
}

function requireField(value, field) {
  if (value === undefined || value === null || value === "") throw new CanonicalWriterError(`${field} is required`);
  return value;
}

function jsonOrNull(value) {
  if (value === undefined || value === null) return null;
  return typeof value === "string" ? value : JSON.stringify(value);
}

class CanonicalWriter {
  /**
   * @param {object} options
   * @param {() => Promise<object>|object} options.connect a DuckDB connection that has
   *        already had migrateAnalytics() applied
   */
  constructor({ connect, caseId, now = () => new Date().toISOString() }) {
    if (typeof connect !== "function") throw new Error("CanonicalWriter needs a connect() that returns a DuckDB connection");
    if (!caseId) throw new Error("CanonicalWriter needs a caseId");
    this.connect = connect;
    this.caseId = caseId;
    this.now = now;
  }

  async connection() {
    if (!this._connection) this._connection = await this.connect();
    return this._connection;
  }

  async rows(sql, params = []) {
    const connection = await this.connection();
    const result = await connection.runAndReadAll(sql, params);
    const rows = typeof result.getRowObjects === "function" ? result.getRowObjects() : result;
    return rows || [];
  }

  /**
   * Writes one canonical event. Returns the id to use for facets/detections plus
   * whether this call actually created the row.
   */
  async writeEvent(event = {}) {
    const evidenceId = requireField(event.evidenceId, "evidenceId");
    const parserId = requireField(event.parserId, "parserId");
    const sourceRecordKey = requireField(event.sourceRecordKey, "sourceRecordKey");
    const importBatchId = requireField(event.importBatchId, "importBatchId");
    const timestampStatus = event.timestampStatus ?? (event.timestampUtc ? "parsed" : "missing");
    if (!["parsed", "missing", "invalid", "ambiguous", "derived"].includes(timestampStatus)) {
      throw new CanonicalWriterError(`timestampStatus "${timestampStatus}" is not one of parsed/missing/invalid/ambiguous/derived`);
    }
    if (timestampStatus === "parsed" && !event.timestampUtc) {
      throw new CanonicalWriterError("a parsed timestamp requires timestampUtc");
    }

    const recordId = event.recordId || sourceRecordId({
      caseId: this.caseId,
      evidenceId,
      parserId,
      parserIdentityVersion: String(event.parserIdentityVersion ?? event.parserVersion ?? "1"),
      sourceRecordKey,
    });

    const inserted = await this.rows(
      `INSERT INTO forensic_events(
         record_id, case_id, asset_id, evidence_id, collection_id, import_batch_id, tool_execution_id, native_output_id,
         timestamp_utc, timestamp_original, timezone_original, timestamp_precision, timestamp_status,
         category, action, outcome, source_product, source_provider, source_channel, source_event_code,
         severity, user_name, computer_name, message, summary, source_locator, source_record_key,
         parser_id, parser_version, raw_record_json, created_at_utc)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (evidence_id, parser_id, source_record_key) DO NOTHING
       RETURNING record_id`,
      [
        recordId, this.caseId, event.assetId ?? null, evidenceId, event.collectionId ?? null, importBatchId,
        event.toolExecutionId ?? null, event.nativeOutputId ?? null,
        event.timestampUtc ?? null, event.timestampOriginal ?? null, event.timezoneOriginal ?? null,
        event.timestampPrecision ?? null, timestampStatus,
        requireField(event.category, "category"), event.action ?? null, event.outcome ?? null,
        event.sourceProduct ?? null, event.sourceProvider ?? null, event.sourceChannel ?? null, event.sourceEventCode ?? null,
        event.severity ?? null, event.userName ?? null, event.computerName ?? null, event.message ?? null, event.summary ?? null,
        requireField(event.sourceLocator, "sourceLocator"), sourceRecordKey,
        parserId, String(event.parserVersion ?? "1"), jsonOrNull(event.rawRecord), this.now(),
      ],
    );
    if (inserted.length) return { recordId, inserted: true };

    const existing = await this.rows(
      `SELECT record_id FROM forensic_events WHERE evidence_id = ? AND parser_id = ? AND source_record_key = ?`,
      [evidenceId, parserId, sourceRecordKey],
    );
    return { recordId: existing[0]?.record_id ?? recordId, inserted: false };
  }

  /**
   * Replaces the typed facet rows for a record. A facet whose keys are all empty is
   * skipped instead of stored as an all-NULL row.
   */
  async writeFacets(recordId, facets = {}) {
    requireField(recordId, "recordId");
    const written = [];
    for (const [kind, values] of Object.entries(facets)) {
      if (!values) continue;
      const table = FACET_COLUMNS[kind] ? `${kind}_facets` : FACET_COLUMNS[`${kind}_facets`] ? `${kind}_facets` : null;
      if (!table) throw new CanonicalWriterError(`unknown facet "${kind}"`);
      const columns = FACET_COLUMNS[table];
      const present = columns.filter((column) => values[column] !== undefined && values[column] !== null);
      if (!present.length) continue;
      await this.rows(`DELETE FROM ${table} WHERE record_id = ?`, [recordId]);
      await this.rows(
        `INSERT INTO ${table}(record_id, ${present.join(", ")}) VALUES (?, ${present.map(() => "?").join(", ")})`,
        [recordId, ...present.map((column) => (column.endsWith("_json") ? jsonOrNull(values[column]) : values[column]))],
      );
      written.push(table);
    }
    return written;
  }

  async writeParsedArtifact(artifact = {}) {
    const evidenceId = requireField(artifact.evidenceId, "evidenceId");
    const parserId = requireField(artifact.parserId, "parserId");
    const sourceRecordKey = requireField(artifact.sourceRecordKey, "sourceRecordKey");
    const recordId = artifact.recordId || sourceRecordId({
      caseId: this.caseId,
      evidenceId,
      parserId,
      parserIdentityVersion: String(artifact.parserIdentityVersion ?? artifact.parserVersion ?? "1"),
      sourceRecordKey,
    });
    const inserted = await this.rows(
      `INSERT INTO parsed_artifacts(
         artifact_record_id, case_id, asset_id, evidence_id, import_batch_id, artifact_type, artifact_schema_version,
         primary_timestamp_utc, source_locator, parser_id, parser_version, payload_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (artifact_record_id) DO NOTHING
       RETURNING artifact_record_id`,
      [
        recordId, this.caseId, artifact.assetId ?? null, evidenceId, requireField(artifact.importBatchId, "importBatchId"),
        requireField(artifact.artifactType, "artifactType"), String(artifact.artifactSchemaVersion ?? "1"),
        artifact.primaryTimestampUtc ?? null, requireField(artifact.sourceLocator, "sourceLocator"),
        parserId, String(artifact.parserVersion ?? "1"), jsonOrNull(artifact.payload ?? {}),
      ],
    );
    return { recordId, inserted: Boolean(inserted.length) };
  }

  async writeDetectionRule(rule = {}) {
    const ruleKey = requireField(rule.ruleKey, "ruleKey");
    const ruleSha256 = requireField(rule.ruleSha256, "ruleSha256");
    const inserted = await this.rows(
      `INSERT INTO detection_rules(rule_key, rule_sha256, rule_id, title, namespace, ruleset_name, rule_version, level, status, author, tags_json, source_uri)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (rule_key, rule_sha256) DO NOTHING
       RETURNING rule_key`,
      [
        ruleKey, ruleSha256, rule.ruleId ?? null, requireField(rule.title, "title"), rule.namespace ?? null,
        rule.rulesetName ?? null, rule.ruleVersion ?? null, rule.level ?? null, rule.status ?? null,
        rule.author ?? null, jsonOrNull(rule.tags), rule.sourceUri ?? null,
      ],
    );
    return { ruleKey, ruleSha256, inserted: Boolean(inserted.length) };
  }

  /**
   * One detection hit = one (tool execution, native hit) pair. Two tools that match
   * the same event are two hits pointing at one event.
   */
  async writeDetectionHit(hit = {}) {
    const toolExecutionId = requireField(hit.toolExecutionId, "toolExecutionId");
    const nativeHitKey = requireField(hit.nativeHitKey, "nativeHitKey");
    requireField(hit.title, "title");
    const detectionHitId = hit.detectionHitId || stableId("detection-hit", this.caseId, toolExecutionId, nativeHitKey);
    const ruleKey = requireField(hit.ruleKey, "ruleKey");
    const ruleSha256 = requireField(hit.ruleSha256, "ruleSha256");
    const inserted = await this.rows(
      `INSERT INTO detection_hits(
         detection_hit_id, case_id, asset_id, evidence_id, tool_execution_id, native_output_id, rule_key, rule_sha256,
         timestamp_utc, severity, title, source_locator, native_hit_key, details_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (tool_execution_id, native_hit_key) DO NOTHING
       RETURNING detection_hit_id`,
      [
        detectionHitId, this.caseId, hit.assetId ?? null, hit.evidenceId ?? null, toolExecutionId,
        hit.nativeOutputId ?? null, ruleKey, ruleSha256, hit.timestampUtc ?? null, hit.severity ?? null,
        hit.title, requireField(hit.sourceLocator, "sourceLocator"), nativeHitKey, jsonOrNull(hit.details),
      ],
    );
    if (inserted.length) return { detectionHitId, inserted: true };
    const existing = await this.rows(
      `SELECT detection_hit_id FROM detection_hits WHERE tool_execution_id = ? AND native_hit_key = ?`,
      [toolExecutionId, nativeHitKey],
    );
    return { detectionHitId: existing[0]?.detection_hit_id ?? detectionHitId, inserted: false };
  }

  async linkDetectionEvidence({ detectionHitId, recordType, recordId, relationship = "supports", matchDetail = null } = {}) {
    requireField(detectionHitId, "detectionHitId");
    const inserted = await this.rows(
      `INSERT INTO detection_evidence(detection_hit_id, record_type, record_id, relationship, match_detail_json)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT (detection_hit_id, record_type, record_id, relationship) DO NOTHING
       RETURNING record_id`,
      [detectionHitId, requireField(recordType, "recordType"), requireField(recordId, "recordId"), relationship, jsonOrNull(matchDetail)],
    );
    return { inserted: Boolean(inserted.length) };
  }

  async recordObservation({ recordId, importBatchId, nativeOutputId = null } = {}) {
    const inserted = await this.rows(
      `INSERT INTO record_observations(record_id, import_batch_id, native_output_id, observed_at_utc)
       VALUES (?, ?, ?, ?)
       ON CONFLICT (record_id, import_batch_id) DO NOTHING
       RETURNING record_id`,
      [requireField(recordId, "recordId"), requireField(importBatchId, "importBatchId"), nativeOutputId, this.now()],
    );
    return { inserted: Boolean(inserted.length) };
  }

  // ------------------------------------------------------- P4-011 logon graph

  /**
   * Rebuilds the authentication graph for the case from canonical events.
   *
   * The graph is materialized rather than incrementally patched: a re-import or a
   * corrected parser would otherwise leave phantom edges behind. `algorithmVersion`
   * and `parameters` are stored on every edge so an analyst can tell which build
   * produced the graph they are looking at.
   */
  async rebuildAuthenticationGraph({ algorithmVersion = "1", parameters = {}, minEvents = 1 } = {}) {
    const params = { ...parameters, minEvents };
    const parametersJson = JSON.stringify(params);
    const startedAt = this.now();

    await this.rows(`DELETE FROM authentication_edge_events WHERE auth_edge_id IN (SELECT auth_edge_id FROM authentication_edges WHERE case_id = ?)`, [this.caseId]);
    await this.rows(`DELETE FROM authentication_edges WHERE case_id = ?`, [this.caseId]);
    await this.rows(`DELETE FROM authentication_entities WHERE case_id = ?`, [this.caseId]);

    // Accounts and hosts come from both sides of a logon: a target account that was
    // never a source still belongs on the graph.
    await this.rows(
      `WITH occurrences AS (
         SELECT 'account' AS entity_type, f.source_account AS value, e.asset_id, e.timestamp_utc
         FROM authentication_facets f JOIN forensic_events e ON e.record_id = f.record_id
         WHERE e.case_id = ? AND f.source_account IS NOT NULL AND f.source_account <> ''
         UNION ALL
         SELECT 'account', f.target_account, e.asset_id, e.timestamp_utc
         FROM authentication_facets f JOIN forensic_events e ON e.record_id = f.record_id
         WHERE e.case_id = ? AND f.target_account IS NOT NULL AND f.target_account <> ''
         UNION ALL
         SELECT 'host', f.source_host, e.asset_id, e.timestamp_utc
         FROM authentication_facets f JOIN forensic_events e ON e.record_id = f.record_id
         WHERE e.case_id = ? AND f.source_host IS NOT NULL AND f.source_host <> ''
         UNION ALL
         SELECT 'host', f.target_host, e.asset_id, e.timestamp_utc
         FROM authentication_facets f JOIN forensic_events e ON e.record_id = f.record_id
         WHERE e.case_id = ? AND f.target_host IS NOT NULL AND f.target_host <> ''
       )
       INSERT INTO authentication_entities(auth_entity_id, case_id, entity_type, normalized_value, display_value, asset_id, first_seen_utc, last_seen_utc)
       SELECT (CASE entity_type WHEN 'account' THEN 'acct:' ELSE 'host:' END) || lower(value), ?,
              entity_type, lower(value), min(value), min(asset_id), min(timestamp_utc), max(timestamp_utc)
       FROM occurrences GROUP BY 1, entity_type, lower(value)`,
      [this.caseId, this.caseId, this.caseId, this.caseId, this.caseId],
    );

    const signedIn = await this.rows(
      `INSERT INTO authentication_edges(
         auth_edge_id, case_id, source_entity_id, target_entity_id, edge_type, first_seen_utc, last_seen_utc,
         event_count, success_count, failure_count, algorithm_version, parameters_json)
       SELECT 'edge:acct->host:' || lower(f.source_account) || '->' || lower(f.target_host), ?,
              'acct:' || lower(f.source_account), 'host:' || lower(f.target_host), 'account_logged_on_host',
              min(e.timestamp_utc), max(e.timestamp_utc), count(*),
              count(*) FILTER (WHERE e.outcome IS NULL OR lower(e.outcome) IN ('success', 'ok', 'succeeded')),
              count(*) FILTER (WHERE lower(e.outcome) IN ('failure', 'failed', 'denied')),
              ?, ?
       FROM authentication_facets f JOIN forensic_events e ON e.record_id = f.record_id
       WHERE e.case_id = ? AND f.source_account IS NOT NULL AND f.source_account <> ''
             AND f.target_host IS NOT NULL AND f.target_host <> ''
       GROUP BY lower(f.source_account), lower(f.target_host)
       HAVING count(*) >= ?
       RETURNING auth_edge_id`,
      [this.caseId, algorithmVersion, parametersJson, this.caseId, minEvents],
    );

    const remote = await this.rows(
      `INSERT INTO authentication_edges(
         auth_edge_id, case_id, source_entity_id, target_entity_id, edge_type, first_seen_utc, last_seen_utc,
         event_count, success_count, failure_count, algorithm_version, parameters_json)
       SELECT 'edge:host->acct:' || lower(f.source_host) || '->' || lower(f.target_account), ?,
              'host:' || lower(f.source_host), 'acct:' || lower(f.target_account), 'host_authenticated_as_account',
              min(e.timestamp_utc), max(e.timestamp_utc), count(*),
              count(*) FILTER (WHERE e.outcome IS NULL OR lower(e.outcome) IN ('success', 'ok', 'succeeded')),
              count(*) FILTER (WHERE lower(e.outcome) IN ('failure', 'failed', 'denied')),
              ?, ?
       FROM authentication_facets f JOIN forensic_events e ON e.record_id = f.record_id
       WHERE e.case_id = ? AND f.target_account IS NOT NULL AND f.target_account <> ''
             AND f.source_host IS NOT NULL AND f.source_host <> ''
       GROUP BY lower(f.source_host), lower(f.target_account)
       HAVING count(*) >= ?
       RETURNING auth_edge_id`,
      [this.caseId, algorithmVersion, parametersJson, this.caseId, minEvents],
    );

    // Edge → supporting event membership, so every graph edge is one pivot from its logs.
    await this.rows(
      `INSERT INTO authentication_edge_events(auth_edge_id, record_id, relationship)
       SELECT 'edge:acct->host:' || lower(f.source_account) || '->' || lower(f.target_host), f.record_id, 'supports'
       FROM authentication_facets f JOIN forensic_events e ON e.record_id = f.record_id
       WHERE e.case_id = ? AND f.source_account IS NOT NULL AND f.source_account <> ''
             AND f.target_host IS NOT NULL AND f.target_host <> ''
       ON CONFLICT (auth_edge_id, record_id, relationship) DO NOTHING`,
      [this.caseId],
    );
    await this.rows(
      `INSERT INTO authentication_edge_events(auth_edge_id, record_id, relationship)
       SELECT 'edge:host->acct:' || lower(f.source_host) || '->' || lower(f.target_account), f.record_id, 'supports'
       FROM authentication_facets f JOIN forensic_events e ON e.record_id = f.record_id
       WHERE e.case_id = ? AND f.target_account IS NOT NULL AND f.target_account <> ''
             AND f.source_host IS NOT NULL AND f.source_host <> ''
       ON CONFLICT (auth_edge_id, record_id, relationship) DO NOTHING`,
      [this.caseId],
    );

    const entities = await this.rows(`SELECT COUNT(*) AS c FROM authentication_entities WHERE case_id = ?`, [this.caseId]);
    const edges = await this.rows(`SELECT COUNT(*) AS c FROM authentication_edges WHERE case_id = ?`, [this.caseId]);
    return {
      caseId: this.caseId,
      algorithmVersion,
      parameters: params,
      startedAtUtc: startedAt,
      entityCount: Number(entities[0]?.c ?? 0),
      edgeCount: Number(edges[0]?.c ?? 0),
      signedInEdges: signedIn.length,
      remoteEdges: remote.length,
    };
  }

  close() {
    this._connection = null;
  }
  /**
   * FLAIR-P5-001: bump the analytics-plane revision for this case.
   *
   * The Stage 3 exporter records this revision in the manifest so a later reader
   * can tell whether two exports came from the same analytics state. Every write
   * path that changes canonical records must call it; the counter is monotonic and
   * never reset by a rebuild.
   */
  async bumpCaseRevision(delta = 1) {
    const connection = await this.connection();
    await connection.run(
      `INSERT INTO case_state(case_id, revision, updated_at_utc) VALUES (?, ?, current_timestamp)
       ON CONFLICT(case_id) DO UPDATE SET revision = case_state.revision + ?, updated_at_utc = current_timestamp`,
      [this.caseId, Number(delta) || 1, Number(delta) || 1],
    );
    const rows = await this.rows("SELECT revision FROM case_state WHERE case_id = ?", [this.caseId]);
    return Number(rows[0]?.revision ?? 0);
  }

  async caseRevision() {
    const rows = await this.rows("SELECT revision FROM case_state WHERE case_id = ?", [this.caseId]);
    return Number(rows[0]?.revision ?? 0);
  }
}

module.exports = { CanonicalWriter, CanonicalWriterError, stableId, FACET_COLUMNS };
