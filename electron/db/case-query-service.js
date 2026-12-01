/**
 * FLAIR-P4-002 — case-wide canonical query service.
 *
 * The renderer never sends SQL. It sends a *query specification*: a small,
 * whitelisted object of filters/sort/paging. This module compiles that spec into
 * SQL against the canonical `forensic_events` envelope (docs/FLAIR_DATA_MODEL.md
 * §5) and streams bounded pages back.
 *
 * Contract notes (load-bearing):
 *  - Unknown spec keys are rejected, never ignored. A typo in the renderer must
 *    not silently widen an investigation query.
 *  - Paging is keyset based: the cursor is the last row's
 *    (timestamp_utc, record_id). OFFSET paging over millions of rows is not used
 *    anywhere here; deep pages cost the same as the first page.
 *  - A page never exceeds MAX_PAGE_SIZE rows, and the service asks for exactly
 *    one row more than requested so `hasMore` is authoritative instead of a
 *    COUNT(*) over the whole case.
 *  - Timestamps that are missing/invalid stay NULL (NULLS LAST) instead of being
 *    coerced to epoch zero. Cursors over the NULL tail still page correctly.
 *  - Cancellation is cooperative and idempotent: a cancelled token also calls
 *    DuckDB's interrupt() so an in-flight aggregation stops promptly.
 */
const { dbg } = require("../logger");

const PAGE_SIZE_DEFAULT = 500;
const PAGE_SIZE_MAX = 5000;
const FACET_LIMIT_DEFAULT = 50;

class QuerySpecError extends Error {
  constructor(message) {
    super(message);
    this.name = "QuerySpecError";
    this.code = "E_QUERY_SPEC";
  }
}

// Canonical envelope columns the renderer may filter/sort/group on.
const FILTER_FIELDS = Object.freeze({
  record_id: "e.record_id",
  asset_id: "e.asset_id",
  evidence_id: "e.evidence_id",
  collection_id: "e.collection_id",
  import_batch_id: "e.import_batch_id",
  category: "e.category",
  action: "e.action",
  outcome: "e.outcome",
  severity: "e.severity",
  computer_name: "e.computer_name",
  user_name: "e.user_name",
  source_product: "e.source_product",
  source_provider: "e.source_provider",
  source_channel: "e.source_channel",
  source_event_code: "e.source_event_code",
  parser_id: "e.parser_id",
  timestamp_status: "e.timestamp_status",
  timestamp_utc: "e.timestamp_utc",
});

// Facet tables are filtered through EXISTS so a record without a facet row is
// excluded rather than multiplied by a join.
const FACET_FILTERS = Object.freeze({
  "process.image": { table: "process_facets", column: "image" },
  "process.command_line": { table: "process_facets", column: "command_line" },
  "process.process_id": { table: "process_facets", column: "process_id" },
  "file.path": { table: "file_facets", column: "path" },
  "file.file_name": { table: "file_facets", column: "file_name" },
  "file.extension": { table: "file_facets", column: "extension" },
  "network.destination_ip": { table: "network_facets", column: "destination_ip" },
  "network.destination_port": { table: "network_facets", column: "destination_port" },
  "network.source_ip": { table: "network_facets", column: "source_ip" },
  "registry.key_path": { table: "registry_facets", column: "key_path" },
  "registry.value_name": { table: "registry_facets", column: "value_name" },
  "authentication.source_account": { table: "authentication_facets", column: "source_account" },
  "authentication.target_account": { table: "authentication_facets", column: "target_account" },
  "authentication.source_host": { table: "authentication_facets", column: "source_host" },
  "authentication.target_host": { table: "authentication_facets", column: "target_host" },
  "authentication.logon_type": { table: "authentication_facets", column: "logon_type" },
});

const OPERATORS = Object.freeze(["eq", "ne", "in", "prefix", "contains", "gte", "lte", "is_null", "not_null"]);

const SORT_FIELDS = Object.freeze({
  timestamp_utc: "e.timestamp_utc",
  record_id: "e.record_id",
  category: "e.category",
  severity: "e.severity",
  computer_name: "e.computer_name",
  user_name: "e.user_name",
});

const SELECTED_COLUMNS = `
  e.record_id, e.timestamp_utc, e.timestamp_status, e.category, e.action, e.outcome,
  e.severity, e.computer_name, e.user_name, e.asset_id, e.evidence_id, e.collection_id,
  e.source_product, e.source_channel, e.source_event_code, e.summary, e.message,
  e.parser_id, e.parser_version, e.source_locator, e.native_output_id, e.import_batch_id
`;

const SPEC_KEYS = Object.freeze(["filters", "search", "after", "limit", "sort", "sortDirection", "facets", "countTotal", "assetIds", "evidenceIds", "categories"]);

function rejectUnknownKeys(spec, allowed = SPEC_KEYS, where = "query") {
  if (spec === null || typeof spec !== "object" || Array.isArray(spec)) {
    throw new QuerySpecError(`${where} must be an object`);
  }
  for (const key of Object.keys(spec)) {
    if (!allowed.includes(key)) throw new QuerySpecError(`${where} does not accept "${key}"`);
  }
}

function coerceScalar(value, field) {
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return value;
  throw new QuerySpecError(`filter "${field}" needs a string, number or boolean value`);
}

function escapeLike(value) {
  return String(value).replace(/[\\%_]/g, (match) => `\\${match}`);
}

function encodeCursor(row) {
  const payload = { t: row.timestamp_utc ?? null, r: row.record_id };
  return Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
}

/**
 * DuckDB's node API hands TIMESTAMP back as BigInt microseconds since the Unix
 * epoch and COUNT(*) back as BigInt too. Both leak into JSON.stringify, so every
 * result row is normalized at one boundary: *_utc columns become ISO-8601 strings
 * (microsecond precision preserved), other integers become JS numbers.
 */
function toIsoTimestamp(value) {
  const micros = typeof value === "object" && value !== null && typeof value.micros === "bigint"
    ? value.micros
    : typeof value === "bigint"
      ? value
      : BigInt(Math.trunc(Number(value)));
  const millis = micros / 1000n;
  const remainder = micros % 1000n;
  const iso = new Date(Number(millis)).toISOString();
  if (remainder === 0n) return iso;
  return `${iso.slice(0, -1)}${String(remainder).padStart(3, "0")}Z`;
}

function normalizeResultRows(rows) {
  return (rows || []).map((row) => {
    const out = {};
    for (const [key, value] of Object.entries(row)) {
      if (value !== null && typeof value === "object" && typeof value.micros === "bigint") {
        // DuckDBTimestampValue
        out[key] = toIsoTimestamp(value);
      } else if (typeof value === "bigint") {
        out[key] = /_utc$/.test(key) ? toIsoTimestamp(value) : Number(value);
      } else if (value instanceof Date) {
        out[key] = value.toISOString();
      } else if (Buffer.isBuffer(value)) {
        out[key] = value.toString("utf8");
      } else {
        out[key] = value;
      }
    }
    return out;
  });
}

function decodeCursor(cursor) {
  if (cursor === null || cursor === undefined || cursor === "") return null;
  if (typeof cursor !== "string") throw new QuerySpecError("cursor must be an opaque string");
  let parsed;
  try {
    parsed = JSON.parse(Buffer.from(cursor, "base64url").toString("utf8"));
  } catch {
    throw new QuerySpecError("cursor is not a valid page cursor");
  }
  if (!parsed || typeof parsed.r !== "string" || !parsed.r) throw new QuerySpecError("cursor is missing its record id");
  if (parsed.t !== null && typeof parsed.t !== "string" && typeof parsed.t !== "number") {
    throw new QuerySpecError("cursor has an invalid timestamp");
  }
  return { timestamp: parsed.t ?? null, recordId: parsed.r };
}

/**
 * Compiles the renderer's query spec into { sql, params, limit }.
 * Exported for unit tests: the spec→SQL boundary is the security boundary.
 */
function compileFilter(filter, field) {
  if (filter === null || typeof filter !== "object" || Array.isArray(filter)) {
    throw new QuerySpecError(`filter "${field}" must be an object like { op: "eq", value: ... }`);
  }
  const op = filter.op || "eq";
  if (!OPERATORS.includes(op)) throw new QuerySpecError(`filter "${field}" uses unsupported op "${op}"`);
  const params = [];
  const value = filter.value;
  if (op === "is_null" || op === "not_null") {
    return { sql: op === "is_null" ? "IS NULL" : "IS NOT NULL", params };
  }
  if (op === "in") {
    if (!Array.isArray(value) || value.length === 0) throw new QuerySpecError(`filter "${field}" with op "in" needs a non-empty array`);
    if (value.length > 1000) throw new QuerySpecError(`filter "${field}" accepts at most 1000 values`);
    for (const item of value) params.push(coerceScalar(item, field));
    return { sql: `IN (${value.map(() => "?").join(", ")})`, params };
  }
  if (op === "contains" || op === "prefix") {
    const scalar = coerceScalar(value, field);
    const needle = op === "contains" ? `%${escapeLike(scalar)}%` : `${escapeLike(scalar)}%`;
    return { sql: `ILIKE ? ESCAPE '\\'`, params: [needle] };
  }
  const scalar = coerceScalar(value, field);
  if (op === "eq") return { sql: "= ?", params: [scalar] };
  if (op === "ne") return { sql: "IS DISTINCT FROM ?", params: [scalar] };
  if (op === "gte") return { sql: ">= ?", params: [scalar] };
  return { sql: "<= ?", params: [scalar] };
}

function compileWhere(spec, caseId) {
  const clauses = ["e.case_id = ?"];
  const params = [caseId];

  const addFieldFilter = (field, filter) => {
    const column = FILTER_FIELDS[field];
    if (column) {
      const compiled = compileFilter(filter, field);
      clauses.push(`${column} ${compiled.sql}`);
      params.push(...compiled.params);
      return;
    }
    const facet = FACET_FILTERS[field];
    if (facet) {
      const compiled = compileFilter(filter, field);
      clauses.push(`EXISTS (SELECT 1 FROM ${facet.table} f WHERE f.record_id = e.record_id AND f.${facet.column} ${compiled.sql})`);
      params.push(...compiled.params);
      return;
    }
    throw new QuerySpecError(`unknown filter field "${field}"`);
  };

  const filters = spec.filters ?? {};
  if (typeof filters !== "object" || Array.isArray(filters)) throw new QuerySpecError("filters must be an object");

  for (const [field, filter] of Object.entries(filters)) {
    if (Array.isArray(filter)) {
      // Convenience form: { computer_name: ["WS01","WS02"] } means IN.
      addFieldFilter(field, { op: "in", value: filter });
    } else if (filter === null || typeof filter !== "object") {
      // Convenience form: { computer_name: "WS01" } means eq.
      addFieldFilter(field, { op: "eq", value: filter });
    } else {
      addFieldFilter(field, filter);
    }
  }

  if (spec.assetIds !== undefined) addFieldFilter("asset_id", { op: "in", value: spec.assetIds });
  if (spec.evidenceIds !== undefined) addFieldFilter("evidence_id", { op: "in", value: spec.evidenceIds });
  if (spec.categories !== undefined) addFieldFilter("category", { op: "in", value: spec.categories });

  if (spec.search !== undefined && spec.search !== null && spec.search !== "") {
    if (typeof spec.search !== "string") throw new QuerySpecError("search must be a string");
    if (spec.search.length > 512) throw new QuerySpecError("search is limited to 512 characters");
    const needle = `%${escapeLike(spec.search)}%`;
    clauses.push(`(e.message ILIKE ? ESCAPE '\\' OR e.summary ILIKE ? ESCAPE '\\' OR e.computer_name ILIKE ? ESCAPE '\\' OR e.user_name ILIKE ? ESCAPE '\\')`);
    params.push(needle, needle, needle, needle);
  }

  return { sql: clauses.join(" AND "), params };
}

function compileOrder(sort, sortDirection) {
  const field = sort ?? "timestamp_utc";
  const column = SORT_FIELDS[field];
  if (!column) throw new QuerySpecError(`cannot sort by "${field}"`);
  const direction = String(sortDirection ?? "asc").toLowerCase() === "desc" ? "DESC" : "ASC";
  // record_id is always the tiebreaker so paging is stable when many rows share a timestamp.
  const tiebreak = field === "record_id" ? "" : `, e.record_id ${direction}`;
  return `${column} ${direction} NULLS LAST${tiebreak}`;
}

function compileKeyset(cursor, sortDirection) {
  if (!cursor) return { sql: null, params: [] };
  const descending = String(sortDirection ?? "asc").toLowerCase() === "desc";
  if (cursor.timestamp === null) {
    // We are inside the NULL tail (NULLS LAST): only the record id can advance, and
    // it must advance in the same direction as the ORDER BY tiebreak or the
    // remaining tail is skipped.
    return { sql: `(e.timestamp_utc IS NULL AND e.record_id ${descending ? "<" : ">"} ?)`, params: [cursor.recordId] };
  }
  const comparison = descending ? "<" : ">";
  return {
    // Within a timestamp tie the ORDER BY sorts record_id in `direction`; the cursor
    // must walk the same way, otherwise a tie group larger than one page is skipped.
    sql: `(e.timestamp_utc ${comparison} ? OR (e.timestamp_utc = ? AND e.record_id ${comparison} ?) OR e.timestamp_utc IS NULL)`,
    params: [cursor.timestamp, cursor.timestamp, cursor.recordId],
  };
}

function compileQuery(spec, caseId, { maxPageSize = PAGE_SIZE_MAX } = {}) {
  rejectUnknownKeys(spec);
  const limit = Math.min(Math.max(Number(spec.limit ?? PAGE_SIZE_DEFAULT) || PAGE_SIZE_DEFAULT, 1), maxPageSize);
  const where = compileWhere(spec, caseId);
  const keyset = compileKeyset(decodeCursor(spec.after), spec.sortDirection);
  const order = compileOrder(spec.sort, spec.sortDirection);
  const conditions = [where.sql];
  const params = [...where.params];
  if (keyset.sql) {
    conditions.push(keyset.sql);
    params.push(...keyset.params);
  }
  const sql = `SELECT ${SELECTED_COLUMNS} FROM forensic_events e WHERE ${conditions.join(" AND ")} ORDER BY ${order} LIMIT ?`;
  params.push(limit + 1);
  return { sql, params, limit };
}

function normalizeRows(rows) {
  return (rows || []).map((row) => ({
    ...row,
    timestamp_utc: row.timestamp_utc ?? null,
  }));
}

class CaseQueryService {
  /**
   * @param {object} options
   * @param {() => Promise<object>|object} options.connect returns a DuckDB connection
   * @param {string} options.caseId
   */
  constructor({ connect, caseId, maxPageSize = PAGE_SIZE_MAX, now = () => new Date().toISOString() }) {
    if (typeof connect !== "function") throw new Error("CaseQueryService needs a connect() that returns a DuckDB connection");
    if (!caseId) throw new Error("CaseQueryService needs a caseId");
    this.connect = connect;
    this.caseId = caseId;
    this.maxPageSize = maxPageSize;
    this.now = now;
    this.inflight = new Map();
  }

  async connection() {
    if (!this._connection) this._connection = await this.connect();
    return this._connection;
  }

  async run(sql, params = []) {
    const connection = await this.connection();
    const result = await connection.runAndReadAll(sql, params);
    const rows = typeof result.getRowObjects === "function" ? result.getRowObjects() : result;
    return normalizeResultRows(rows);
  }

  createToken(queryId) {
    const token = { queryId, cancelled: false, startedAt: this.now() };
    this.inflight.set(queryId, token);
    return token;
  }

  async cancel(queryId) {
    const token = this.inflight.get(queryId);
    if (token) token.cancelled = true;
    try {
      const connection = await this.connection();
      if (typeof connection.interrupt === "function") connection.interrupt();
    } catch (error) {
      dbg("QUERY", "cancel interrupt failed", { message: error?.message });
    }
    return { queryId, cancelled: Boolean(token) };
  }

  assertNotCancelled(token) {
    if (token?.cancelled) {
      const error = new Error("Query cancelled");
      error.code = "E_QUERY_CANCELLED";
      throw error;
    }
  }

  /**
   * One bounded page of canonical events. Returns an opaque `nextCursor`.
   */
  async page(spec = {}, { queryId = `q-${Date.now()}-${Math.random().toString(16).slice(2)}` } = {}) {
    const token = this.createToken(queryId);
    try {
      const { sql, params, limit } = compileQuery(spec, this.caseId, { maxPageSize: this.maxPageSize });
      this.assertNotCancelled(token);
      const rows = normalizeRows(await this.run(sql, params));
      // A cancel that arrived while DuckDB was working must not surface as a page.
      this.assertNotCancelled(token);
      const hasMore = rows.length > limit;
      const pageRows = hasMore ? rows.slice(0, limit) : rows;
      const nextCursor = hasMore && pageRows.length ? encodeCursor(pageRows.at(-1)) : null;
      return {
        queryId,
        rows: pageRows,
        nextCursor,
        hasMore,
        limit,
        truncated: Boolean(spec.countTotal),
      };
    } finally {
      this.inflight.delete(queryId);
    }
  }

  /**
   * Facet counts for the current filter set (P4-003 cross-host/evidence facets).
   * Only whitelisted facet keys are accepted.
   */
  async facets(spec = {}, { keys = ["asset_id", "evidence_id", "category", "severity", "computer_name"], limit = FACET_LIMIT_DEFAULT } = {}) {
    const allowed = new Set([...Object.keys(FILTER_FIELDS), "detection_rule"]);
    for (const key of keys) {
      if (!allowed.has(key)) throw new QuerySpecError(`unknown facet key "${key}"`);
    }
    const where = compileWhere(spec, this.caseId);
    const out = {};
    for (const key of keys) {
      if (key === "detection_rule") {
        out[key] = await this.run(
          `SELECT r.rule_key AS value, r.title AS label, r.level AS severity, COUNT(DISTINCT h.detection_hit_id) AS count
           FROM detection_hits h LEFT JOIN detection_rules r ON r.rule_key = h.rule_key AND r.rule_sha256 = h.rule_sha256
           WHERE h.case_id = ? GROUP BY r.rule_key, r.title, r.level ORDER BY count DESC, value LIMIT ?`,
          [this.caseId, Math.max(1, Math.min(Number(limit) || FACET_LIMIT_DEFAULT, 500))],
        );
        continue;
      }
      const column = FILTER_FIELDS[key];
      out[key] = await this.run(
        `SELECT ${column} AS value, COUNT(*) AS count FROM forensic_events e WHERE ${where.sql}
         GROUP BY ${column} ORDER BY count DESC, value LIMIT ?`,
        [...where.params, Math.max(1, Math.min(Number(limit) || FACET_LIMIT_DEFAULT, 500))],
      );
    }
    return out;
  }

  /**
   * Everything an analyst needs to justify a row: the canonical event, its typed
   * facets, every detection hit that points at it, and that hit's provenance.
   * One call = one pivot, so a finding is never more than three pivots from the
   * native output it came from.
   */
  async pivot(recordId) {
    if (typeof recordId !== "string" || !recordId) throw new QuerySpecError("pivot needs a record id");
    const events = await this.run(`SELECT ${SELECTED_COLUMNS}, e.raw_record_json FROM forensic_events e WHERE e.case_id = ? AND e.record_id = ?`, [this.caseId, recordId]);
    if (!events.length) return null;
    const facetTables = ["process_facets", "file_facets", "network_facets", "registry_facets", "authentication_facets"];
    const facets = {};
    for (const table of facetTables) {
      const rows = await this.run(`SELECT * FROM ${table} WHERE record_id = ?`, [recordId]);
      if (rows.length) facets[table.replace("_facets", "")] = rows[0];
    }
    const detections = await this.run(
      `SELECT h.detection_hit_id, h.title, h.severity, h.timestamp_utc, h.tool_execution_id, h.native_output_id,
              h.source_locator, h.native_hit_key, h.details_json,
              ev.relationship, ev.match_detail_json, r.rule_key, r.rule_sha256, r.title AS rule_title,
              r.ruleset_name, r.level AS rule_level, r.source_uri
       FROM detection_evidence ev
       JOIN detection_hits h ON h.detection_hit_id = ev.detection_hit_id
       LEFT JOIN detection_rules r ON r.rule_key = h.rule_key AND r.rule_sha256 = h.rule_sha256
       WHERE ev.record_type = 'forensic_event' AND ev.record_id = ?
       ORDER BY h.severity, h.detection_hit_id`,
      [recordId],
    );
    const observations = await this.run(
      `SELECT import_batch_id, native_output_id, observed_at_utc FROM record_observations WHERE record_id = ? ORDER BY observed_at_utc`,
      [recordId],
    );
    const sourceRecordKeys = await this.run(
      `SELECT record_id, evidence_id, source_locator, parser_id, parser_version
       FROM source_provenance WHERE record_id = ?`,
      [recordId],
    );
    return {
      recordId,
      event: events[0],
      facets,
      detections,
      observations,
      provenance: sourceRecordKeys[0] ?? null,
    };
  }

  /**
   * Distinct detection hits (P4-004 underpinning): two tools matching one event
   * stay two hits, both attached to the same supporting event.
   */
  async detections({ filters = {}, limit = 200, after = null } = {}) {
    const limitCapped = Math.max(1, Math.min(Number(limit) || 200, 2000));
    const clauses = ["h.case_id = ?"];
    const params = [this.caseId];
    if (filters.toolExecutionId) {
      clauses.push("h.tool_execution_id = ?");
      params.push(String(filters.toolExecutionId));
    }
    if (filters.severity) {
      clauses.push("h.severity = ?");
      params.push(String(filters.severity));
    }
    if (filters.ruleKey) {
      clauses.push("h.rule_key = ?");
      params.push(String(filters.ruleKey));
    }
    if (filters.toolId) {
      // tool id prefix is stored in native_hit_key by the adapters ("<tool>:<key>")
      clauses.push("h.native_hit_key LIKE ? ESCAPE '\\'");
      params.push(`${escapeLike(String(filters.toolId))}:%`);
    }
    if (after) {
      clauses.push("h.detection_hit_id > ?");
      params.push(String(after));
    }
    params.push(limitCapped + 1);
    const rows = await this.run(
      `SELECT h.detection_hit_id, h.title, h.severity, h.timestamp_utc, h.tool_execution_id, h.native_output_id,
              h.rule_key, h.rule_sha256, h.native_hit_key, h.source_locator,
              r.ruleset_name, r.level AS rule_level,
              (SELECT COUNT(*) FROM detection_evidence ev WHERE ev.detection_hit_id = h.detection_hit_id) AS supporting_record_count
       FROM detection_hits h LEFT JOIN detection_rules r ON r.rule_key = h.rule_key AND r.rule_sha256 = h.rule_sha256
       WHERE ${clauses.join(" AND ")} ORDER BY h.detection_hit_id LIMIT ?`,
      params,
    );
    const hasMore = rows.length > limitCapped;
    return {
      rows: hasMore ? rows.slice(0, limitCapped) : rows,
      hasMore,
      nextCursor: hasMore ? rows[limitCapped - 1].detection_hit_id : null,
    };
  }

  /**
   * P4-011 — the materialized authentication/logon graph, with the supporting
   * event count per edge so an analyst can tell a single noisy logon from a
   * sustained pattern.
   */
  async authGraph({ entityType = null, edgeType = null, limit = 500, minEventCount = 1 } = {}) {
    const capped = Math.max(1, Math.min(Number(limit) || 500, 5000));
    const entityClauses = ["case_id = ?"];
    const entityParams = [this.caseId];
    if (entityType) {
      if (!["account", "host"].includes(entityType)) throw new QuerySpecError('entityType must be "account" or "host"');
      entityClauses.push("entity_type = ?");
      entityParams.push(entityType);
    }
    entityParams.push(capped);
    const entities = await this.run(
      `SELECT auth_entity_id, entity_type, display_value, normalized_value, asset_id, first_seen_utc, last_seen_utc
       FROM authentication_entities WHERE ${entityClauses.join(" AND ")} ORDER BY entity_type, normalized_value LIMIT ?`,
      entityParams,
    );

    const edgeClauses = ["e.case_id = ?", "e.event_count >= ?"];
    const edgeParams = [this.caseId, Math.max(1, Number(minEventCount) || 1)];
    if (edgeType) {
      edgeClauses.push("e.edge_type = ?");
      edgeParams.push(String(edgeType));
    }
    edgeParams.push(capped);
    const edges = await this.run(
      `SELECT e.auth_edge_id, e.edge_type, e.source_entity_id, e.target_entity_id,
              s.display_value AS source_display, t.display_value AS target_display,
              e.first_seen_utc, e.last_seen_utc, e.event_count, e.success_count, e.failure_count,
              e.algorithm_version, e.parameters_json
       FROM authentication_edges e
       LEFT JOIN authentication_entities s ON s.auth_entity_id = e.source_entity_id
       LEFT JOIN authentication_entities t ON t.auth_entity_id = e.target_entity_id
       WHERE ${edgeClauses.join(" AND ")}
       ORDER BY e.event_count DESC, e.auth_edge_id LIMIT ?`,
      edgeParams,
    );
    return { entities, edges };
  }

  /** Events supporting one graph edge, newest first. */
  async authEdgeEvents(authEdgeId, { limit = 500 } = {}) {
    if (typeof authEdgeId !== "string" || !authEdgeId) throw new QuerySpecError("authEdgeEvents needs an edge id");
    return this.run(
      `SELECT ee.record_id, ee.relationship, ${SELECTED_COLUMNS}
       FROM authentication_edge_events ee
       JOIN forensic_events e ON e.record_id = ee.record_id
       WHERE ee.auth_edge_id = ? AND e.case_id = ?
       ORDER BY e.timestamp_utc NULLS LAST, e.record_id LIMIT ?`,
      [authEdgeId, this.caseId, Math.max(1, Math.min(Number(limit) || 500, 5000))],
    );
  }

  close() {
    try {
      this._connection?.disconnectSync?.();
      this._connection?.closeSync?.();
    } catch {}
    this._connection = null;
    this.inflight.clear();
  }
}

module.exports = {
  CaseQueryService,
  QuerySpecError,
  compileQuery,
  compileWhere,
  compileOrder,
  compileKeyset,
  encodeCursor,
  decodeCursor,
  normalizeResultRows,
  toIsoTimestamp,
  PAGE_SIZE_DEFAULT,
  PAGE_SIZE_MAX,
  FILTER_FIELDS,
  FACET_FILTERS,
  SORT_FIELDS,
  OPERATORS,
};
