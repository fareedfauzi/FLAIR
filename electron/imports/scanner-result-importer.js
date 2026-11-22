const fs = require("fs");
const path = require("path");
const readline = require("readline");
const crypto = require("crypto");
const csv = require("csv-parser");
const { uuidV7 } = require("../cases/ids");
const { hashFileReadOnly } = require("../evidence/hash-service");
const { sourceRecordId } = require("../normalize/provenance");
const { transaction } = require("../storage/sqlite");

const MAX_JSON_DOCUMENT_BYTES = 64 * 1024 * 1024;
const CANONICAL_FIELDS = Object.freeze([
  "sourceRecordKey", "recordType", "timestamp", "severity", "title", "message", "category",
]);
const FIELD_ALIASES = Object.freeze({
  sourceRecordKey: ["id", "record_id", "recordid", "event_id", "eventid"],
  recordType: ["type", "record_type", "event_type", "finding_type"],
  timestamp: ["timestamp", "time", "datetime", "date", "event_time", "created_at"],
  severity: ["severity", "level", "risk", "priority"],
  title: ["title", "rule", "rule_title", "name", "signature"],
  message: ["message", "description", "details", "detail", "output"],
  category: ["category", "group", "module", "artifact"],
});

function detectFormat(filePath, requested) {
  const value = String(requested || "").toLowerCase();
  if (["csv", "json", "jsonl"].includes(value)) return value;
  const extension = path.extname(filePath).toLowerCase();
  if (extension === ".csv" || extension === ".tsv") return "csv";
  if (extension === ".jsonl" || extension === ".ndjson") return "jsonl";
  if (extension === ".json") return "json";
  throw new Error("Scanner result format must be CSV, JSON, or JSONL");
}

function getByPath(record, fieldPath) {
  if (!fieldPath) return undefined;
  return String(fieldPath).split(".").reduce((value, key) => value?.[key], record);
}

function suggestMapping(headers) {
  const indexed = new Map(headers.map((header) => [String(header).toLowerCase(), header]));
  const mapping = {};
  for (const field of CANONICAL_FIELDS) {
    const match = FIELD_ALIASES[field].map((alias) => indexed.get(alias)).find(Boolean);
    if (match) mapping[field] = match;
  }
  return mapping;
}

function normalizeTimestamp(value) {
  if (value === null || value === undefined || value === "") return null;
  const text = String(value).trim();
  // Do not silently interpret local/ambiguous scanner timestamps as UTC.
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})$/i.test(text)) return null;
  const epoch = Date.parse(text);
  return Number.isFinite(epoch) ? new Date(epoch).toISOString() : null;
}

function normalizeSeverity(value) {
  if (value === null || value === undefined || value === "") return null;
  const text = String(value).trim().toLowerCase();
  const aliases = { informational: "info", information: "info", warning: "medium", warn: "medium", critical: "critical", high: "high", medium: "medium", low: "low", info: "info" };
  return aliases[text] || "unknown";
}

function stableJson(value) {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  if (value && typeof value === "object") return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${stableJson(value[key])}`).join(",")}}`;
  return JSON.stringify(value);
}

function mappedRecord(record, mapping, rowNumber, { caseId, evidenceId, toolName, parserIdentityVersion = "1" }) {
  const mapped = {};
  const consumed = new Set();
  for (const field of CANONICAL_FIELDS) {
    const fieldPath = mapping[field];
    if (!fieldPath) continue;
    mapped[field] = getByPath(record, fieldPath);
    consumed.add(String(fieldPath).split(".")[0]);
  }
  const sourceRecordKey = String(mapped.sourceRecordKey ?? rowNumber);
  const unmapped = Object.fromEntries(Object.entries(record).filter(([key]) => !consumed.has(key)));
  return {
    scannerRecordId: sourceRecordId({
      caseId, evidenceId, parserId: `flair.scanner-import.${String(toolName).toLowerCase().replace(/[^a-z0-9._-]+/g, "-")}`,
      parserIdentityVersion, sourceRecordKey,
    }),
    sourceRecordKey,
    recordType: String(mapped.recordType || "scanner-finding"),
    timestampUtc: normalizeTimestamp(mapped.timestamp),
    severity: normalizeSeverity(mapped.severity),
    title: mapped.title == null ? null : String(mapped.title),
    message: mapped.message == null ? null : String(mapped.message),
    category: mapped.category == null ? null : String(mapped.category),
    mapped, unmapped,
  };
}

async function* readCsv(filePath) {
  let rowNumber = 1;
  const separator = path.extname(filePath).toLowerCase() === ".tsv" ? "\t" : ",";
  const stream = fs.createReadStream(filePath).pipe(csv({ separator, strict: false, skipLines: 0 }));
  for await (const record of stream) yield { record, rowNumber: rowNumber++ };
}

async function* readJsonl(filePath) {
  const lines = readline.createInterface({ input: fs.createReadStream(filePath), crlfDelay: Infinity });
  let rowNumber = 0;
  for await (const line of lines) {
    rowNumber++;
    if (!line.trim()) continue;
    try {
      const record = JSON.parse(line);
      if (!record || Array.isArray(record) || typeof record !== "object") throw new Error("record must be an object");
      yield { record, rowNumber };
    } catch (error) {
      yield { error, rowNumber };
    }
  }
}

async function* readJson(filePath) {
  const stat = await fs.promises.stat(filePath);
  if (stat.size > MAX_JSON_DOCUMENT_BYTES) throw new Error("JSON documents over 64 MiB must be converted to JSONL for bounded streaming import");
  const parsed = JSON.parse(await fs.promises.readFile(filePath, "utf8"));
  const records = Array.isArray(parsed) ? parsed : Array.isArray(parsed.records) ? parsed.records : [parsed];
  for (let index = 0; index < records.length; index++) {
    const record = records[index];
    if (!record || Array.isArray(record) || typeof record !== "object") yield { error: new Error("record must be an object"), rowNumber: index + 1 };
    else yield { record, rowNumber: index + 1 };
  }
}

function recordStream(filePath, format) {
  if (format === "csv") return readCsv(filePath);
  if (format === "jsonl") return readJsonl(filePath);
  return readJson(filePath);
}

async function inspectScannerSource(filePath, { format, sampleLimit = 5 } = {}) {
  const resolved = path.resolve(filePath);
  const sourceFormat = detectFormat(resolved, format);
  const headers = new Set();
  const samples = [];
  let malformedCount = 0;
  for await (const item of recordStream(resolved, sourceFormat)) {
    if (item.error) { malformedCount++; continue; }
    Object.keys(item.record).forEach((key) => headers.add(key));
    samples.push(item.record);
    if (samples.length >= Math.max(1, Math.min(20, sampleLimit))) break;
  }
  const headerList = [...headers];
  return { format: sourceFormat, headers: headerList, samples, malformedCount, suggestedMapping: suggestMapping(headerList) };
}

class ScannerResultImporter {
  constructor({ db, caseId, workspacePath }) {
    this.db = db;
    this.caseId = caseId;
    this.workspacePath = workspacePath;
  }

  async importFile({ filePath, evidenceId, assetId = null, toolName, toolVersion = null, format, mapping = {} }) {
    if (!String(toolName || "").trim()) throw new Error("Scanner tool name is required");
    const resolved = path.resolve(filePath);
    const sourceFormat = detectFormat(resolved, format);
    const evidence = this.db.prepare(`SELECT i.evidence_id FROM evidence_items i JOIN evidence_collections c ON c.collection_id=i.collection_id
      WHERE i.evidence_id=? AND c.case_id=?`).get(evidenceId, this.caseId);
    if (!evidence) throw new Error("Scanner source evidence does not belong to the active case");
    const sourceHash = await hashFileReadOnly(resolved);
    const mappingJson = stableJson(mapping);
    const existing = this.db.prepare(`SELECT scanner_import_id, record_count, malformed_count, preserved_relative_path, source_size_bytes
      FROM scanner_imports WHERE case_id=? AND evidence_id=? AND tool_name=? AND source_sha256=? AND mapping_json=? AND state='completed'
      ORDER BY created_at_utc LIMIT 1`).get(this.caseId, evidenceId, String(toolName).trim(), sourceHash.digestHex, mappingJson);
    if (existing) return {
      scannerImportId: existing.scanner_import_id, recordCount: existing.record_count, malformedCount: existing.malformed_count,
      preservedRelativePath: existing.preserved_relative_path, sha256: sourceHash.digestHex, sizeBytes: existing.source_size_bytes, reused: true,
    };
    const parserIdentityVersion = `1:${crypto.createHash("sha256").update(mappingJson).digest("hex").slice(0, 16)}`;
    const importId = uuidV7();
    const destinationRoot = path.resolve(this.workspacePath, "native-imports", importId);
    const allowedRoot = path.resolve(this.workspacePath, "native-imports") + path.sep;
    if (!destinationRoot.startsWith(allowedRoot)) throw new Error("Scanner import path escaped the case workspace");
    fs.mkdirSync(destinationRoot, { recursive: true });
    const destination = path.join(destinationRoot, path.basename(resolved));
    await fs.promises.copyFile(resolved, destination, fs.constants.COPYFILE_EXCL);
    const copiedHash = await hashFileReadOnly(destination);
    if (copiedHash.digestHex !== sourceHash.digestHex) throw new Error("Scanner source changed while it was being preserved");
    try { fs.chmodSync(destination, 0o444); } catch {}
    const relativePath = path.relative(this.workspacePath, destination).replaceAll("\\", "/");
    const createdAt = new Date().toISOString();
    this.db.prepare(`INSERT INTO scanner_imports(scanner_import_id, case_id, evidence_id, asset_id, tool_name, tool_version,
      source_format, original_source_path, preserved_relative_path, source_sha256, source_size_bytes, mapping_json, state, created_at_utc)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'importing', ?)`)
      .run(importId, this.caseId, evidenceId, assetId, String(toolName).trim(), toolVersion, sourceFormat, resolved,
        relativePath, sourceHash.digestHex, sourceHash.sizeBytes, mappingJson, createdAt);

    let recordCount = 0;
    let malformedCount = 0;
    const insert = this.db.prepare(`INSERT INTO scanner_records(scanner_record_id, scanner_import_id, evidence_id, asset_id,
      source_record_key, record_type, timestamp_utc, severity, title, message, category, source_locator, mapped_json, unmapped_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
    try {
      const pending = [];
      const flush = () => transaction(this.db, () => {
        for (const item of pending) insert.run(item.scannerRecordId, importId, evidenceId, assetId, item.sourceRecordKey,
          item.recordType, item.timestampUtc, item.severity, item.title, item.message, item.category,
          `${relativePath}#record=${item.rowNumber}`, JSON.stringify(item.mapped), JSON.stringify(item.unmapped));
        pending.length = 0;
      });
      for await (const item of recordStream(destination, sourceFormat)) {
        if (item.error) { malformedCount++; continue; }
        pending.push({ ...mappedRecord(item.record, mapping, item.rowNumber, { caseId: this.caseId, evidenceId, toolName, parserIdentityVersion }), rowNumber: item.rowNumber });
        recordCount++;
        if (pending.length >= 1000) flush();
      }
      if (pending.length) flush();
      this.db.prepare(`UPDATE scanner_imports SET state='completed', record_count=?, malformed_count=?, completed_at_utc=? WHERE scanner_import_id=?`)
        .run(recordCount, malformedCount, new Date().toISOString(), importId);
      return { scannerImportId: importId, recordCount, malformedCount, preservedRelativePath: relativePath, sha256: sourceHash.digestHex, sizeBytes: sourceHash.sizeBytes };
    } catch (error) {
      this.db.prepare(`UPDATE scanner_imports SET state='failed', record_count=?, malformed_count=?, completed_at_utc=?, error_json=? WHERE scanner_import_id=?`)
        .run(recordCount, malformedCount, new Date().toISOString(), JSON.stringify({ message: error.message }), importId);
      throw error;
    }
  }

  listImports() {
    return this.db.prepare("SELECT * FROM scanner_imports WHERE case_id=? ORDER BY created_at_utc DESC").all(this.caseId);
  }

  listRecords(importId, { limit = 200, offset = 0 } = {}) {
    return this.db.prepare(`SELECT * FROM scanner_records WHERE scanner_import_id=? ORDER BY rowid LIMIT ? OFFSET ?`)
      .all(importId, Math.max(1, Math.min(1000, Number(limit) || 200)), Math.max(0, Number(offset) || 0));
  }
}

module.exports = {
  CANONICAL_FIELDS, MAX_JSON_DOCUMENT_BYTES, ScannerResultImporter, detectFormat, inspectScannerSource,
  mappedRecord, normalizeSeverity, normalizeTimestamp, suggestMapping,
};
