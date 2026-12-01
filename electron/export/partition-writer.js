/**
 * electron/export/partition-writer.js — streaming JSONL partition writer.
 *
 * Contract (§9.2): events partition by UTC year/month, a new part starts at the
 * first threshold reached (250,000 records or 256 MiB uncompressed), a single
 * record is never split even if it exceeds the byte target, and memory stays
 * bounded because each record is written as it is produced.
 *
 * Every part is hashed while it is written, so the manifest never needs a second
 * pass over the data, and each part is fsynced before it is reported as closed.
 */

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const { ExportError, MEDIA_TYPE_JSONL, PART_MAX_BYTES, PART_MAX_RECORDS, normalizeRelPath } = require("./contract");

const bigintReplacer = (_key, value) => (typeof value === "bigint" ? Number(value) : value);

/**
 * Serialize one JSONL line.
 *
 * The fast path is a replacer-free `JSON.stringify`, which is several times faster in
 * V8 than any replacer; the replacer only runs when a BigInt (or a cycle) forces the
 * slow path. Behaviour is identical either way.
 */
function jsonLine(record) {
  try {
    return `${JSON.stringify(record)}\n`;
  } catch (err) {
    if (err instanceof TypeError) return `${JSON.stringify(record, bigintReplacer)}\n`;
    throw err;
  }
}

/** Bytes buffered per part before a write syscall (keeps memory bounded, amortizes I/O). */
const FLUSH_BYTES = 256 * 1024;
/** Buffered records per part before a write syscall, whatever their size. */
const FLUSH_RECORDS = 4096;

function padPart(index) {
  return `part-${String(index).padStart(6, "0")}.jsonl`;
}

function ensureDir(target, fsModule = fs) {
  fsModule.mkdirSync(target, { recursive: true });
}

/**
 * Write a whole buffer, treating a short write as an error.
 *
 * A filesystem that has run out of space returns 0 from `writeSync` instead of
 * throwing, so a loop that trusts the return value spins forever. Zero progress is
 * therefore converted into the same ENOSPC-shaped failure a partial write raises.
 */
function writeAllSync(fd, buffer, fsModule = fs) {
  let offset = 0;
  while (offset < buffer.length) {
    const written = fsModule.writeSync(fd, buffer, offset, buffer.length - offset);
    if (!Number.isFinite(written) || written <= 0) {
      const err = new Error("Filesystem accepted no bytes while writing an export file");
      err.code = "ENOSPC";
      throw err;
    }
    offset += written;
  }
}

/** Write a whole file, fsync it, and return its byte count and SHA-256. */
function writeFileHashed({ root, relativePath, content, mode = 0o644, fsModule = fs }) {
  const rel = normalizeRelPath(relativePath);
  const absolute = path.join(root, rel);
  if (!absolute.startsWith(path.resolve(root) + path.sep)) {
    throw new ExportError(`Path escaped the export root: ${rel}`, "E_EXPORT_PATH");
  }
  ensureDir(path.dirname(absolute), fsModule);
  const buffer = Buffer.isBuffer(content) ? content : Buffer.from(String(content), "utf8");
  const fd = fsModule.openSync(absolute, "w", mode);
  try {
    writeAllSync(fd, buffer, fsModule);
    try { fsModule.fsyncSync(fd); } catch { /* fs may not support it (tmpfs/network) */ }
  } finally {
    fsModule.closeSync(fd);
  }
  return {
    path: rel,
    bytes: buffer.length,
    sha256: crypto.createHash("sha256").update(buffer).digest("hex"),
  };
}

/**
 * PartitionWriter writes one directory of JSONL parts.
 *
 * `write()` is synchronous on purpose: the export loop already awaits the
 * database batch, and a synchronous append keeps record order deterministic.
 */
class PartitionWriter {
  constructor({
    root,
    relativeDir,
    schemaId,
    maxRecords = PART_MAX_RECORDS,
    maxBytes = PART_MAX_BYTES,
    clock = () => new Date(),
    // Injectable for fault injection (disk-full, short writes) in tests; production
    // always uses the real module.
    fsModule = fs,
  }) {
    this.fs = fsModule;
    this.root = path.resolve(root);
    this.relativeDir = normalizeRelPath(relativeDir);
    this.absoluteDir = path.join(this.root, this.relativeDir);
    this.schemaId = schemaId || null;
    this.maxRecords = Math.max(1, Number(maxRecords) || PART_MAX_RECORDS);
    this.maxBytes = Math.max(1, Number(maxBytes) || PART_MAX_BYTES);
    this.clock = clock;
    this.files = [];
    this._part = null;
    this._partIndex = 0;
    this._closed = false;
    this._pending = [];
    this._pendingBytes = 0;
    this._failed = null;
  }

  /**
   * Write buffered lines. The hash is updated with exactly the bytes written, in
   * record order, so a part's digest is identical to the one a per-record write loop
   * would produce — the buffer only amortizes syscalls.
   */
  _flushPending() {
    if (!this._part || this._pending.length === 0) {
      this._pending = [];
      this._pendingBytes = 0;
      return;
    }
    const chunk = this._pending.length === 1 ? this._pending[0] : Buffer.concat(this._pending, this._pendingBytes);
    try {
      writeAllSync(this._part.fd, chunk, this.fs);
    } catch (err) {
      // The part is now of unknown length, so the buffered records are abandoned
      // rather than retried later: a retry on close() would publish records the
      // caller was already told had failed. The writer stays poisoned afterwards.
      this._pending = [];
      this._pendingBytes = 0;
      this._failed = err;
      throw err;
    }
    this._part.hash.update(chunk);
    this._pending = [];
    this._pendingBytes = 0;
  }

  _openPart() {
    this._partIndex += 1;
    ensureDir(this.absoluteDir, this.fs);
    const name = padPart(this._partIndex);
    const absolute = path.join(this.absoluteDir, name);
    const fd = this.fs.openSync(absolute, "w", 0o644);
    this._part = {
      fd,
      absolute,
      path: normalizeRelPath(`${this.relativeDir}/${name}`),
      records: 0,
      bytes: 0,
      hash: crypto.createHash("sha256"),
      firstId: null,
      lastId: null,
      timestampMin: null,
      timestampMax: null,
    };
  }

  _closePart() {
    if (this._failed) throw this._failed;
    const part = this._part;
    if (!part) return null;
    // Flush before detaching the part: a write failure here must leave the writer
    // pointing at the still-open part so the caller sees an error, not a silent gap.
    this._flushPending();
    this._part = null;
    try {
      try { this.fs.fsyncSync(part.fd); } catch { /* best effort */ }
    } finally {
      this.fs.closeSync(part.fd);
    }
    const entry = {
      path: part.path,
      media_type: MEDIA_TYPE_JSONL,
      schema: this.schemaId,
      records: part.records,
      bytes: part.bytes,
      sha256: part.hash.digest("hex"),
      first_id: part.firstId,
      last_id: part.lastId,
      timestamp_min: part.timestampMin,
      timestamp_max: part.timestampMax,
    };
    this.files.push(entry);
    return entry;
  }

  /**
   * Append one record.
   * @param {object} record already serialized
   * @param {{recordId?: string|null, timestamp?: string|null}} identity
   */
  write(record, identity = {}) {
    if (this._closed) throw new ExportError("PartitionWriter is closed", "E_EXPORT_WRITER_CLOSED");
    if (this._failed) throw this._failed;
    if (this._part && (this._part.records >= this.maxRecords || this._part.bytes >= this.maxBytes)) {
      this._closePart();
    }
    if (!this._part) this._openPart();
    const line = jsonLine(record);
    const buffer = Buffer.from(line, "utf8");
    this._pending.push(buffer);
    this._pendingBytes += buffer.length;
    this._part.records += 1;
    this._part.bytes += buffer.length;
    if (this._pendingBytes >= FLUSH_BYTES || this._pending.length >= FLUSH_RECORDS) this._flushPending();
    const id = identity.recordId ?? record.record_id ?? record.artifact_record_id ?? record.detection_hit_id ?? record.link_id ?? null;
    if (id !== null && id !== undefined) {
      if (this._part.firstId === null) this._part.firstId = String(id);
      this._part.lastId = String(id);
    }
    const timestamp = identity.timestamp ?? null;
    if (timestamp) {
      if (this._part.timestampMin === null || timestamp < this._part.timestampMin) this._part.timestampMin = timestamp;
      if (this._part.timestampMax === null || timestamp > this._part.timestampMax) this._part.timestampMax = timestamp;
    }
    return this._part.records;
  }

  /** Close the current part and return every file written by this writer. */
  close() {
    if (this._closed) return this.files;
    this._closePart();
    this._closed = true;
    return this.files;
  }

  get recordCount() {
    return this.files.reduce((total, file) => total + file.records, 0) + (this._part ? this._part.records : 0);
  }

  get byteCount() {
    return this.files.reduce((total, file) => total + file.bytes, 0) + (this._part ? this._part.bytes : 0);
  }
}

/**
 * Write one fixed-name JSONL file (e.g. `analyst/notes.jsonl`).
 *
 * docs/FLAIR_DATA_MODEL.md §9.2 fixes these names, so they cannot be partitioned
 * into `part-NNNNNN.jsonl`; the loop still streams record by record so memory stays
 * bounded and the hash is computed while writing.
 */
function writeJsonlFile({ root, relativePath, records, schemaId = null, mediaType = MEDIA_TYPE_JSONL, fsModule = fs }) {
  const rel = normalizeRelPath(relativePath);
  const absolute = path.join(path.resolve(root), rel);
  if (!path.resolve(absolute).startsWith(path.resolve(root) + path.sep)) {
    throw new ExportError(`Path escaped the export root: ${rel}`, "E_EXPORT_PATH");
  }
  ensureDir(path.dirname(absolute), fsModule);
  const hash = crypto.createHash("sha256");
  let bytes = 0;
  let count = 0;
  let firstId = null;
  let lastId = null;
  let timestampMin = null;
  let timestampMax = null;
  const fd = fsModule.openSync(absolute, "w", 0o644);
  try {
    for (const item of records) {
      const record = item && item.record ? item.record : item;
      const line = Buffer.from(jsonLine(record), "utf8");
      writeAllSync(fd, line, fsModule);
      hash.update(line);
      bytes += line.length;
      count += 1;
      const id = (item && item.recordId) ?? record.record_id ?? record.artifact_record_id ?? record.detection_hit_id ?? record.link_id ?? record.note_id ?? record.finding_id ?? record.bookmark_id ?? record.tag_id ?? record.coverage_id ?? null;
      if (id !== null && id !== undefined) {
        if (firstId === null) firstId = String(id);
        lastId = String(id);
      }
      const timestamp = (item && item.timestamp) ?? null;
      if (timestamp) {
        if (timestampMin === null || timestamp < timestampMin) timestampMin = timestamp;
        if (timestampMax === null || timestamp > timestampMax) timestampMax = timestamp;
      }
    }
    try { fsModule.fsyncSync(fd); } catch { /* best effort */ }
  } finally {
    fsModule.closeSync(fd);
  }
  return {
    path: rel,
    media_type: mediaType,
    schema: schemaId,
    records: count,
    bytes,
    sha256: hash.digest("hex"),
    first_id: firstId,
    last_id: lastId,
    timestamp_min: timestampMin,
    timestamp_max: timestampMax,
  };
}

module.exports = { PartitionWriter, writeFileHashed, writeJsonlFile, jsonLine, ensureDir, writeAllSync };
