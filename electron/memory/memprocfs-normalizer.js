const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const csv = require("csv-parser");
const { sourceRecordId } = require("../normalize/provenance");
const { transaction } = require("../storage/sqlite");
const { hashFileReadOnly } = require("../evidence/hash-service");
const { loadMemProcFsOutputContract, inspectMemProcFsCsvFile, inspectMemProcFsJsonlFile, MemProcFsOutputError } = require("./memprocfs-output-contract");

const PARSER_VERSION = "memprocfs-normalizer/1.0.0-v5.19";
const MAX_ROW_BYTES = 16 * 1024 * 1024;
const MAX_BATCH_BYTES = 8 * 1024 * 1024;
const MAX_JSONL_RECORD_BYTES = 1024 * 1024;
const VAD_FIELDS = Object.freeze(["class", "ver", "sys", "type", "pid", "proc", "i", "obj", "addr", "addr2", "size", "hex", "hex2", "desc", "desc2"]);

function requireSha256(value, label) {
  const digest = String(value || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(digest)) throw new Error(`${label} must be a SHA-256 digest`);
  return digest;
}

function stableJson(value) {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  if (value && typeof value === "object") return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${stableJson(value[key])}`).join(",")}}`;
  return JSON.stringify(value);
}

function normalizeAddress(value) {
  const text = String(value ?? "").trim().toLowerCase();
  if (!text) return null;
  const digits = text.startsWith("0x") ? text.slice(2) : text;
  if (!/^[0-9a-f]+$/.test(digits)) return null;
  return `0x${digits.replace(/^0+(?=[0-9a-f])/, "")}`;
}

function parseInteger(value, { hex = false } = {}) {
  const text = String(value ?? "").trim();
  if (!text) return null;
  const parsed = Number.parseInt(text, hex || /^0x/i.test(text) ? 16 : 10);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

function normalizeMemProcFsUtc(value) {
  const text = String(value ?? "").trim();
  if (!text || text === "-" || /^0+$/.test(text)) return null;
  let iso = text;
  if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(text)) iso = `${text.replace(" ", "T")}Z`;
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/i.test(iso)) return null;
  const epoch = Date.parse(iso);
  return Number.isFinite(epoch) ? new Date(epoch).toISOString() : null;
}

function inferImageFormat(filePath) {
  const extension = path.extname(filePath || "").toLowerCase().replace(/^\./, "");
  return ({ raw: "raw", bin: "raw", dmp: "crash-dump", crash: "crash-dump", vmem: "vmware-vmem", lime: "lime" })[extension] || "unknown";
}

function ensureInside(root, candidate, label) {
  const resolvedRoot = path.resolve(root);
  const resolved = path.resolve(candidate);
  if (resolved !== resolvedRoot && !resolved.startsWith(resolvedRoot + path.sep)) throw new Error(`${label} escaped the case workspace`);
  return resolved;
}

function extraFields(record, expectedColumns) {
  const expected = new Set(expectedColumns);
  return Object.fromEntries(Object.entries(record).filter(([key]) => !expected.has(key)));
}

async function* csvRows(filePath, signal) {
  let sourceRow = 1;
  const stream = fs.createReadStream(filePath).pipe(csv({
    strict: true,
    maxRowBytes: MAX_ROW_BYTES,
    mapHeaders: ({ header }) => String(header).replace(/^\uFEFF/, ""),
  }));
  for await (const record of stream) {
    if (signal?.aborted) throw new Error("MemProcFS normalization cancelled");
    sourceRow++;
    yield { record, sourceRow };
  }
}

async function* jsonlRows(filePath, signal) {
  const stream = fs.createReadStream(filePath, { encoding: "utf8", highWaterMark: 256 * 1024 });
  let carry = "";
  let sourceRow = 0;
  for await (const chunk of stream) {
    if (signal?.aborted) throw new Error("MemProcFS normalization cancelled");
    carry += chunk;
    if (Buffer.byteLength(carry) > MAX_JSONL_RECORD_BYTES && !carry.includes("\n")) throw new Error("MemProcFS JSONL record exceeds 1 MiB");
    let newline;
    while ((newline = carry.indexOf("\n")) >= 0) {
      const line = carry.slice(0, newline).replace(/\r$/, "");
      carry = carry.slice(newline + 1);
      sourceRow++;
      if (!line.trim()) continue;
      if (Buffer.byteLength(line) > MAX_JSONL_RECORD_BYTES) throw new Error("MemProcFS JSONL record exceeds 1 MiB");
      yield { record: JSON.parse(line.replace(/^\uFEFF/, "")), sourceRow };
    }
  }
  if (carry.length) throw new Error("MemProcFS JSONL ended with an incomplete record");
}

class MemProcFsNormalizer {
  constructor({ db, caseId, workspacePath, contract = loadMemProcFsOutputContract() }) {
    this.db = db;
    this.caseId = caseId;
    this.workspacePath = path.resolve(workspacePath);
    this.contract = contract;
  }

  async validatePackage(packagePath) {
    const root = ensureInside(this.workspacePath, packagePath, "MemProcFS package");
    const rootStat = fs.lstatSync(root);
    if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) throw new MemProcFsOutputError("UNSAFE_PACKAGE", "Preserved MemProcFS package must be a regular directory");
    const workspaceReal = fs.realpathSync.native(this.workspacePath);
    const rootReal = fs.realpathSync.native(root);
    ensureInside(workspaceReal, rootReal, "MemProcFS package");
    const specifications = [...this.contract.files, ...(this.contract.supplementalFiles || [])];
    const expectedNames = new Set(["manifest.json", ...specifications.map((file) => file.name)]);
    const entries = fs.readdirSync(root, { withFileTypes: true });
    if (entries.length !== expectedNames.size || entries.some((entry) => !expectedNames.has(entry.name) || !entry.isFile() || entry.isSymbolicLink())) {
      throw new MemProcFsOutputError("PACKAGE_INVENTORY_MISMATCH", "Preserved MemProcFS package contains missing, extra or linked entries");
    }
    const manifestPath = path.join(root, "manifest.json");
    if (fs.statSync(manifestPath).size > 1024 * 1024) throw new MemProcFsOutputError("MANIFEST_TOO_LARGE", "Preserved MemProcFS manifest exceeds 1 MiB");
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    if (manifest.schema !== "flair.memprocfs-preserved-output/1.0.0" || manifest.contractId !== this.contract.contractId) {
      throw new MemProcFsOutputError("PACKAGE_CONTRACT_MISMATCH", "Preserved MemProcFS package does not match the pinned output contract");
    }
    if (manifest.engine?.version !== this.contract.engine.version || manifest.engine?.releaseTag !== this.contract.engine.releaseTag) {
      throw new MemProcFsOutputError("PACKAGE_ENGINE_MISMATCH", "Preserved MemProcFS package engine does not match v5.19");
    }
    const declared = new Map((manifest.files || []).map((file) => [file.name, file]));
    if (declared.size !== specifications.length || declared.size !== (manifest.files || []).length) {
      throw new MemProcFsOutputError("PACKAGE_INVENTORY_MISMATCH", "Preserved MemProcFS package inventory is incomplete or duplicated");
    }
    const files = [];
    for (const specification of specifications) {
      const entry = declared.get(specification.name);
      if (!entry) throw new MemProcFsOutputError("PACKAGE_INVENTORY_MISMATCH", `Preserved package is missing ${specification.name}`);
      const filePath = ensureInside(root, path.join(root, specification.name), "MemProcFS source file");
      const inspected = specification.kind === "jsonl"
        ? inspectMemProcFsJsonlFile(filePath, specification)
        : inspectMemProcFsCsvFile(filePath, specification);
      const hash = await hashFileReadOnly(filePath);
      if (requireSha256(entry.sha256, `${specification.name} manifest digest`) !== hash.digestHex || Number(entry.sizeBytes) !== hash.sizeBytes) {
        throw new MemProcFsOutputError("PACKAGE_HASH_MISMATCH", `Preserved MemProcFS output changed after capture: ${specification.name}`);
      }
      files.push({ ...inspected, sha256: hash.digestHex, relativePath: path.relative(this.workspacePath, filePath).replaceAll("\\", "/") });
    }
    const manifestHash = await hashFileReadOnly(manifestPath);
    return { root, manifestPath, manifest, manifestSha256: manifestHash.digestHex, files };
  }

  validateCaseBindings(evidenceId, jobId, assetId) {
    const evidence = this.db.prepare(`SELECT i.evidence_id, i.current_path, i.original_path, i.size_bytes, i.asset_id,
      (SELECT digest_hex FROM evidence_hashes h WHERE h.evidence_id=i.evidence_id AND h.algorithm='sha256' ORDER BY computed_at_utc DESC LIMIT 1) AS sha256
      FROM evidence_items i JOIN evidence_collections c ON c.collection_id=i.collection_id
      WHERE i.evidence_id=? AND c.case_id=?`).get(evidenceId, this.caseId);
    if (!evidence) throw new Error("Memory image evidence does not belong to the active case");
    if (!evidence.sha256) throw new Error("Memory image evidence requires a recorded SHA-256 before normalization");
    if (jobId) {
      const job = this.db.prepare("SELECT job_id FROM processing_jobs WHERE job_id=? AND case_id=?").get(jobId, this.caseId);
      if (!job) throw new Error("Memory analysis job does not belong to the active case");
    }
    if (assetId) {
      const asset = this.db.prepare("SELECT asset_id FROM assets WHERE asset_id=? AND case_id=?").get(assetId, this.caseId);
      if (!asset) throw new Error("Memory analysis asset does not belong to the active case");
    }
    return evidence;
  }

  async importPackage({ packagePath, evidenceId, assetId = null, jobId = null, engineSha256, enginePackageManifestSha256, configurationSha256, architecture = null, osVersion = null, buildNumber = null, acquisitionTimeUtc = null, signal = null }) {
    const packageInfo = await this.validatePackage(packagePath);
    const evidence = this.validateCaseBindings(evidenceId, jobId, assetId);
    const engineDigest = requireSha256(engineSha256, "MemProcFS engine digest");
    const packageDigest = requireSha256(enginePackageManifestSha256, "MemProcFS package-manifest digest");
    const configDigest = requireSha256(configurationSha256, "MemProcFS configuration digest");
    const imageDigest = requireSha256(evidence.sha256, "Memory image digest");
    const effectiveAssetId = assetId || evidence.asset_id || null;
    const memoryImageId = sourceRecordId({ caseId: this.caseId, evidenceId, parserId: "flair.memory-image", parserIdentityVersion: "1", sourceRecordKey: imageDigest });
    const runKey = [imageDigest, this.contract.contractId, engineDigest, packageDigest, configDigest, packageInfo.manifestSha256].join(":");
    const memoryRunId = sourceRecordId({ caseId: this.caseId, evidenceId, parserId: "flair.memprocfs-run", parserIdentityVersion: PARSER_VERSION, sourceRecordKey: runKey });
    const existing = this.db.prepare("SELECT status, counts_json, coverage_json FROM memory_analysis_runs WHERE memory_run_id=?").get(memoryRunId);
    if (existing?.status === "completed") return { memoryRunId, memoryImageId, reused: true, counts: JSON.parse(existing.counts_json), coverage: JSON.parse(existing.coverage_json) };
    if (existing) this.db.prepare("DELETE FROM memory_analysis_runs WHERE memory_run_id=?").run(memoryRunId);
    const startedAt = new Date().toISOString();
    transaction(this.db, () => {
      this.db.prepare(`INSERT OR IGNORE INTO memory_images(memory_image_id, case_id, evidence_id, asset_id, image_format, architecture,
        os_family, os_version, build_number, acquisition_time_utc, image_sha256, size_bytes, created_at_utc)
        VALUES (?, ?, ?, ?, ?, ?, 'Windows', ?, ?, ?, ?, ?, ?)`)
        .run(memoryImageId, this.caseId, evidenceId, effectiveAssetId, inferImageFormat(evidence.current_path || evidence.original_path), architecture,
          osVersion, buildNumber, acquisitionTimeUtc, imageDigest, Number(evidence.size_bytes || 0), startedAt);
      this.db.prepare(`INSERT INTO memory_analysis_runs(memory_run_id, memory_image_id, job_id, engine_id, engine_version, engine_sha256,
        execution_mode, engine_package_manifest_sha256, output_contract_id, configuration_sha256, preserved_output_root, started_at_utc, status)
        VALUES (?, ?, ?, 'ufrisk.memprocfs', ?, ?, 'memprocfs-exe-vfs', ?, ?, ?, ?, ?, 'importing')`)
        .run(memoryRunId, memoryImageId, jobId, this.contract.engine.version, engineDigest, packageDigest, this.contract.contractId,
          configDigest, path.relative(this.workspacePath, packageInfo.root).replaceAll("\\", "/"), startedAt);
      const insertSource = this.db.prepare(`INSERT INTO memory_source_files(memory_source_file_id, memory_run_id, name, preserved_path,
        sha256, size_bytes, header_json, extra_columns_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`);
      for (const file of packageInfo.files) {
        const sourceFileId = sourceRecordId({ caseId: this.caseId, evidenceId, parserId: "flair.memprocfs-source", parserIdentityVersion: PARSER_VERSION, sourceRecordKey: `${memoryRunId}:${file.name}:${file.sha256}` });
        insertSource.run(sourceFileId, memoryRunId, file.name, file.relativePath, file.sha256, file.sizeBytes, JSON.stringify(file.columns || []), JSON.stringify(file.extraColumns || []));
      }
    });

    const counts = { processes: 0, modules: 0, handles: 0, network: 0, regions: 0 };
    const coverage = { orphanModules: 0, orphanHandles: 0, orphanNetwork: 0, orphanRegions: 0, ignoredGeneralRecords: 0, invalidRegions: 0, ambiguousProcessPids: [], invalidTimestamps: 0, invalidAddresses: 0 };
    try {
      const processFile = packageInfo.files.find((file) => file.name === "process.csv");
      const processSpec = this.contract.files.find((file) => file.name === "process.csv");
      const insertProcess = this.db.prepare(`INSERT INTO memory_processes(memory_process_id, memory_run_id, asset_id, process_object_address,
        pid, parent_pid, create_time_utc, exit_time_utc, image_name, image_path, command_line, user_identity, integrity_level, wow64,
        state, source_locator, raw_fields_json, unmapped_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
      const pending = [];
      let pendingBytes = 0;
      const flushProcesses = () => transaction(this.db, () => {
        for (const item of pending) insertProcess.run(...item);
        pending.length = 0;
        pendingBytes = 0;
      });
      for await (const { record, sourceRow } of csvRows(processFile.filePath, signal)) {
        const objectAddress = normalizeAddress(record.EPROCESS) || `row:${sourceRow}`;
        if (objectAddress.startsWith("row:")) coverage.invalidAddresses++;
        const createTime = normalizeMemProcFsUtc(record.CreateTime);
        const exitTime = normalizeMemProcFsUtc(record.ExitTime);
        if (record.CreateTime && !createTime) coverage.invalidTimestamps++;
        if (record.ExitTime && !exitTime) coverage.invalidTimestamps++;
        const id = sourceRecordId({ caseId: this.caseId, evidenceId, parserId: "flair.memprocfs-process", parserIdentityVersion: PARSER_VERSION, sourceRecordKey: `${memoryRunId}:${objectAddress}` });
        const rawJson = JSON.stringify(record);
        const unmappedJson = JSON.stringify(extraFields(record, processSpec.columns));
        pending.push([id, memoryRunId, effectiveAssetId, objectAddress, parseInteger(record.PID) ?? -1, parseInteger(record.PPID), createTime, exitTime,
          String(record.Name || record.ShortName || "unknown"), record.UserPath || record.KernelPath || null, record.CommandLine || null,
          record.User || null, record.IntegrityLevel || null, parseInteger(record.Wow64), record.State || null,
          `${processFile.relativePath}#row=${sourceRow}`, rawJson, unmappedJson]);
        pendingBytes += Buffer.byteLength(rawJson) + Buffer.byteLength(unmappedJson);
        counts.processes++;
        if (pending.length >= 1000 || pendingBytes >= MAX_BATCH_BYTES) flushProcesses();
      }
      if (pending.length) flushProcesses();

      const pidRows = this.db.prepare("SELECT memory_process_id, pid FROM memory_processes WHERE memory_run_id=?").all(memoryRunId);
      const byPid = new Map();
      for (const row of pidRows) byPid.set(row.pid, [...(byPid.get(row.pid) || []), row.memory_process_id]);
      coverage.ambiguousProcessPids = [...byPid.entries()].filter(([, ids]) => ids.length > 1).map(([pid]) => pid).sort((a, b) => a - b);
      const processForPid = (pid) => byPid.get(pid)?.length === 1 ? byPid.get(pid)[0] : null;
      await this.importModules({ packageInfo, memoryRunId, evidenceId, processForPid, counts, coverage, signal });
      await this.importHandles({ packageInfo, memoryRunId, evidenceId, processForPid, counts, coverage, signal });
      await this.importNetwork({ packageInfo, memoryRunId, evidenceId, processForPid, counts, coverage, signal });
      await this.importRegions({ packageInfo, memoryRunId, evidenceId, processForPid, counts, coverage, signal });
      const warningCount = coverage.orphanModules + coverage.orphanHandles + coverage.orphanNetwork + coverage.orphanRegions + coverage.invalidRegions + coverage.invalidTimestamps + coverage.invalidAddresses + coverage.ambiguousProcessPids.length;
      this.db.prepare(`UPDATE memory_analysis_runs SET status='completed', completed_at_utc=?, coverage_json=?, counts_json=?, warning_count=? WHERE memory_run_id=?`)
        .run(new Date().toISOString(), stableJson(coverage), stableJson(counts), warningCount, memoryRunId);
      return { memoryRunId, memoryImageId, reused: false, counts, coverage };
    } catch (error) {
      transaction(this.db, () => {
        for (const table of ["memory_regions", "memory_network", "memory_handles", "memory_modules", "memory_processes", "memory_source_files"]) {
          this.db.prepare(`DELETE FROM ${table} WHERE memory_run_id=?`).run(memoryRunId);
        }
        this.db.prepare(`UPDATE memory_analysis_runs SET status='failed', completed_at_utc=?, counts_json=?, coverage_json=?, error_count=1, error_json=? WHERE memory_run_id=?`)
          .run(new Date().toISOString(), stableJson(counts), stableJson(coverage), JSON.stringify({ message: error.message, code: error.code || null }), memoryRunId);
      });
      throw error;
    }
  }

  async importModules({ packageInfo, memoryRunId, evidenceId, processForPid, counts, coverage, signal }) {
    const file = packageInfo.files.find((item) => item.name === "modules.csv");
    const spec = this.contract.files.find((item) => item.name === "modules.csv");
    const insert = this.db.prepare(`INSERT INTO memory_modules(memory_module_id, memory_run_id, memory_process_id, source_pid, base_address,
      size_bytes, module_name, path, wow64, source_locator, raw_fields_json, unmapped_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
    const pending = [];
    let pendingBytes = 0;
    const flush = () => transaction(this.db, () => { for (const row of pending) insert.run(...row); pending.length = 0; pendingBytes = 0; });
    for await (const { record, sourceRow } of csvRows(file.filePath, signal)) {
      const pid = parseInteger(record.PID);
      const processId = processForPid(pid);
      if (!processId) coverage.orphanModules++;
      const base = normalizeAddress(record.Start) || `row:${sourceRow}`;
      if (base.startsWith("row:")) coverage.invalidAddresses++;
      const id = sourceRecordId({ caseId: this.caseId, evidenceId, parserId: "flair.memprocfs-module", parserIdentityVersion: PARSER_VERSION, sourceRecordKey: `${memoryRunId}:${sourceRow}:${pid}:${base}` });
      const rawJson = JSON.stringify(record);
      const unmappedJson = JSON.stringify(extraFields(record, spec.columns));
      pending.push([id, memoryRunId, processId, pid, base, parseInteger(record.Size, { hex: true }), String(record.Name || "unknown"),
        record.Path || record.KernelPath || null, parseInteger(record.Wow64), `${file.relativePath}#row=${sourceRow}`, rawJson, unmappedJson]);
      pendingBytes += Buffer.byteLength(rawJson) + Buffer.byteLength(unmappedJson);
      counts.modules++;
      if (pending.length >= 1000 || pendingBytes >= MAX_BATCH_BYTES) flush();
    }
    if (pending.length) flush();
  }

  async importHandles({ packageInfo, memoryRunId, evidenceId, processForPid, counts, coverage, signal }) {
    const file = packageInfo.files.find((item) => item.name === "handles.csv");
    const spec = this.contract.files.find((item) => item.name === "handles.csv");
    const insert = this.db.prepare(`INSERT INTO memory_handles(memory_handle_id, memory_run_id, memory_process_id, source_pid, handle_value,
      object_address, object_type, object_name, granted_access, source_locator, raw_fields_json, unmapped_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
    const pending = [];
    let pendingBytes = 0;
    const flush = () => transaction(this.db, () => { for (const row of pending) insert.run(...row); pending.length = 0; pendingBytes = 0; });
    for await (const { record, sourceRow } of csvRows(file.filePath, signal)) {
      const pid = parseInteger(record.PID);
      const processId = processForPid(pid);
      if (!processId) coverage.orphanHandles++;
      const handle = normalizeAddress(record.Handle) || String(record.Handle || `row:${sourceRow}`);
      const id = sourceRecordId({ caseId: this.caseId, evidenceId, parserId: "flair.memprocfs-handle", parserIdentityVersion: PARSER_VERSION, sourceRecordKey: `${memoryRunId}:${sourceRow}:${pid}:${handle}` });
      const rawJson = JSON.stringify(record);
      const unmappedJson = JSON.stringify(extraFields(record, spec.columns));
      pending.push([id, memoryRunId, processId, pid, handle, normalizeAddress(record.Object), record.Type || null,
        record.Description || record.Device || record.Tag || null, normalizeAddress(record.Access) || record.Access || null,
        `${file.relativePath}#row=${sourceRow}`, rawJson, unmappedJson]);
      pendingBytes += Buffer.byteLength(rawJson) + Buffer.byteLength(unmappedJson);
      counts.handles++;
      if (pending.length >= 1000 || pendingBytes >= MAX_BATCH_BYTES) flush();
    }
    if (pending.length) flush();
  }

  async importNetwork({ packageInfo, memoryRunId, evidenceId, processForPid, counts, coverage, signal }) {
    const file = packageInfo.files.find((item) => item.name === "net.csv");
    const spec = this.contract.files.find((item) => item.name === "net.csv");
    const insert = this.db.prepare(`INSERT INTO memory_network(memory_network_id, memory_run_id, memory_process_id, source_pid, protocol,
      local_address, local_port, remote_address, remote_port, state, create_time_utc, object_address, source_locator, raw_fields_json, unmapped_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
    const pending = [];
    let pendingBytes = 0;
    const flush = () => transaction(this.db, () => { for (const row of pending) insert.run(...row); pending.length = 0; pendingBytes = 0; });
    for await (const { record, sourceRow } of csvRows(file.filePath, signal)) {
      const pid = parseInteger(record.PID);
      const processId = processForPid(pid);
      if (!processId) coverage.orphanNetwork++;
      const timestamp = normalizeMemProcFsUtc(record.Time);
      if (record.Time && !timestamp) coverage.invalidTimestamps++;
      const id = sourceRecordId({ caseId: this.caseId, evidenceId, parserId: "flair.memprocfs-network", parserIdentityVersion: PARSER_VERSION, sourceRecordKey: `${memoryRunId}:${sourceRow}:${pid}:${record.Object || ""}` });
      const rawJson = JSON.stringify(record);
      const unmappedJson = JSON.stringify(extraFields(record, spec.columns));
      pending.push([id, memoryRunId, processId, pid, String(record.Proto || "unknown"), record.SrcAddr || null, parseInteger(record.SrcPort),
        record.DstAddr || null, parseInteger(record.DstPort), record.State || null, timestamp, normalizeAddress(record.Object),
        `${file.relativePath}#row=${sourceRow}`, rawJson, unmappedJson]);
      pendingBytes += Buffer.byteLength(rawJson) + Buffer.byteLength(unmappedJson);
      counts.network++;
      if (pending.length >= 1000 || pendingBytes >= MAX_BATCH_BYTES) flush();
    }
    if (pending.length) flush();
  }

  async importRegions({ packageInfo, memoryRunId, evidenceId, processForPid, counts, coverage, signal }) {
    const file = packageInfo.files.find((item) => item.name === "general.json");
    if (!file) throw new MemProcFsOutputError("MISSING_OUTPUT", "Preserved MemProcFS package is missing general.json");
    const insert = this.db.prepare(`INSERT INTO memory_regions(memory_region_id, memory_run_id, memory_process_id, source_pid,
      vad_object_address, start_address, end_address, size_bytes, protection, region_type, mapped_path, commit_charge, page_count,
      source_index, source_locator, raw_fields_json, unmapped_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
    const pending = [];
    let pendingBytes = 0;
    const flush = () => transaction(this.db, () => { for (const row of pending) insert.run(...row); pending.length = 0; pendingBytes = 0; });
    for await (const { record, sourceRow } of jsonlRows(file.filePath, signal)) {
      if (record.class !== "GEN" || record.ver !== this.contract.engine.version) throw new Error(`MemProcFS VAD record at line ${sourceRow} has an unsupported envelope`);
      if (record.type !== "vad") { coverage.ignoredGeneralRecords++; continue; }
      const pid = parseInteger(record.pid);
      const start = normalizeAddress(record.addr);
      const end = normalizeAddress(record.addr2);
      const size = parseInteger(record.size);
      let validRange = Boolean(start && end && size && size > 0);
      if (validRange) {
        try { validRange = BigInt(end) >= BigInt(start) && BigInt(end) - BigInt(start) + 1n === BigInt(size); }
        catch { validRange = false; }
      }
      if (!validRange) { coverage.invalidRegions++; continue; }
      const processId = processForPid(pid);
      if (!processId) coverage.orphanRegions++;
      const vadObject = normalizeAddress(record.obj);
      const description = String(record.desc2 || "");
      const protection = description.slice(0, 6).trim() || null;
      const mappedPath = description.length > 7 ? description.slice(7).trim() || null : null;
      const rawJson = JSON.stringify(record);
      const unmappedJson = JSON.stringify(extraFields(record, VAD_FIELDS));
      const id = sourceRecordId({ caseId: this.caseId, evidenceId, parserId: "flair.memprocfs-region", parserIdentityVersion: PARSER_VERSION, sourceRecordKey: `${memoryRunId}:${pid}:${vadObject || ""}:${start}:${end}:${record.i ?? sourceRow}` });
      pending.push([id, memoryRunId, processId, pid, vadObject, start, end, size, protection, String(record.desc || "").trim() || null,
        mappedPath, parseInteger(record.hex2, { hex: true }), parseInteger(record.hex, { hex: true }), parseInteger(record.i),
        `${file.relativePath}#line=${sourceRow}`, rawJson, unmappedJson]);
      pendingBytes += Buffer.byteLength(rawJson) + Buffer.byteLength(unmappedJson);
      counts.regions++;
      if (pending.length >= 1000 || pendingBytes >= MAX_BATCH_BYTES) flush();
    }
    if (pending.length) flush();
  }
}

module.exports = { MemProcFsNormalizer, PARSER_VERSION, normalizeAddress, normalizeMemProcFsUtc, parseInteger };
