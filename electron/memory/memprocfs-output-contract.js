const fs = require("fs");
const path = require("path");
const { hashFileReadOnly } = require("../evidence/hash-service");

const DEFAULT_CONTRACT_PATH = path.resolve(__dirname, "../../qualification/memprocfs-output-contract-v5.19.json");
const MAX_HEADER_BYTES = 64 * 1024;

class MemProcFsOutputError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.name = "MemProcFsOutputError";
    this.code = code;
    this.details = details;
  }
}

function loadMemProcFsOutputContract(contractPath = DEFAULT_CONTRACT_PATH) {
  const contract = JSON.parse(fs.readFileSync(contractPath, "utf8"));
  if (contract.schema !== "flair.memprocfs-output-contract/1.0.0") {
    throw new MemProcFsOutputError("UNSUPPORTED_CONTRACT", `Unsupported MemProcFS output contract: ${contract.schema || "missing"}`);
  }
  if (contract.engine?.version !== "5.19" || contract.engine?.releaseTag !== "v5.19") {
    throw new MemProcFsOutputError("ENGINE_VERSION_MISMATCH", "MemProcFS output contract must remain pinned to v5.19");
  }
  if (!Array.isArray(contract.files) || !contract.files.length) {
    throw new MemProcFsOutputError("INVALID_CONTRACT", "MemProcFS output contract contains no files");
  }
  return Object.freeze(contract);
}

function parseCsvRecord(record) {
  const fields = [];
  let value = "";
  let quoted = false;
  for (let index = 0; index < record.length; index++) {
    const character = record[index];
    if (character === '"') {
      if (quoted && record[index + 1] === '"') { value += '"'; index++; }
      else quoted = !quoted;
    } else if (character === "," && !quoted) {
      fields.push(value);
      value = "";
    } else value += character;
  }
  if (quoted) throw new MemProcFsOutputError("TRUNCATED_HEADER", "MemProcFS CSV header contains an unterminated quoted field");
  fields.push(value);
  return fields;
}

function readHeader(filePath) {
  const descriptor = fs.openSync(filePath, "r");
  try {
    const buffer = Buffer.alloc(MAX_HEADER_BYTES);
    const bytesRead = fs.readSync(descriptor, buffer, 0, buffer.length, 0);
    if (!bytesRead) throw new MemProcFsOutputError("EMPTY_OUTPUT", `MemProcFS output is empty: ${path.basename(filePath)}`);
    const bytes = buffer.subarray(0, bytesRead);
    const newline = bytes.indexOf(0x0a);
    if (newline < 0) throw new MemProcFsOutputError("TRUNCATED_HEADER", `MemProcFS output has no complete header: ${path.basename(filePath)}`);
    const text = bytes.subarray(0, newline).toString("utf8").replace(/^\uFEFF/, "").replace(/\r$/, "");
    return parseCsvRecord(text);
  } finally { fs.closeSync(descriptor); }
}

function safeContractFile(csvRoot, name) {
  if (path.basename(name) !== name || !name.toLowerCase().endsWith(".csv")) {
    throw new MemProcFsOutputError("UNSAFE_CONTRACT_PATH", `Unsafe MemProcFS output name: ${name}`);
  }
  const candidate = path.resolve(csvRoot, name);
  if (!candidate.startsWith(path.resolve(csvRoot) + path.sep)) {
    throw new MemProcFsOutputError("UNSAFE_CONTRACT_PATH", `MemProcFS output escaped CSV root: ${name}`);
  }
  return candidate;
}

function inspectMemProcFsCsvFile(filePath, specification) {
  const stat = fs.lstatSync(filePath);
  if (!stat.isFile() || stat.isSymbolicLink()) {
    throw new MemProcFsOutputError("UNSAFE_OUTPUT", `MemProcFS output must be a regular file: ${specification.name}`);
  }
  const columns = readHeader(filePath);
  const expected = specification.columns;
  const prefixMatches = expected.every((column, index) => columns[index] === column);
  if (!prefixMatches || columns.length < expected.length) {
    throw new MemProcFsOutputError("HEADER_MISMATCH", `MemProcFS ${specification.name} does not match the pinned v5.19 header`, { expected, observed: columns });
  }
  const finalByte = Buffer.alloc(1);
  const descriptor = fs.openSync(filePath, "r");
  try { fs.readSync(descriptor, finalByte, 0, 1, stat.size - 1); } finally { fs.closeSync(descriptor); }
  if (finalByte[0] !== 0x0a) {
    throw new MemProcFsOutputError("TRUNCATED_OUTPUT", `MemProcFS output does not end with a complete record: ${specification.name}`);
  }
  return {
    name: specification.name,
    filePath,
    sizeBytes: stat.size,
    modifiedMs: stat.mtimeMs,
    columns,
    extraColumns: columns.slice(expected.length),
    source: specification.source,
  };
}

function inspectMemProcFsJsonlFile(filePath, specification) {
  const stat = fs.lstatSync(filePath);
  if (!stat.isFile() || stat.isSymbolicLink() || !stat.size) {
    throw new MemProcFsOutputError("UNSAFE_OUTPUT", `MemProcFS output must be a non-empty regular file: ${specification.name}`);
  }
  const descriptor = fs.openSync(filePath, "r");
  try {
    const buffer = Buffer.alloc(Math.min(MAX_HEADER_BYTES, stat.size));
    const bytesRead = fs.readSync(descriptor, buffer, 0, buffer.length, 0);
    const newline = buffer.subarray(0, bytesRead).indexOf(0x0a);
    if (newline < 0) throw new MemProcFsOutputError("TRUNCATED_OUTPUT", `MemProcFS JSONL output has no complete record: ${specification.name}`);
    let first;
    try { first = JSON.parse(buffer.subarray(0, newline).toString("utf8").replace(/^\uFEFF/, "").replace(/\r$/, "")); }
    catch { throw new MemProcFsOutputError("JSONL_ENVELOPE_MISMATCH", `MemProcFS ${specification.name} does not start with valid JSON`); }
    for (const [key, value] of Object.entries(specification.requiredEnvelope || {})) {
      if (first?.[key] !== value) throw new MemProcFsOutputError("JSONL_ENVELOPE_MISMATCH", `MemProcFS ${specification.name} does not match the pinned v5.19 envelope`, { key, expected: value, observed: first?.[key] });
    }
    const finalByte = Buffer.alloc(1);
    fs.readSync(descriptor, finalByte, 0, 1, stat.size - 1);
    if (finalByte[0] !== 0x0a) throw new MemProcFsOutputError("TRUNCATED_OUTPUT", `MemProcFS output does not end with a complete record: ${specification.name}`);
    return { name: specification.name, kind: specification.kind, filePath, sizeBytes: stat.size, modifiedMs: stat.mtimeMs, recordType: specification.recordType, source: specification.source };
  } finally { fs.closeSync(descriptor); }
}

function inspectMemProcFsOutputs({ mountRoot, contract = loadMemProcFsOutputContract() }) {
  const csvRoot = path.resolve(mountRoot, ...contract.completion.csvDirectory.split("/"));
  const results = [];
  for (const specification of contract.files) {
    const filePath = safeContractFile(csvRoot, specification.name);
    if (!fs.existsSync(filePath)) {
      if (specification.required) throw new MemProcFsOutputError("MISSING_OUTPUT", `Required MemProcFS output is missing: ${specification.name}`);
      continue;
    }
    results.push(inspectMemProcFsCsvFile(filePath, specification));
  }
  for (const specification of contract.supplementalFiles || []) {
    const filePath = path.resolve(mountRoot, ...specification.mountRelativePath.split("/"));
    if (!fs.existsSync(filePath)) {
      if (specification.required) throw new MemProcFsOutputError("MISSING_OUTPUT", `Required MemProcFS output is missing: ${specification.name}`);
      continue;
    }
    results.push(inspectMemProcFsJsonlFile(filePath, specification));
  }
  return { contractId: contract.contractId, engine: contract.engine, csvRoot, files: results };
}

function createMemProcFsCompletionObserver({ mountRoot, contract = loadMemProcFsOutputContract(), stableObservations = contract.completion.stableObservations }) {
  let priorSnapshot = null;
  let stableCount = 0;
  return async function observe() {
    const progressPath = path.resolve(mountRoot, ...contract.completion.progressPath.split("/"));
    let progress;
    try { progress = fs.readFileSync(progressPath, "utf8").trim(); }
    catch (error) {
      if (error.code === "ENOENT") return false;
      throw error;
    }
    if (progress !== contract.completion.completeValue) {
      priorSnapshot = null;
      stableCount = 0;
      return false;
    }
    let inspection;
    try { inspection = inspectMemProcFsOutputs({ mountRoot, contract }); }
    catch (error) {
      if (error.code === "MISSING_OUTPUT") return false;
      throw error;
    }
    const snapshot = JSON.stringify(inspection.files.map(({ name, sizeBytes, modifiedMs }) => [name, sizeBytes, modifiedMs]));
    stableCount = snapshot === priorSnapshot ? stableCount + 1 : 1;
    priorSnapshot = snapshot;
    return stableCount >= Math.max(1, stableObservations);
  };
}

async function preserveMemProcFsOutputs({ mountRoot, destinationRoot, contract = loadMemProcFsOutputContract() }) {
  const inspection = inspectMemProcFsOutputs({ mountRoot, contract });
  const destination = path.resolve(destinationRoot);
  if (fs.existsSync(destination) && fs.readdirSync(destination).length) {
    throw new MemProcFsOutputError("DESTINATION_NOT_EMPTY", "MemProcFS preservation destination must be empty");
  }
  fs.mkdirSync(destination, { recursive: true });
  const files = [];
  try {
    for (const output of inspection.files) {
      const target = path.resolve(destination, output.name);
      if (!target.startsWith(destination + path.sep)) throw new MemProcFsOutputError("UNSAFE_DESTINATION", `Preservation path escaped destination: ${output.name}`);
      const sourceHash = await hashFileReadOnly(output.filePath);
      await fs.promises.copyFile(output.filePath, target, fs.constants.COPYFILE_EXCL);
      const preservedHash = await hashFileReadOnly(target);
      if (sourceHash.digestHex !== preservedHash.digestHex) {
        throw new MemProcFsOutputError("COPY_HASH_MISMATCH", `Hash mismatch while preserving ${output.name}`);
      }
      try { fs.chmodSync(target, 0o444); } catch {}
      files.push({ name: output.name, kind: output.kind || "csv", sizeBytes: output.sizeBytes, sha256: sourceHash.digestHex, columns: output.columns || null, extraColumns: output.extraColumns || [] });
    }
    const manifest = { schema: "flair.memprocfs-preserved-output/1.0.0", contractId: contract.contractId, engine: contract.engine, files };
    fs.writeFileSync(path.join(destination, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`, { encoding: "utf8", flag: "wx" });
    return { destination, manifest };
  } catch (error) {
    for (const file of files) { try { fs.chmodSync(path.join(destination, file.name), 0o666); } catch {} }
    try { fs.rmSync(destination, { recursive: true, force: true }); } catch {}
    throw error;
  }
}

module.exports = {
  DEFAULT_CONTRACT_PATH,
  MemProcFsOutputError,
  loadMemProcFsOutputContract,
  inspectMemProcFsCsvFile,
  inspectMemProcFsJsonlFile,
  inspectMemProcFsOutputs,
  createMemProcFsCompletionObserver,
  preserveMemProcFsOutputs,
};
