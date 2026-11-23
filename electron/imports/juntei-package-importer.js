const fs = require("fs");
const path = require("path");
const csvParser = require("csv-parser");
const { parseCSVLine, detectDelimiter, detectEncoding } = require("../parsers/csv");
const { detectFormatTemplate } = require("../format-templates");
const junteiContracts = require("../juntei-templates.json");
const { uuidV7 } = require("../cases/ids");
const { EvidenceRepository } = require("../evidence/evidence-repository");
const { hashFileReadOnly } = require("../evidence/hash-service");
const { CaseRepository } = require("../cases/case-repository");

const CONTRACT_ID = "juntei-output-contract/1.0.0-ad90313";
const QUALIFICATION_TARGET = Object.freeze({ version: "1.1.0", commit: "c6377419fa7b839e616500da43002176aeaef626" });
const MAX_FILES = 100000;
const MAX_DEPTH = 24;
const MAX_MANIFEST_ROWS = 10000;

function decodeHeader(buffer) {
  const encoding = detectEncoding(buffer);
  let text;
  if (encoding === "utf-16le") text = buffer.toString("utf16le").replace(/^\uFEFF/, "");
  else if (encoding === "utf-16be") {
    const swapped = Buffer.from(buffer.subarray(0, buffer.length - (buffer.length % 2)));
    swapped.swap16();
    text = swapped.toString("utf16le").replace(/^\uFEFF/, "");
  } else text = buffer.toString("utf8").replace(/^\uFEFF/, "");
  const firstRecord = text.match(/^(?:[^"\r\n]|"(?:[^"]|"")*")*(?=\r?\n|$)/)?.[0] || "";
  const delimiter = detectDelimiter(firstRecord);
  return { headers: parseCSVLine(firstRecord, delimiter).map((header) => header.trim()), delimiter, encoding };
}

function inspectCsv(filePath) {
  const fd = fs.openSync(filePath, "r");
  try {
    const buffer = Buffer.alloc(128 * 1024);
    const bytesRead = fs.readSync(fd, buffer, 0, buffer.length, 0);
    return decodeHeader(buffer.subarray(0, bytesRead));
  } finally { fs.closeSync(fd); }
}

function contractState(reportedVersion) {
  const version = String(reportedVersion || "").trim();
  if (!version) return "source-version-unreported";
  if (/^1\.0\.0(?:\b|$)/.test(version)) return "contract-version-match";
  return "schema-compatible-version-unqualified";
}

async function readManifest(filePath, delimiter) {
  const rows = [];
  const statusCounts = {};
  const errors = [];
  const stream = fs.createReadStream(filePath).pipe(csvParser({ separator: delimiter, strict: false }));
  let seen = 0;
  for await (const row of stream) {
    seen++;
    if (seen > MAX_MANIFEST_ROWS) throw new Error(`Juntei manifest exceeds ${MAX_MANIFEST_ROWS} rows`);
    const status = String(row.Status || "unreported");
    statusCounts[status] = (statusCounts[status] || 0) + 1;
    if (row.Error) errors.push({ row: seen, artifact: row.Artifact || null, error: String(row.Error).slice(0, 2000) });
    rows.push(row);
  }
  return { rowCount: rows.length, statusCounts, errors, rows };
}

async function discoverJunteiPackage(rootPath, { reportedVersion = null, maxFiles = MAX_FILES, maxDepth = MAX_DEPTH } = {}) {
  const root = fs.realpathSync.native(path.resolve(rootPath));
  if (!fs.statSync(root).isDirectory()) throw new Error("Juntei package root must be a directory");
  const recognized = [];
  const rejectedCsv = [];
  const stack = [{ directory: root, depth: 0 }];
  let scannedFiles = 0;
  let truncated = false;
  while (stack.length) {
    const { directory, depth } = stack.pop();
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const candidate = path.join(directory, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (depth < maxDepth) stack.push({ directory: candidate, depth: depth + 1 });
        continue;
      }
      if (!entry.isFile()) continue;
      scannedFiles++;
      if (scannedFiles > maxFiles) { truncated = true; break; }
      if (path.extname(entry.name).toLowerCase() !== ".csv") continue;
      let inspected;
      try { inspected = inspectCsv(candidate); } catch (error) {
        rejectedCsv.push({ relativePath: path.relative(root, candidate).replaceAll("\\", "/"), reason: error.message });
        continue;
      }
      const template = detectFormatTemplate(inspected.headers);
      if (!template?.name?.startsWith("Juntei ")) {
        rejectedCsv.push({ relativePath: path.relative(root, candidate).replaceAll("\\", "/"), reason: "No exact Juntei output contract matched" });
        continue;
      }
      const stat = fs.statSync(candidate);
      recognized.push({
        absolutePath: candidate,
        relativePath: path.relative(root, candidate).replaceAll("\\", "/"),
        templateName: template.name,
        producedBy: template.producedBy || [],
        columns: inspected.headers,
        timestampColumns: template.timestampColumns || [],
        encoding: inspected.encoding,
        delimiter: inspected.delimiter,
        sizeBytes: stat.size,
      });
    }
    if (truncated) break;
  }
  recognized.sort((a, b) => a.relativePath.localeCompare(b.relativePath));
  const manifests = recognized.filter((item) => item.templateName === "Juntei auto-parse Manifest");
  let manifest = null;
  if (manifests.length === 1) {
    const details = await readManifest(manifests[0].absolutePath, manifests[0].delimiter);
    manifest = { ...manifests[0], ...details, rows: undefined };
  } else if (manifests.length > 1) {
    throw new Error("Juntei package contains multiple manifest.csv contracts");
  }
  return {
    root, contractId: CONTRACT_ID, contractSource: junteiContracts.junteiVersion,
    qualificationTarget: QUALIFICATION_TARGET, reportedVersion: reportedVersion || null,
    contractState: contractState(reportedVersion), scannedFiles, truncated,
    manifest, recognized, rejectedCsv,
    warnings: [
      ...(manifest ? [] : ["No exact Juntei auto-parse manifest contract was found; provenance is limited to file paths and schemas."]),
      ...(contractState(reportedVersion) === "contract-version-match" ? [] : ["Output schemas match stored Juntei 1.0.0 contracts, but the producing tool version is not qualified."]),
      ...(truncated ? [`Discovery stopped after ${maxFiles} files.`] : []),
    ],
  };
}

function selectedSet(discovery, selectedRelativePaths) {
  const available = new Map(discovery.recognized.map((item) => [item.relativePath, item]));
  const requested = Array.isArray(selectedRelativePaths) && selectedRelativePaths.length
    ? selectedRelativePaths : discovery.recognized.map((item) => item.relativePath);
  const selected = [];
  for (const relativePath of new Set(requested)) {
    const item = available.get(relativePath);
    if (!item) throw new Error(`Selected Juntei output is not in the validated package: ${relativePath}`);
    selected.push(item);
  }
  return selected;
}

async function preserveJunteiPackage({ db, caseId, workspacePath, discovery, selectedRelativePaths }) {
  const selected = selectedSet(discovery, selectedRelativePaths);
  if (!selected.length) throw new Error("Select at least one validated Juntei output");
  const packageId = uuidV7();
  const destinationRoot = path.resolve(workspacePath, "native-imports", "juntei", packageId);
  const allowedRoot = path.resolve(workspacePath, "native-imports", "juntei") + path.sep;
  if (!destinationRoot.startsWith(allowedRoot)) throw new Error("Juntei preservation path escaped the case workspace");
  fs.mkdirSync(destinationRoot, { recursive: true });
  const evidence = new EvidenceRepository(db);
  const collectionId = evidence.createCollection({
    caseId, name: `Juntei output package ${packageId.slice(0, 8)}`, collector: "Juntei output import",
    metadata: {
      packageId, sourceRoot: discovery.root, contractId: discovery.contractId,
      contractSource: discovery.contractSource, qualificationTarget: discovery.qualificationTarget,
      reportedVersion: discovery.reportedVersion, contractState: discovery.contractState,
      manifest: discovery.manifest ? { relativePath: discovery.manifest.relativePath, rowCount: discovery.manifest.rowCount, statusCounts: discovery.manifest.statusCounts } : null,
    },
  });
  const items = [];
  for (const item of selected) {
    const source = fs.realpathSync.native(item.absolutePath);
    const relative = path.relative(discovery.root, source);
    if (!relative || relative.startsWith("..") || path.isAbsolute(relative)) throw new Error("Juntei output escaped the selected package root");
    const destination = path.resolve(destinationRoot, relative);
    if (!(destination === destinationRoot || destination.startsWith(destinationRoot + path.sep))) throw new Error("Juntei output destination escaped the preservation root");
    fs.mkdirSync(path.dirname(destination), { recursive: true });
    const sourceHash = await hashFileReadOnly(source);
    await fs.promises.copyFile(source, destination, fs.constants.COPYFILE_EXCL);
    const destinationHash = await hashFileReadOnly(destination);
    if (destinationHash.digestHex !== sourceHash.digestHex) throw new Error(`Hash mismatch while preserving ${item.relativePath}`);
    try { fs.chmodSync(destination, 0o444); } catch {}
    const evidenceId = evidence.addItem({
      collectionId, artifactType: `juntei:${item.templateName.replace(/^Juntei\s+/i, "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "")}`,
      originalPath: source, currentPath: destination, relativePath: item.relativePath,
      discoveryReason: "juntei-processed-package-import",
      metadata: {
        packageId, tool: "Juntei", reportedVersion: discovery.reportedVersion,
        contractId: discovery.contractId, contractState: discovery.contractState,
        templateName: item.templateName, timestampColumns: item.timestampColumns,
      },
    });
    evidence.recordHash({ evidenceId, algorithm: "sha256", digestHex: sourceHash.digestHex, sizeBytes: sourceHash.sizeBytes, pathAtVerification: destination });
    items.push({ ...item, sourcePath: source, preservedPath: destination, evidenceId, sha256: sourceHash.digestHex });
  }
  new CaseRepository(db).audit(caseId, "juntei-package.imported", "evidence_collection", collectionId, {
    packageId, selectedCount: items.length, contractId: discovery.contractId, contractState: discovery.contractState,
  });
  return { packageId, collectionId, contractId: discovery.contractId, contractState: discovery.contractState, items };
}

module.exports = {
  CONTRACT_ID, MAX_DEPTH, MAX_FILES, MAX_MANIFEST_ROWS, QUALIFICATION_TARGET,
  contractState, decodeHeader, discoverJunteiPackage, inspectCsv, preserveJunteiPackage,
};
