const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");

const junteiContracts = require("../electron/juntei-templates.json");
const { createCaseWorkspace } = require("../electron/cases/workspace");
const { openSqlite } = require("../electron/storage/sqlite");
const {
  CONTRACT_ID, contractState, decodeHeader, discoverJunteiPackage, preserveJunteiPackage,
} = require("../electron/imports/juntei-package-importer");
const registerJunteiPackageHandlers = require("../electron/ipc/juntei-package-handlers");
const { JUNTEI_SCOPE } = require("../electron/ipc/juntei-package-handlers");
const { PathAuthorizer } = require("../electron/utils/path-authorizer");

function csvValue(value) { return `"${String(value ?? "").replaceAll('"', '""')}"`; }
function writeContractCsv(filePath, templateName, rows = [{}]) {
  const template = junteiContracts.templates.find((item) => item.name === templateName);
  if (!template) throw new Error(`Missing template ${templateName}`);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const lines = [template.columns.map(csvValue).join(",")];
  for (const source of rows) lines.push(template.columns.map((column) => csvValue(source[column] ?? `value-${column}`)).join(","));
  fs.writeFileSync(filePath, `${lines.join("\r\n")}\r\n`, "utf8");
}

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-juntei-"));
  const packageRoot = path.join(root, "JunteiOutput");
  const manifestPath = path.join(packageRoot, "manifest.csv");
  writeContractCsv(manifestPath, "Juntei auto-parse Manifest", [{
    Comp: "HOST01", Hostname: "HOST01", Artifact: "Prefetch", Category: "ProcessExecution",
    Status: "Success", Output: "ProcessExecution/Prefetch.csv", OutputFiles: "ProcessExecution/Prefetch.csv",
    DurationMs: "42", ExitCode: "0", Command: "juntei auto-parse",
  }]);
  const outputPath = path.join(packageRoot, "ProcessExecution", "Prefetch.csv");
  writeContractCsv(outputPath, "Juntei Prefetch", [{ ExecutableName: "CMD.EXE", RunCount: "2", LastRun: "2026-11-23T01:00:00Z" }]);
  fs.writeFileSync(path.join(packageRoot, "unknown.csv"), "One,Two\n1,2\n", "utf8");
  t.after(() => {
    try {
      for (const file of fs.readdirSync(root, { recursive: true, withFileTypes: true })) {
        if (file.isFile()) { try { fs.chmodSync(path.join(file.parentPath || file.path, file.name), 0o666); } catch {} }
      }
    } catch {}
    try { fs.rmSync(root, { recursive: true, force: true }); } catch {}
  });
  return { root, packageRoot, outputPath };
}

test("Juntei package discovery validates exact schemas and manifest coverage", async (t) => {
  const { packageRoot } = fixture(t);
  const discovery = await discoverJunteiPackage(packageRoot, { reportedVersion: "1.0.0" });
  assert.equal(discovery.contractId, CONTRACT_ID);
  assert.equal(discovery.contractState, "contract-version-match");
  assert.equal(discovery.recognized.length, 2);
  assert.deepEqual(discovery.recognized.map((item) => item.templateName).sort(), ["Juntei Prefetch", "Juntei auto-parse Manifest"].sort());
  assert.equal(discovery.manifest.rowCount, 1);
  assert.deepEqual(discovery.manifest.statusCounts, { Success: 1 });
  assert.equal(discovery.rejectedCsv[0].relativePath, "unknown.csv");
  assert.equal(discovery.rejectedCsv[0].reason, "No exact Juntei output contract matched");
});

test("Juntei producer version uncertainty remains explicit", () => {
  assert.equal(contractState(null), "source-version-unreported");
  assert.equal(contractState("1.0.0"), "contract-version-match");
  assert.equal(contractState("1.1.0"), "schema-compatible-version-unqualified");
});

test("Juntei header inspection supports UTF-16LE contracts", () => {
  const template = junteiContracts.templates.find((item) => item.name === "Juntei USN Journal");
  const text = `\uFEFF${template.columns.join("\t")}\r\n`;
  const inspected = decodeHeader(Buffer.from(text, "utf16le"));
  assert.equal(inspected.encoding, "utf-16le");
  assert.equal(inspected.delimiter, "\t");
  assert.deepEqual(inspected.headers, template.columns);
});

test("Juntei package preservation hashes files and records case provenance", async (t) => {
  const { root, packageRoot } = fixture(t);
  const created = createCaseWorkspace({ parentDirectory: root, directoryName: "case", name: "Juntei import" });
  const db = openSqlite(path.join(created.workspacePath, "metadata.sqlite"));
  t.after(() => { try { db.close(); } catch {} });
  const discovery = await discoverJunteiPackage(packageRoot, { reportedVersion: "1.1.0" });
  const imported = await preserveJunteiPackage({
    db, caseId: created.manifest.case_id, workspacePath: created.workspacePath, discovery,
    selectedRelativePaths: ["ProcessExecution/Prefetch.csv"],
  });
  assert.equal(imported.items.length, 1);
  assert.equal(imported.contractState, "schema-compatible-version-unqualified");
  assert.equal(fs.existsSync(imported.items[0].preservedPath), true);
  assert.match(imported.items[0].preservedPath, /native-imports[\\/]juntei/);
  const evidence = db.prepare("SELECT * FROM evidence_items WHERE evidence_id=?").get(imported.items[0].evidenceId);
  assert.equal(evidence.original_path, imported.items[0].sourcePath);
  assert.equal(evidence.current_path, imported.items[0].preservedPath);
  assert.equal(db.prepare("SELECT digest_hex FROM evidence_hashes WHERE evidence_id=?").get(evidence.evidence_id).digest_hex, imported.items[0].sha256);
  const collection = db.prepare("SELECT metadata_json FROM evidence_collections WHERE collection_id=?").get(imported.collectionId);
  assert.equal(JSON.parse(collection.metadata_json).contractState, "schema-compatible-version-unqualified");
  assert.equal(db.prepare("SELECT action FROM audit_events WHERE entity_id=?").get(imported.collectionId).action, "juntei-package.imported");
});

test("Juntei package selection cannot escape validated outputs", async (t) => {
  const { root, packageRoot } = fixture(t);
  const created = createCaseWorkspace({ parentDirectory: root, directoryName: "case", name: "Juntei selection" });
  const db = openSqlite(path.join(created.workspacePath, "metadata.sqlite"));
  t.after(() => { try { db.close(); } catch {} });
  const discovery = await discoverJunteiPackage(packageRoot);
  await assert.rejects(() => preserveJunteiPackage({
    db, caseId: created.manifest.case_id, workspacePath: created.workspacePath, discovery,
    selectedRelativePaths: ["../outside.csv"],
  }), /not in the validated package/);
});

test("Juntei IPC rejects unselected roots and queues only explicit processed outputs", async (t) => {
  const { packageRoot } = fixture(t);
  const handlers = new Map();
  const authorizer = new PathAuthorizer();
  let inspectedRoot = null;
  const queued = [];
  registerJunteiPackageHandlers((name, handler) => handlers.set(name, handler), () => {}, {
    _activeWindow: () => null,
    pathAuthorizer: authorizer,
    caseService: {
      inspectJunteiPackage: async (root) => { inspectedRoot = root; return { root }; },
      importJunteiPackage: async () => ({
        packageId: "package-1", collectionId: "collection-1", contractId: CONTRACT_ID, contractState: "source-version-unreported",
        items: [
          { templateName: "Juntei auto-parse Manifest", absolutePath: path.join(packageRoot, "manifest.csv"), preservedPath: "manifest.csv", evidenceId: "e0" },
          { templateName: "Juntei Prefetch", absolutePath: path.join(packageRoot, "ProcessExecution", "Prefetch.csv"), preservedPath: "Prefetch.csv", evidenceId: "e1", relativePath: "ProcessExecution/Prefetch.csv" },
        ],
      }),
    },
    enqueueImport: (filePath, options) => { queued.push({ filePath, options }); return true; },
  });
  assert.throws(() => handlers.get("juntei-package-inspect")(null, { rootPath: packageRoot }), /not authorized/);
  const authorized = authorizer.authorize(JUNTEI_SCOPE, packageRoot, { recursive: true }).path;
  await handlers.get("juntei-package-inspect")(null, { rootPath: authorized });
  assert.equal(inspectedRoot, authorized);
  const result = await handlers.get("juntei-package-import")(null, { rootPath: authorized, selectedRelativePaths: ["ProcessExecution/Prefetch.csv"] });
  assert.equal(result.enqueued, 1);
  assert.equal(queued.length, 1);
  assert.equal(queued[0].filePath, "Prefetch.csv");
  assert.equal(queued[0].options.sourceFormat, "juntei-output");
  assert.equal(Object.hasOwn(result.items[0], "absolutePath"), false);
});
