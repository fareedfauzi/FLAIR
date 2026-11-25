const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const {
  loadMemProcFsOutputContract,
  inspectMemProcFsOutputs,
  createMemProcFsCompletionObserver,
  preserveMemProcFsOutputs,
} = require("../electron/memory/memprocfs-output-contract");

function fixture(t, { extraColumn = false } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-memprocfs-output-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const contract = loadMemProcFsOutputContract();
  const csvRoot = path.join(root, "forensic", "csv");
  fs.mkdirSync(csvRoot, { recursive: true });
  fs.writeFileSync(path.join(root, "forensic", "progress_percent.txt"), "100\n");
  for (const output of contract.files) {
    const columns = extraColumn ? [...output.columns, "FutureField"] : output.columns;
    fs.writeFileSync(path.join(csvRoot, output.name), `${columns.join(",")}\n${columns.map((_, index) => `v${index}`).join(",")}\n`);
  }
  const jsonRoot = path.join(root, "forensic", "json");
  fs.mkdirSync(jsonRoot, { recursive: true });
  fs.writeFileSync(path.join(jsonRoot, "general.json"), `${JSON.stringify({ class: "GEN", ver: "5.19", sys: "fixture", type: "systeminformation", i: 0 })}\n`);
  return { root, contract, csvRoot };
}

test("pinned MemProcFS v5.19 contract validates the four core forensic CSV headers", (t) => {
  const value = fixture(t);
  const result = inspectMemProcFsOutputs({ mountRoot: value.root, contract: value.contract });
  assert.equal(result.contractId, "memprocfs-forensic-csv/v5.19");
  assert.deepEqual(result.files.map((file) => file.name), ["process.csv", "modules.csv", "handles.csv", "net.csv", "general.json"]);
  assert.ok(result.files.filter((file) => file.name.endsWith(".csv")).every((file) => file.extraColumns.length === 0));
});

test("completion requires progress 100 and two stable validated observations", async (t) => {
  const value = fixture(t);
  const observe = createMemProcFsCompletionObserver({ mountRoot: value.root, contract: value.contract });
  fs.writeFileSync(path.join(value.root, "forensic", "progress_percent.txt"), "99\n");
  assert.equal(await observe(), false);
  fs.writeFileSync(path.join(value.root, "forensic", "progress_percent.txt"), "100\n");
  assert.equal(await observe(), false);
  assert.equal(await observe(), true);
});

test("completion remains false while a required output is missing", async (t) => {
  const value = fixture(t);
  fs.unlinkSync(path.join(value.csvRoot, "net.csv"));
  const observe = createMemProcFsCompletionObserver({ mountRoot: value.root, contract: value.contract, stableObservations: 1 });
  assert.equal(await observe(), false);
  assert.throws(() => inspectMemProcFsOutputs({ mountRoot: value.root, contract: value.contract }), (error) => error.code === "MISSING_OUTPUT");
  fs.copyFileSync(path.join(value.csvRoot, "process.csv"), path.join(value.csvRoot, "net.csv"));
  const netColumns = value.contract.files.find((file) => file.name === "net.csv").columns;
  fs.writeFileSync(path.join(value.csvRoot, "net.csv"), `${netColumns.join(",")}\n`);
  fs.unlinkSync(path.join(value.root, "forensic", "json", "general.json"));
  assert.throws(() => inspectMemProcFsOutputs({ mountRoot: value.root, contract: value.contract }), (error) => error.code === "MISSING_OUTPUT");
});

test("wrong headers and truncated final records fail closed", (t) => {
  const value = fixture(t);
  fs.writeFileSync(path.join(value.csvRoot, "process.csv"), "PID,Wrong\n");
  assert.throws(() => inspectMemProcFsOutputs({ mountRoot: value.root, contract: value.contract }), (error) => error.code === "HEADER_MISMATCH");
  fs.writeFileSync(path.join(value.csvRoot, "process.csv"), `${value.contract.files[0].columns.join(",")}\npartial`);
  assert.throws(() => inspectMemProcFsOutputs({ mountRoot: value.root, contract: value.contract }), (error) => error.code === "TRUNCATED_OUTPUT");
});

test("appended unknown columns remain in the preserved byte-for-byte output and manifest", async (t) => {
  const value = fixture(t, { extraColumn: true });
  const destination = path.join(value.root, "preserved");
  const result = await preserveMemProcFsOutputs({ mountRoot: value.root, destinationRoot: destination, contract: value.contract });
  assert.deepEqual(result.manifest.files[0].extraColumns, ["FutureField"]);
  assert.deepEqual(fs.readFileSync(path.join(destination, "process.csv")), fs.readFileSync(path.join(value.csvRoot, "process.csv")));
  assert.equal(JSON.parse(fs.readFileSync(path.join(destination, "manifest.json"), "utf8")).schema, "flair.memprocfs-preserved-output/1.0.0");
});

test("symbolic-link outputs and non-empty destinations are rejected", async (t) => {
  const value = fixture(t);
  const target = path.join(value.csvRoot, "net-real.csv");
  fs.renameSync(path.join(value.csvRoot, "net.csv"), target);
  try {
    fs.symlinkSync(target, path.join(value.csvRoot, "net.csv"), "file");
    assert.throws(() => inspectMemProcFsOutputs({ mountRoot: value.root, contract: value.contract }), (error) => error.code === "UNSAFE_OUTPUT");
    fs.unlinkSync(path.join(value.csvRoot, "net.csv"));
  } catch (error) {
    if (error.code !== "EPERM") throw error;
  }
  fs.renameSync(target, path.join(value.csvRoot, "net.csv"));
  const destination = path.join(value.root, "occupied");
  fs.mkdirSync(destination);
  fs.writeFileSync(path.join(destination, "existing.txt"), "keep");
  await assert.rejects(() => preserveMemProcFsOutputs({ mountRoot: value.root, destinationRoot: destination, contract: value.contract }), (error) => error.code === "DESTINATION_NOT_EMPTY");
});
