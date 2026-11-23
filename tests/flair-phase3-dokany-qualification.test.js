const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { spawnSync } = require("child_process");
const { DOKANY_TARGET_VERSION, createDokanyProbe, qualifyDokanyRuntime } = require("../electron/memory/dokany-qualification");

function digest(value) { return crypto.createHash("sha256").update(value).digest("hex"); }

function runtimeFixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-dokany-policy-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dll = path.join(root, "System32", "dokan2.dll");
  const driver = path.join(root, "System32", "drivers", "dokan2.sys");
  fs.mkdirSync(path.dirname(driver), { recursive: true });
  fs.writeFileSync(dll, "synthetic dll");
  fs.writeFileSync(driver, "synthetic driver");
  return { root, dll, driver };
}

test("Dokany qualification reaches only ready-for-mount-test after exact checks", async (t) => {
  const value = runtimeFixture(t);
  const probe = {
    fileVersion: async () => ({ schema: "flair.file-version/1", version: DOKANY_TARGET_VERSION }),
    serviceStatus: async () => ({ schema: "flair.service-status/1", installed: true, state: "running" }),
    elevationStatus: async () => ({ schema: "flair.elevation/1", elevated: false }),
  };
  const result = await qualifyDokanyRuntime({
    windowsRoot: value.root,
    probe,
    verifySignature: async (filePath) => ({ status: "valid", targetSha256: digest(fs.readFileSync(filePath)) }),
  });
  assert.equal(result.status, "ready-for-mount-test");
  assert.equal(result.elevation.elevated, false);
  assert.equal(result.files.length, 2);
});

test("Dokany qualification reports missing, version, signature and service gates", async (t) => {
  const value = runtimeFixture(t);
  const baseProbe = {
    fileVersion: async () => ({ version: DOKANY_TARGET_VERSION }),
    serviceStatus: async () => ({ installed: true, state: "running" }),
    elevationStatus: async () => ({ elevated: true }),
  };
  fs.unlinkSync(value.driver);
  assert.equal((await qualifyDokanyRuntime({ windowsRoot: value.root, probe: baseProbe, verifySignature: async () => ({ status: "valid" }) })).status, "missing");
  fs.writeFileSync(value.driver, "synthetic driver");
  assert.equal((await qualifyDokanyRuntime({ windowsRoot: value.root, probe: { ...baseProbe, fileVersion: async () => ({ version: "2.1.0.1000" }) }, verifySignature: async (filePath) => ({ status: "valid", targetSha256: digest(fs.readFileSync(filePath)) }) })).status, "version-mismatch");
  assert.equal((await qualifyDokanyRuntime({ windowsRoot: value.root, probe: baseProbe, verifySignature: async (filePath) => ({ status: "invalid", targetSha256: digest(fs.readFileSync(filePath)) }) })).status, "signature-failed");
  assert.equal((await qualifyDokanyRuntime({ windowsRoot: value.root, probe: { ...baseProbe, serviceStatus: async () => ({ installed: true, state: "stopped" }) }, verifySignature: async (filePath) => ({ status: "valid", targetSha256: digest(fs.readFileSync(filePath)) }) })).status, "service-not-running");
  assert.equal((await qualifyDokanyRuntime({ windowsRoot: value.root, probe: { ...baseProbe, serviceStatus: async () => ({ installed: null, state: "access-denied" }) }, verifySignature: async (filePath) => ({ status: "valid", targetSha256: digest(fs.readFileSync(filePath)) }) })).status, "service-query-denied");
});

test("native helper reports file version, service state and elevation read-only", { skip: process.platform !== "win32" }, async (t) => {
  const compiler = spawnSync("gcc", ["--version"], { windowsHide: true, encoding: "utf8" });
  if (compiler.status !== 0) return t.skip("A Windows C compiler is not available for the native Dokany probe test");
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-dokany-native-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const helper = path.join(root, "flair-job-host.exe");
  const source = path.resolve(__dirname, "../native/windows/flair-job-host.c");
  const build = spawnSync("gcc", [source, "-municode", "-O2", "-s", "-o", helper, "-lwintrust", "-lcrypt32", "-lversion", "-ladvapi32"], { windowsHide: true, encoding: "utf8" });
  assert.equal(build.status, 0, build.stderr || build.stdout);
  const probe = await createDokanyProbe({ helperPath: helper, expectedHelperSha256: digest(fs.readFileSync(helper)) });
  const version = await probe.fileVersion(path.join(process.env.WINDIR || "C:\\Windows", "System32", "kernel32.dll"));
  const service = await probe.serviceStatus();
  const elevation = await probe.elevationStatus();
  assert.match(version.version, /^\d+\.\d+\.\d+\.\d+$/);
  assert.ok(typeof service.installed === "boolean" || service.installed === null);
  assert.ok(["missing", "running", "stopped", "start-pending", "stop-pending", "continue-pending", "pause-pending", "paused", "unknown", "access-denied"].includes(service.state));
  assert.equal(typeof elevation.elevated, "boolean");
});
