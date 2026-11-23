const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { spawnSync } = require("child_process");
const { verifyAuthenticode } = require("../electron/tools/authenticode-verifier");

function sha256(filePath) {
  return crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

function compileHelper(t) {
  if (process.platform !== "win32") return null;
  const compiler = spawnSync("gcc", ["--version"], { windowsHide: true, encoding: "utf8" });
  if (compiler.status !== 0) return null;
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-authenticode-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const helperPath = path.join(root, "flair-job-host.exe");
  const source = path.resolve(__dirname, "../native/windows/flair-job-host.c");
  const build = spawnSync("gcc", [source, "-municode", "-O2", "-s", "-o", helperPath, "-lwintrust", "-lcrypt32", "-lversion", "-ladvapi32"], { windowsHide: true, encoding: "utf8" });
  assert.equal(build.status, 0, build.stderr || build.stdout);
  return { root, helperPath, helperSha256: sha256(helperPath) };
}

test("offline Authenticode verification is anchored to the helper hash", { skip: process.platform !== "win32" }, async (t) => {
  const compiled = compileHelper(t);
  if (!compiled) return t.skip("A Windows C compiler is not available for the native Authenticode test");
  // kernel32.dll is an inbox Windows component with an embedded/catalog-backed
  // Microsoft signature; app aliases such as notepad.exe may be sandbox stubs.
  const signedTarget = path.join(process.env.WINDIR || "C:\\Windows", "System32", "kernel32.dll");
  const report = await verifyAuthenticode({
    helperPath: compiled.helperPath,
    expectedHelperSha256: compiled.helperSha256,
    targetPath: signedTarget,
  });
  assert.equal(report.status, "valid");
  assert.equal(report.offline, true);
  assert.match(report.targetSha256, /^[a-f0-9]{64}$/);
  await assert.rejects(() => verifyAuthenticode({
    helperPath: compiled.helperPath,
    expectedHelperSha256: "0".repeat(64),
    targetPath: signedTarget,
  }), /does not match the trusted release manifest/);
});

test("unsigned executable-shaped files are distinguished from invalid signatures", { skip: process.platform !== "win32" }, async (t) => {
  const compiled = compileHelper(t);
  if (!compiled) return t.skip("A Windows C compiler is not available for the native Authenticode test");
  const unsigned = path.join(compiled.root, "unsigned.exe");
  fs.writeFileSync(unsigned, "not a signed portable executable");
  const report = await verifyAuthenticode({
    helperPath: compiled.helperPath,
    expectedHelperSha256: compiled.helperSha256,
    targetPath: unsigned,
  });
  assert.equal(report.status, "unsigned");
  assert.notEqual(report.trustStatus, 0);
});

test("Authenticode verification rejects non-Windows and relative paths before execution", async () => {
  await assert.rejects(() => verifyAuthenticode({ helperPath: "helper.exe", expectedHelperSha256: "0".repeat(64), targetPath: "target.exe", platform: "linux" }), /only on Windows/);
});
