const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const {
  MANIFEST_SCHEMA,
  validateMemProcFsPackage,
  buildMemProcFsArgs,
  createMemProcFsRunPlan,
} = require("../electron/memory/memprocfs-policy");

function digest(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-memprocfs-policy-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const packageRoot = path.join(root, "package");
  fs.mkdirSync(packageRoot);
  fs.writeFileSync(path.join(packageRoot, "MemProcFS.exe"), "synthetic executable");
  fs.writeFileSync(path.join(packageRoot, "vmm.dll"), "synthetic vmm");
  const imagePath = path.join(root, "memory.raw");
  const pagefilePath = path.join(root, "pagefile.sys");
  fs.writeFileSync(imagePath, "synthetic memory");
  fs.writeFileSync(pagefilePath, "synthetic pagefile");
  const jobHostPath = path.join(root, "flair-job-host.exe");
  fs.writeFileSync(jobHostPath, "synthetic job host");
  const manifest = {
    schema: MANIFEST_SCHEMA,
    version: "5.19",
    releaseTag: "v5.19",
    platform: "win32-x64",
    licenceReview: { status: "approved-external", reviewedAtUtc: "2026-11-23T00:00:00Z" },
    files: [
      { path: "MemProcFS.exe", sha256: digest("synthetic executable"), authenticodePolicy: { requiredState: "valid" } },
      { path: "vmm.dll", sha256: digest("synthetic vmm"), authenticodePolicy: { requiredState: "reviewed-unsigned", reviewId: "LEGAL-TEST-001" } },
    ],
  };
  return { root, packageRoot, imagePath, pagefilePath, jobHostPath, manifest };
}

test("MemProcFS package validation is bound to exact version, inventory and hashes", (t) => {
  const value = fixture(t);
  const result = validateMemProcFsPackage(value.packageRoot, value.manifest);
  assert.equal(result.version, "5.19");
  assert.equal(result.files.length, 2);
  fs.writeFileSync(path.join(value.packageRoot, "vmm.dll"), "changed");
  assert.throws(() => validateMemProcFsPackage(value.packageRoot, value.manifest), /SHA-256 mismatch/);
});

test("MemProcFS execution fails closed without an approved licence decision", (t) => {
  const value = fixture(t);
  value.manifest.licenceReview.status = "required";
  assert.throws(() => validateMemProcFsPackage(value.packageRoot, value.manifest), /not approved/);
});

test("MemProcFS package rejects unlisted files", (t) => {
  const value = fixture(t);
  fs.writeFileSync(path.join(value.packageRoot, "unknown.dll"), "unreviewed");
  assert.throws(() => validateMemProcFsPackage(value.packageRoot, value.manifest), /inventory|Unapproved/);
});

test("MemProcFS arguments are an offline allowlist with atomic paths", (t) => {
  const value = fixture(t);
  const unusualImage = path.join(value.root, "memory & echo unsafe.raw");
  fs.renameSync(value.imagePath, unusualImage);
  const logPath = path.join(value.root, "logs", "memprocfs.log");
  const args = buildMemProcFsArgs({ imagePath: unusualImage, pagefilePaths: [value.pagefilePath], mountLetter: "Q", logPath });
  assert.deepEqual(args.slice(0, 6), ["-device", unusualImage, "-mount", "Q", "-forensic", "4"]);
  assert.ok(args.includes("-disable-symbolserver"));
  assert.ok(args.includes("-disable-python"));
  assert.ok(args.includes("-disable-yara"));
  assert.equal(args.filter((item) => item === unusualImage).length, 1);
  assert.deepEqual(args.slice(-2), ["-pagefile0", value.pagefilePath]);
});

test("MemProcFS run plan validates hashes and signature policy before producing a command", async (t) => {
  const value = fixture(t);
  const outputRoot = path.join(value.root, "output");
  const plan = await createMemProcFsRunPlan({
    packageRoot: value.packageRoot,
    packageManifest: value.manifest,
    imagePath: value.imagePath,
    mountLetter: "R",
    outputRoot,
    jobHostPath: value.jobHostPath,
    verifySignature: async (targetPath) => ({
      status: path.basename(targetPath) === "MemProcFS.exe" ? "valid" : "unsigned",
      trustStatus: path.basename(targetPath) === "MemProcFS.exe" ? 0 : -1,
      targetSha256: digest(fs.readFileSync(targetPath)),
    }),
  });
  assert.equal(plan.shell, false);
  assert.equal(plan.network, false);
  assert.equal(plan.containment, "windows-job");
  assert.equal(plan.jobHostPath, value.jobHostPath);
  assert.equal(plan.cwd, outputRoot);
  assert.equal(plan.executable, path.join(value.packageRoot, "MemProcFS.exe"));
  assert.equal(plan.packageInfo.signatures.length, 2);
  assert.equal(fs.existsSync(outputRoot), true);
});

test("MemProcFS run plan cannot fall back when the Job Object host is absent", async (t) => {
  const value = fixture(t);
  await assert.rejects(() => createMemProcFsRunPlan({
    packageRoot: value.packageRoot,
    packageManifest: value.manifest,
    imagePath: value.imagePath,
    mountLetter: "R",
    outputRoot: path.join(value.root, "output"),
    verifySignature: async (targetPath) => ({ status: path.basename(targetPath) === "MemProcFS.exe" ? "valid" : "unsigned", trustStatus: 0, targetSha256: digest(fs.readFileSync(targetPath)) }),
  }), /requires an absolute Windows Job Object host/);
});

test("MemProcFS qualification rejects invalid or policy-mismatched signatures", async (t) => {
  const value = fixture(t);
  const base = {
    packageRoot: value.packageRoot,
    packageManifest: value.manifest,
    imagePath: value.imagePath,
    mountLetter: "R",
    outputRoot: path.join(value.root, "output"),
    jobHostPath: value.jobHostPath,
  };
  await assert.rejects(() => createMemProcFsRunPlan({ ...base, verifySignature: async (targetPath) => ({ status: "invalid", trustStatus: -1, targetSha256: digest(fs.readFileSync(targetPath)) }) }), /Invalid Authenticode signature/);
  await assert.rejects(() => createMemProcFsRunPlan({ ...base, verifySignature: async (targetPath) => ({ status: "unsigned", trustStatus: -1, targetSha256: digest(fs.readFileSync(targetPath)) }) }), /Valid Authenticode signature required/);
});

test("MemProcFS arguments reject unsafe input types and mount letters", (t) => {
  const value = fixture(t);
  assert.throws(() => buildMemProcFsArgs({ imagePath: value.imagePath, mountLetter: "C", logPath: path.join(value.root, "log") }), /D through Z/);
  assert.throws(() => buildMemProcFsArgs({ imagePath: "relative.raw", mountLetter: "Q", logPath: path.join(value.root, "log") }), /absolute path/);
  assert.throws(() => buildMemProcFsArgs({ imagePath: value.imagePath, pagefilePaths: Array(9).fill(value.pagefilePath), mountLetter: "Q", logPath: path.join(value.root, "log") }), /at most 8/);
});
