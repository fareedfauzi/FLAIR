const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { WINDOWS_BUNDLE_SCHEMA, loadWindowsBundleManifest, resolveTrustedJobHost } = require("../electron/tools/windows-bundle-trust");

function digest(value) { return crypto.createHash("sha256").update(value).digest("hex"); }

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-windows-bundle-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const resourcesRoot = path.join(root, "resources");
  fs.mkdirSync(path.join(resourcesRoot, "flair-native"), { recursive: true });
  const helperPath = path.join(resourcesRoot, "flair-native", "flair-job-host.exe");
  fs.writeFileSync(helperPath, "synthetic signed release helper");
  const manifestPath = path.join(resourcesRoot, "flair-windows-bundle.json");
  const manifest = {
    schema: WINDOWS_BUNDLE_SCHEMA,
    arch: "x64",
    sourceRevision: "0123456789abcdef",
    files: [{ id: "flair.job-host", path: "flair-native/flair-job-host.exe", sha256: digest("synthetic signed release helper"), role: "process-containment-and-authenticode" }],
  };
  fs.writeFileSync(manifestPath, JSON.stringify(manifest));
  return { resourcesRoot, helperPath, manifestPath, manifest };
}

test("Windows bundle manifest anchors the trusted Job Object host", (t) => {
  const value = fixture(t);
  const manifest = loadWindowsBundleManifest(value.manifestPath, { expectedArch: "x64" });
  const trusted = resolveTrustedJobHost(value.resourcesRoot, manifest);
  assert.equal(trusted.absolutePath, value.helperPath);
  assert.equal(trusted.actualSha256, value.manifest.files[0].sha256);
  assert.equal(trusted.sourceRevision, value.manifest.sourceRevision);
});

test("Windows bundle trust rejects architecture drift and mutations", (t) => {
  const value = fixture(t);
  assert.throws(() => loadWindowsBundleManifest(value.manifestPath, { expectedArch: "arm64" }), /architecture mismatch/);
  const manifest = loadWindowsBundleManifest(value.manifestPath, { expectedArch: "x64" });
  fs.writeFileSync(value.helperPath, "mutated helper");
  assert.throws(() => resolveTrustedJobHost(value.resourcesRoot, manifest), /SHA-256 mismatch/);
});

test("Windows bundle manifest rejects traversal and duplicate trust IDs", (t) => {
  const value = fixture(t);
  value.manifest.files.push({ ...value.manifest.files[0], path: "../outside.exe" });
  fs.writeFileSync(value.manifestPath, JSON.stringify(value.manifest));
  assert.throws(() => loadWindowsBundleManifest(value.manifestPath, { expectedArch: "x64" }), /Duplicate|Unsafe/);
});
