"use strict";

/**
 * FLAIR-P5-012 / P5-014 — release artefacts that can be verified off-Windows.
 *
 * The Windows installer, Authenticode signing and upgrade qualification need Windows
 * and a certificate, so they stay manual (docs/PHASE5_WINDOWS_QUALIFICATION.md). What
 * is automated here is everything that can be decided from the repository and an
 * assembled package tree: the dependency/licence inventory (SBOM) and the package
 * layout checks that catch a build that would start and then fail on first use.
 */

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const ROOT = path.join(__dirname, "..");
const sbom = require("../scripts/generate-sbom");
const windowsPackage = require("../scripts/verify-windows-package");

function makePackageTree({ omit = [] } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-winpkg-"));
  const files = {
    "IRFlow Timeline.exe": Buffer.alloc(64 * 1024),
    "resources/app.asar": Buffer.alloc(2 * 1024 * 1024),
    "resources/messages/merged-messages.db": Buffer.alloc(1024),
    "resources/bundle-manifest.json": JSON.stringify({ tools: { hayabusa: "2.16.0", takajo: "2.2.0" } }),
    "resources/app.asar.unpacked/node_modules/@duckdb/node-bindings-win32-x64/duckdb.node": Buffer.alloc(16),
    "resources/app.asar.unpacked/node_modules/better-sqlite3/build/Release/better_sqlite3.node": Buffer.alloc(16),
  };
  for (const [rel, content] of Object.entries(files)) {
    if (omit.includes(rel)) continue;
    const full = path.join(root, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  for (const dir of ["resources/hayabusa", "resources/tools"]) {
    if (omit.includes(`${dir}/`)) continue;
    fs.mkdirSync(path.join(root, dir), { recursive: true });
    fs.writeFileSync(path.join(root, dir, "placeholder.txt"), "bundled");
  }
  return root;
}

test("sbom: the locked dependency graph produces a clean inventory", () => {
  const inventory = sbom.collect();
  assert.ok(inventory.components.length > 100, "expected the full locked graph");
  assert.equal(inventory.problems.length, 0, `blocking licence problems: ${JSON.stringify(inventory.problems)}`);

  const runtime = inventory.components.filter((component) => component.scope === "runtime");
  assert.ok(runtime.length > 0);

  // Every direct runtime dependency must be pinned with an integrity hash, since the
  // installer ships exactly those bytes.
  const unpinned = runtime.filter((component) => component.direct && !component.integrity);
  assert.deepEqual(unpinned.map((c) => c.name), [], "direct runtime dependencies must carry integrity hashes");

  // No copyleft may be redistributed.
  const copyleft = runtime.filter((component) => component.license && /^(A?GPL|LGPL)/i.test(component.license));
  assert.deepEqual(copyleft.map((c) => `${c.name}@${c.version} ${c.license}`), []);
});

test("sbom: the committed inventory matches the lockfile", () => {
  const markdownPath = path.join(ROOT, "docs", "SBOM.md");
  const cdxPath = path.join(ROOT, "docs", "sbom.cdx.json");
  assert.ok(fs.existsSync(markdownPath), "docs/SBOM.md must be committed");
  assert.ok(fs.existsSync(cdxPath), "docs/sbom.cdx.json must be committed");

  const inventory = sbom.collect();
  const cdx = JSON.parse(fs.readFileSync(cdxPath, "utf8"));
  assert.equal(cdx.bomFormat, "CycloneDX");
  assert.equal(cdx.components.length, inventory.summary.total, "regenerate the SBOM after a dependency change (node scripts/generate-sbom.js)");

  const markdown = fs.readFileSync(markdownPath, "utf8");
  assert.match(markdown, new RegExp(`Components: ${inventory.summary.total} `));
  // Undeclared-licence packages must stay visible rather than being allow-listed.
  for (const component of inventory.components.filter((c) => c.licenseStatus === "review")) {
    assert.match(markdown, new RegExp(component.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")), `${component.name} must appear in the review list`);
  }
});

test("sbom: --check exits 0 and reports the worst status", () => {
  const output = execFileSync(process.execPath, [path.join(ROOT, "scripts", "generate-sbom.js"), "--check"], {
    cwd: ROOT,
    encoding: "utf8",
  });
  assert.match(output, /SBOM check passed/);
});

test("windows package: a complete tree passes every required check", () => {
  const directory = makePackageTree();
  const result = windowsPackage.verify({ directory });
  assert.equal(result.ok, true, `unexpected failures: ${JSON.stringify(result.failures)}`);
  const byId = Object.fromEntries(result.checks.map((check) => [check.id, check]));
  assert.equal(byId["native:duckdb-win32-binding"].status, "pass");
  assert.equal(byId["native:better-sqlite3-unpacked"].status, "pass");
  assert.equal(byId["contents:no-forbidden-material"].status, "pass");
  // Signing is never claimed as verified off-Windows.
  assert.equal(byId["signing:status"].status, "manual");
  fs.rmSync(directory, { recursive: true, force: true });
});

test("windows package: missing runtime pieces are failures, not warnings", () => {
  for (const [omit, expectedId] of [
    [["resources/messages/merged-messages.db"], "file:resources/messages/merged-messages.db"],
    [["resources/bundle-manifest.json"], "file:resources/bundle-manifest.json"],
    [["resources/tools/"], "dir:resources/tools"],
    [["resources/app.asar.unpacked/node_modules/@duckdb/node-bindings-win32-x64/duckdb.node"], "native:duckdb-win32-binding"],
    [["resources/app.asar.unpacked/node_modules/better-sqlite3/build/Release/better_sqlite3.node"], "native:better-sqlite3-unpacked"],
  ]) {
    const directory = makePackageTree({ omit });
    const result = windowsPackage.verify({ directory });
    assert.equal(result.ok, false, `omitting ${omit[0]} must fail verification`);
    assert.ok(result.failures.includes(expectedId), `expected ${expectedId}, got ${result.failures.join(", ")}`);
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("windows package: development material inside the package is refused", () => {
  const directory = makePackageTree();
  fs.mkdirSync(path.join(directory, "resources", "app", "tests"), { recursive: true });
  fs.writeFileSync(path.join(directory, "resources", "app", "tests", "flair-phase5-export.test.js"), "// test\n");
  fs.writeFileSync(path.join(directory, "resources", "app", "main.js.map"), "{}");
  fs.writeFileSync(path.join(directory, "resources", "app", ".env"), "SECRET=1\n");

  const result = windowsPackage.verify({ directory });
  assert.equal(result.ok, false);
  assert.ok(result.failures.includes("contents:no-forbidden-material"));
  const check = result.checks.find((c) => c.id === "contents:no-forbidden-material");
  assert.match(check.detail, /source map|test material|environment file/);
  fs.rmSync(directory, { recursive: true, force: true });
});

test("windows package: an absent build reports 'nothing to verify' instead of failing the suite", () => {
  const directory = path.join(os.tmpdir(), `flair-no-such-package-${Date.now()}`);
  const result = windowsPackage.verify({ directory });
  assert.equal(result.missing, true);
  assert.equal(result.ok, false);
});
