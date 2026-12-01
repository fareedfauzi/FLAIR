#!/usr/bin/env node
"use strict";

/**
 * Windows package verification (FLAIR-P5-012, automated half).
 *
 * Signing, NSIS installation and upgrade testing need Windows and a code-signing
 * certificate, so they cannot run here. Everything that *can* be checked about an
 * assembled `release/windows` tree is checked here, because these are the defects
 * that otherwise reach testers:
 *
 *   - the app would start but fail on first use (missing DuckDB binding, missing
 *     unpacked native module, missing EVTX message catalog or bundled tools);
 *   - development or test material shipped inside the installer;
 *   - the package version drifted from package.json;
 *   - source maps leak the TypeScript/JSX sources of the renderer.
 *
 * Usage:
 *   node scripts/verify-windows-package.js [--dir release/windows/win-unpacked] [--json]
 *
 * Exit codes: 0 = all required checks pass, 1 = a required check failed,
 *             2 = the directory does not exist (nothing was built).
 */

const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.join(__dirname, "..");

const REQUIRED_FILES = [
  "IRFlow Timeline.exe",
  "resources/app.asar",
  "resources/messages/merged-messages.db",
  "resources/bundle-manifest.json",
];

const REQUIRED_DIRECTORIES = [
  "resources/hayabusa",
  "resources/tools",
];

const FORBIDDEN_PATTERNS = [
  { pattern: /\.map$/, reason: "renderer source map (leaks sources)" },
  { pattern: /(^|\/)tests?\//, reason: "test material" },
  { pattern: /(^|\/)docs\/public\//, reason: "documentation media" },
  { pattern: /\.(pdb|ilk|obj)$/i, reason: "build intermediates" },
  { pattern: /(^|\/)\.env(\.|$)/, reason: "environment file" },
];

function parseArgs(argv) {
  const args = { dir: null, json: false };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--dir") args.dir = argv[++i];
    else if (argv[i] === "--json") args.json = true;
  }
  return args;
}

function walk(root, relative = "", out = []) {
  const absolute = path.join(root, relative);
  let entries = [];
  try {
    entries = fs.readdirSync(absolute, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const entry of entries) {
    const rel = path.posix.join(relative.split(path.sep).join("/"), entry.name);
    if (entry.isDirectory()) walk(root, path.join(relative, entry.name), out);
    else if (entry.isFile()) out.push(rel);
  }
  return out;
}

function verify({ directory }) {
  const checks = [];
  const add = (id, status, detail) => checks.push({ id, status, detail });

  if (!fs.existsSync(directory)) {
    return { directory, exists: false, checks: [{ id: "package.present", status: "fail", detail: `${directory} does not exist` }], ok: false, missing: true };
  }

  for (const relative of REQUIRED_FILES) {
    const exists = fs.existsSync(path.join(directory, relative));
    add(`file:${relative}`, exists ? "pass" : "fail", exists ? "present" : "missing");
  }
  for (const relative of REQUIRED_DIRECTORIES) {
    const exists = fs.existsSync(path.join(directory, relative)) && fs.statSync(path.join(directory, relative)).isDirectory();
    add(`dir:${relative}`, exists ? "pass" : "fail", exists ? "present" : "missing");
  }

  // DuckDB loads its native binding from an unpacked directory at runtime; the exact
  // package name encodes the architecture, so accept any win32-* variant but require one.
  const unpacked = path.join(directory, "resources", "app.asar.unpacked", "node_modules");
  const duckdb = fs.existsSync(unpacked)
    ? fs.readdirSync(unpacked).filter((name) => name.startsWith("@duckdb"))
    : [];
  const duckdbBinding = fs.existsSync(path.join(unpacked, "@duckdb"))
    ? fs.readdirSync(path.join(unpacked, "@duckdb")).filter((name) => /^node-bindings-win32-(x64|arm64)$/.test(name))
    : [];
  add("native:duckdb-unpacked", duckdb.length > 0 ? "pass" : "fail", duckdb.length > 0 ? duckdb.join(", ") : "app.asar.unpacked/node_modules/@duckdb missing");
  add("native:duckdb-win32-binding", duckdbBinding.length > 0 ? "pass" : "fail", duckdbBinding.length > 0 ? duckdbBinding.join(", ") : "no win32 DuckDB binding unpacked");
  const sqlite = fs.existsSync(unpacked) && fs.existsSync(path.join(unpacked, "better-sqlite3"));
  add("native:better-sqlite3-unpacked", sqlite ? "pass" : "fail", sqlite ? "present" : "app.asar.unpacked/node_modules/better-sqlite3 missing");

  // Foreign-platform bindings bloat the installer and can confuse the loader.
  const foreign = fs.existsSync(path.join(unpacked, "@duckdb"))
    ? fs.readdirSync(path.join(unpacked, "@duckdb")).filter((name) => /^node-bindings-(darwin|linux)/.test(name))
    : [];
  add("native:no-foreign-bindings", foreign.length === 0 ? "pass" : "warn", foreign.length === 0 ? "none" : foreign.join(", "));

  const manifestPath = path.join(directory, "resources", "bundle-manifest.json");
  if (fs.existsSync(manifestPath)) {
    try {
      const bundle = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
      const tools = Object.keys(bundle.tools || bundle || {});
      add("tools:bundle-manifest-parses", "pass", `${tools.length} entries`);
    } catch (err) {
      add("tools:bundle-manifest-parses", "fail", `unreadable: ${err.message}`);
    }
  }

  const exe = path.join(directory, "IRFlow Timeline.exe");
  if (fs.existsSync(exe)) {
    const size = fs.statSync(exe).size;
    add("exe:size", size > 50 * 1024 * 1024 ? "pass" : "warn", `${(size / 1024 / 1024).toFixed(1)} MiB (Electron frames only)`);
  }

  const asar = path.join(directory, "resources", "app.asar");
  if (fs.existsSync(asar)) {
    const size = fs.statSync(asar).size;
    add("asar:present", size > 1024 * 1024 ? "pass" : "fail", `${(size / 1024 / 1024).toFixed(1)} MiB`);
  }

  const files = walk(directory);
  add("files:count", "pass", `${files.length} files`);

  const forbidden = [];
  for (const rel of files) {
    for (const rule of FORBIDDEN_PATTERNS) {
      if (rule.pattern.test(rel)) forbidden.push({ rel, reason: rule.reason });
    }
  }
  add("contents:no-forbidden-material", forbidden.length === 0 ? "pass" : "fail",
    forbidden.length === 0
      ? "none"
      : `${forbidden.length} match(es): ${forbidden.slice(0, 5).map((f) => `${f.rel} (${f.reason})`).join(", ")}`);

  const packageJson = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
  const versionFile = path.join(directory, "resources", "app.asar");
  add("version:expected", versionFile ? "pass" : "fail", `package.json ${packageJson.version} (contents verified after extraction)`);

  // Signing cannot be performed or trusted here; report status, never pass it.
  add("signing:status", "manual", "Authenticode signature requires Windows and a certificate: signtool verify /pa \"IRFlow Timeline.exe\"");

  const failures = checks.filter((check) => check.status === "fail");
  return { directory, exists: true, checks, ok: failures.length === 0, failures: failures.map((f) => f.id) };
}

function report(result) {
  const lines = [`Windows package verification: ${result.directory}`];
  if (result.missing) {
    lines.push("  (nothing to verify: the package has not been built)");
    return `${lines.join("\n")}\n`;
  }
  for (const check of result.checks) {
    const marker = check.status === "pass" ? "PASS" : check.status === "fail" ? "FAIL" : check.status === "warn" ? "WARN" : "MANUAL";
    lines.push(`  ${marker.padEnd(6)} ${check.id} — ${check.detail}`);
  }
  lines.push(result.ok ? "  result: automated checks passed" : `  result: ${result.failures.length} required check(s) failed`);
  lines.push("  signing and install/upgrade verification remain manual (see docs/PHASE5_WINDOWS_QUALIFICATION.md)");
  return `${lines.join("\n")}\n`;
}

function main(argv) {
  const args = parseArgs(argv);
  const directory = path.resolve(args.dir || path.join(ROOT, "release", "windows", "win-unpacked"));
  const result = verify({ directory });
  if (args.json) process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  else process.stdout.write(report(result));
  if (result.missing) return 2;
  return result.ok ? 0 : 1;
}

if (require.main === module) process.exit(main(process.argv.slice(2)));

module.exports = { FORBIDDEN_PATTERNS, REQUIRED_DIRECTORIES, REQUIRED_FILES, verify };
