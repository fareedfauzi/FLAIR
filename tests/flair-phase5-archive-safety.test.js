"use strict";

/**
 * FLAIR-P5-009 — archive input hardening.
 *
 * The archives that reach these extractors are attacker-controlled (Sigma rule packs
 * fetched over the network, evidence packages, colleague hand-offs). The tests build
 * real ZIP and tar.gz buffers rather than mocking, because the failure modes live in
 * the format: a header that over-declares its size, a name that is ordinary on Linux
 * and dangerous on Windows, a deflate stream that expands 4000x.
 */

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const zlib = require("node:zlib");

const {
  ArchiveBudget,
  ArchiveLimitError,
  analyzeArchiveEntryName,
  isInsideRoot,
  mergeLimits,
} = require("../electron/security/archive-limits");
const { extractZip, extractTarGzBuffer } = require("../electron/analyzers/sigma/node-io-utils");

// ── fixture builders ───────────────────────────────────────────────

function buildZip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, "utf8");
    const raw = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data || "", "utf8");
    const method = entry.method === undefined ? 0 : entry.method;
    const payload = method === 8 ? zlib.deflateRawSync(raw) : raw;
    const declaredCompressed = entry.declaredCompressedSize ?? payload.length;
    const declaredUncompressed = entry.declaredUncompressedSize ?? raw.length;

    const local = Buffer.alloc(30 + nameBuf.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(0, 12);
    local.writeUInt32LE(0, 14);
    local.writeUInt32LE(declaredCompressed, 18);
    local.writeUInt32LE(declaredUncompressed, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    nameBuf.copy(local, 30);
    locals.push(local, payload);

    const central = Buffer.alloc(46 + nameBuf.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt32LE(0, 16);
    central.writeUInt32LE(declaredCompressed, 20);
    central.writeUInt32LE(declaredUncompressed, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(offset, 42);
    nameBuf.copy(central, 46);
    centrals.push(central);

    offset += local.length + payload.length;
  }
  const centralBuffer = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBuffer.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, centralBuffer, eocd]);
}

function tarHeader({ name, size, type }) {
  const header = Buffer.alloc(512);
  header.write(name, 0, 100, "utf8");
  header.write("000644 \0", 100, "utf8");
  header.write("0000000 \0", 108, "utf8");
  header.write("0000000 \0", 116, "utf8");
  header.write(`${size.toString(8).padStart(11, "0")} `, 124, "utf8");
  header.write("00000000000 ", 136, "utf8");
  header.write("        ", 148, "utf8"); // checksum placeholder
  header.write(type, 156, "utf8");
  header.write("ustar\u000000", 257, "utf8");
  let sum = 0;
  for (const byte of header) sum += byte;
  header.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, "utf8");
  return header;
}

function buildTarGz(entries) {
  const chunks = [];
  for (const entry of entries) {
    const raw = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data || "", "utf8");
    const size = entry.type === "5" || entry.type === "2" ? 0 : raw.length;
    chunks.push(tarHeader({ name: entry.name, size, type: entry.type || "0" }));
    if (size > 0) {
      chunks.push(raw);
      const pad = 512 - (size % 512 || 512);
      if (pad > 0) chunks.push(Buffer.alloc(pad));
    }
  }
  chunks.push(Buffer.alloc(1024));
  return zlib.gzipSync(Buffer.concat(chunks));
}

function tempDir(label) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `flair-archive-${label}-`));
}

// ── name policy ────────────────────────────────────────────────────

test("archive entry names: ordinary paths pass and keep their directory flag", () => {
  const file = analyzeArchiveEntryName("rules/windows/process_creation/evil.yml");
  assert.equal(file.ok, true);
  assert.equal(file.name, "rules/windows/process_creation/evil.yml");
  assert.equal(file.isDirectory, false);

  const dir = analyzeArchiveEntryName("rules/");
  assert.equal(dir.ok, true);
  assert.equal(dir.name, "rules");
  assert.equal(dir.isDirectory, true);

  // Windows separators are normalized, not rejected.
  const win = analyzeArchiveEntryName("rules\\windows\\a.yml");
  assert.equal(win.ok, true);
  assert.equal(win.name, "rules/windows/a.yml");
});

test("archive entry names: every escape and Windows aliasing form is refused", () => {
  const cases = [
    ["../evil.txt", "E_ARCHIVE_PATH"],
    ["a/../../evil.txt", "E_ARCHIVE_PATH"],
    ["/etc/passwd", "E_ARCHIVE_PATH"],
    ["//server/share/x", "E_ARCHIVE_PATH"],
    ["\\\\server\\share\\x", "E_ARCHIVE_PATH"],
    ["C:/Windows/System32/x.dll", "E_ARCHIVE_PATH"],
    ["c:x.dll", "E_ARCHIVE_PATH"],
    ["notes.txt:hidden", "E_ARCHIVE_PATH"],
    ["CON", "E_ARCHIVE_PATH"],
    ["rules/nul.txt", "E_ARCHIVE_PATH"],
    ["aux", "E_ARCHIVE_PATH"],
    ["COM1.log", "E_ARCHIVE_PATH"],
    ["evil.txt ", "E_ARCHIVE_PATH"],
    ["evil.", "E_ARCHIVE_PATH"],
    ["bad\u0001name", "E_ARCHIVE_NAME"],
    ["bad\0name", "E_ARCHIVE_NAME"],
    ["", "E_ARCHIVE_NAME"],
    ["/", "E_ARCHIVE_PATH"],
    ["a/<b>.txt", "E_ARCHIVE_NAME"],
    ["a|b.txt", "E_ARCHIVE_NAME"],
  ];
  for (const [name, code] of cases) {
    const result = analyzeArchiveEntryName(name);
    assert.equal(result.ok, false, `expected ${JSON.stringify(name)} to be refused`);
    assert.equal(result.code, code, `wrong code for ${JSON.stringify(name)}: ${result.reason}`);
  }
});

test("archive entry names: depth and byte-length ceilings are enforced", () => {
  const deep = Array.from({ length: 40 }, (_, i) => `d${i}`).join("/") + "/f.txt";
  const depth = analyzeArchiveEntryName(deep);
  assert.equal(depth.ok, false);
  assert.equal(depth.code, "E_ARCHIVE_DEPTH");
  assert.equal(analyzeArchiveEntryName(deep, mergeLimits({ maxDepth: 64 })).ok, true);

  const long = `${"a".repeat(300)}.txt`;
  assert.equal(analyzeArchiveEntryName(long).code, "E_ARCHIVE_NAME");
});

// ── budget ─────────────────────────────────────────────────────────

test("archive budget: entry flood, oversized entry, ratio bomb and total budget all abort", () => {
  const flood = new ArchiveBudget({ maxEntries: 3 });
  flood.noteEntry("a");
  flood.noteEntry("b");
  flood.noteEntry("c");
  assert.throws(() => flood.noteEntry("d"), (err) => err instanceof ArchiveLimitError && err.code === "E_ARCHIVE_ENTRY_COUNT");

  const size = new ArchiveBudget({ maxEntryBytes: 1024 });
  assert.throws(() => size.checkEntrySize("a", 2048, 100), (err) => err.code === "E_ARCHIVE_ENTRY_SIZE");

  const ratio = new ArchiveBudget({ maxCompressionRatio: 100 });
  assert.throws(() => ratio.checkEntrySize("a", 10 * 1024 * 1024, 1024), (err) => err.code === "E_ARCHIVE_RATIO");
  // A ratio under the limit is accepted.
  assert.equal(ratio.checkEntrySize("a", 50 * 1024, 1024), 50 * 1024);

  const total = new ArchiveBudget({ maxTotalBytes: 1000, maxEntryBytes: 600 });
  total.acceptBytes("a", 600);
  assert.throws(() => total.acceptBytes("b", 600), (err) => err.code === "E_ARCHIVE_TOTAL_SIZE");

  const snapshot = total.snapshot();
  assert.equal(snapshot.bytes, 600);
  assert.equal(snapshot.maxEntryBytes, 600);
  assert.equal(snapshot.skippedTotal, 0);
});

test("archive budget: skipped entries are recorded with their reason, not silently dropped", () => {
  const budget = new ArchiveBudget();
  const skipped = budget.noteEntry("../escape.txt");
  assert.equal(skipped.skipped, true);
  assert.equal(skipped.code, "E_ARCHIVE_PATH");
  const snapshot = budget.snapshot();
  assert.equal(snapshot.entries, 0);
  assert.equal(snapshot.skippedTotal, 1);
  assert.equal(snapshot.skipped[0].name, "../escape.txt");
});

test("archive budget: inflate limit never exceeds the per-entry ceiling", () => {
  const budget = new ArchiveBudget({ maxEntryBytes: 4096 });
  assert.equal(budget.inflateLimit(1024), 1024);
  assert.equal(budget.inflateLimit(1024 * 1024), 4096);
  assert.equal(budget.inflateLimit(Number.NaN), 4096);
  assert.equal(budget.inflateLimit(0), 4096);
});

test("isInsideRoot refuses the root itself and sibling-prefix escapes", () => {
  const root = path.join(os.tmpdir(), "flair-root");
  assert.equal(isInsideRoot(root, path.join(root, "a", "b.txt"), path), true);
  assert.equal(isInsideRoot(root, root, path), false);
  assert.equal(isInsideRoot(root, `${root}-evil/file.txt`, path), false);
  assert.equal(isInsideRoot(root, path.join(root, "..", "x"), path), false);
});

// ── ZIP extraction ─────────────────────────────────────────────────

test("extractZip: hostile names are skipped, safe entries still land", () => {
  const dir = tempDir("zip");
  const out = path.join(dir, "out");
  const zipPath = path.join(dir, "bundle.zip");
  fs.writeFileSync(zipPath, buildZip([
    { name: "rules/", data: "" },
    { name: "rules/good.yml", data: "title: ok\n" },
    { name: "../escape.txt", data: "pwned" },
    { name: "rules/CON", data: "pwned" },
    { name: "rules/stream.txt:hidden", data: "pwned" },
    { name: "/etc/passwd", data: "pwned" },
  ]));

  const report = extractZip(zipPath, out);
  assert.equal(fs.readFileSync(path.join(out, "rules/good.yml"), "utf8"), "title: ok\n");
  assert.equal(fs.existsSync(path.join(dir, "escape.txt")), false);
  assert.equal(fs.existsSync("/etc/passwd.flair-test"), false);
  assert.equal(report.entries, 2); // rules/ + rules/good.yml
  assert.equal(report.skippedTotal, 4);
  assert.deepEqual(report.skipped.map((s) => s.name).sort(), [
    "../escape.txt",
    "/etc/passwd",
    "rules/CON",
    "rules/stream.txt:hidden",
  ]);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("extractZip: a declared size over the ceiling is refused before any inflation", () => {
  const dir = tempDir("zip-size");
  const zipPath = path.join(dir, "bomb.zip");
  const payload = Buffer.alloc(64);
  fs.writeFileSync(zipPath, buildZip([
    { name: "bomb.bin", data: payload, method: 8, declaredUncompressedSize: 300 * 1024 * 1024 },
  ]));
  assert.throws(
    () => extractZip(zipPath, path.join(dir, "out")),
    (err) => err instanceof ArchiveLimitError && err.code === "E_ARCHIVE_ENTRY_SIZE",
  );
  fs.rmSync(dir, { recursive: true, force: true });
});

test("extractZip: a header that under-declares its size is caught while inflating", () => {
  const dir = tempDir("zip-lie");
  const zipPath = path.join(dir, "lie.zip");
  // 8 MiB of zeroes deflates to a few kilobytes and is declared as 128 bytes.
  fs.writeFileSync(zipPath, buildZip([
    { name: "zeros.bin", data: Buffer.alloc(8 * 1024 * 1024), method: 8, declaredUncompressedSize: 128 },
  ]));
  assert.throws(
    () => extractZip(zipPath, path.join(dir, "out")),
    (err) => err instanceof ArchiveLimitError && err.code === "E_ARCHIVE_ENTRY_SIZE",
  );
  fs.rmSync(dir, { recursive: true, force: true });
});

test("extractZip: a compression-ratio bomb is refused", () => {
  const dir = tempDir("zip-ratio");
  const zipPath = path.join(dir, "ratio.zip");
  fs.writeFileSync(zipPath, buildZip([{ name: "zeros.bin", data: Buffer.alloc(20 * 1024 * 1024), method: 8 }]));
  assert.throws(
    () => extractZip(zipPath, path.join(dir, "out")),
    (err) => err instanceof ArchiveLimitError && (err.code === "E_ARCHIVE_RATIO" || err.code === "E_ARCHIVE_ENTRY_SIZE"),
  );
  fs.rmSync(dir, { recursive: true, force: true });
});

test("extractZip: entry floods are refused and the count is checked up front", () => {
  const dir = tempDir("zip-count");
  const zipPath = path.join(dir, "many.zip");
  const entries = Array.from({ length: 5 }, (_, i) => ({ name: `f${i}.txt`, data: `v${i}` }));
  fs.writeFileSync(zipPath, buildZip(entries));
  assert.throws(
    () => extractZip(zipPath, path.join(dir, "out"), { limits: { maxEntries: 3 } }),
    (err) => err instanceof ArchiveLimitError && err.code === "E_ARCHIVE_ENTRY_COUNT",
  );
  const report = extractZip(zipPath, path.join(dir, "out2"));
  assert.equal(report.entries, 5);
  fs.rmSync(dir, { recursive: true, force: true });
});

// ── tar.gz extraction ──────────────────────────────────────────────

test("extractTarGzBuffer: links are never materialized and traversal is skipped", () => {
  const dir = tempDir("tar");
  const out = path.join(dir, "out");
  const archive = buildTarGz([
    { name: "pack/", type: "5" },
    { name: "pack/good.yml", data: "title: ok\n" },
    { name: "pack/link", type: "2" },
    { name: "../escape.txt", data: "pwned" },
  ]);
  const report = extractTarGzBuffer(archive, out);
  assert.equal(fs.readFileSync(path.join(out, "pack/good.yml"), "utf8"), "title: ok\n");
  assert.equal(fs.existsSync(path.join(out, "pack/link")), false);
  assert.equal(fs.existsSync(path.join(dir, "escape.txt")), false);
  const linkSkip = report.skipped.find((s) => s.code === "E_ARCHIVE_LINK");
  assert.ok(linkSkip, "symlink entry must be reported, not ignored");
  assert.equal(report.skippedTotal, 2);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("extractTarGzBuffer: a gzip bomb is stopped by the decompressor budget", () => {
  const dir = tempDir("tar-bomb");
  const out = path.join(dir, "out");
  const archive = buildTarGz([{ name: "big.bin", data: Buffer.alloc(4 * 1024 * 1024) }]);
  assert.throws(
    () => extractTarGzBuffer(archive, out, { limits: { maxTotalBytes: 64 * 1024 } }),
    (err) => err instanceof ArchiveLimitError && err.code === "E_ARCHIVE_TOTAL_SIZE",
  );
  fs.rmSync(dir, { recursive: true, force: true });
});

test("extractTarGzBuffer: an oversized member is refused even when the archive fits the total budget", () => {
  const dir = tempDir("tar-entry");
  const out = path.join(dir, "out");
  const archive = buildTarGz([{ name: "big.bin", data: Buffer.alloc(64 * 1024) }]);
  assert.throws(
    () => extractTarGzBuffer(archive, out, { limits: { maxEntryBytes: 32 * 1024, maxCompressionRatio: 100000 } }),
    (err) => err instanceof ArchiveLimitError && err.code === "E_ARCHIVE_ENTRY_SIZE",
  );
  fs.rmSync(dir, { recursive: true, force: true });
});
