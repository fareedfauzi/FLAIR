/**
 * Tests for the native output policy (P5-006).
 *
 * Native tool output is always catalogued; whether its bytes travel with the
 * export is a policy decision that must be recorded, not silently applied.
 */

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");

const {
  NativeOutputPolicyError,
  sanitizeSegment,
  sanitizeNativeRelativePath,
  destinationFor,
  planNativeOutputs,
  copyPlannedNativeOutputs,
} = require("../electron/export/native-output-policy");

function workspace(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-p5-native-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

function writeNative(root, relativePath, bytes) {
  const target = path.join(root, "native-outputs", relativePath);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, bytes);
  return { relative: path.join("native-outputs", relativePath).split(path.sep).join("/"), sha256: crypto.createHash("sha256").update(bytes).digest("hex"), size: Buffer.byteLength(bytes) };
}

test("path segments are neutralized for Windows", () => {
  assert.equal(sanitizeSegment("CON"), "_CON");
  assert.equal(sanitizeSegment("nul.csv"), "_nul.csv");
  assert.equal(sanitizeSegment("a:b"), "a_b");
  assert.equal(sanitizeSegment("file. "), "file");
  assert.throws(() => sanitizeSegment(".."), NativeOutputPolicyError);
  assert.throws(() => sanitizeSegment(""), NativeOutputPolicyError);

  const long = sanitizeSegment(`${"x".repeat(300)}.csv`);
  assert.ok(long.length <= 120);
  assert.ok(long.endsWith(".csv"));
});

test("absolute, UNC and traversal paths are rejected, not rewritten", () => {
  assert.throws(() => sanitizeNativeRelativePath("C:/Windows/System32/cmd.exe"), NativeOutputPolicyError);
  assert.throws(() => sanitizeNativeRelativePath("\\\\server\\share\\file.csv"), NativeOutputPolicyError);
  assert.throws(() => sanitizeNativeRelativePath("/etc/passwd"), NativeOutputPolicyError);
  assert.throws(() => sanitizeNativeRelativePath("native-outputs/../../secret"), NativeOutputPolicyError);
  assert.equal(sanitizeNativeRelativePath("native-outputs\\job-1\\attempt-1\\a.csv"), "native-outputs/job-1/attempt-1/a.csv");
});

test("the archive destination never repeats the job/attempt prefix", () => {
  const row = { job_id: "job-1", relative_path: "native-outputs/job-1/attempt-1/timeline.csv" };
  assert.equal(destinationFor(row, "attempt-1"), "native/job-1/attempt-1/timeline.csv");

  // A catalogued path without the prefix keeps its whole tail.
  assert.equal(
    destinationFor({ job_id: "job-2", relative_path: "artifacts/out.csv" }, "attempt-9"),
    "native/job-2/attempt-9/artifacts/out.csv",
  );
});

test("without include-bytes every entry is catalogued with a reason and no path", (t) => {
  const root = workspace(t);
  writeNative(root, "job-1/attempt-1/timeline.csv", "a,b\n");
  const plan = planNativeOutputs({
    rows: [{ native_output_id: "n1", job_id: "job-1", attempt_id: "attempt-1", relative_path: "native-outputs/job-1/attempt-1/timeline.csv", size_bytes: 4, sha256: "x" }],
    workspacePath: root,
    includeBytes: false,
  });
  assert.equal(plan.entries.length, 1);
  assert.equal(plan.entries[0].included, false);
  assert.equal(plan.entries[0].reason, "policy-excluded");
  assert.equal(plan.entries[0].export_path, null);
  assert.equal(plan.entries[0].sha256, "x", "the catalog hash is preserved explainability");
});

test("oversize, missing, unsafe and over-budget files are excluded with distinct reasons", async (t) => {
  const root = workspace(t);
  const good = writeNative(root, "job-1/attempt-1/good.csv", "abc\n");
  writeNative(root, "job-1/attempt-1/big.csv", "x".repeat(2048));
  const plan = planNativeOutputs({
    workspacePath: root,
    includeBytes: true,
    maxFileBytes: 1024,
    maxTotalBytes: 6,
    rows: [
      { native_output_id: "n1", job_id: "job-1", attempt_id: "attempt-1", relative_path: good.relative, size_bytes: good.size, sha256: good.sha256 },
      { native_output_id: "n2", job_id: "job-1", attempt_id: "attempt-1", relative_path: "native-outputs/job-1/attempt-1/big.csv", size_bytes: 2048, sha256: "y" },
      { native_output_id: "n3", job_id: "job-1", attempt_id: "attempt-1", relative_path: "native-outputs/job-1/attempt-1/gone.csv", size_bytes: 3, sha256: "z" },
      { native_output_id: "n4", job_id: "job-1", attempt_id: "attempt-1", relative_path: "../../etc/passwd", size_bytes: 3, sha256: "w" },
      { native_output_id: "n5", job_id: "job-1", attempt_id: "attempt-1", relative_path: good.relative, size_bytes: good.size + 9999, sha256: good.sha256 },
    ],
  });

  const reasons = Object.fromEntries(plan.entries.map((entry) => [entry.native_output_id, entry.reason]));
  assert.deepEqual(reasons, { n1: null, n2: "oversize", n3: "missing", n4: "invalid-path", n5: "total-budget" });
  assert.equal(plan.entries[0].included, true);
  assert.equal(plan.warnings.length, 4);
});

test("a copied file whose bytes do not match the catalog hash is removed", async (t) => {
  const root = workspace(t);
  const exportRoot = path.join(root, "export");
  const good = writeNative(root, "job-1/attempt-1/good.csv", "good\n");
  const bad = writeNative(root, "job-1/attempt-1/bad.csv", "bad\n");

  const plan = planNativeOutputs({
    workspacePath: root,
    includeBytes: true,
    rows: [
      { native_output_id: "n1", job_id: "job-1", attempt_id: "attempt-1", relative_path: good.relative, size_bytes: good.size, sha256: good.sha256 },
      // Catalog claims different content than what is on disk now.
      { native_output_id: "n2", job_id: "job-1", attempt_id: "attempt-1", relative_path: bad.relative, size_bytes: bad.size, sha256: "0".repeat(64) },
    ],
  });

  const copied = await copyPlannedNativeOutputs({ plan, workspacePath: root, exportRoot });
  assert.deepEqual(copied.files.map((file) => file.path), ["native/job-1/attempt-1/good.csv"]);
  assert.equal(fs.existsSync(path.join(exportRoot, "native/job-1/attempt-1/bad.csv")), false);
  assert.equal(plan.entries[1].reason, "hash-mismatch");
  assert.ok(copied.warnings.some((warning) => warning.includes("failed its catalog hash check")));

  // The copied file carries the verified hash and byte count into the manifest.
  const entry = copied.files[0];
  assert.equal(entry.sha256, good.sha256);
  assert.equal(entry.bytes, good.size);
  assert.equal(entry.media_type, "application/octet-stream");
});

test("a catalogued path that escapes native-outputs is refused", async (t) => {
  const root = workspace(t);
  fs.writeFileSync(path.join(root, "outside.csv"), "x\n");
  const plan = planNativeOutputs({
    workspacePath: root,
    includeBytes: true,
    rows: [{ native_output_id: "n1", job_id: "job-1", attempt_id: "attempt-1", relative_path: "native-outputs/../outside.csv", size_bytes: 2, sha256: "x" }],
  });
  assert.equal(plan.entries[0].included, false);
  assert.equal(plan.entries[0].reason, "invalid-path");
});
