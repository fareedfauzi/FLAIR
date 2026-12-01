/**
 * Tests for the Phase 5 IPC boundary (P5-008/P5-010, §10).
 *
 * The renderer is untrusted input: every value it supplies is validated here, and
 * nothing it sends is interpolated into SQL, a shell command or a filesystem path
 * that escapes the workspace or the chosen destination.
 *
 * No Electron runtime is required: the handlers module is plain CommonJS and the
 * validation helpers are exported for exactly this kind of test.
 */

const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("path");

const { validateDestination, resolveRedactionProfile, validateProjectionList } = require("../electron/ipc/phase5-handlers");

test("a destination must be a non-empty absolute path", () => {
  assert.equal(validateDestination("/exports/case-1"), path.resolve("/exports/case-1"));

  assert.throws(() => validateDestination("exports/case-1"), (error) => error.code === "E_INVALID_ARGUMENT");
  assert.throws(() => validateDestination(""), (error) => error.code === "E_INVALID_ARGUMENT");
  assert.throws(() => validateDestination("   "), (error) => error.code === "E_INVALID_ARGUMENT");
  assert.throws(() => validateDestination(42), (error) => error.code === "E_INVALID_ARGUMENT");
  assert.throws(() => validateDestination(null), (error) => error.code === "E_INVALID_ARGUMENT");
});

test("UNC paths, control characters and over-long values are refused", () => {
  assert.throws(() => validateDestination("\\\\server\\share\\exports"), (error) => error.code === "E_INVALID_ARGUMENT");
  assert.throws(() => validateDestination("//server/share/exports"), (error) => error.code === "E_INVALID_ARGUMENT");
  assert.throws(() => validateDestination("/exports/case\u0000/x"), (error) => error.code === "E_INVALID_ARGUMENT");
  assert.throws(() => validateDestination("/exports/case\n1"), (error) => error.code === "E_INVALID_ARGUMENT");
  assert.throws(() => validateDestination(`/${"a".repeat(5000)}`), (error) => error.code === "E_INVALID_ARGUMENT");
});

test("traversal segments are normalized before the absolute check", () => {
  // `/exports/../etc` resolves to `/etc`: still absolute, but the resolved value is
  // what the caller is held to, so nothing downstream sees the unnormalized form.
  const resolved = validateDestination("/exports/../etc");
  assert.equal(resolved, path.resolve("/etc"));
  assert.equal(resolved.includes(".."), false);
});

test("redaction profiles are resolved from a name or an inline object", () => {
  const named = resolveRedactionProfile("credentials");
  assert.equal(named.id, "flair.redaction/credentials");

  const inline = resolveRedactionProfile({
    id: "flair.redaction/inline",
    version: 1,
    rules: [{ recordTypes: ["event"], paths: ["user"] }],
  });
  assert.equal(inline.id, "flair.redaction/inline");

  assert.equal(resolveRedactionProfile(null), null);
  assert.equal(resolveRedactionProfile(undefined), null);
  // IPC rejects bad profiles as an argument error, not as an export failure.
  assert.throws(() => resolveRedactionProfile("not-a-profile"), (error) => error.code === "E_INVALID_ARGUMENT");
  assert.throws(() => resolveRedactionProfile({ id: "bad", version: 1, rules: [] }), (error) => error.code === "E_REDACTION_PROFILE");
});

test("projections are a fixed allow-list, not a free-form string", () => {
  assert.deepEqual(validateProjectionList(undefined), []);
  assert.deepEqual(validateProjectionList(["timesketch-1"]), ["timesketch-1"]);
  assert.deepEqual(validateProjectionList(["timesketch-1", "timesketch-1"]), ["timesketch-1"]);

  assert.throws(() => validateProjectionList("timesketch-1"), (error) => error.code === "E_INVALID_ARGUMENT");
  assert.throws(() => validateProjectionList(["sqlite"]), (error) => error.code === "E_INVALID_ARGUMENT");
  assert.throws(() => validateProjectionList([1]), (error) => error.code === "E_INVALID_ARGUMENT");
});

test("the handler surface registers only the declared channels", () => {
  const registered = [];
  const register = (channel) => registered.push(channel);
  const registerPhase5Handlers = require("../electron/ipc/phase5-handlers");
  registerPhase5Handlers(register, () => {}, { caseService: {} });

  assert.deepEqual(registered.sort(), [
    "phase5-export-cancel",
    "phase5-export-list",
    "phase5-export-redaction-profiles",
    "phase5-export-run",
    "phase5-export-status",
    "phase5-export-validate",
  ]);
});

test("an export-run payload cannot smuggle extra options into the exporter", async () => {
  const calls = [];
  const registerPhase5Handlers = require("../electron/ipc/phase5-handlers");
  const handlers = new Map();
  registerPhase5Handlers(
    (channel, handler) => handlers.set(channel, handler),
    () => {},
    { caseService: { exportCase: async (options) => { calls.push(options); return { exportId: "e1" }; } } },
  );

  await handlers.get("phase5-export-run")(null, {
    includeNativeOutputs: "yes",
    includeRawRecords: 0,
    projections: ["timesketch-1"],
    redactionProfile: "credentials",
    destinationDirectory: "/exports/case-1",
    // Not part of the contract — must not reach the exporter.
    sql: "DROP TABLE cases",
    workspacePath: "/etc",
  });

  assert.equal(calls.length, 1);
  const options = calls[0];
  assert.equal(options.includeNativeOutputs, false, "a truthy string is not a boolean opt-in");
  // Raw records default to included; a non-boolean does not flip the default.
  assert.equal(options.includeRawRecords, true);
  assert.deepEqual(options.projections, ["timesketch-1"]);
  assert.equal(options.redactionProfile.id, "flair.redaction/credentials");
  assert.equal(options.destinationDirectory, path.resolve("/exports/case-1"));
  assert.equal("sql" in options, false);
  assert.equal("workspacePath" in options, false);
});
