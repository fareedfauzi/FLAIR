/**
 * Tests for versioned redaction profiles (P5-007, §9.7).
 *
 * The contract is: redaction produces a *new* export, never mutates the case or
 * the source, replaces values with an auditable marker, and names the exact policy
 * that ran so a consumer can reproduce or challenge it.
 */

const test = require("node:test");
const assert = require("node:assert/strict");

const {
  BUILTIN_PROFILES,
  RedactionProfileError,
  normalizeProfile,
  describeProfile,
  profileMarker,
  applyRedaction,
  redactRecordFactory,
  resolveProfile,
} = require("../electron/export/redaction");

const EVENT = {
  record_type: "event",
  record_id: "11111111-1111-7111-8111-111111111111",
  facets: {
    process: { image: "net.exe", command_line: "net use \\\\host\\share /user:admin Password=P@ssw0rd!" },
    registry: { key_path: "HKLM\\SECURITY", value_data: "secret-blob" },
    authentication: { source_account: "CORP\\alice", target_account: "CORP\\bob" },
  },
  raw_record: { CommandLine: "net use ... Password=P@ssw0rd!", EventID: 4688 },
  message: "net use by CORP\\alice",
};

test("a built-in profile is addressed by name or by pinned id", () => {
  const byName = resolveProfile("credentials");
  const byPinned = resolveProfile("flair.redaction/credentials@1");
  const byPath = resolveProfile("flair.redaction/credentials");
  assert.equal(profileMarker(byName), "flair.redaction/credentials@1");
  assert.equal(profileMarker(byPinned), "flair.redaction/credentials@1");
  assert.equal(profileMarker(byPath), "flair.redaction/credentials@1");
  assert.throws(() => resolveProfile("no-such-profile"), (error) => error.code === "E_REDACTION_PROFILE");
  assert.equal(resolveProfile(null), null);
  assert.equal(resolveProfile(""), null);
});

test("credentials profile removes credential fields and leaves structure intact", () => {
  const { record, redactions } = applyRedaction(EVENT, resolveProfile("credentials"));
  const marker = "flair.redaction/credentials@1";

  assert.deepEqual(record.facets.process.command_line, { redacted: true, policy: marker });
  assert.deepEqual(record.facets.registry.value_data, { redacted: true, policy: marker });
  assert.deepEqual(record.facets.authentication.source_account, { redacted: true, policy: marker });
  // Untouched neighbours keep their values.
  assert.equal(record.facets.process.image, "net.exe");
  assert.equal(record.facets.registry.key_path, "HKLM\\SECURITY");

  assert.equal(JSON.stringify(record).includes("P@ssw0rd!"), false, "credential material must not survive");
  assert.equal(record.raw_record.EventID, 4688, "unrelated raw fields stay readable");

  const paths = redactions.map((item) => item.path).sort();
  assert.deepEqual(paths, [
    "facets.authentication.source_account",
    "facets.authentication.target_account",
    "facets.process.command_line",
    "facets.registry.value_data",
    "raw_record.CommandLine",
  ]);
  // The credentials profile is deliberately narrow: free text is the business of
  // the personal-data profile, which is why both exist as separate policies.
  assert.equal(record.message, "net use by CORP\\alice");
});

test("redaction never mutates its input", () => {
  const before = JSON.stringify(EVENT);
  applyRedaction(EVENT, resolveProfile("credentials"));
  assert.equal(JSON.stringify(EVENT), before);
});

test("a null profile is an identity transform, not a silent redaction", () => {
  const factory = redactRecordFactory(null);
  assert.equal(factory.profile, null);
  const { record, redactions } = factory.redact(EVENT);
  assert.deepEqual(record, EVENT);
  assert.deepEqual(redactions, []);
});

test("the personal-data profile targets free text and identity fields", () => {
  const note = {
    record_type: "note",
    note_id: "22222222-2222-7222-8222-222222222222",
    title: "Interview",
    body_markdown: "Spoke to Alice about the laptop.",
    author: "analyst",
  };
  const { record } = applyRedaction(note, resolveProfile("personal-data"));
  assert.deepEqual(record.body_markdown, { redacted: true, policy: "flair.redaction/personal-data@1" });
  assert.equal(record.title, "Interview");
});

test("a custom profile is data: unknown paths are ignored and rules are validated", () => {
  const custom = normalizeProfile({
    id: "flair.redaction/custom",
    version: 3,
    rules: [{ recordTypes: ["event"], paths: ["facets.network.source_ip"] }],
  });
  const { redactions } = applyRedaction(
    { record_type: "event", facets: { network: { source_ip: "10.0.0.5", destination_ip: "10.0.0.9" } } },
    custom,
  );
  assert.deepEqual(redactions.map((item) => item.path), ["facets.network.source_ip"]);

  assert.throws(() => normalizeProfile({ id: "custom", version: 1, rules: [{ recordTypes: ["event"], paths: ["a"] }] }),
    (error) => error.code === "E_REDACTION_PROFILE");
  assert.throws(() => normalizeProfile({ id: "flair.redaction/x", version: 0, rules: [] }),
    (error) => error.code === "E_REDACTION_PROFILE");
  assert.throws(() => normalizeProfile({ id: "flair.redaction/x", version: 1, rules: [{ recordTypes: ["event"], paths: ["a..b"] }] }),
    (error) => error.code === "E_REDACTION_PROFILE");
  assert.throws(() => normalizeProfile({ id: "flair.redaction/x", version: 1, rules: [{ recordTypes: [], paths: ["a"] }] }),
    (error) => error.code === "E_REDACTION_PROFILE");
});

test("profiles are frozen and described without leaking rule internals", () => {
  assert.equal(Object.isFrozen(BUILTIN_PROFILES["flair.redaction/credentials@1"]), true);
  // `normalizeProfile` deep-freezes, so a caller cannot edit a resolved policy.
  const profile = resolveProfile("credentials");
  assert.equal(Object.isFrozen(profile), true);
  assert.equal(Object.isFrozen(profile.rules), true);
  assert.equal(Object.isFrozen(profile.rules[0].paths), true);
  assert.throws(() => { profile.rules[0].paths.push("x"); }, TypeError);
  const described = describeProfile(resolveProfile("credentials"));
  assert.deepEqual(Object.keys(described).sort(), ["description", "id", "policy", "version"]);
  assert.equal(described.policy, "flair.redaction/credentials@1");
});
