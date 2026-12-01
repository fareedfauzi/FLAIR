/**
 * FLAIR item 5 — Linux, macOS and cloud log parsers.
 *
 * Fixtures are generated here rather than committed: they are small, they are shaped
 * like real exports (including the nested shapes that break naive JSON readers), and a
 * generator makes the intent of each case visible in the test itself.
 *
 * DuckDB tab writes are simulated with an in-memory recorder that behaves like db.js:
 * createTab(headers), insertBatchArrays(rows), finalizeImport() → { rowCount }.
 */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const {
  detectPlatformLog,
  parsePlatformLog,
  parseSyslogLine,
  classifySyslogMessage,
  normalizeSyslogTime,
  streamJsonObjects,
} = require("../electron/parsers/platform-logs");
const { parseFile } = require("../electron/parsers");

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "flair-platform-logs-"));
let fileSeq = 0;
function writeFixture(name, contents) {
  fileSeq += 1;
  const filePath = path.join(tmpRoot, `${fileSeq}-${name}`);
  fs.writeFileSync(filePath, contents, "utf8");
  return filePath;
}

function recorder() {
  const state = { headers: null, rows: [], batches: 0 };
  return {
    state,
    db: {
      createTab(_tabId, headers) { state.headers = headers; },
      insertBatchArrays(_tabId, rows) { state.batches += 1; state.rows.push(...rows); },
      finalizeImport() { return { rowCount: state.rows.length, tsColumns: ["Time"], numericColumns: [], dayFirstColumns: [] }; },
    },
  };
}

async function parseWith(filePath) {
  const { state, db } = recorder();
  const result = await parseFile(filePath, "tab-1", db, () => {}, undefined, fs.statSync(filePath).size);
  return { result, state };
}

const AUTH_LOG = [
  "Jan  5 08:14:22 web01 sshd[2101]: Accepted publickey for deploy from 203.0.113.44 port 51234 ssh2: RSA SHA256:abc",
  "Jan  5 08:14:25 web01 sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update",
  "Jan  5 08:15:01 web01 CRON[2210]: (root) CMD (/usr/local/bin/backup.sh)",
  "Jan  5 08:16:10 web01 sshd[2244]: Failed password for invalid user admin from 198.51.100.9 port 40022 ssh2",
  "Jan  5 08:16:12 web01 sshd[2244]: Invalid user admin from 198.51.100.9 port 40022",
  "Jan  5 08:16:14 web01 sshd[2244]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.9",
  "Jan  5 08:17:00 web01 systemd-logind[812]: New session 42 of user alice.",
  "this line is not a syslog record at all",
].join("\n");

test("syslog lines are split into host, program, pid and message", () => {
  const parsed = parseSyslogLine("Jan  5 08:14:22 web01 sshd[2101]: Accepted publickey for deploy from 203.0.113.44 port 51234 ssh2");
  assert.equal(parsed.host, "web01");
  assert.equal(parsed.program, "sshd");
  assert.equal(parsed.pid, "2101");
  assert.equal(parsed.style, "rfc3164");
  assert.match(parsed.message, /Accepted publickey for deploy/);
});

test("RFC 5424 and ISO-prefixed lines are recognised too", () => {
  const rfc5424 = parseSyslogLine("<34>1 2026-01-05T08:14:22.123Z web01 sshd 2101 ID47 - Accepted password for root from 10.0.0.5");
  assert.equal(rfc5424.style, "rfc5424");
  assert.equal(rfc5424.host, "web01");
  assert.equal(rfc5424.priority, 34);

  const iso = parseSyslogLine("2026-01-05T08:14:22Z web01 sshd[2101]: Accepted password for root from 10.0.0.5");
  assert.equal(iso.style, "iso");
  assert.equal(iso.program, "sshd");
});

test("continuation lines are not invented as events", () => {
  assert.deepEqual(parseSyslogLine("    at Object.<anonymous> (/app/x.js:1:1)"), { continuation: "    at Object.<anonymous> (/app/x.js:1:1)" });
  assert.equal(parseSyslogLine(""), null);
});

test("sshd, sudo, cron and session messages are classified with user and source IP", () => {
  const accepted = classifySyslogMessage("sshd", "Accepted publickey for deploy from 203.0.113.44 port 51234");
  assert.deepEqual([accepted.type, accepted.user, accepted.ip, accepted.outcome], ["ssh-accept", "deploy", "203.0.113.44", "success"]);

  const failed = classifySyslogMessage("sshd", "Failed password for invalid user admin from 198.51.100.9 port 40022");
  assert.deepEqual([failed.type, failed.user, failed.ip], ["ssh-failure", "admin", "198.51.100.9"]);

  const sudo = classifySyslogMessage("sudo", "    alice : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/apt update");
  assert.equal(sudo.type, "sudo-command");
  assert.equal(sudo.user, "alice");

  const cron = classifySyslogMessage("CRON", "(root) CMD (/usr/local/bin/backup.sh)");
  assert.deepEqual([cron.type, cron.user], ["cron", "root"]);

  const unknown = classifySyslogMessage("somethingelse", "hello");
  assert.equal(unknown.type, "unclassified");
});

test("a year-less RFC 3164 timestamp is derived from file time and says so", () => {
  const fileMtimeMs = Date.UTC(2026, 0, 6, 9, 0, 0);
  const derived = normalizeSyslogTime("01-05 08:14:22", { fileYear: 2026, fileMtimeMs });
  assert.equal(derived.time, "2026-01-05 08:14:22.000");
  assert.equal(derived.note, "year from file time");

  // A December file read in January belongs to the previous year, not eleven months ahead.
  const rolled = normalizeSyslogTime("12-31 23:59:00", { fileYear: 2026, fileMtimeMs: Date.UTC(2026, 0, 2, 0, 0, 0) });
  assert.equal(rolled.time, "2025-12-31 23:59:00.000");
});

test("auth.log imports as a timeline with auth columns filled in", async () => {
  const filePath = writeFixture("auth.log", AUTH_LOG);
  const detected = detectPlatformLog(filePath);
  assert.equal(detected.family, "linux");
  assert.match(detected.label, /syslog/);

  const { result, state } = await parseWith(filePath);
  assert.equal(result.sourceFormat, "linux-syslog");
  assert.equal(result.platformFamily, "linux");
  assert.deepEqual(state.headers, ["Time", "Time Note", "Host", "Program", "PID", "Event Type", "User", "Source IP", "Outcome", "Severity", "Message", "Source"]);

  const types = state.rows.map((row) => row[5]);
  assert.deepEqual(types, [
    "ssh-accept", "sudo-command", "cron", "ssh-failure", "ssh-invalid-user", "ssh-auth-failure", "session",
  ]);

  const accept = state.rows[0];
  assert.equal(accept[2], "web01");
  assert.equal(accept[3], "sshd");
  assert.equal(accept[6], "deploy");
  assert.equal(accept[7], "203.0.113.44");
  assert.equal(accept[8], "success");
  assert.equal(accept[9], "");            // RFC 3164 carries no severity
  assert.equal(accept[10].length > 0, true);
  assert.equal(accept[11], path.basename(filePath));

  // The unparseable line is attached to the previous message, not emitted as an event.
  assert.equal(state.rows.length, 7);
  assert.match(state.rows[state.rows.length - 1][10], /New session 42 of user alice/);
});

test("journald JSON-lines keeps unit, comm and priority, and classifies ssh events", async () => {
  const rows = [
    { __REALTIME_TIMESTAMP: "1767600862000000", _HOSTNAME: "db01", _SYSTEMD_UNIT: "ssh.service", SYSLOG_IDENTIFIER: "sshd", _COMM: "sshd", _PID: "991", PRIORITY: "6", _TRANSPORT: "syslog", MESSAGE: "Accepted password for root from 10.20.30.40 port 5555 ssh2" },
    { __REALTIME_TIMESTAMP: "1767600863000000", _HOSTNAME: "db01", _SYSTEMD_UNIT: "cron.service", SYSLOG_IDENTIFIER: "CRON", _COMM: "cron", _PID: "992", PRIORITY: "6", MESSAGE: "(root) CMD (run-parts /etc/cron.hourly)" },
  ].map((row) => JSON.stringify(row)).join("\n");
  const filePath = writeFixture("journal.jsonl", `${rows}\n`);

  const { result, state } = await parseWith(filePath);
  assert.equal(result.sourceFormat, "linux-journald");
  assert.equal(state.rows.length, 2);
  const [first, second] = state.rows;
  assert.equal(first[1], "db01");
  assert.equal(first[2], "ssh.service");
  assert.equal(first[3], "sshd");
  assert.equal(first[5], "991");
  assert.equal(first[6], "6");
  assert.equal(first[7], "ssh-accept/syslog");
  assert.equal(first[8], "root");
  assert.equal(first[9], "10.20.30.40");
  assert.equal(first[12], path.basename(filePath));
  // No _TRANSPORT in this record, so the type is not suffixed.
  assert.equal(second[7], "cron");
  // journald timestamps are microseconds since the epoch.
  assert.equal(first[0], "2026-01-05 08:14:22.000");
});

test("a top-level JSON array of CloudTrail records streams and flattens identity", async () => {
  const document = JSON.stringify([
    {
      eventTime: "2026-01-05T08:00:00Z", eventSource: "iam.amazonaws.com", eventName: "CreateAccessKey",
      awsRegion: "us-east-1", sourceIPAddress: "203.0.113.7",
      userIdentity: { type: "IAMUser", arn: "arn:aws:iam::111122223333:user/backup", accountId: "111122223333" },
      readOnly: false, userAgent: "aws-cli/2.15.0", recipientAccountId: "111122223333",
      requestParameters: { userName: "backup" },
    },
    {
      eventTime: "2026-01-05T08:01:00Z", eventSource: "s3.amazonaws.com", eventName: "GetObject",
      awsRegion: "us-east-1", sourceIPAddress: "198.51.100.20",
      userIdentity: { type: "IAMUser", arn: "arn:aws:iam::111122223333:user/backup" },
      readOnly: true, errorCode: "AccessDenied",
    },
  ], null, 2);
  const filePath = writeFixture("cloudtrail.json", document);

  const detected = detectPlatformLog(filePath);
  assert.equal(detected.family, "cloud");

  const { result, state } = await parseWith(filePath);
  assert.equal(result.sourceFormat, "cloud-aws-cloudtrail");
  assert.equal(state.rows.length, 2);
  const [create, denied] = state.rows;
  assert.equal(create[1], "iam.amazonaws.com");
  assert.equal(create[2], "CreateAccessKey");
  assert.equal(create[4], "203.0.113.7");
  assert.equal(create[5], "arn:aws:iam::111122223333:user/backup");
  assert.equal(create[6], "IAMUser");
  assert.equal(create[9], "false");
  assert.equal(create[11], "api-call");
  assert.match(create[12], /"userName":"backup"/);
  assert.equal(denied[8], "AccessDenied");
  assert.equal(denied[11], "api-failure");
});

test("a container document ({\"Records\": [...]}) streams its members, not the wrapper", async () => {
  const document = JSON.stringify({
    Records: [
      { eventTime: "2026-01-05T09:00:00Z", eventSource: "ec2.amazonaws.com", eventName: "RunInstances", userIdentity: { type: "Root" } },
      { eventTime: "2026-01-05T09:05:00Z", eventSource: "ec2.amazonaws.com", eventName: "TerminateInstances", userIdentity: { type: "Root" } },
    ],
  }, null, 2);
  const filePath = writeFixture("cloudtrail-container.json", document);
  const { state } = await parseWith(filePath);
  assert.equal(state.rows.length, 2);
  assert.deepEqual(state.rows.map((row) => row[2]), ["RunInstances", "TerminateInstances"]);
});

test("Entra sign-in, GCP audit, Okta and M365 exports are each detected and mapped", async () => {
  const entra = writeFixture("signin.json", JSON.stringify({
    value: [{
      createdDateTime: "2026-01-05T10:00:00Z", userPrincipalName: "alice@contoso.com", appDisplayName: "Office 365",
      ipAddress: "203.0.113.99", location: { city: "Kuala Lumpur", countryOrRegion: "MY" },
      status: { errorCode: 50126, failureReason: "Invalid username or password" },
      conditionalAccessStatus: "success", riskLevelDuringSignIn: "medium",
      deviceDetail: { operatingSystem: "Windows 11", displayName: "WS01" },
    }],
  }, null, 2));

  const gcp = writeFixture("audit.json", JSON.stringify({
    entries: [{
      timestamp: "2026-01-05T10:10:00Z",
      protoPayload: {
        methodName: "SetIamPolicy", serviceName: "cloudresourcemanager.googleapis.com",
        authenticationInfo: { principalEmail: "svc@project.iam.gserviceaccount.com" },
        requestMetadata: { callerIp: "198.51.100.77", callerSuppliedUserAgent: "gcloud/470.0.0" },
        resourceName: "projects/example", status: { code: 7 },
      },
      resource: { type: "project", labels: { project_id: "example" } },
    }],
  }, null, 2));

  const okta = writeFixture("okta.json", JSON.stringify([
    { published: "2026-01-05T10:20:00Z", eventType: "user.session.start", severity: "INFO", displayMessage: "User login to Okta",
      actor: { alternateId: "bob@example.com", displayName: "Bob" }, client: { ipAddress: "203.0.113.5" },
      outcome: { result: "SUCCESS" }, target: [{ displayName: "Bob" }] },
  ]));

  const m365 = writeFixture("m365.json", JSON.stringify({
    Operations: [{
      CreationTime: "2026-01-05T10:30:00Z", Operation: "UserLoggedIn", Workload: "AzureActiveDirectory",
      UserId: "carol@example.com", ClientIP: "203.0.113.6", ResultStatus: "Success", ObjectId: "carol@example.com",
    }],
  }, null, 2));

  const cases = [
    [entra, "cloud-azure-signin", (row) => { assert.equal(row[1], "alice@contoso.com"); assert.equal(row[5], "failure"); assert.equal(row[6], "50126"); assert.equal(row[4], "Kuala Lumpur, MY"); assert.equal(row[10], "signin-failure"); }],
    [gcp, "cloud-gcp-audit", (row) => { assert.equal(row[1], "SetIamPolicy"); assert.equal(row[2], "svc@project.iam.gserviceaccount.com"); assert.equal(row[3], "198.51.100.77"); assert.equal(row[5], "7"); assert.equal(row[9], "failure"); }],
    [okta, "cloud-okta", (row) => { assert.equal(row[1], "user.session.start"); assert.equal(row[2], "bob@example.com"); assert.equal(row[4], "SUCCESS"); assert.equal(row[5], "INFO"); }],
    [m365, "cloud-m365-audit", (row) => { assert.equal(row[1], "UserLoggedIn"); assert.equal(row[2], "carol@example.com"); assert.equal(row[3], "AzureActiveDirectory"); assert.equal(row[7], "signin"); }],
  ];

  for (const [filePath, expectedFormat, assertRow] of cases) {
    const { result, state } = await parseWith(filePath);
    assert.equal(result.sourceFormat, expectedFormat, `${expectedFormat} detection`);
    assert.equal(state.rows.length, 1, `${expectedFormat} row count`);
    assertRow(state.rows[0]);
    assert.equal(result.platformFamily, "cloud");
  }
});

test("the macOS unified log is detected and mapped", async () => {
  const filePath = writeFixture("unifiedlog.json", JSON.stringify([
    { timestamp: "2026-01-05 11:00:00.123456+0000", processImagePath: "/usr/libexec/tccd", processID: 4711, subsystem: "com.apple.TCC", category: "access", eventMessage: "Failed to get token", threadID: 99 },
  ], null, 2));
  const { result, state } = await parseWith(filePath);
  assert.equal(result.sourceFormat, "macos-unifiedlog");
  assert.equal(result.platformFamily, "macos");
  const row = state.rows[0];
  assert.equal(row[1], "tccd");
  assert.equal(row[2], "4711");
  assert.equal(row[3], "com.apple.TCC");
  // Sender identity is left empty when the export has no senderImagePath: it is a
  // different identity from the process and filling it with the process name would lie.
  assert.equal(row[5], "");
  assert.equal(row[6], "tcc");
  assert.equal(row[7], "Failed to get token");
});

test("objects spanning chunk boundaries still parse (streaming, not slurping)", async () => {
  // A message long enough that the object cannot fit inside one 1 MiB read chunk.
  const filler = "x".repeat(700 * 1024);
  const rows = [
    JSON.stringify({ published: "2026-01-05T12:00:00Z", eventType: "user.session.start", actor: { alternateId: "a@example.com" }, client: { ipAddress: "203.0.113.1" }, outcome: { result: "SUCCESS" }, displayMessage: "first" }),
    JSON.stringify({ published: "2026-01-05T12:01:00Z", eventType: "user.session.end", actor: { alternateId: "b@example.com" }, client: { ipAddress: "203.0.113.2" }, outcome: { result: "SUCCESS" }, displayMessage: filler }),
    JSON.stringify({ published: "2026-01-05T12:02:00Z", eventType: "user.session.start", actor: { alternateId: "c@example.com" }, client: { ipAddress: "203.0.113.3" }, outcome: { result: "SUCCESS" }, displayMessage: "third" }),
  ].join("\n");
  const filePath = writeFixture("okta-large.jsonl", rows);
  const { state } = await parseWith(filePath);
  assert.equal(state.rows.length, 3);
  assert.deepEqual(state.rows.map((row) => row[2]), ["a@example.com", "b@example.com", "c@example.com"]);
});

test("a truncated final record is dropped rather than guessed", async () => {
  const complete = JSON.stringify({ eventTime: "2026-01-05T13:00:00Z", eventSource: "s3.amazonaws.com", eventName: "ListBuckets", userIdentity: { type: "Root" } });
  const truncated = "{\"eventTime\":\"2026-01-05T13:01:00Z\",\"eventSource\":\"s3.amazonaws.com\",\"eventNam";
  const filePath = writeFixture("cloudtrail-truncated.json", `${complete}\n${truncated}`);
  const { state } = await parseWith(filePath);
  assert.equal(state.rows.length, 1, "only the complete record is imported");
});

test("streamJsonObjects reports what it emitted", async () => {
  const filePath = writeFixture("two.jsonl", `{"a":1}\n{"a":2}\n`);
  const seen = [];
  const summary = await streamJsonObjects(filePath, (record) => { seen.push(record.a); });
  assert.deepEqual(seen, [1, 2]);
  assert.equal(summary.objects, 2);
});

test("an unrelated JSON file is still refused with an actionable message", async () => {
  const filePath = writeFixture("package.json", JSON.stringify({ name: "x", dependencies: { react: "18" } }));
  assert.equal(detectPlatformLog(filePath), null);
  await assert.rejects(() => parseWith(filePath), /structured AI assistant data|not a delimited table/i);
});

test("detection is by content, not extension: a .txt syslog and an extensionless export both work", async () => {
  const txt = writeFixture("collected.txt", AUTH_LOG);
  assert.equal(detectPlatformLog(txt).family, "linux");
  const { state } = await parseWith(txt);
  assert.equal(state.rows.length, 7);

  const noExt = writeFixture("cloudtrail-export", JSON.stringify({ Records: [{ eventTime: "2026-01-05T14:00:00Z", eventSource: "sts.amazonaws.com", eventName: "AssumeRole", userIdentity: { type: "Root" } }] }));
  assert.equal(detectPlatformLog(noExt).family, "cloud");
  const parsed = await parseWith(noExt);
  assert.equal(parsed.result.sourceFormat, "cloud-aws-cloudtrail");
  assert.equal(parsed.state.rows.length, 1);
});

test("cleanup", () => {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test("the Platforms menu offers real import actions, not placeholders", () => {
  const menu = fs.readFileSync(path.join(__dirname, "..", "src", "components", "MenuBar.jsx"), "utf8");
  assert.doesNotMatch(menu, /Coming soon/, "the placeholder group is gone");
  for (const label of ["Import auth.log / secure", "Import systemd journal (JSON)", "Import unified log",
    "Import AWS CloudTrail", "Import Azure / Entra sign-in", "Import GCP audit log",
    "Import Okta system log", "Import M365 unified audit"]) {
    assert.ok(menu.includes(label), `menu is missing "${label}"`);
  }
  // An import item is only honest if it is enabled and wired to the file dialog.
  const importBlock = menu.slice(menu.indexOf('{ group: "Linux"'), menu.indexOf('{ section: "Export" }'));
  assert.doesNotMatch(importBlock, /disabled: true/);
  assert.ok((importBlock.match(/action: \(\) => tle\.openFileDialog\(\)/g) || []).length >= 7);
});

test("every registered format has a mapper and a detectable family", () => {
  const { FORMATS } = require("../electron/parsers/platform-logs");
  const families = new Set(Object.values(FORMATS).map((format) => format.family));
  assert.deepEqual([...families].sort(), ["cloud", "linux", "macos"]);
  for (const [key, format] of Object.entries(FORMATS)) {
    assert.ok(format.headers.length > 5, `${key} needs a real column set`);
    assert.equal(format.headers[0], "Time", `${key} must lead with a time column so the timeline sorts`);
    assert.ok(["linux", "macos", "cloud"].includes(format.family), `${key} family`);
  }
});
