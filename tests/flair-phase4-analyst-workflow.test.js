/**
 * FLAIR-P4-005…P4-009 — analyst workflow.
 *
 * What this pins down, in the terms the plan uses:
 *  - P4-006 notes/findings: enum validation, revisions, tombstoned deletes, audit.
 *  - P4-007 bookmarks/tags: case-wide identity (`record_id`), never a tab rowid;
 *    tags are normalized so "C2 " and "c2" cannot diverge into two tags.
 *  - P4-008 correlations: reproducible records with algorithm + version + members.
 *  - P4-005 result sets: identical analyzer inputs reuse one stored set.
 *  - P4-009 activity: append-only, newest first, and no mutation surface.
 */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");

const { migrateMetadata } = require("../electron/storage/metadata-migrations");
const { openSqlite } = require("../electron/storage/sqlite");
const { AnalystService, AnalystInputError, normalizeTagName } = require("../electron/cases/analyst-service");
const { CaseService } = require("../electron/cases/case-service");

const CASE_ID = "case-a";

function setup(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-p4-analyst-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dbPath = path.join(root, "metadata.sqlite");
  migrateMetadata(dbPath);
  const db = openSqlite(dbPath);
  t.after(() => { try { db.close(); } catch {} });
  db.prepare(
    `INSERT INTO cases(case_id, name, status, created_at_utc, updated_at_utc, default_timezone, workspace_format_version)
     VALUES (?, 'Analyst', 'open', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', 'UTC', 1)`,
  ).run(CASE_ID);
  return { db, service: new AnalystService({ db, caseId: CASE_ID, actor: "fareed" }) };
}

test("notes and findings validate enums and reject empty titles", (t) => {
  const { service } = setup(t);
  assert.throws(() => service.createNote({ title: "   " }), /must not be empty/);
  assert.throws(() => service.createFinding({ title: "x", severity: "catastrophic" }), /severity must be one of/);
  assert.throws(() => service.createFinding({ title: "x", status: "waiting" }), /status must be one of/);
  assert.throws(() => service.createFinding({ title: "x", confidence: "certain" }), /confidence must be one of/);
  assert.throws(() => service.addBookmark({ recordId: "" }), /must not be empty/);
  assert.throws(() => service.addRecordLink({ subjectType: "row", subjectId: "1", objectType: "finding", objectId: "f" }), /subjectType must be one of/);
  assert.throws(() => service.assignTag({ name: "c2", targetType: "tab_row", targetId: "12" }), /targetType must be one of/);

  const finding = service.createFinding({ title: "Credential dumping", severity: "high", confidence: "high", assignedTo: "fareed" });
  assert.equal(finding.severity, "high");
  assert.equal(finding.revision, 1);
  // An invalid update leaves the stored finding untouched.
  assert.throws(() => service.updateFinding(finding.findingId, { severity: "SEVERE" }), AnalystInputError);
  assert.equal(service.getFinding(finding.findingId).severity, "high");
  assert.equal(service.getFinding(finding.findingId).revision, 1);
});

test("finding lifecycle is revisioned, filterable and tombstoned", (t) => {
  const { service, db } = setup(t);
  const finding = service.createFinding({ title: "Beacon", severity: "medium" });
  service.updateFinding(finding.findingId, { status: "triaged" }, { changeSummary: "triaged on call" });
  service.updateFinding(finding.findingId, { status: "closed", disposition: "confirmed compromise" });
  service.deleteFinding(finding.findingId, { reason: "duplicate of F-2" });

  assert.equal(service.listFindings().length, 0);
  assert.equal(service.listFindings({ includeDeleted: true }).length, 1);
  assert.deepEqual(service.listRevisions("finding", finding.findingId).map((revision) => revision.revisionNumber), [4, 3, 2, 1]);
  const third = service.listRevisions("finding", finding.findingId).find((revision) => revision.revisionNumber === 3);
  assert.equal(third.snapshot.status, "closed");
  assert.equal(third.snapshot.disposition, "confirmed compromise");
  assert.equal(db.prepare("SELECT COUNT(*) AS c FROM findings").get().c, 1);

  const open = service.createFinding({ title: "Second", severity: "low" });
  assert.deepEqual(service.listFindings({ severity: "low" }).map((item) => item.findingId), [open.findingId]);
  assert.deepEqual(service.listFindings({ severity: "high" }), []);
});

test("bookmarks and tags are case-wide and deduplicated by stable identity", (t) => {
  const { service } = setup(t);
  const first = service.addBookmark({ recordId: "01aac-record-1", label: "lead" });
  const again = service.addBookmark({ recordId: "01aac-record-1", label: "different label" });
  assert.equal(first.bookmark_id, again.bookmark_id, "re-bookmarking the same record is idempotent");
  assert.equal(service.listBookmarks().length, 1);
  assert.deepEqual(service.removeBookmark("01aac-record-1"), { recordId: "01aac-record-1", removed: true });
  assert.deepEqual(service.removeBookmark("01aac-record-1"), { recordId: "01aac-record-1", removed: false });

  // Tag names collapse whitespace and case, so one tag means one tag.
  const tag = service.ensureTag({ name: "  C2   Infrastructure " });
  assert.equal(tag.normalizedName, "c2 infrastructure");
  assert.equal(tag.displayName, "C2 Infrastructure");
  assert.equal(service.ensureTag({ name: "c2 infrastructure" }).tagId, tag.tagId);
  service.assignTag({ tagId: tag.tagId, targetType: "forensic_event", targetId: "rec-9" });
  service.assignTag({ tagId: tag.tagId, targetType: "forensic_event", targetId: "rec-9" });
  service.assignTag({ name: "lateral movement", targetType: "finding", targetId: "f-1" });

  const tags = service.listTags();
  assert.deepEqual(tags.map((item) => [item.normalizedName, item.assignmentCount]), [["c2 infrastructure", 1], ["lateral movement", 1]]);
  assert.equal(service.listTagAssignments({ targetType: "forensic_event", targetId: "rec-9" }).length, 1);
  assert.equal(normalizeTagName("  a\tb  "), "a b");
  assert.deepEqual(service.unassignTag({ tagId: tag.tagId, targetType: "forensic_event", targetId: "rec-9" }), { removed: true });
});

test("record links connect analyst subjects to evidence without duplicating", (t) => {
  const { service } = setup(t);
  const finding = service.createFinding({ title: "Pivot", severity: "high" });
  const link = service.addRecordLink({
    subjectType: "finding",
    subjectId: finding.findingId,
    objectType: "forensic_event",
    objectId: "rec-42",
    relationship: "supported_by",
    rationale: "same logon id",
  });
  service.addRecordLink({
    subjectType: "finding",
    subjectId: finding.findingId,
    objectType: "forensic_event",
    objectId: "rec-42",
    relationship: "supported_by",
  });
  assert.equal(service.listRecordLinks({ subjectType: "finding", subjectId: finding.findingId }).length, 1);
  assert.equal(service.listRecordLinks({ objectType: "forensic_event", objectId: "rec-42" }).length, 1);
  assert.equal(service.listRecordLinks({ subjectId: finding.findingId })[0].linkId, link.linkId);
});

test("correlations record their algorithm, version, parameters and members", (t) => {
  const { service } = setup(t);
  const correlation = service.createCorrelation({
    type: "lateral_movement",
    algorithmId: "irflow.lateral",
    algorithmVersion: "2",
    parameters: { maxGapMinutes: 15, minHosts: 2 },
    score: 0.82,
    members: [
      { memberType: "forensic_event", memberId: "rec-1", role: "source" },
      { memberType: "forensic_event", memberId: "rec-2", role: "target" },
    ],
  });
  const stored = service.getCorrelation(correlation.correlationId);
  assert.equal(stored.algorithmId, "irflow.lateral");
  assert.equal(stored.algorithmVersion, "2");
  assert.deepEqual(stored.parameters, { maxGapMinutes: 15, minHosts: 2 });
  assert.deepEqual(stored.members.map((member) => member.role), ["source", "target"]);
  assert.equal(service.listCorrelations({ type: "lateral_movement" }).length, 1);
  assert.equal(service.listCorrelations({ type: "ransomware" }).length, 0);
  assert.equal(service.getCorrelation("missing"), null);
});

test("persisted analyzer results are reproducible and deduplicated by parameter hash", (t) => {
  const { service } = setup(t);
  const first = service.persistAnalysisResult({
    analyzerId: "irflow.lateral",
    analyzerVersion: "1.0.0",
    algorithmVersion: "2",
    parameters: { maxGapMinutes: 15, minHosts: 2 },
    evidenceIds: ["ev-1"],
    records: [
      { recordType: "edge", recordKey: "WS01->WS02", severity: "high", score: 0.9, payload: { logonType: 3 } },
      { recordType: "edge", recordKey: "WS02->DC01", severity: "medium", payload: {} },
    ],
    summary: { edges: 2 },
  });
  assert.equal(first.reused, false);
  assert.equal(first.recordCount, 2);

  // Same parameters in a different key order are the same parameters.
  const second = service.persistAnalysisResult({
    analyzerId: "irflow.lateral",
    analyzerVersion: "1.0.0",
    algorithmVersion: "2",
    parameters: { minHosts: 2, maxGapMinutes: 15 },
    records: [],
  });
  assert.equal(second.reused, true);
  assert.equal(second.resultSetId, first.resultSetId);

  // A changed parameter or a bumped algorithm version is a new set.
  assert.equal(service.persistAnalysisResult({ analyzerId: "irflow.lateral", analyzerVersion: "1.0.0", algorithmVersion: "2", parameters: { maxGapMinutes: 30 } }).reused, false);
  assert.equal(service.persistAnalysisResult({ analyzerId: "irflow.lateral", analyzerVersion: "1.0.0", algorithmVersion: "3", parameters: { maxGapMinutes: 15, minHosts: 2 } }).reused, false);

  const sets = service.listAnalysisResultSets({ analyzerId: "irflow.lateral" });
  assert.equal(sets.length, 3);
  const detail = service.getAnalysisResultSet(first.resultSetId, { limit: 1 });
  assert.equal(detail.records.length, 1);
  assert.equal(detail.recordCount, 2);
  assert.deepEqual(detail.summary, { edges: 2 });
  assert.deepEqual(service.getAnalysisResultSet(first.resultSetId, { severity: "high" }).records.map((record) => record.recordKey), ["WS01->WS02"]);
  assert.equal(service.getAnalysisResultSet("nope"), null);
});

test("the activity feed is newest-first and append-only", (t) => {
  const { service, db } = setup(t);
  service.createNote({ title: "Kickoff" });
  const finding = service.createFinding({ title: "Beacon", severity: "high" });
  service.addBookmark({ recordId: "rec-1" });
  service.updateFinding(finding.findingId, { status: "triaged" });

  const activity = service.listActivity({ limit: 50 });
  assert.ok(activity.length >= 5);
  const times = activity.map((entry) => entry.occurredAtUtc);
  assert.deepEqual(times, [...times].sort().reverse(), "activity is newest first");
  assert.ok(activity.some((entry) => entry.action === "analyst.finding.update"));
  assert.ok(activity.some((entry) => entry.kind === "revision" && entry.entityId === finding.findingId));
  assert.ok(activity.every((entry) => entry.details.actor === "fareed" || entry.details.actor === undefined));

  const onlyAudit = service.listActivity({ includeRevisions: false, action: "analyst.bookmark.add" });
  assert.equal(onlyAudit.length, 1);
  assert.equal(db.prepare("SELECT COUNT(*) AS c FROM audit_events").get().c, activity.filter((entry) => entry.kind === "audit").length);

  for (const forbidden of ["deleteAuditEvent", "updateAuditEvent", "clearActivity", "purgeAudit"]) {
    assert.equal(typeof service[forbidden], "undefined", `activity must expose no ${forbidden}`);
  }
});

test("read-only cases cannot gain analyst writes through the case service", (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-p4-readonly-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const caseService = new CaseService({ userDataPath: path.join(root, "user-data") });
  t.after(() => caseService.closeCase());

  assert.throws(() => caseService.getAnalystService(), /No case is open/);
  caseService.createCase({ parentDirectory: root, directoryName: "case-ro", name: "Read only" });
  const writable = caseService.getAnalystService({ write: true });
  assert.equal(writable.caseId, caseService.getActiveCase().caseId);

  // A read-only lock (second workstation, verified case) blocks writes but not reads.
  const originalMode = caseService.active.lock.mode;
  caseService.active.lock.mode = "read-only";
  try {
    assert.throws(() => caseService.getAnalystService({ write: true }), /read-only/);
    assert.equal(typeof caseService.getAnalystService().listFindings(), "object");
  } finally {
    caseService.active.lock.mode = originalMode;
  }
  caseService.closeCase();
  assert.throws(() => caseService.getAnalystService(), /No case is open/);
});
