/**
 * FLAIR-P4-005/006/007/008/009 — analyst workflow service.
 *
 * This is the only writer for case analyst truth: notes, findings, revisions,
 * record links, case-wide bookmarks and tags, correlations and persisted
 * analyzer result sets.
 *
 * Contract notes (load-bearing):
 *  - Everything is anchored to `case_id` + a stable record/entity id. Nothing
 *    here accepts a tab rowid: a bookmark that only means "row 412 in the tab I
 *    had open" is not case truth (FLAIR-P4-007).
 *  - Notes/findings are never destructively edited. Each write stores the full
 *    new state in `analyst_revisions` and bumps `revision`; `delete*` writes a
 *    tombstone and an audit event, it does not remove rows.
 *  - `audit_events` is append-only: this module exposes no update/delete for it.
 *  - Analyzer results record algorithm + version + parameters hash so a rerun
 *    with identical inputs reuses the stored set instead of duplicating it
 *    (FLAIR-P4-005).
 *  - Enum-ish fields are validated in one place; an invalid severity is an
 *    error, never silently coerced to "info".
 */
const crypto = require("crypto");
const { transaction } = require("../storage/sqlite");
const { uuidV7 } = require("./ids");

const SEVERITIES = Object.freeze(["info", "low", "medium", "high", "critical"]);
const FINDING_STATUSES = Object.freeze(["open", "triaged", "in_progress", "closed", "false_positive"]);
const CONFIDENCES = Object.freeze(["low", "medium", "high"]);

const MAX_TITLE = 400;
const MAX_MARKDOWN = 200_000;
const MAX_TAG = 200;
const MAX_LABEL = 400;
const MAX_ACTOR = 120;
const MAX_PAGE = 1000;

const TARGET_TYPES = Object.freeze([
  "forensic_event",
  "parsed_artifact",
  "detection_hit",
  "finding",
  "note",
  "analysis_record",
  "evidence",
  "asset",
  "correlation",
]);

class AnalystInputError extends Error {
  constructor(message, code = "E_ANALYST_INPUT") {
    super(message);
    this.name = "AnalystInputError";
    this.code = code;
  }
}

function requiredText(value, field, max = MAX_TITLE) {
  if (typeof value !== "string") throw new AnalystInputError(`${field} must be a string`);
  const trimmed = value.trim();
  if (!trimmed) throw new AnalystInputError(`${field} must not be empty`);
  if (trimmed.length > max) throw new AnalystInputError(`${field} is limited to ${max} characters`);
  return trimmed;
}

function optionalText(value, field, max = MAX_LABEL) {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") throw new AnalystInputError(`${field} must be a string`);
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (trimmed.length > max) throw new AnalystInputError(`${field} is limited to ${max} characters`);
  return trimmed;
}

function oneOf(value, allowed, field) {
  if (!allowed.includes(value)) throw new AnalystInputError(`${field} must be one of ${allowed.join(", ")}`);
  return value;
}

function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value ?? null);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
}

function sha256Hex(text) {
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}

function parseJson(text, fallback) {
  try {
    return JSON.parse(text);
  } catch {
    return fallback;
  }
}

/**
 * Case-wide tag names: whitespace-collapsed, trimmed, length-capped. The same
 * normalizer is used for lookup, so "C2 " and " C2" cannot become two tags.
 */
function collapseTagName(value) {
  if (typeof value !== "string" && typeof value !== "number") return "";
  return String(value).replace(/\s+/g, " ").trim().slice(0, MAX_TAG);
}

/**
 * Identity of a tag is case-insensitive ("C2" and "c2" are one tag); the display
 * name keeps whatever casing the analyst first used.
 */
function normalizeTagName(value) {
  return collapseTagName(value).toLowerCase();
}

class AnalystService {
  constructor({ db, caseId, actor = "analyst", now = () => new Date().toISOString(), ids = uuidV7 }) {
    if (!db) throw new Error("AnalystService requires an open metadata database");
    if (!caseId) throw new Error("AnalystService requires a caseId");
    this.db = db;
    this.caseId = caseId;
    this.actor = String(actor || "analyst").slice(0, MAX_ACTOR);
    this.now = now;
    this.ids = ids;
  }

  withActor(actor) {
    return new AnalystService({ db: this.db, caseId: this.caseId, actor: actor || this.actor, now: this.now, ids: this.ids });
  }

  // ---------------------------------------------------------------- audit

  recordAudit(action, entityType, entityId, details = {}) {
    const auditId = this.ids();
    const occurredAt = this.now();
    this.db
      .prepare(
        `INSERT INTO audit_events(audit_id, case_id, occurred_at_utc, action, entity_type, entity_id, details_json)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(auditId, this.caseId, occurredAt, requiredText(action, "action", 120), requiredText(entityType, "entityType", 80), String(entityId), canonicalJson({ ...details, actor: this.actor }));
    return auditId;
  }

  /**
   * FLAIR-P4-009 — investigation activity feed. Read-only projection over the
   * append-only audit trail plus analyst revisions.
   */
  listActivity({ limit = 100, since = null, action = null, entityType = null, includeRevisions = true } = {}) {
    const capped = Math.max(1, Math.min(Number(limit) || 100, MAX_PAGE));
    const clauses = ["case_id = ?"];
    const params = [this.caseId];
    if (since) {
      clauses.push("occurred_at_utc >= ?");
      params.push(String(since));
    }
    if (action) {
      clauses.push("action = ?");
      params.push(String(action));
    }
    if (entityType) {
      clauses.push("entity_type = ?");
      params.push(String(entityType));
    }
    params.push(capped);
    const events = this.db
      .prepare(
        `SELECT audit_id AS id, occurred_at_utc AS occurredAtUtc, action, entity_type AS entityType, entity_id AS entityId, details_json
         FROM audit_events WHERE ${clauses.join(" AND ")} ORDER BY occurred_at_utc DESC, audit_id DESC LIMIT ?`,
      )
      .all(...params)
      .map((row) => ({
        id: row.id,
        kind: "audit",
        occurredAtUtc: row.occurredAtUtc,
        action: row.action,
        entityType: row.entityType,
        entityId: row.entityId,
        details: parseJson(row.details_json, {}),
      }));
    if (!includeRevisions) return events;

    const revisionClauses = ["case_id = ?"];
    const revisionParams = [this.caseId];
    if (since) {
      revisionClauses.push("created_at_utc >= ?");
      revisionParams.push(String(since));
    }
    revisionParams.push(capped);
    const revisions = this.db
      .prepare(
        `SELECT revision_id AS id, created_at_utc AS occurredAtUtc, subject_type, subject_id, revision_number, change_summary, created_by
         FROM analyst_revisions WHERE ${revisionClauses.join(" AND ")} ORDER BY created_at_utc DESC, revision_id DESC LIMIT ?`,
      )
      .all(...revisionParams)
      .map((row) => ({
        id: row.id,
        kind: "revision",
        occurredAtUtc: row.occurredAtUtc,
        action: "analyst.revision",
        entityType: row.subject_type,
        entityId: row.subject_id,
        details: { revision: row.revision_number, changeSummary: row.change_summary, actor: row.created_by },
      }));

    return [...events, ...revisions]
      .sort((left, right) => (left.occurredAtUtc === right.occurredAtUtc ? String(right.id).localeCompare(String(left.id)) : String(right.occurredAtUtc).localeCompare(String(left.occurredAtUtc))))
      .slice(0, capped);
  }

  // ------------------------------------------------------------- revisions

  _appendRevision(subjectType, subjectId, revisionNumber, snapshot, changeSummary) {
    this.db
      .prepare(
        `INSERT INTO analyst_revisions(revision_id, case_id, subject_type, subject_id, revision_number, snapshot_json, change_summary, created_by, created_at_utc)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(this.ids(), this.caseId, subjectType, subjectId, revisionNumber, canonicalJson(snapshot), optionalText(changeSummary, "changeSummary", 1000), this.actor, this.now());
  }

  listRevisions(subjectType, subjectId) {
    return this.db
      .prepare(
        `SELECT revision_id AS revisionId, revision_number AS revisionNumber, change_summary AS changeSummary,
                created_by AS createdBy, created_at_utc AS createdAtUtc, snapshot_json
         FROM analyst_revisions WHERE subject_type = ? AND subject_id = ? ORDER BY revision_number DESC`,
      )
      .all(String(subjectType), String(subjectId))
      .map((row) => ({ ...row, snapshot: parseJson(row.snapshot_json, null), snapshot_json: undefined }));
  }

  // ------------------------------------------------------------------ notes

  createNote({ title, bodyMarkdown = "", assetId = null } = {}) {
    const noteId = this.ids();
    const timestamp = this.now();
    const note = {
      noteId,
      caseId: this.caseId,
      assetId: optionalText(assetId, "assetId", 80),
      title: requiredText(title, "title"),
      bodyMarkdown: String(bodyMarkdown ?? "").slice(0, MAX_MARKDOWN),
      createdBy: this.actor,
      createdAtUtc: timestamp,
      modifiedAtUtc: timestamp,
      revision: 1,
    };
    transaction(this.db, () => {
      this.db
        .prepare(
          `INSERT INTO notes(note_id, case_id, asset_id, title, body_markdown, created_by, created_at_utc, modified_at_utc, revision)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)`,
        )
        .run(note.noteId, note.caseId, note.assetId, note.title, note.bodyMarkdown, note.createdBy, note.createdAtUtc, note.modifiedAtUtc);
      this._appendRevision("note", noteId, 1, note, "created");
      this.recordAudit("analyst.note.create", "note", noteId, { title: note.title });
    });
    return note;
  }

  updateNote(noteId, patch = {}, { changeSummary = null } = {}) {
    const existing = this.getNote(noteId);
    if (!existing) throw new AnalystInputError("note not found", "E_NOT_FOUND");
    const next = {
      ...existing,
      title: patch.title !== undefined ? requiredText(patch.title, "title") : existing.title,
      bodyMarkdown: patch.bodyMarkdown !== undefined ? String(patch.bodyMarkdown).slice(0, MAX_MARKDOWN) : existing.bodyMarkdown,
      assetId: patch.assetId !== undefined ? optionalText(patch.assetId, "assetId", 80) : existing.assetId,
      modifiedAtUtc: this.now(),
      revision: existing.revision + 1,
    };
    transaction(this.db, () => {
      this.db
        .prepare(`UPDATE notes SET title = ?, body_markdown = ?, asset_id = ?, modified_at_utc = ?, revision = ? WHERE note_id = ?`)
        .run(next.title, next.bodyMarkdown, next.assetId, next.modifiedAtUtc, next.revision, noteId);
      this._appendRevision("note", noteId, next.revision, next, changeSummary);
      this.recordAudit("analyst.note.update", "note", noteId, { revision: next.revision });
    });
    return next;
  }

  deleteNote(noteId, { reason = null } = {}) {
    const existing = this.getNote(noteId);
    if (!existing) throw new AnalystInputError("note not found", "E_NOT_FOUND");
    const timestamp = this.now();
    const revision = existing.revision + 1;
    transaction(this.db, () => {
      this.db.prepare(`UPDATE notes SET deleted_at_utc = ?, modified_at_utc = ?, revision = ? WHERE note_id = ?`).run(timestamp, timestamp, revision, noteId);
      this._appendRevision("note", noteId, revision, { ...existing, revision, deletedAtUtc: timestamp }, reason ? `deleted: ${reason}` : "deleted");
      this.recordAudit("analyst.note.delete", "note", noteId, { reason, tombstone: true });
    });
    return { noteId, deletedAtUtc: timestamp };
  }

  getNote(noteId) {
    const row = this.db.prepare(`SELECT * FROM notes WHERE note_id = ? AND case_id = ?`).get(String(noteId), this.caseId);
    return row ? this._mapNote(row) : null;
  }

  listNotes({ limit = 100, includeDeleted = false } = {}) {
    const capped = Math.max(1, Math.min(Number(limit) || 100, MAX_PAGE));
    const rows = this.db
      .prepare(
        `SELECT * FROM notes WHERE case_id = ? ${includeDeleted ? "" : "AND deleted_at_utc IS NULL"}
         ORDER BY modified_at_utc DESC, note_id DESC LIMIT ?`,
      )
      .all(this.caseId, capped);
    return rows.map((row) => this._mapNote(row));
  }

  _mapNote(row) {
    return {
      noteId: row.note_id,
      caseId: row.case_id,
      assetId: row.asset_id,
      title: row.title,
      bodyMarkdown: row.body_markdown,
      createdBy: row.created_by,
      createdAtUtc: row.created_at_utc,
      modifiedAtUtc: row.modified_at_utc,
      revision: Number(row.revision),
      deletedAtUtc: row.deleted_at_utc ?? null,
    };
  }

  // --------------------------------------------------------------- findings

  createFinding({ title, summary = "", severity = "medium", status = "open", confidence = "medium", disposition = null, assignedTo = null } = {}) {
    const findingId = this.ids();
    const timestamp = this.now();
    const finding = {
      findingId,
      caseId: this.caseId,
      title: requiredText(title, "title"),
      summary: String(summary ?? "").slice(0, MAX_MARKDOWN),
      severity: oneOf(severity, SEVERITIES, "severity"),
      status: oneOf(status, FINDING_STATUSES, "status"),
      confidence: oneOf(confidence, CONFIDENCES, "confidence"),
      disposition: optionalText(disposition, "disposition", 200),
      createdBy: this.actor,
      assignedTo: optionalText(assignedTo, "assignedTo", MAX_ACTOR),
      createdAtUtc: timestamp,
      modifiedAtUtc: timestamp,
      revision: 1,
    };
    transaction(this.db, () => {
      this.db
        .prepare(
          `INSERT INTO findings(finding_id, case_id, title, summary, severity, status, confidence, disposition, created_by, assigned_to, created_at_utc, modified_at_utc, revision)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`,
        )
        .run(finding.findingId, finding.caseId, finding.title, finding.summary, finding.severity, finding.status, finding.confidence, finding.disposition, finding.createdBy, finding.assignedTo, finding.createdAtUtc, finding.modifiedAtUtc);
      this._appendRevision("finding", findingId, 1, finding, "created");
      this.recordAudit("analyst.finding.create", "finding", findingId, { severity: finding.severity, status: finding.status });
    });
    return finding;
  }

  updateFinding(findingId, patch = {}, { changeSummary = null } = {}) {
    const existing = this.getFinding(findingId);
    if (!existing) throw new AnalystInputError("finding not found", "E_NOT_FOUND");
    const next = {
      ...existing,
      title: patch.title !== undefined ? requiredText(patch.title, "title") : existing.title,
      summary: patch.summary !== undefined ? String(patch.summary).slice(0, MAX_MARKDOWN) : existing.summary,
      severity: patch.severity !== undefined ? oneOf(patch.severity, SEVERITIES, "severity") : existing.severity,
      status: patch.status !== undefined ? oneOf(patch.status, FINDING_STATUSES, "status") : existing.status,
      confidence: patch.confidence !== undefined ? oneOf(patch.confidence, CONFIDENCES, "confidence") : existing.confidence,
      disposition: patch.disposition !== undefined ? optionalText(patch.disposition, "disposition", 200) : existing.disposition,
      assignedTo: patch.assignedTo !== undefined ? optionalText(patch.assignedTo, "assignedTo", MAX_ACTOR) : existing.assignedTo,
      modifiedAtUtc: this.now(),
      revision: existing.revision + 1,
    };
    transaction(this.db, () => {
      this.db
        .prepare(
          `UPDATE findings SET title = ?, summary = ?, severity = ?, status = ?, confidence = ?, disposition = ?,
                  assigned_to = ?, modified_at_utc = ?, revision = ? WHERE finding_id = ?`,
        )
        .run(next.title, next.summary, next.severity, next.status, next.confidence, next.disposition, next.assignedTo, next.modifiedAtUtc, next.revision, findingId);
      this._appendRevision("finding", findingId, next.revision, next, changeSummary);
      this.recordAudit("analyst.finding.update", "finding", findingId, {
        revision: next.revision,
        changes: Object.keys(patch).filter((key) => key in existing),
      });
    });
    return next;
  }

  deleteFinding(findingId, { reason = null } = {}) {
    const existing = this.getFinding(findingId);
    if (!existing) throw new AnalystInputError("finding not found", "E_NOT_FOUND");
    const timestamp = this.now();
    const revision = existing.revision + 1;
    transaction(this.db, () => {
      this.db.prepare(`UPDATE findings SET deleted_at_utc = ?, modified_at_utc = ?, revision = ? WHERE finding_id = ?`).run(timestamp, timestamp, revision, findingId);
      this._appendRevision("finding", findingId, revision, { ...existing, revision, deletedAtUtc: timestamp }, reason ? `deleted: ${reason}` : "deleted");
      this.recordAudit("analyst.finding.delete", "finding", findingId, { reason, tombstone: true });
    });
    return { findingId, deletedAtUtc: timestamp };
  }

  getFinding(findingId) {
    const row = this.db.prepare(`SELECT * FROM findings WHERE finding_id = ? AND case_id = ?`).get(String(findingId), this.caseId);
    return row ? this._mapFinding(row) : null;
  }

  listFindings({ limit = 100, severity = null, status = null, assignedTo = null, includeDeleted = false } = {}) {
    const capped = Math.max(1, Math.min(Number(limit) || 100, MAX_PAGE));
    const clauses = ["case_id = ?"];
    const params = [this.caseId];
    if (!includeDeleted) clauses.push("deleted_at_utc IS NULL");
    if (severity) {
      clauses.push("severity = ?");
      params.push(oneOf(severity, SEVERITIES, "severity"));
    }
    if (status) {
      clauses.push("status = ?");
      params.push(oneOf(status, FINDING_STATUSES, "status"));
    }
    if (assignedTo) {
      clauses.push("assigned_to = ?");
      params.push(String(assignedTo));
    }
    params.push(capped);
    return this.db
      .prepare(`SELECT * FROM findings WHERE ${clauses.join(" AND ")} ORDER BY modified_at_utc DESC, finding_id DESC LIMIT ?`)
      .all(...params)
      .map((row) => this._mapFinding(row));
  }

  _mapFinding(row) {
    return {
      findingId: row.finding_id,
      caseId: row.case_id,
      title: row.title,
      summary: row.summary,
      severity: row.severity,
      status: row.status,
      confidence: row.confidence,
      disposition: row.disposition ?? null,
      createdBy: row.created_by,
      assignedTo: row.assigned_to ?? null,
      createdAtUtc: row.created_at_utc,
      modifiedAtUtc: row.modified_at_utc,
      revision: Number(row.revision),
      deletedAtUtc: row.deleted_at_utc ?? null,
    };
  }

  // ---------------------------------------------------------------- links

  addRecordLink({ subjectType, subjectId, objectType, objectId, relationship = "supports", rationale = null } = {}) {
    oneOf(subjectType, TARGET_TYPES, "subjectType");
    oneOf(objectType, TARGET_TYPES, "objectType");
    const link = {
      linkId: this.ids(),
      caseId: this.caseId,
      subjectType,
      subjectId: requiredText(subjectId, "subjectId", 200),
      objectType,
      objectId: requiredText(objectId, "objectId", 200),
      relationship: requiredText(relationship, "relationship", 80),
      rationale: optionalText(rationale, "rationale", 2000),
      createdBy: this.actor,
      createdAtUtc: this.now(),
    };
    transaction(this.db, () => {
      this.db
        .prepare(
          `INSERT INTO record_links(link_id, case_id, subject_type, subject_id, object_type, object_id, relationship, rationale, created_by, created_at_utc)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(case_id, subject_type, subject_id, object_type, object_id, relationship) DO NOTHING`,
        )
        .run(link.linkId, link.caseId, link.subjectType, link.subjectId, link.objectType, link.objectId, link.relationship, link.rationale, link.createdBy, link.createdAtUtc);
      this.recordAudit("analyst.link.add", link.subjectType, link.subjectId, { objectType, objectId, relationship });
    });
    return link;
  }

  listRecordLinks({ subjectType = null, subjectId = null, objectType = null, objectId = null, limit = 200 } = {}) {
    const clauses = ["case_id = ?"];
    const params = [this.caseId];
    if (subjectType) {
      clauses.push("subject_type = ?");
      params.push(String(subjectType));
    }
    if (subjectId) {
      clauses.push("subject_id = ?");
      params.push(String(subjectId));
    }
    if (objectType) {
      clauses.push("object_type = ?");
      params.push(String(objectType));
    }
    if (objectId) {
      clauses.push("object_id = ?");
      params.push(String(objectId));
    }
    params.push(Math.max(1, Math.min(Number(limit) || 200, MAX_PAGE)));
    return this.db
      .prepare(
        `SELECT link_id AS linkId, subject_type AS subjectType, subject_id AS subjectId, object_type AS objectType,
                object_id AS objectId, relationship, rationale, created_by AS createdBy, created_at_utc AS createdAtUtc
         FROM record_links WHERE ${clauses.join(" AND ")} ORDER BY created_at_utc DESC LIMIT ?`,
      )
      .all(...params);
  }

  // ------------------------------------------------- case-wide bookmarks/tags

  addBookmark({ recordId, label = null } = {}) {
    const bookmark = {
      bookmarkId: this.ids(),
      caseId: this.caseId,
      recordId: requiredText(recordId, "recordId", 200),
      label: optionalText(label, "label", MAX_LABEL),
      createdBy: this.actor,
      createdAtUtc: this.now(),
    };
    transaction(this.db, () => {
      this.db
        .prepare(
          `INSERT INTO bookmarks(bookmark_id, case_id, record_id, label, created_by, created_at_utc) VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(case_id, record_id) DO NOTHING`,
        )
        .run(bookmark.bookmarkId, bookmark.caseId, bookmark.recordId, bookmark.label, bookmark.createdBy, bookmark.createdAtUtc);
      this.recordAudit("analyst.bookmark.add", "forensic_event", bookmark.recordId, { label: bookmark.label });
    });
    return this.db.prepare(`SELECT * FROM bookmarks WHERE case_id = ? AND record_id = ?`).get(this.caseId, bookmark.recordId);
  }

  removeBookmark(recordId) {
    const removed = transaction(this.db, () => {
      const info = this.db.prepare(`DELETE FROM bookmarks WHERE case_id = ? AND record_id = ?`).run(this.caseId, String(recordId));
      this.recordAudit("analyst.bookmark.remove", "forensic_event", String(recordId), {});
      return Number(info.changes);
    });
    return { recordId: String(recordId), removed: removed > 0 };
  }

  listBookmarks({ limit = 200 } = {}) {
    return this.db
      .prepare(
        `SELECT bookmark_id AS bookmarkId, record_id AS recordId, label, created_by AS createdBy, created_at_utc AS createdAtUtc
         FROM bookmarks WHERE case_id = ? ORDER BY created_at_utc DESC LIMIT ?`,
      )
      .all(this.caseId, Math.max(1, Math.min(Number(limit) || 200, MAX_PAGE)));
  }

  ensureTag({ name, color = null } = {}) {
    const normalized = normalizeTagName(name);
    const display = collapseTagName(name);
    if (!normalized) throw new AnalystInputError("tag name must not be empty");
    const existing = this.db.prepare(`SELECT * FROM tags WHERE case_id = ? AND normalized_name = ?`).get(this.caseId, normalized);
    if (existing) return this._mapTag(existing);
    const tagId = this.ids();
    const timestamp = this.now();
    transaction(this.db, () => {
      this.db
        .prepare(`INSERT INTO tags(tag_id, case_id, normalized_name, display_name, color, created_by, created_at_utc) VALUES (?, ?, ?, ?, ?, ?, ?)`)
        .run(tagId, this.caseId, normalized, display, optionalText(color, "color", 32), this.actor, timestamp);
      this.recordAudit("analyst.tag.create", "tag", tagId, { name: normalized, displayName: display, color });
    });
    return { tagId, caseId: this.caseId, normalizedName: normalized, displayName: display, color: optionalText(color, "color", 32), createdBy: this.actor, createdAtUtc: timestamp };
  }

  _mapTag(row) {
    return {
      tagId: row.tag_id,
      caseId: row.case_id,
      normalizedName: row.normalized_name,
      displayName: row.display_name,
      color: row.color ?? null,
      createdBy: row.created_by,
      createdAtUtc: row.created_at_utc,
    };
  }

  assignTag({ tagId = null, name = null, targetType, targetId } = {}) {
    oneOf(targetType, TARGET_TYPES, "targetType");
    const recordId = requiredText(targetId, "targetId", 200);
    let tag = tagId
      ? this.db.prepare(`SELECT * FROM tags WHERE case_id = ? AND tag_id = ?`).get(this.caseId, String(tagId))
      : this.db.prepare(`SELECT * FROM tags WHERE case_id = ? AND normalized_name = ?`).get(this.caseId, normalizeTagName(name));
    if (!tag && !tagId && normalizeTagName(name)) {
      // Assigning a brand-new tag name creates it: one user action, one audit pair.
      const created = this.ensureTag({ name });
      tag = this.db.prepare(`SELECT * FROM tags WHERE case_id = ? AND tag_id = ?`).get(this.caseId, created.tagId);
    }
    if (!tag) throw new AnalystInputError("tag not found", "E_NOT_FOUND");
    transaction(this.db, () => {
      this.db
        .prepare(
          `INSERT INTO tag_assignments(tag_id, target_type, target_id, created_by, created_at_utc) VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(tag_id, target_type, target_id) DO NOTHING`,
        )
        .run(tag.tag_id, targetType, recordId, this.actor, this.now());
      this.recordAudit("analyst.tag.assign", targetType, recordId, { tag: tag.normalized_name });
    });
    return { tagId: tag.tag_id, tag: tag.normalized_name, targetType, targetId: recordId };
  }

  unassignTag({ tagId, targetType, targetId } = {}) {
    oneOf(targetType, TARGET_TYPES, "targetType");
    const info = transaction(this.db, () => {
      const result = this.db.prepare(`DELETE FROM tag_assignments WHERE tag_id = ? AND target_type = ? AND target_id = ?`).run(String(tagId), targetType, String(targetId));
      this.recordAudit("analyst.tag.unassign", targetType, String(targetId), { tagId });
      return result;
    });
    return { removed: Number(info.changes) > 0 };
  }

  listTags() {
    return this.db
      .prepare(
        `SELECT t.*, (SELECT COUNT(*) FROM tag_assignments a WHERE a.tag_id = t.tag_id) AS assignment_count
         FROM tags t WHERE t.case_id = ? ORDER BY t.normalized_name`,
      )
      .all(this.caseId)
      .map((row) => ({ ...this._mapTag(row), assignmentCount: Number(row.assignment_count) }));
  }

  listTagAssignments({ targetType = null, targetId = null, tagId = null, limit = 500 } = {}) {
    const clauses = ["t.case_id = ?"];
    const params = [this.caseId];
    if (targetType) {
      clauses.push("a.target_type = ?");
      params.push(String(targetType));
    }
    if (targetId) {
      clauses.push("a.target_id = ?");
      params.push(String(targetId));
    }
    if (tagId) {
      clauses.push("a.tag_id = ?");
      params.push(String(tagId));
    }
    params.push(Math.max(1, Math.min(Number(limit) || 500, MAX_PAGE)));
    return this.db
      .prepare(
        `SELECT a.tag_id AS tagId, t.normalized_name AS tag, a.target_type AS targetType, a.target_id AS targetId,
                a.created_by AS createdBy, a.created_at_utc AS createdAtUtc
         FROM tag_assignments a JOIN tags t ON t.tag_id = a.tag_id
         WHERE ${clauses.join(" AND ")} ORDER BY a.created_at_utc DESC LIMIT ?`,
      )
      .all(...params);
  }

  // ----------------------------------------------------------- correlations

  createCorrelation({ type, algorithmId, algorithmVersion, parameters = {}, score = null, members = [] } = {}) {
    const correlationId = this.ids();
    const createdAt = this.now();
    const correlation = {
      correlationId,
      caseId: this.caseId,
      type: requiredText(type, "type", 120),
      algorithmId: requiredText(algorithmId, "algorithmId", 160),
      algorithmVersion: requiredText(algorithmVersion, "algorithmVersion", 60),
      parameters,
      score: score === null || score === undefined ? null : Number(score),
      createdBy: this.actor,
      createdAtUtc: createdAt,
    };
    if (!Array.isArray(members)) throw new AnalystInputError("members must be an array");
    const normalizedMembers = members.map((member) => {
      if (!member || typeof member !== "object") throw new AnalystInputError("each correlation member must be an object");
      return {
        memberType: oneOf(member.memberType, TARGET_TYPES, "memberType"),
        memberId: requiredText(member.memberId, "memberId", 200),
        role: requiredText(member.role ?? "member", "role", 80),
      };
    });
    transaction(this.db, () => {
      this.db
        .prepare(
          `INSERT INTO correlations(correlation_id, case_id, type, algorithm_id, algorithm_version, parameters_json, score, created_by, created_at_utc)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(correlationId, this.caseId, correlation.type, correlation.algorithmId, correlation.algorithmVersion, canonicalJson(parameters), correlation.score, correlation.createdBy, createdAt);
      const insertMember = this.db.prepare(
        `INSERT INTO correlation_members(correlation_id, member_type, member_id, role) VALUES (?, ?, ?, ?)
         ON CONFLICT(correlation_id, member_type, member_id, role) DO NOTHING`,
      );
      for (const member of normalizedMembers) insertMember.run(correlationId, member.memberType, member.memberId, member.role);
      this.recordAudit("analyst.correlation.create", "correlation", correlationId, { type: correlation.type, algorithmVersion: correlation.algorithmVersion, memberCount: normalizedMembers.length });
    });
    return { ...correlation, members: normalizedMembers };
  }

  getCorrelation(correlationId) {
    const row = this.db.prepare(`SELECT * FROM correlations WHERE correlation_id = ? AND case_id = ?`).get(String(correlationId), this.caseId);
    if (!row) return null;
    const members = this.db
      .prepare(`SELECT member_type AS memberType, member_id AS memberId, role FROM correlation_members WHERE correlation_id = ? ORDER BY member_type, member_id, role`)
      .all(row.correlation_id);
    return {
      correlationId: row.correlation_id,
      caseId: row.case_id,
      type: row.type,
      algorithmId: row.algorithm_id,
      algorithmVersion: row.algorithm_version,
      parameters: parseJson(row.parameters_json, {}),
      score: row.score ?? null,
      createdBy: row.created_by,
      createdAtUtc: row.created_at_utc,
      members,
    };
  }

  listCorrelations({ type = null, limit = 100 } = {}) {
    const clauses = ["case_id = ?"];
    const params = [this.caseId];
    if (type) {
      clauses.push("type = ?");
      params.push(String(type));
    }
    params.push(Math.max(1, Math.min(Number(limit) || 100, MAX_PAGE)));
    return this.db
      .prepare(`SELECT correlation_id FROM correlations WHERE ${clauses.join(" AND ")} ORDER BY created_at_utc DESC LIMIT ?`)
      .all(...params)
      .map((row) => this.getCorrelation(row.correlation_id))
      .filter(Boolean);
  }

  // ------------------------------------------------------ analyzer results

  /**
   * FLAIR-P4-005 — persist an analyzer's output with the algorithm identity that
   * produced it. Identical inputs (analyzer + algorithm version + parameters)
   * reuse the stored set, so reopening a case never duplicates a run.
   */
  persistAnalysisResult({ analyzerId, analyzerVersion, algorithmVersion, parameters = {}, evidenceIds = [], jobId = null, records = [], summary = {} } = {}) {
    const analyzer = requiredText(analyzerId, "analyzerId", 160);
    const analyzerVer = requiredText(analyzerVersion, "analyzerVersion", 60);
    const algorithmVer = requiredText(algorithmVersion, "algorithmVersion", 60);
    if (!Array.isArray(records)) throw new AnalystInputError("records must be an array");
    if (records.length > 500_000) throw new AnalystInputError("result sets are limited to 500000 records", "E_TOO_LARGE");
    const parametersJson = canonicalJson(parameters);
    const parametersSha = sha256Hex(parametersJson);

    const existing = this.db
      .prepare(`SELECT result_set_id FROM analysis_result_sets WHERE case_id = ? AND analyzer_id = ? AND algorithm_version = ? AND parameters_sha256 = ?`)
      .get(this.caseId, analyzer, algorithmVer, parametersSha);
    if (existing) {
      return { resultSetId: existing.result_set_id, reused: true, recordCount: this.db.prepare(`SELECT COUNT(*) AS c FROM analysis_result_records WHERE result_set_id = ?`).get(existing.result_set_id).c };
    }

    const resultSetId = this.ids();
    const createdAt = this.now();
    const normalized = records.map((record, index) => {
      if (!record || typeof record !== "object") throw new AnalystInputError(`record ${index} must be an object`);
      return {
        recordRecordId: this.ids(),
        recordType: requiredText(record.recordType ?? "result", "recordType", 80),
        recordKey: requiredText(record.recordKey ?? `${index}`, "recordKey", 200),
        severity: record.severity === undefined || record.severity === null ? null : oneOf(record.severity, SEVERITIES, "severity"),
        title: optionalText(record.title, "title"),
        score: record.score === undefined || record.score === null ? null : Number(record.score),
        sourceLocator: optionalText(record.sourceLocator, "sourceLocator", 2000),
        payload: record.payload ?? {},
      };
    });

    transaction(this.db, () => {
      this.db
        .prepare(
          `INSERT INTO analysis_result_sets(result_set_id, case_id, analyzer_id, analyzer_version, algorithm_version, parameters_json, parameters_sha256, evidence_ids_json, job_id, record_count, summary_json, created_at_utc)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(resultSetId, this.caseId, analyzer, analyzerVer, algorithmVer, parametersJson, parametersSha, canonicalJson(evidenceIds), jobId, normalized.length, canonicalJson(summary), createdAt);
      const insert = this.db.prepare(
        `INSERT INTO analysis_result_records(result_record_id, result_set_id, record_type, record_key, severity, title, score, source_locator, payload_json)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      for (const record of normalized) {
        insert.run(record.recordRecordId, resultSetId, record.recordType, record.recordKey, record.severity, record.title, record.score, record.sourceLocator, canonicalJson(record.payload));
      }
      this.recordAudit("analyst.result.persist", "analysis_result_set", resultSetId, { analyzerId: analyzer, analyzerVersion: analyzerVer, algorithmVersion: algorithmVer, recordCount: normalized.length });
    });
    return { resultSetId, reused: false, recordCount: normalized.length, parametersSha256: parametersSha };
  }

  listAnalysisResultSets({ analyzerId = null, limit = 50 } = {}) {
    const clauses = ["case_id = ?"];
    const params = [this.caseId];
    if (analyzerId) {
      clauses.push("analyzer_id = ?");
      params.push(String(analyzerId));
    }
    params.push(Math.max(1, Math.min(Number(limit) || 50, MAX_PAGE)));
    return this.db
      .prepare(
        `SELECT result_set_id AS resultSetId, analyzer_id AS analyzerId, analyzer_version AS analyzerVersion,
                algorithm_version AS algorithmVersion, parameters_json, evidence_ids_json, job_id AS jobId,
                record_count AS recordCount, summary_json, created_at_utc AS createdAtUtc
         FROM analysis_result_sets WHERE ${clauses.join(" AND ")} ORDER BY created_at_utc DESC LIMIT ?`,
      )
      .all(...params)
      .map((row) => ({
        ...row,
        parameters: parseJson(row.parameters_json, {}),
        evidenceIds: parseJson(row.evidence_ids_json, []),
        summary: parseJson(row.summary_json, {}),
        recordCount: Number(row.recordCount),
        parameters_json: undefined,
        evidence_ids_json: undefined,
        summary_json: undefined,
      }));
  }

  getAnalysisResultSet(resultSetId, { limit = 1000, severity = null, offset = 0 } = {}) {
    const set = this.listAnalysisResultSets({ limit: 1000 }).find((item) => item.resultSetId === String(resultSetId));
    if (!set) return null;
    const clauses = ["result_set_id = ?"];
    const params = [String(resultSetId)];
    if (severity) {
      clauses.push("severity = ?");
      params.push(oneOf(severity, SEVERITIES, "severity"));
    }
    params.push(Math.max(1, Math.min(Number(limit) || 1000, MAX_PAGE)), Math.max(0, Number(offset) || 0));
    const records = this.db
      .prepare(
        `SELECT result_record_id AS resultRecordId, record_type AS recordType, record_key AS recordKey, severity, title, score,
                source_locator AS sourceLocator, payload_json
         FROM analysis_result_records WHERE ${clauses.join(" AND ")} ORDER BY severity, record_key LIMIT ? OFFSET ?`,
      )
      .all(...params)
      .map((row) => ({ ...row, payload: parseJson(row.payload_json, {}), payload_json: undefined }));
    return { ...set, records };
  }
}

module.exports = {
  AnalystService,
  AnalystInputError,
  normalizeTagName,
  collapseTagName,
  canonicalJson,
  SEVERITIES,
  FINDING_STATUSES,
  CONFIDENCES,
  TARGET_TYPES,
};
