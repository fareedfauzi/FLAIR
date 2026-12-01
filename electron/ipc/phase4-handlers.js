/**
 * FLAIR Phase 4 IPC surface (P4-002, P4-005…P4-009, P4-011).
 *
 * Two rules hold for every handler here:
 *  1. The renderer never supplies SQL, a table name or a column name. It sends a
 *     query *spec*, which case-query-service validates (unknown keys throw).
 *  2. Analyst writes are dispatched from a fixed method table, not from a
 *     renderer-supplied method name, so a compromised renderer cannot reach
 *     arbitrary service internals.
 */

const READ_METHODS = Object.freeze({
  "note-list": (service, payload) => service.listNotes(payload),
  "note-get": (service, payload) => service.getNote(payload.noteId),
  "note-revisions": (service, payload) => service.listRevisions("note", payload.noteId),
  "finding-list": (service, payload) => service.listFindings(payload),
  "finding-get": (service, payload) => service.getFinding(payload.findingId),
  "finding-revisions": (service, payload) => service.listRevisions("finding", payload.findingId),
  "link-list": (service, payload) => service.listRecordLinks(payload),
  "bookmark-list": (service, payload) => service.listBookmarks(payload),
  "tag-list": (service) => service.listTags(),
  "tag-assignments": (service, payload) => service.listTagAssignments(payload),
  "correlation-list": (service, payload) => service.listCorrelations(payload),
  "correlation-get": (service, payload) => service.getCorrelation(payload.correlationId),
  "result-set-list": (service, payload) => service.listAnalysisResultSets(payload),
  "result-set-get": (service, payload) => service.getAnalysisResultSet(payload.resultSetId, payload),
  "activity-list": (service, payload) => service.listActivity(payload),
});

const WRITE_METHODS = Object.freeze({
  "note-create": (service, payload) => service.createNote(payload),
  "note-update": (service, payload) => service.updateNote(payload.noteId, payload.patch || {}, { changeSummary: payload.changeSummary }),
  "note-delete": (service, payload) => service.deleteNote(payload.noteId, { reason: payload.reason }),
  "finding-create": (service, payload) => service.createFinding(payload),
  "finding-update": (service, payload) => service.updateFinding(payload.findingId, payload.patch || {}, { changeSummary: payload.changeSummary }),
  "finding-delete": (service, payload) => service.deleteFinding(payload.findingId, { reason: payload.reason }),
  "link-add": (service, payload) => service.addRecordLink(payload),
  "bookmark-add": (service, payload) => service.addBookmark(payload),
  "bookmark-remove": (service, payload) => service.removeBookmark(payload.recordId),
  "tag-assign": (service, payload) => service.assignTag(payload),
  "tag-unassign": (service, payload) => service.unassignTag(payload),
  "correlation-create": (service, payload) => service.createCorrelation(payload),
  "result-set-persist": (service, payload) => service.persistAnalysisResult(payload),
});

module.exports = function registerPhase4Handlers(safeHandle, _safeSend, { caseService }) {
  // ---------------------------------------------------------------- canonical queries
  safeHandle("phase4-query-page", (_event, spec = {}) => caseService.queryEvents(spec));
  safeHandle("phase4-query-facets", (_event, payload = {}) => caseService.queryFacets(payload.spec || {}, payload.options || {}));
  safeHandle("phase4-query-pivot", (_event, { recordId } = {}) => caseService.pivotRecord(recordId));
  safeHandle("phase4-query-detections", (_event, options = {}) => caseService.queryDetections(options));
  safeHandle("phase4-query-cancel", (_event, { queryId } = {}) => caseService.cancelQuery(queryId));
  safeHandle("phase4-query-auth-graph", (_event, options = {}) => caseService.queryAuthGraph(options));
  safeHandle("phase4-query-auth-edge-events", (_event, { authEdgeId, ...options } = {}) => caseService.queryAuthEdgeEvents(authEdgeId, options));

  // ---------------------------------------------------------------- canonical ingest
  // The renderer names a tab and an evidence id; the paths come from the tab registry,
  // never from the renderer, so this cannot be pointed at an arbitrary file.
  safeHandle("phase4-ingest-tab", (_event, { tabId, evidenceId, parserId, headers, tsColumns, dbPath, filePath } = {}) =>
    caseService.ingestTabCanonical({ tabId, evidenceId, parserId, headers, tsColumns, dbPath, filePath }));
  safeHandle("phase4-import-batches", (_event, { limit } = {}) => caseService.listImportBatches({ limit }));

  // ---------------------------------------------------------------- analyst reads
  for (const [name, handler] of Object.entries(READ_METHODS)) {
    safeHandle(`phase4-${name}`, (_event, payload = {}) => handler(caseService.getAnalystService(), payload));
  }

  // --------------------------------------------------------------- analyst writes
  for (const [name, handler] of Object.entries(WRITE_METHODS)) {
    safeHandle(`phase4-${name}`, (_event, payload = {}) => handler(caseService.getAnalystService({ write: true }), payload));
  }
};

module.exports.READ_METHODS = READ_METHODS;
module.exports.WRITE_METHODS = WRITE_METHODS;
