# Phase 4 implementation status — case-wide investigation workflow

Status of the Phase 4 tasks in `FLAIR_IMPLEMENTATION_PLAN.md` §7, as implemented in
this branch. Phase 4 turns the tab-scoped viewer into a case-wide investigation
workflow: one canonical event envelope, one query service, and analyst truth
(notes, findings, bookmarks, tags, correlations) that is anchored to stable ids
rather than to whichever tab happened to be open.

Two schema versions carry the work:

| Plane | File | Version | Migration name |
| --- | --- | --- | --- |
| Analytics (`analytics.duckdb`) | `electron/storage/analytics-migrations.js` | **2** | `phase4-canonical-investigation-schema` |
| Metadata (`metadata.sqlite`) | `electron/storage/metadata-migrations.js` | **8** | `phase4-analyst-workflow` |

Both are additive: opening a Phase 1–3 case applies them in place, and the legacy
per-tab `data`/`bookmarks`/`tags` tables are untouched.

---

## Task status

| Task | Status | Where |
| --- | --- | --- |
| **P4-001** Canonical event/artifact/detection schema | **Done (data plane)** | `analytics-migrations.js` v2, `electron/db/canonical-writer.js` |
| **P4-002** Case-wide query service, keyset pagination, no renderer SQL | **Done** | `electron/db/case-query-service.js`, `electron/ipc/phase4-handlers.js` |
| **P4-003** Cross-host / cross-evidence timeline facets | **Done** | `CaseQueryService.facets()`, `queryEventFacets`, `src/app/InvestigationViews.jsx` (`CaseTimeline`) |
| **P4-004** Detection Explorer (distinct cross-tool hits, pivot to native hit) | **Done** | `CaseQueryService.detections()` / `.pivot()`, `queryDetections`, `pivotRecord`, `DetectionExplorer` |
| **P4-005** Persist analysis results with algorithm/version/parameters | **Done** | `analysis_result_sets` + `AnalystService.persistAnalysisResult` |
| **P4-006** Notes & findings with revisions, enums, assignment, audit | **Done** | `notes`, `findings`, `analyst_revisions`, `record_links` |
| **P4-007** Case-wide bookmarks & tags (no tab rowid) | **Done** | `bookmarks`, `tags`, `tag_assignments` |
| **P4-008** Correlation records (versioned, inspectable) | **Done** | `correlations`, `correlation_members` |
| **P4-009** Activity / audit view (append-only) | **Done** | `audit_events` + `AnalystService.listActivity` |
| **P4-010** Accessibility, keyboard map, large-grid performance | **Partial** — keyboard/ARIA baseline + measured query path; no screen-reader or rendered-grid testing | `docs/KEYBOARD_MAP.md`, `tests/flair-phase4-accessibility.test.js`, `scripts/bench-query.js`, `docs/PHASE4_PERFORMANCE.md` |
| **P4-011** Native authentication / logon graph | **Done** | `authentication_entities/edges/edge_events`, `rebuildAuthenticationGraph`, `authGraph`, `AuthenticationGraph` |

The canonical plane is now populated by the import path rather than by tests alone:
`electron/db/canonical-ingest.js` stages imported tab rows, validates them and merges
them in one transaction per import batch (metadata migration v10, analytics migration
v4). Re-importing the same evidence inserts nothing and records an observation instead.

---

## P4-001 — canonical schema

`docs/FLAIR_DATA_MODEL.md` §5 is now real DDL.

* `forensic_events` — the envelope: `record_id`, case/asset/evidence/collection/
  batch provenance, `timestamp_utc` **and** `timestamp_original` + `timezone_original`
  + `timestamp_precision` + `timestamp_status`, normalized category/action/outcome,
  source product/provider/channel/event code, severity, user/host, message/summary,
  `source_locator` + `source_record_key`, parser id/version, `raw_record_json`.
  `UNIQUE (evidence_id, parser_id, source_record_key)` makes re-import a no-op.
* `timestamp_status ∈ {parsed, missing, invalid, ambiguous, derived}` and is a CHECK
  constraint. A missing or unparseable time is stored as `NULL` with the matching
  status — never coerced to epoch zero.
* Typed facets, one row per event: `process_facets`, `file_facets`,
  `network_facets`, `registry_facets`, `authentication_facets`. Facets are written
  through `writeFacets()`, which **replaces** the row so a parser correction does
  not leave a stale half behind.
* `parsed_artifacts` for non-event artifacts (run keys, services, autoruns…),
  `record_observations` for "this record was also seen in this batch".
* `detection_rules` (PK `rule_key, rule_sha256`), `detection_hits`
  (`UNIQUE (tool_execution_id, native_hit_key)`), `detection_evidence`
  (hit → record, with relationship). Two tools matching one event stay **two hits
  on one event**, per data-model §6.
* Indexes: `(case_id, timestamp_utc, record_id)`, `(asset_id, timestamp_utc,
  record_id)`, `(evidence_id, timestamp_utc, record_id)`, category/host/user/action,
  rule, severity, batch.

`electron/db/canonical-writer.js` is the write adapter: `writeEvent`,
`writeFacets`, `writeParsedArtifact`, `writeDetectionRule`, `writeDetectionHit`,
`linkDetectionEvidence`, `recordObservation`, `rebuildAuthenticationGraph`. Every
insert is `ON CONFLICT … DO NOTHING RETURNING <pk>`, so `inserted: false` means
"already known" and the existing id is returned.

### Still to do for P4-001

The EVTX/Hayabusa/Chainsaw/memory adapters still write the legacy per-tab `data`
tables. `CanonicalWriter` is the seam they should call; wiring each adapter is the
remaining integration step and is intentionally left as a separate, reviewable
change (it changes what every existing parser writes).

---

## P4-002 — query service

`electron/db/case-query-service.js`.

* The renderer sends a **spec**, never SQL: `{ filters, search, after, limit, sort,
  sortDirection, assetIds, evidenceIds, categories }`. Unknown top-level keys,
  unknown filter fields, unknown operators, unknown sorts and unknown facet keys all
  throw `QuerySpecError` instead of being ignored.
* Filter operators: `eq, ne, in, prefix, contains, gte, lte, is_null, not_null`.
  Scalar and array shorthands are accepted (`{ computer_name: "WS01" }`,
  `{ computer_name: ["WS01","WS02"] }`). All values are bound as parameters; `LIKE`
  wildcards inside user text are escaped.
* Facet-table filters compile to `EXISTS (…)` so a filter never multiplies rows.
* Paging is **keyset**: the cursor is an opaque base64url
  `(timestamp_utc, record_id)` pair. `ORDER BY timestamp_utc <dir> NULLS LAST,
  record_id <dir>` and the cursor predicate use the same direction, including
  inside the NULL tail and inside tie groups. There is no `OFFSET` anywhere.
* Page size: default 500, hard cap 5000, and the service requests `limit + 1` rows so
  `hasMore` / `nextCursor` are authoritative without a `COUNT(*)`.
* DuckDB returns `TIMESTAMP` as BigInt microseconds and `COUNT(*)` as BigInt; both
  are normalized to ISO-8601 strings / JS numbers at one boundary
  (`normalizeResultRows`) so nothing BigInt reaches `JSON.stringify` or the renderer.
* `cancel(queryId)` flips a token and calls `connection.interrupt()`. A cancel that
  lands mid-query raises `E_QUERY_CANCELLED`; it never returns a short page that
  looks complete.

`facets()` returns counts per field for the *filtered* population (asset, evidence,
category, severity, host, product, action, plus `detection_rule` joined to
`detection_rules` for labels).

`pivot(recordId)` returns the event, its typed facet, its provenance row, every
detection hit that points at it (with rule identity and tool execution), and its
observation list — so any finding is at most three pivots from native output.

---

## P4-005…P4-009 — analyst workflow

`electron/cases/analyst-service.js`, metadata schema v8.

* **Notes / findings** — `create/update/delete` never destroy data. Each write
  appends a full snapshot to `analyst_revisions` and bumps `revision`; deletes write
  `deleted_at_utc` (tombstone) plus an audit event. `severity`, `status`,
  `confidence` are validated against fixed sets and mirrored as CHECK constraints.
  Findings can be filtered by severity/status/assignee and carry `assigned_to`.
* **Links** — `record_links` connects any whitelisted subject type to any object
  type (`finding → forensic_event`, `note → detection_hit`, …) with a relationship
  and rationale, unique per tuple.
* **Bookmarks / tags (P4-007)** — keyed by `(case_id, record_id)`, never a tab
  rowid. `UNIQUE (case_id, record_id)` makes re-bookmarking idempotent. Tag identity
  is case-folded and whitespace-collapsed (`"  C2  Infra " == "c2 infra"`), the
  display name keeps the first casing used, and assignments are unique per
  `(tag, target_type, target_id)`.
* **Correlations (P4-008)** — type, algorithm id/version, canonical-JSON
  parameters, optional score, and typed members with roles. Readable with
  `getCorrelation`/`listCorrelations`.
* **Result sets (P4-005)** — `analysis_result_sets` stores analyzer id/version,
  algorithm version, canonical-JSON parameters and their SHA-256, evidence ids, job
  id, summary and record count. Re-running an analyzer with identical parameters
  (key order irrelevant) returns `{ reused: true }` with the original set. A changed
  parameter or algorithm version creates a new set.
* **Activity (P4-009)** — `listActivity()` merges `audit_events` with
  `analyst_revisions`, newest first, filterable by action/entity type/since. The
  service exposes no update or delete path for audit rows.

All analyst writes go through `CaseService.getAnalystService({ write: true })`,
which calls `requireWritable()`; a read-only case lock can still read notes and
findings but cannot add them.

---

## P4-011 — authentication / logon graph

`rebuildAuthenticationGraph({ algorithmVersion, parameters, minEvents })`
materializes entities and edges from `forensic_events ⨝ authentication_facets`:

* entities: accounts and hosts, taken from **both** sides of a logon
  (`source_account`, `target_account`, `source_host`, `target_host`), with first/last
  seen and asset id where known;
* edges: `account_logged_on_host` and `host_authenticated_as_account`, with
  `event_count`, `success_count`, `failure_count`, first/last seen, and the
  algorithm version + parameters that produced them;
* `authentication_edge_events` links each edge to the supporting event ids.

The rebuild is delete-then-insert for the case, so a corrected parser or a re-import
cannot leave phantom edges. Read side: `CaseQueryService.authGraph({ entityType,
edgeType, minEventCount })` and `authEdgeEvents(edgeId)`.

The rebuild is now **called by the import path**: `CanonicalIngest.mergeBatch` counts the
authentication facets it wrote and, when that count is non-zero, runs the rebuild inside
the same import. Before that, `rebuildAuthenticationGraph` had no production caller and
the **Logons** graph was empty for every case. Linux syslog/journald, macOS unified log
and the cloud audit logs emit authentication facets too, so one graph holds Windows
4624s and cloud/SSH logons together.

---

## IPC / preload surface

Registered by `electron/ipc/phase4-handlers.js` (wired in `ipc/index.js`), exposed on
`window.tle` in `electron/preload.js`. The renderer gets no SQL, no table names and
no arbitrary method names — analyst calls are dispatched from fixed tables.

| Channel | Preload method |
| --- | --- |
| `phase4-query-page` | `queryEvents(spec)` |
| `phase4-query-facets` | `queryEventFacets(spec, options)` |
| `phase4-query-pivot` | `pivotRecord(recordId)` |
| `phase4-query-detections` | `queryDetections(options)` |
| `phase4-query-cancel` | `cancelEventQuery(queryId)` |
| `phase4-query-auth-graph` / `-auth-edge-events` | `queryAuthenticationGraph`, `queryAuthenticationEdgeEvents` |
| `phase4-note-*` | `listNotes`, `getNote`, `createNote`, `updateNote`, `deleteNote`, `listNoteRevisions` |
| `phase4-finding-*` | `listFindings`, `getFinding`, `createFinding`, `updateFinding`, `deleteFinding`, `listFindingRevisions` |
| `phase4-link-*` | `addRecordLink`, `listRecordLinks` |
| `phase4-bookmark-*` | `listBookmarks`, `addBookmark`, `removeBookmark` |
| `phase4-tag-*` | `listTags`, `assignTag`, `unassignTag`, `listTagAssignments` |
| `phase4-correlation-*` | `createCorrelation`, `listCorrelations`, `getCorrelation` |
| `phase4-result-set-*` | `persistAnalysisResult`, `listAnalysisResultSets`, `getAnalysisResultSet` |
| `phase4-activity-list` | `listInvestigationActivity(options)` |

---

## Tests

```bash
node --test tests/flair-phase4-canonical-schema.test.js     # 6
node --test tests/flair-phase4-canonical-writer.test.js     # 6
node --test tests/flair-phase4-query-service.test.js        # 10
node --test tests/flair-phase4-analyst-workflow.test.js     # 8
node --test tests/flair-phase4-canonical-ingest.test.js     # 12 (P4-001 import wiring)
node --test tests/flair-phase4-accessibility.test.js        # 8  (P4-010 baseline)
node --test tests/flair-platform-logs.test.js               # 19 (Linux/macOS/cloud)
```

30 new tests. They cover, in order: schema shape and constraints; epoch-zero
avoidance; dedup vs. two-tool detection; facet replacement; re-import idempotency;
a 1,225-row keyset walk with ties and NULL timestamps in both directions; cursor
opacity; the SQL-injection/no-SQL boundary; facet counts; pivot; cancellation;
notes/findings revisions and tombstones; bookmark/tag identity; correlations; result
set reuse; append-only activity; read-only lock enforcement; and the logon graph
rebuild being idempotent and threshold-respecting.

Three existing tests asserted a fixed schema ceiling (`result.version === 1`,
`MAX(version) === 7`); they now assert **2** and **8**, which is the version bump
these tables represent, not a behaviour change.

Full suite in this branch: `277 tests, 263 pass, 7 fail, 7 skipped`. The 7 failures
are pre-existing and environmental (5 timezone-ordering tests that depend on the
host `TZ`, the Hayabusa fixture ordering test, and the shortcut-help test that needs
the live renderer). No Phase 4 test depends on the host timezone.

---

## Known gaps / follow-ups

1. **Screen-reader verification (P4-010)** — the ARIA and keyboard baseline exists and
   is asserted by test, but nobody has driven the app with NVDA or Narrator on Windows.
   That is a human, GUI-bound check; do not read the test file as a conformance claim.
2. **Rendered-grid performance (P4-010)** — `docs/PHASE4_PERFORMANCE.md` measures the
   query path (page, facets, pivot, search) to 1M canonical rows. React render/layout
   cost for the virtualised grid was not instrumented, and 10M rows was not run (it
   does not fit on this machine's disk).
3. **Detection Explorer grouping** — the query returns rule identity per hit; the
   cross-tool "same detection, different tool" grouping is a renderer concern on top
   of `rule_key + rule_sha256`. The current view lists hits with their rule identity
   and does not collapse identical detections across tools.
4. **Per-parser mapping depth** — `canonical-ingest.js` has dedicated mappers for EVTX,
   MFT, USN, Plaso and the eight platform-log formats (`mapPlatformLogRow`, which emits
   authentication facets). CSV, XLSX and triage output still fall back to
   `mapGenericRow`, which fills the canonical event but no typed facets: those imports
   are searchable and appear on the case timeline, but do not contribute to facet or
   graph views until they get a mapper.
5. **Fixed during this work** — `CaseService.openCase` queued an orchestrator drain
   that could fire after `closeCase()` had nulled the orchestrator (crash on rapid
   open→close); the drain now only runs for the orchestrator it was queued for.
