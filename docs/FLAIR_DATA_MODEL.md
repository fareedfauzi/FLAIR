# FLAIR Data Model and Stage 3 Export Contract

Status: proposed contract for Stage 2 implementation. Nothing in this document is implemented in the current FLAIR repository.

## 1. Design principles

1. Preserve native evidence and native tool output; normalized data is an index, not a replacement.
2. Every normalized record must trace to evidence, source record, processing job, tool execution and native output.
3. Separate transactional metadata from high-volume analytical facts.
4. Keep a compact common event envelope and artifact-specific payloads; do not create one sparse mega-table.
5. IDs are stable across export and reopen. DuckDB row numbers and UI tab IDs are not identifiers.
6. Multiple tools reporting similar activity remain separate observations linked by correlations.
7. UTC is required for ordering, while original text, precision and offset are preserved.
8. Export all processed records and coverage gaps, not only alerts.

The current IRFlow database creates per-tab `data`, `bookmarks`, `tags` and `color_rules` tables ([`electron/db.js#L142-L230`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/db.js#L142-L230)). Its Sigma store links results to `source_tab_id/source_row_id` ([`electron/analyzers/sigma/result-store.js`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/analyzers/sigma/result-store.js)). FLAIR must replace those ephemeral coordinates with the stable entities below.

## 2. Storage split

### 2.1 Global catalog (SQLite)

Contains only user/application state:

- `catalog_cases(case_id, name, workspace_path, last_opened_at, state, catalog_version)`
- `user_preferences`
- `trusted_tool_locations`

The catalog is rebuildable from case workspaces and never contains the sole copy of case evidence.

### 2.2 Case metadata (`metadata.sqlite`)

Transactional entities:

- cases, assets, aliases, evidence collections and evidence items;
- processing jobs, dependencies, attempts and tool executions;
- native outputs and evidence hash/availability checks;
- notes, findings, bookmarks, tags and audit events;
- export snapshots, files and completeness assertions;
- schema migrations and an analytics outbox.

Use foreign keys, WAL, `synchronous=FULL` for integrity-sensitive commits, explicit migrations and periodic checkpointing.

### 2.3 Case analytics (`analytics.duckdb`)

High-volume/analytical entities:

- normalized events;
- typed process, file, network and registry facets;
- parsed artifact envelopes and artifact-specific tables;
- detection hits and record relationships;
- import batches and coverage metrics.

Use append/bulk loads into staging tables, validate counts/constraints, then merge into final tables inside a transaction. Query only prepared service-owned SQL from renderer calls.

### 2.4 Filesystem

```text
case-root/
  case.json                    # minimal recovery pointer, not authoritative metadata
  metadata.sqlite
  analytics.duckdb
  evidence-manifest/           # signed/snapshotted manifests and hash reports
  native-outputs/<job-id>/      # immutable after job completion
  logs/<job-id>/
  scratch/<job-id>/             # disposable; never sole copy of results
  exports/<export-id>/
  backups/
```

## 3. Identifier rules

Use UUIDv7 for locally created mutable/domain entities (`case_id`, `asset_id`, `job_id`, `finding_id`, `export_id`). Use deterministic UUIDv5 or a namespaced SHA-256-derived ID for source facts.

Recommended deterministic record identity input:

```text
record_id = UUIDv5(
  FLAIR_RECORD_NAMESPACE,
  case_id + "\n" + evidence_id + "\n" +
  artifact_parser_id + "\n" + parser_identity_version + "\n" +
  source_locator_canonical + "\n" + source_record_key
)
```

`source_record_key` examples:

- EVTX: channel + record ID + chunk/record offset where available;
- MFT: volume identity + file reference number + attribute/type + source sequence;
- USN: journal ID + USN + file reference number;
- CSV/JSONL: native output hash + one-based logical record number;
- registry: hive hash + key path + value name + cell offset when exposed;
- memory: image hash + plugin + layer/virtual address + plugin-specific identity.

For native FLAIR memory records, replace `plugin` with `extractor_id + extractor_version` when the fact comes from a FLAIR extractor. Engine-supplied findings retain both the engine module identity and FLAIR normalizer version. PID alone is never a stable identity; include the memory image, process structure address and creation time where available.

Parser upgrades that change identity semantics increment `parser_identity_version`; they must not silently reuse old IDs.

## 4. Core metadata schema

Column lists below are normative minimums, not literal migration SQL.

### 4.1 Cases and assets

```text
cases(
  case_id PK, name, description, incident_type, status,
  lead_analyst, created_at_utc, modified_at_utc,
  investigation_start_utc NULL, investigation_end_utc NULL,
  workspace_format_version, archived_at_utc NULL
)

assets(
  asset_id PK, case_id FK, asset_type, display_name,
  hostname NULL, domain NULL, primary_os NULL,
  identity_confidence, created_at_utc, modified_at_utc
)

asset_aliases(alias_id PK, asset_id FK, alias_type, alias_value, source_evidence_id NULL)
asset_identifiers(identifier_id PK, asset_id FK, kind, value, normalized_value, confidence)
```

Do not merge hosts merely because short hostnames match. Identity correlation records rationale and confidence; analysts can split/merge while retaining history.

### 4.2 Collections and evidence

```text
evidence_collections(
  collection_id PK, case_id FK, asset_id NULL FK,
  name, acquisition_tool NULL, acquisition_version NULL,
  acquisition_started_utc NULL, acquisition_completed_utc NULL,
  source_timezone NULL, imported_at_utc, metadata_json
)

evidence_items(
  evidence_id PK, case_id FK, collection_id NULL FK, asset_id NULL FK,
  parent_evidence_id NULL FK, artifact_kind, media_kind,
  original_path, relative_path NULL, path_kind,
  volume_identity NULL, file_identity NULL,
  size_bytes, mtime_utc NULL, ctime_utc NULL,
  sha256 NULL, additional_hashes_json,
  signature_probe, structure_probe, discovery_confidence,
  availability_state, read_only_assurance,
  imported_at_utc, metadata_json
)

evidence_checks(
  check_id PK, evidence_id FK, checked_at_utc,
  observed_path, observed_size, observed_sha256 NULL,
  result, reason
)
```

Availability states: `available`, `missing`, `relocated-unverified`, `relocated-verified`, `changed`, `unsupported`, `quarantined`.

### 4.3 Jobs and executions

```text
processing_jobs(
  job_id PK, case_id FK, job_type, adapter_id NULL,
  state, priority, resource_class,
  created_at_utc, queued_at_utc NULL, started_at_utc NULL, ended_at_utc NULL,
  current_attempt, max_attempts, progress NULL, progress_mode,
  requested_by, parameters_json, failure_code NULL, failure_message NULL,
  coverage_status, recovery_policy
)

job_dependencies(job_id FK, depends_on_job_id FK, required_state, PK(...))
job_inputs(job_id FK, evidence_id FK, role, expected_sha256 NULL, PK(...))

job_attempts(
  attempt_id PK, job_id FK, attempt_number,
  state, process_id NULL, lease_id NULL,
  started_at_utc, ended_at_utc NULL,
  exit_code NULL, termination_reason NULL,
  stdout_output_id NULL, stderr_output_id NULL
)

tool_executions(
  tool_execution_id PK, attempt_id FK, adapter_version,
  tool_id, tool_name, tool_version, executable_path,
  executable_sha256, authenticode_status NULL, signer_subject NULL,
  ruleset_name NULL, ruleset_version NULL, ruleset_sha256 NULL,
  argv_json, working_directory, environment_allowlist_json,
  started_at_utc, ended_at_utc, exit_code,
  warnings_json
)

native_outputs(
  native_output_id PK, job_id FK, tool_execution_id NULL FK,
  role, relative_path, media_type, schema_name NULL, schema_version NULL,
  size_bytes, sha256, created_at_utc, validation_status,
  immutable_at_utc NULL
)

memory_mount_leases(
  lease_id PK, case_id FK, job_id FK NULL,
  mount_letter, state, owner_pid NULL,
  acquired_at_utc, updated_at_utc, released_at_utc NULL,
  details_json
)
```

`memory_mount_leases` is durable control-plane state, not forensic evidence. Active and stale leases have a conditional unique constraint on `mount_letter`. Startup reconciliation releases a lease only when the drive is absent; a drive still present after restart is quarantined as `stale` and cannot be reused. The engine runner must still probe the drive immediately before spawn and after termination because the database cannot prevent an unrelated Windows process from claiming a drive letter.

Never store secrets in `argv_json` or environment metadata. Adapters mark sensitive arguments and persist a redacted form plus a one-way configuration fingerprint.

### 4.4 Analyst data

```text
notes(note_id PK, case_id FK, asset_id NULL, title, body_markdown,
      created_by, created_at_utc, modified_at_utc, revision)

findings(finding_id PK, case_id FK, title, summary, severity, status,
         confidence, disposition, created_by, assigned_to NULL,
         created_at_utc, modified_at_utc, revision)

record_links(link_id PK, case_id FK, subject_type, subject_id,
             object_type, object_id, relationship, rationale NULL,
             created_by, created_at_utc)

bookmarks(bookmark_id PK, case_id FK, record_id, label NULL,
          created_by, created_at_utc, UNIQUE(case_id, record_id))

tags(tag_id PK, case_id FK, normalized_name, display_name, color NULL, UNIQUE(...))
tag_assignments(tag_id FK, target_type, target_id, created_by, created_at_utc, PK(...))
```

Notes and findings have append-only revisions in `analyst_revisions`. Deletion is a tombstone audit event, not loss of history.

## 5. Analytics schema

### 5.1 Event envelope

```text
forensic_events(
  record_id UUID PRIMARY KEY,
  case_id UUID NOT NULL,
  asset_id UUID NULL,
  evidence_id UUID NOT NULL,
  collection_id UUID NULL,
  import_batch_id UUID NOT NULL,
  tool_execution_id UUID NULL,
  native_output_id UUID NULL,

  timestamp_utc TIMESTAMPTZ NULL,
  timestamp_original VARCHAR NULL,
  timezone_original VARCHAR NULL,
  timestamp_precision VARCHAR NULL,
  timestamp_status VARCHAR NOT NULL,

  category VARCHAR NOT NULL,
  action VARCHAR NULL,
  outcome VARCHAR NULL,
  source_product VARCHAR NULL,
  source_provider VARCHAR NULL,
  source_channel VARCHAR NULL,
  source_event_code VARCHAR NULL,
  severity VARCHAR NULL,

  user_name VARCHAR NULL,
  computer_name VARCHAR NULL,
  message VARCHAR NULL,
  summary VARCHAR NULL,

  source_locator VARCHAR NOT NULL,
  source_record_key VARCHAR NOT NULL,
  parser_id VARCHAR NOT NULL,
  parser_version VARCHAR NOT NULL,
  raw_record_json JSON NULL,
  created_at_utc TIMESTAMPTZ NOT NULL
)
```

`timestamp_status`: `parsed`, `missing`, `invalid`, `ambiguous`, `derived`. Never coerce invalid or absent timestamps to epoch zero.

### 5.2 Typed facets

Use one-to-zero/one or one-to-many tables keyed to `record_id`:

```text
process_facets(record_id, process_id, parent_process_id, process_guid, parent_guid,
               image, command_line, working_directory, integrity_level, hashes_json)
file_facets(record_id, path, file_name, extension, size_bytes, file_reference,
            operation, hashes_json, entropy NULL)
network_facets(record_id, direction, protocol, source_ip, source_port,
               destination_ip, destination_port, destination_hostname NULL)
registry_facets(record_id, hive, key_path, value_name, value_type, value_data)
authentication_facets(record_id, logon_id, logon_type, source_account,
                      target_account, source_host, target_host, source_ip)
```

Fields can be null only when inapplicable or unavailable. Artifact-specific data remains in typed artifact tables or `raw_record_json`.

The LogonTracer-style view is an internal derived analysis, not a Neo4j database. Persist versioned entities and edges only when needed for reproducibility:

```text
authentication_entities(auth_entity_id, case_id, entity_type, normalized_value,
                        display_value, asset_id NULL, first_seen_utc, last_seen_utc)
authentication_edges(auth_edge_id, case_id, source_entity_id, target_entity_id,
                     edge_type, first_seen_utc, last_seen_utc, event_count,
                     success_count, failure_count, algorithm_version)
authentication_edge_events(auth_edge_id, record_id, relationship)
```

Edges are projections over immutable canonical EVTX records. Rebuilding an algorithm version must not rewrite the underlying events or silently merge accounts or hosts.

### 5.3 Parsed artifacts

```text
parsed_artifacts(
  artifact_record_id UUID PRIMARY KEY,
  case_id, asset_id NULL, evidence_id, import_batch_id,
  artifact_type, artifact_schema_version,
  primary_timestamp_utc NULL, source_locator,
  parser_id, parser_version, payload_json
)
```

High-volume/common artifact families get typed tables (for example `mft_entries`, `usn_records`, `prefetch_runs`, `registry_values`, `browser_visits`, `srum_usage`, `memory_processes`). Less common artifacts can begin in the envelope with validated versioned payloads, then migrate without changing `artifact_record_id`.

Optional bulk_extractor output is represented as supplemental feature observations:

```text
extracted_features(
  feature_hit_id PK, case_id, evidence_id, tool_execution_id, native_output_id,
  scanner_name, feature_type, feature_value, forensic_path,
  byte_offset NULL, decoded_offset_path NULL, context_hash NULL,
  source_locator, parser_version
)
```

Feature values can contain credentials, identifiers and personal data. They are excluded from logs, included in sensitivity labelling, and exported only under the case's evidence/privacy policy. A feature hit never replaces a filesystem or parsed-artifact record.

Generic scanner results use an import envelope plus immutable normalized records. The original source is copied into `native-imports/<scanner_import_id>/`, hashed, and retained independently of the analyst's mapping:

```text
scanner_imports(
  scanner_import_id PK, case_id, evidence_id, asset_id NULL,
  tool_name, tool_version NULL, source_format,
  original_source_path, preserved_relative_path,
  source_sha256, source_size_bytes, mapping_json,
  state, record_count, malformed_count,
  created_at_utc, completed_at_utc NULL, error_json NULL
)

scanner_records(
  scanner_record_id PK, scanner_import_id, evidence_id, asset_id NULL,
  source_record_key, record_type, timestamp_utc NULL, severity NULL,
  title NULL, message NULL, category NULL, source_locator,
  mapped_json, unmapped_json
)
```

`timestamp_utc` is populated only when the source includes an explicit UTC designator or numeric offset. Ambiguous local timestamps remain in `mapped_json` and are not silently converted. `unmapped_json` is required so a generic import cannot erase vendor-specific fields. Reimporting the same evidence, tool, hash and mapping reuses the completed import rather than duplicating records.

### 5.4 Native memory records

Memory analysis is a first-class internal pipeline, not an external-tool output import. Minimum typed tables are:

```text
memory_images(
  memory_image_id PK, evidence_id FK, pagefile_evidence_id NULL,
  image_format, architecture, os_family, os_version NULL, build_number NULL,
  acquisition_time_utc NULL, image_sha256, size_bytes
)

memory_analysis_runs(
  memory_run_id PK, memory_image_id FK, job_id FK,
  engine_id, engine_version, engine_sha256, execution_mode,
  engine_package_manifest_sha256, abi_version NULL,
  symbol_set_id NULL, configuration_sha256, started_at_utc, completed_at_utc NULL,
  status, coverage_json, warning_count, error_count
)

memory_processes(
  memory_process_id PK, memory_run_id FK, asset_id NULL,
  process_object_address, pid, parent_pid NULL, create_time_utc NULL, exit_time_utc NULL,
  image_name, image_path NULL, command_line NULL, user_sid NULL,
  session_id NULL, integrity_level NULL, wow64 NULL, state, source_locator,
  UNIQUE(memory_run_id, process_object_address)
)

memory_modules(memory_module_id PK, memory_process_id FK, base_address, size_bytes,
               module_name, path NULL, load_type NULL, hashes_json, source_locator)
memory_regions(memory_region_id PK, memory_process_id FK, start_address, end_address,
               protection, region_type, mapped_path NULL, entropy NULL, source_locator)
memory_network(memory_network_id PK, memory_run_id FK, memory_process_id NULL,
               protocol, local_address, local_port, remote_address NULL, remote_port NULL,
               state NULL, create_time_utc NULL, object_address NULL, source_locator)
memory_handles(memory_handle_id PK, memory_process_id FK, handle_value, object_address NULL,
               object_type, object_name NULL, granted_access NULL, source_locator)
memory_engine_findings(memory_engine_finding_id PK, memory_run_id FK,
               memory_process_id NULL, engine_module, finding_type, address NULL,
               severity NULL, description, source_locator, details_json)
memory_analysis_findings(memory_analysis_finding_id PK, memory_run_id FK,
               algorithm_id, algorithm_version, subject_type, subject_id,
               severity, confidence, title, explanation, parameters_json)
```

Engine findings and FLAIR findings are deliberately separate. A MemProcFS `PE_INJECT` observation remains attributed to its engine/module; a FLAIR parent/child anomaly is attributed to the FLAIR algorithm. Correlation may link them, but normalization must not present one as the other.

Before typed memory rows are committed, FLAIR preserves the validated native source set under a versioned `flair.memprocfs-preserved-output/1.0.0` manifest. Each entry records `name`, `sizeBytes`, `sha256`, the observed header and `extraColumns`; the package records the pinned engine and `memprocfs-forensic-csv/v5.19` contract. Preservation happens while the VFS mount still exists and the lifecycle cannot terminate the engine until the callback succeeds.

Metadata schema v5 implements `memory_images`, `memory_analysis_runs`, `memory_source_files`, `memory_processes`, `memory_modules`, `memory_handles`, and `memory_network`; schema v6 adds `memory_regions`; schema v7 adds `memory_findings`, `memory_recovered_artifacts`, and `tool_profile_imports` ([migration source](../electron/storage/metadata-migrations.js)). The implemented typed tables add `raw_fields_json` and `unmapped_json` to the conceptual model above and retain `source_pid` when a module, handle, network or region row cannot be linked uniquely to a process. `memory_source_files` binds each input name to its preserved path, SHA-256, observed header and appended columns. Region rows retain the VAD object, range, size, protection, type, mapped description, commit charge, page count and JSON line locator. Run coverage records orphan joins, ambiguous PIDs, invalid timestamps, invalid addresses and rejected VAD ranges.

`memory_findings` deliberately separates FLAIR-authored analysis from engine-native output. Each row carries `rule_id`, `rule_version`, severity, human explanation, evidence JSON and an optional typed process link. Re-running the same rule version replaces that run's derived rows, preserving deterministic results. `memory_recovered_artifacts` records hash, size, parser route, source locator and routing state; unsupported files remain catalogued as unsupported rather than coerced into a parser. `tool_profile_imports` joins the versioned Phase 3 profile and qualification state to the canonical `scanner_imports` record.

Recovered files and artifacts use the ordinary evidence/artifact model with `derived_from_memory_image_id`, virtual address/VFS locator, extraction hash and memory run. Recovered EVTX sent to Hayabusa therefore traces through: detection -> recovered EVTX -> memory run -> original dump. Coverage records enumerate unavailable symbols, failed modules, unsupported structures, skipped YARA regions and truncated extraction.

### 5.5 Detections and rules

```text
detection_rules(
  rule_key, rule_id NULL, title, namespace, ruleset_name,
  rule_version NULL, rule_sha256, level NULL, status NULL,
  author NULL, tags_json, source_uri NULL,
  PRIMARY KEY(rule_key, rule_sha256)
)

detection_hits(
  detection_hit_id UUID PRIMARY KEY,
  case_id, asset_id NULL, evidence_id,
  tool_execution_id, native_output_id,
  rule_key, rule_sha256,
  timestamp_utc NULL, severity, title,
  source_locator, native_hit_key,
  details_json, UNIQUE(tool_execution_id, native_hit_key)
)

detection_evidence(
  detection_hit_id, record_type, record_id,
  relationship, match_detail_json, PRIMARY KEY(...)
)
```

A Hayabusa and Chainsaw hit on the same EVTX event are two `detection_hits` with two tool executions, both linked to one `forensic_event`.

## 6. Deduplication and correlation

### 6.1 Exact source duplicate

Deduplicate only within a declared import identity scope when the deterministic `record_id` matches. Record every duplicate observation in `record_observations(record_id, import_batch_id, native_output_id, observed_at_utc)`. Never discard the observation trail.

### 6.2 Multiple detections

Do not deduplicate detection hits by event/title. Uniqueness is `(tool_execution_id, native_hit_key)`. Link each hit to all supporting records.

### 6.3 Behaviour correlation

Correlations are separate records:

```text
correlations(correlation_id, case_id, type, algorithm_id, algorithm_version,
             parameters_json, score, created_at_utc)
correlation_members(correlation_id, member_type, member_id, role)
```

This makes “same process chain” or “same lateral movement episode” reversible, explainable and versioned.

## 7. SQLite/DuckDB consistency

The orchestrator owns a metadata outbox:

1. SQLite transaction creates `import_batch` and `analytics_outbox` as `prepared`.
2. Worker writes DuckDB staging tables with the batch ID.
3. Validator checks schema, record counts, IDs and evidence/tool references.
4. DuckDB transaction merges staging into final tables and records `analytics_batches.state='committed'`.
5. SQLite transaction marks the outbox/import/job committed and catalogs native outputs.
6. Recovery compares outbox and `analytics_batches`: finish step 5 for committed batches; remove uncommitted staging; never guess from job exit code.

All UUID foreign references stored in DuckDB are validated against a case metadata snapshot at ingestion. Periodic integrity checks report orphans and count discrepancies.

## 8. Performance design

- Stream parsers and batch append; never materialize whole evidence files in the JS heap.
- Partition exports, not the live DuckDB tables, unless profiling demonstrates a need.
- Order bulk loads by common time/asset access patterns to improve DuckDB zone-map pruning.
- Use projection and keyset pagination for large grids; avoid `OFFSET` for deep pages.
- Keep raw large blobs on disk when practical; `raw_record_json` may hold structured records but not multi-megabyte extracted content.
- Precompute only stable facets and summaries. Cache keys include case revision, query specification and source batch set.
- Expose query cancellation and memory/time limits.
- Benchmark 1M, 10M and 50M rows on minimum/recommended Windows hardware before setting product limits.

## 9. Stage 3 export contract: `flair.stage3/1.0.0`

### 9.1 Compatibility rules

- `contract`: always `flair.stage3`.
- `schema_version`: semantic version. Patch adds clarifications/optional fields; minor adds backward-compatible files/fields; major may break readers.
- Readers must reject an unsupported major version and ignore unknown optional fields.
- UTF-8, LF, JSON/JSONL; timestamps RFC 3339 UTC with `Z` and original representations preserved.
- UUIDs use lowercase canonical text.
- All counts are decimal integers; hashes use lowercase hex.
- JSONL records are independently parseable and include `record_type`, `schema_version` and their stable ID.

### 9.2 Folder layout

```text
FLAIR-<case-id>-<export-id>/
  manifest.json
  checksums.sha256
  schemas/
    manifest-1.0.0.schema.json
    event-1.0.0.schema.json
    artifact-1.0.0.schema.json
    detection-1.0.0.schema.json
    analyst-1.0.0.schema.json
  case/case.json
  case/assets.jsonl
  case/evidence.jsonl
  processing/jobs.jsonl
  processing/tool-executions.jsonl
  processing/coverage.jsonl
  data/events/year=YYYY/month=MM/part-000001.jsonl
  data/artifacts/type=<artifact-type>/part-000001.jsonl
  data/memory/processes/part-000001.jsonl
  data/memory/modules/part-000001.jsonl
  data/memory/regions/part-000001.jsonl
  data/memory/network/part-000001.jsonl
  data/memory/findings/part-000001.jsonl
  data/detections/part-000001.jsonl
  data/relationships/part-000001.jsonl
  interoperability/timesketch-1/events.jsonl       # optional projection
  interoperability/dfir-iris-1/case-findings.json  # optional mapping
  interoperability/kuiper-1/records.jsonl           # optional mapping
  analyst/notes.jsonl
  analyst/findings.jsonl
  analyst/bookmarks.jsonl
  analyst/tags.jsonl
  native/<tool-execution-id>/<original relative files>   # optional by policy, catalogued always
```

Partition events by UTC year/month; put missing/invalid timestamps in `year=unknown/month=unknown`. Artifacts partition by type. Memory records partition by record family and include `memory_image_id`, `memory_run_id` and source locator in every record. Start a new part at the first threshold reached: 250,000 records or 256 MiB uncompressed. A single record may exceed the byte target but must not be split. File entries in the manifest carry record count, byte count, SHA-256, first/last ID and timestamp bounds.

Interoperability files are optional, derived projections and never replace normative Stage 3 record sets. The manifest records projection ID/version, target product/schema, source record count, lossy-field warnings and whether any network transfer occurred. The Timesketch projection supplies `message`, ISO-8601 `datetime` and `timestamp_desc` while retaining FLAIR IDs and provenance as additional fields. IRIS and Kuiper mappings remain disabled until their exact target API/schema versions are qualified.

### 9.3 Manifest minimum

```json
{
  "contract": "flair.stage3",
  "schema_version": "1.0.0",
  "export_id": "019...",
  "case_id": "019...",
  "created_at_utc": "2026-11-22T12:00:00.000Z",
  "created_by": "analyst-id",
  "generator": {"name":"FLAIR","version":"x.y.z","build_sha256":"..."},
  "snapshot": {
    "case_revision": 42,
    "started_at_utc": "...",
    "completed_at_utc": "...",
    "consistent": true
  },
  "options": {
    "include_native_outputs": true,
    "include_raw_records": true,
    "redaction_profile": null,
    "compression": "none"
  },
  "completeness": {
    "status": "complete-with-gaps",
    "expected_record_counts": {"events": 1200345, "artifacts": 48022, "memory": 18440, "detections": 931},
    "exported_record_counts": {"events": 1200345, "artifacts": 48022, "memory": 18440, "detections": 931},
    "failed_job_ids": ["..."],
    "skipped_job_ids": [],
    "missing_evidence_ids": ["..."],
    "warnings": ["Memory image symbols unavailable for two plugins"]
  },
  "files": [
    {"path":"data/events/year=2026/month=11/part-000001.jsonl",
     "media_type":"application/x-ndjson","schema":"event-1.0.0",
     "records":250000,"bytes":123,"sha256":"..."}
  ],
  "root_hash": {"algorithm":"sha256-merkle-v1","value":"..."}
}
```

`checksums.sha256` contains every file except itself, sorted by normalized relative path. `root_hash` is computed from `sha256 + two spaces + normalized path + LF` entries. The exporter writes to a temporary sibling directory, fsyncs files/directories where supported, validates counts/hashes/schemas, then atomically renames to the final directory. Cancellation leaves a clearly named incomplete temporary export and no valid manifest.

### 9.4 Event record

```json
{"record_type":"event","schema_version":"1.0.0","record_id":"...",
 "case_id":"...","asset_id":"...","evidence_id":"...",
 "timestamp":{"utc":"2026-01-01T00:00:00.123Z","original":"...","offset":"+08:00","precision":"milliseconds","status":"parsed"},
 "category":"process","action":"start","outcome":"success",
 "source":{"provider":"Microsoft-Windows-Sysmon","channel":"...","event_code":"1"},
 "summary":"...","facets":{"process":{},"file":null,"network":null,"registry":null},
 "provenance":{"source_locator":"evtx://...","source_record_key":"...","parser":{"id":"irflow.evtx","version":"..."},"job_id":"...","tool_execution_id":null,"native_output_id":"..."},
 "raw_record":{}}
```

### 9.5 Artifact, detection and analyst records

Artifact records contain `artifact_record_id`, `artifact_type`, `artifact_schema_version`, case/asset/evidence IDs, timestamps, validated `payload` and the same provenance envelope.

Detection records contain `detection_hit_id`, exact rule identity/hash, tool execution, severity, native hit key, details and `evidence_links[]` with stable event/artifact IDs.

Finding/note records include revision, author, timestamps, status/severity/confidence where applicable and `links[]`. Markdown is data and must not be treated as trusted HTML by the consumer.

### 9.6 Coverage and failures

`processing/coverage.jsonl` is mandatory. Each record states:

- evidence and artifact type;
- applicable adapter/parser;
- status: `processed`, `partial`, `failed`, `unsupported`, `not-selected`, `missing`;
- input and output counts where meaningful;
- warnings, failure code and job ID;
- time/range coverage where known.

An export can be valid with gaps only if every gap is explicit. `completeness.status` is `complete`, `complete-with-gaps`, or `incomplete`; it must never be inferred solely from file counts.

### 9.7 Native outputs and privacy

- The manifest always catalogs native outputs, even when policy excludes their bytes.
- Excluded entries state `included:false`, reason and original SHA-256.
- No exporter uploads or opens network connections.
- Redaction creates a new export with a named/versioned policy; it never changes the case database or native source.
- Redacted fields use structured markers (`{"redacted":true,"policy":"..."}`) rather than empty strings.
- Default export warns about credentials, browser data, personal data, memory content and proprietary scanner output.
- Optional encryption/signing is a future additive contract; do not invent custom cryptography. Until specified, store exports on analyst-controlled encrypted media.

## 10. Export acceptance tests

1. Golden export validates against bundled JSON Schemas.
2. Two exports of an unchanged snapshot have identical record IDs and logical content; timestamps/export IDs may differ.
3. Counts equal database snapshot counts by entity and partition.
4. Every provenance reference resolves to evidence/job/tool/native-output metadata.
5. Every manifest hash and root hash verifies after copy to another volume.
6. A one-byte mutation is detected.
7. Missing/failed/skipped processing appears in coverage and manifest completeness.
8. Invalid and missing timestamps land in the unknown partition without coercion.
9. Large export uses bounded memory and partitions at documented thresholds.
10. Cancellation and disk-full produce no valid final export.
11. Native-output exclusion is explicit and still hash-addressable.
12. A reference Stage 3 reader rejects unsupported major versions and accepts unknown optional fields.
13. Optional interoperability projections validate against pinned target fixtures, disclose lossy mappings, and do not alter normative record counts or hashes.

## 11. Open decisions

- Whether JSONL remains the only required interchange or Parquet becomes an optional `1.x` representation after Stage 3 consumer profiling.
- Whether export signing uses an organization certificate, detached CMS, or another established scheme.
- Which artifact families justify typed schemas in version 1.0 versus versioned payload envelopes.
- Retention policy for raw structured records that duplicate native output.
- Whether case archives use ZIP64, TAR+Zstandard or remain directory-based; this is separate from the Stage 3 logical contract.

