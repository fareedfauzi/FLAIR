# Phase 5 implementation status — Stage 3 export, integrity and release hardening

Scope: `FLAIR_IMPLEMENTATION_PLAN.md` §8 (FLAIR-P5-001 … P5-016), implementing
`FLAIR_DATA_MODEL.md` §9 (`flair.stage3/1.0.0`).

This phase turns the canonical case state produced in Phases 2–4 into a portable,
self-describing, independently verifiable export, and adds the integrity and
security machinery needed to prove that an export — or the absence of one — means
what it says.

## 1. Delivered

### 1.1 Export contract and schemas (P5-002)

`electron/export/contract.js` is the single source of truth for the contract:

- `CONTRACT = "flair.stage3"`, `SCHEMA_VERSION = "1.0.0"`, `SUPPORTED_MAJOR = 1`.
- Partition limits: `PART_MAX_RECORDS = 250000`, `PART_MAX_BYTES = 256 MiB`.
- Error classes `ExportError` / `ExportCancelledError`, `schemaMajor()`,
  `assertSupportedSchemaVersion()`, `normalizeRelPath()`,
  `exportDirectoryName()` → `FLAIR-<case-id>-<export-id>`,
  `incompleteDirectoryName()` → `.FLAIR-<case-id>-<export-id>.incomplete`.

Seven JSON Schemas ship inside the export (`schemas/`), so a consumer needs nothing
from FLAIR to validate it: `manifest-1.0.0`, `event-1.0.0`, `artifact-1.0.0`,
`detection-1.0.0`, `analyst-1.0.0` (oneOf note/finding/bookmark/tag/relationship),
`coverage-1.0.0`, `case-1.0.0`.

`electron/export/schema-validator.js` is a dependency-free JSON Schema subset
(`type`, `enum`, `const`, `required`, `properties`, `additionalProperties`,
`items`, `oneOf`, `anyOf`, `allOf`, `not`, `$ref` into `$defs`, string/number
bounds, `pattern`, `format`, `uniqueItems`). Two deliberate behaviours:

- unknown optional fields are ignored, so a minor-version writer cannot be
  rejected by an older reader;
- a redaction marker (`{redacted: true, policy: "<id>@<version>"}`) satisfies any
  declared scalar type, because the alternative is teaching every schema which
  fields a future policy may touch.

### 1.2 Snapshot service and export ledger (P5-001, P5-011)

`Stage3Exporter._openSnapshot()` opens a SQLite read transaction on the case
metadata and a DuckDB `BEGIN TRANSACTION` on the analytics database, capturing
`caseRevision` (`cases.case_revision`) and `analyticsRevision` (`case_state.revision`).
If analytics cannot be put into a consistent snapshot the export continues with
`consistent: false`, and the manifest says so rather than implying a guarantee.

Metadata migration **v9** (`phase5-export-ledger`) adds:

- `cases.case_revision` plus three triggers that bump it on `audit_events`,
  `analyst_revisions` and `export_snapshots` inserts;
- `export_snapshots(export_id, case_id, status, case_revision, analytics_revision,
  contract, schema_version, destination_path, manifest_sha256, root_hash,
  options_json, error_json, started_at_utc, completed_at_utc)` with
  `CHECK (status <> 'completed' OR (manifest_sha256 IS NOT NULL AND root_hash IS NOT
  NULL AND destination_path IS NOT NULL))` — a completed export without a manifest is
  unrepresentable in the database.

A `running` row is written *before* any snapshot or file work, so a crash leaves a
ledger entry rather than silence. The row is updated to `completed`, `failed` or
`cancelled` after the read transaction is closed (writing inside it would be rolled
back).

Analytics migration **v3** (`phase5-case-state-revision`) adds
`case_state(case_id, revision, updated_at_utc)` with
`CanonicalWriter.bumpCaseRevision(delta)` / `caseRevision()`.

### 1.3 Streaming partition writer (P5-003)

`electron/export/partition-writer.js` streams JSONL parts and never holds a dataset
in memory:

- rotation happens *before* an append when the next record would cross 250,000
  records or 256 MiB uncompressed, so a part is never truncated mid-record;
- one record may exceed the byte target; it is written whole;
- `part-000001.jsonl` … zero-padded, deterministic ordering;
- incremental SHA-256, record count, first/last record id, timestamp min/max, fsync
  on close;
- missing/invalid timestamps go to `year=unknown/month=MM` with
  `timestamp.utc === null` (never coerced to the epoch).

`writeJsonlFile()` writes the §9.2 fixed-name datasets (`case/assets.jsonl`,
`processing/coverage.jsonl`, `analyst/notes.jsonl`, …). Only `data/events/`,
`data/artifacts/type=`, `data/detections/` and `data/relationships/` are partitioned.

`sourceRecordId` remains UUIDv5 over the declared import identity, so a re-export is
byte-stable for unchanged source facts.

### 1.4 Manifest, checksums, root hash (P5-004)

`electron/export/manifest.js`:

- `checksums.sha256` in `<sha256>  <relative/path>` form, LF, sorted by path,
  covering every file *except* `manifest.json` and `checksums.sha256` themselves;
- `root_hash = {algorithm: "sha256-merkle-v1", value}` computed over the sorted
  file digests plus `manifest.json`, so a mutation in either file fails;
- `finalizeDirectory()` performs a single atomic `rename` from
  `.FLAIR-…​.incomplete` to `FLAIR-…`, then fsyncs the parent directory.

One-byte mutation is detected: `tests/flair-phase5-export.test.js` flips a byte in a
record file and asserts `E_FILE_HASH`, then rewrites the checksum entry to match and
asserts `E_CHECKSUM_MISMATCH`.

### 1.5 Completeness and coverage (P5-005)

`electron/export/completeness.js` derives `processing/coverage.jsonl` from durable
state only:

| job state | coverage status |
|---|---|
| completed | `processed` |
| failed (`UNSUPPORTED_*`) | `unsupported` |
| failed / cancelled / interrupted | `failed` |
| running / cancelling | `partial` |
| queued / blocked | `not-selected` |
| evidence with no job, available | `not-selected` |
| evidence with no job, missing/unavailable/offline/deleted | `missing` |

`decideCompleteness()` yields `complete`, `complete-with-gaps` or `incomplete`:
a shortfall in expected-vs-exported record counts is `incomplete` (a failure),
whereas failed jobs, skipped jobs and missing evidence are `complete-with-gaps`
with explicit `failed_job_ids`, `skipped_job_ids`, `missing_evidence_ids` and
human-readable warnings. Completeness is never inferred from file counts alone.

### 1.6 Native output policy (P5-006)

`electron/export/native-output-policy.js` catalogues **every** native output in the
manifest, including excluded ones (with `included: false`, the catalog `sha256` and a
`reason`: `policy-excluded`, `oversize`, `total-budget`, `missing`, `invalid-path`,
`hash-mismatch`). When bytes are included:

- segments are sanitized (control characters, `<>:"|?*\`, trailing dots/spaces,
  Windows device names, 120-char cap);
- absolute paths, drive letters, UNC prefixes and `..` are *rejected*, not rewritten;
- the destination is rebuilt as `native/<job>/<attempt>/<tail>`, and the resolved
  path must stay inside the export's `native/` root;
- each copy is hashed and removed if it does not match the catalog hash.

### 1.7 Redaction profiles (P5-007)

`electron/export/redaction.js` implements versioned, declarative profiles
(`flair.redaction/<name>@<version>`) with two built-ins: `credentials@1` and
`personal-data@1`. Redaction is non-destructive: it returns a deep copy, replaces
values with `{redacted: true, policy}` markers, records every redacted path, and
never touches the case database or the native source. The manifest records the pinned
policy id under `options.redaction_profile`.

### 1.8 Reference reader (P5-008)

`electron/export/stage3-reader.js` is the independent verifier:

- `E_SCHEMA_UNSUPPORTED` for a major version above 1, checked *before* any record is
  read;
- manifest schema validation, then per-file size and SHA-256, `E_FILE_UNLISTED` for
  anything not in the manifest, checksums-file reconciliation and root-hash
  verification;
- per-record schema validation, `E_COUNT_MISMATCH` against the manifest counts,
  `E_REFERENCE` for dangling cross-record references, `E_TIMESTAMP_COERCED` when a
  record lost its original timestamp representation;
- `interoperability/*` files are validated against their projection shape
  (`message`, `datetime`, `timestamp_desc`) rather than the Stage 3 envelope, since
  they are derived artefacts.

### 1.9 Timesketch projection (P5-015)

`electron/export/timesketch.js` emits `interoperability/timesketch-1/events.jsonl`
only when the caller asks for `projections: ["timesketch-1"]`. It is a local file
write — nothing is uploaded. Rows carry `message`, ISO-8601 `datetime`,
`timestamp_desc`, `flair_record_id` and provenance attributes; the lossy fields are
declared in `TIMESKETCH_PROJECTION.lossy`. A record without a timestamp keeps a
`null` datetime instead of inventing one.

### 1.10 IPC surface (P5-008/P5-010 partial)

`electron/ipc/phase5-handlers.js` registers
`phase5-export-run|cancel|status|list|validate|redaction-profiles`; `preload.js`
exposes the same six methods; `CaseService` owns the lifecycle and enforces one
active export per case (`E_EXPORT_IN_PROGRESS`).

Boundary rules actually enforced:

- `destinationDirectory` must be absolute, non-UNC, control-character free and under
  4096 chars, and is `path.resolve`d before use;
- partition limits are bounded integers (`1 … 1,000,000` records, `64 KiB … 2 GiB`);
- redaction profiles are resolved from a name or validated as data;
- projections are an allow-list (`timesketch-1`), de-duplicated;
- unknown payload keys never reach the exporter;
- `phase5-export-validate` returns counts and error codes, never file contents.

### 1.11 Archive input hardening (P5-009)

`electron/security/archive-limits.js` is the single place archive input is bounded, and
both extractors in `electron/analyzers/sigma/node-io-utils.js` use it:

- `ArchiveBudget` enforces entry count, per-entry bytes, total bytes, compression ratio
  per entry and cumulative, directory depth and name byte length. Exceeding any limit
  throws `ArchiveLimitError` with the dimension that failed, and the partial extraction is
  discarded rather than left on disk.
- `analyzeArchiveEntryName()` rejects traversal, absolute paths, UNC paths, drive letters,
  alternate data streams, Windows device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1-9`,
  `LPT1-9`), trailing dots/spaces, control characters and over-long names before anything
  is written.
- Decompression uses `zlib.inflateRawSync`/`gunzipSync` with `maxOutputLength`, so a zip
  bomb hits the budget during inflation instead of filling the disk first.
- Tar symlink and hardlink entries are reported as `E_ARCHIVE_LINK` skips. Neither is
  followed, so an archive cannot redirect a write outside the extraction root.

Both extractors return their budget snapshot, so a consumer can record what was truncated
instead of guessing. Fixed while testing: `acceptBytes` incremented before throwing, which
polluted the reported byte total on a rejected archive.

### 1.12 IPC sender validation and renderer posture (P5-010)

`electron/security/ipc-sender-guard.js` validates every IPC invocation before the handler
runs: the sender must be a known, non-subframe, top-level `webContents` whose URL origin is
in the allow-list, and the guard fails closed if the allow-list resolves empty. `main.js`
wraps every channel with it, so a new handler is guarded by construction rather than by
review. Rejections throw a generic "IPC request rejected" and are logged; the `onReject`
hook cannot change the verdict. `FLAIR_IPC_GUARD=0` exists for local debugging only.

The renderer already shipped a strict production CSP (injected by `cspMetaPlugin` in
`vite.config.js`); `tests/flair-phase5-ipc-hardening.test.js` asserts it stays strict: no
`unsafe-eval`, no `unsafe-inline` for scripts, no wildcard sources, `contextIsolation` and
`sandbox` on, `nodeIntegration` off.

### 1.13 Disk-full and write-failure recovery (P5-011)

`partition-writer.js` and `Stage3Exporter` accept an injectable `fsModule`, so a test can
make writes fail deterministically. `tests/flair-phase5-recovery.test.js` covers:

- `ENOSPC` on the first record, mid-part, and mid-file;
- a short write that returns zero bytes (converted into an `ENOSPC`-shaped error, which
  also removes a real infinite-loop risk in `writeAllSync`);
- failure on directory creation and on the rename that publishes a part.

In every case the export ends `failed` in the ledger, exactly one `.FLAIR-…incomplete`
directory remains, no published directory exists, and the temp directory is cleaned.
Buffered records are abandoned on failure rather than flushed later, so a failed part can
never publish.

### 1.14 Performance qualification (P5-013)

`scripts/bench-export.js` seeds a synthetic case and runs the shipping exporter. Measured
here: 100k events in 13.1 s (7,647 events/s) and 1M events in 128.3 s (7,797 events/s,
1,051 MiB, 1,388 files, 1.5 GiB peak RSS). Throughput is flat across two orders of
magnitude, which is the property that matters. Two changes were required to get there —
the event batch went from 2,000 to 10,000 rows (the export was round-trip bound, not
CPU bound: 3x gain) and empty facet tables are now probed once per export instead of five
times per batch. 10M and 50M runs remain outstanding and are specified, with thresholds
and a reproduce procedure, in `docs/PHASE5_PERFORMANCE.md`.

### 1.15 Release artefacts (P5-012, P5-014)

- `scripts/generate-sbom.js` builds a CycloneDX 1.5 inventory plus `docs/SBOM.md` from the
  locked dependency graph (665 components: 134 runtime, 531 development, 22 direct) and
  fails on a missing licence, a redistributed copyleft, or a direct runtime dependency
  without an integrity hash. `--check` is the release gate.
- `scripts/verify-windows-package.js` verifies an assembled `release/windows` tree:
  required resources, the unpacked DuckDB win32 binding, `better-sqlite3`, the EVTX
  message catalog, the tool bundle manifest, no foreign-platform bindings, and no
  development material (source maps, tests, docs media, `.env`). It exits 2 when nothing
  has been built, so it cannot report a false pass.
- `docs/THIRD_PARTY_COMPONENTS.md` records the non-npm half — Hayabusa 4.1.0, Takajo,
  CPython 3.13.12 embeddable, bmc-tools at a pinned commit, the EVTX catalog, and the
  runtime-only Sigma and MemProcFS paths — with the mechanism that pins each one.
- `docs/PHASE5_WINDOWS_QUALIFICATION.md` is the checklist for what still needs a Windows
  host and a certificate.

## 2. Tests

| File | Tests | Covers |
|---|---|---|
| `tests/flair-phase5-export.test.js` | 10 | round-trip through the reference reader, partition rotation, byte mutation, unlisted file, 2.x rejection, cancellation, redaction on/off, mid-run failure semantics, ledger reconciliation |
| `tests/flair-phase5-schema-validator.test.js` | 8 | keyword coverage, marker handling, forward compatibility, `$ref` limits, every shipped schema self-consistent |
| `tests/flair-phase5-redaction.test.js` | 7 | profile resolution, marker shape, non-mutation, identity when disabled, custom profile validation, frozen profiles |
| `tests/flair-phase5-native-outputs.test.js` | 7 | segment sanitizing, path rejection, destination shape, all exclusion reasons, hash-mismatch removal, escape refusal |
| `tests/flair-phase5-completeness.test.js` | 9 | state→status mapping, coverage records against the schema, unprocessed evidence, gap vs failure decisions |
| `tests/flair-phase5-timesketch.test.js` | 5 | importer contract, ID retention, facet flattening, null datetime, declared loss |
| `tests/flair-phase5-migrations.test.js` | 7 | v9/v3 shape, `CHECK` on completed exports, revision triggers, index use, idempotency, newer-schema refusal |
| `tests/flair-phase5-archive-safety.test.js` | 15 | traversal/absolute/UNC/ADS/device-name names, depth and byte ceilings, entry/total/ratio budgets, truncated vs bomb archives, short-write budget accounting |
| `tests/flair-phase5-ipc-hardening.test.js` | 10 | sender policy (empty allow-list, subframe, foreign sender, untrusted origin), fail-closed wiring in `main.js`, CSP strictness, no `eval` in the renderer |
| `tests/flair-phase5-recovery.test.js` | 7 | ENOSPC at first record / mid-part / mid-file, zero-byte short write, directory and rename failure, buffered hash and order equivalence, bigint slow path |
| `tests/flair-phase5-release.test.js` | 7 | SBOM cleanliness and committed-inventory drift, `--check` exit code, package verification on a complete tree, missing-resource failures, forbidden development material |
| `tests/flair-phase5-ipc-security.test.js` | 7 | destination validation, UNC/control/length refusal, traversal normalization, profile and projection allow-lists, registered channels, option smuggling |

Phase 5 files alone: **99 tests, all passing**.

Full suite: **376 tests, 362 pass, 7 fail, 7 skipped**. The seven failures are the
pre-existing environment-dependent ones (Hayabusa fixture normalization, five
timezone-dependent naive-timestamp tests, and the Windows shortcut/command-palette
test).

Three existing tests were updated for the new schema ceilings: Phase 1
`result.version` 2 → 3 (and asserts `case_state`), Phase 3 `MAX(version)` 8 → 9 (two
places), Phase 4's canonical migration list gains `[3, "phase5-case-state-revision"]`.

## 3. Coverage by requirement

The section title is kept for continuity; the table now records the closing state of the
items that were open when Phase 5 was first delivered.

| ID | Status | Reason |
|---|---|---|
| FLAIR-P5-009 | Delivered | Archive input hardening: budgets, name analysis, bounded inflation, link refusal (§1.11). |
| FLAIR-P5-010 | Delivered | IPC sender validation on every channel, strict CSP asserted by test (§1.12). Electron's own renderer sandbox is exercised by the packaging pass, not by this suite. |
| FLAIR-P5-011 | Delivered | Disk-full, short-write, open-failure and publish-failure injection with durable outcome assertions (§1.13). |
| FLAIR-P5-012 | **Partial** | Automated package verification and the qualification checklist are delivered (§1.15). NSIS installer, Authenticode signing, SmartScreen and install/upgrade scenarios need a Windows host and a certificate — see `docs/PHASE5_WINDOWS_QUALIFICATION.md`. |
| FLAIR-P5-013 | **Partial** | Harness delivered and measured at 100k and 1M events, with thresholds and a reproduce procedure (`docs/PHASE5_PERFORMANCE.md`). 10M and 50M runs need qualification hardware: 50M projects to ~52 GiB of output, which this VM cannot hold. |
| FLAIR-P5-014 | **Partial** | npm inventory automated and clean except one documented transitive item (`buffers@0.1.1`, no licence). Non-npm components inventoried with their pinning mechanism (`docs/THIRD_PARTY_COMPONENTS.md`). The audit of *signed artifact* contents still needs a signed build. |
| FLAIR-P5-016 | Deferred (by design) | DFIR-IRIS/Kuiper interchange: see `docs/PHASE5_INTERCHANGE.md`. No connector exists, so no case data can leave the machine. |

## 4. Files

New:

```
electron/export/contract.js
electron/export/schema-validator.js
electron/export/record-serializers.js
electron/export/partition-writer.js
electron/export/manifest.js
electron/export/redaction.js
electron/export/native-output-policy.js
electron/export/completeness.js
electron/export/stage3-exporter.js
electron/export/stage3-reader.js
electron/export/timesketch.js
electron/export/index.js
electron/export/schemas/{manifest,event,artifact,detection,analyst,coverage,case}-1.0.0.schema.json
electron/ipc/phase5-handlers.js
electron/security/archive-limits.js
electron/security/ipc-sender-guard.js
scripts/bench-export.js
scripts/generate-sbom.js
scripts/verify-windows-package.js
docs/SBOM.md
docs/sbom.cdx.json
docs/THIRD_PARTY_COMPONENTS.md
docs/PHASE5_PERFORMANCE.md
docs/PHASE5_WINDOWS_QUALIFICATION.md
tests/flair-phase5-{export,schema-validator,redaction,native-outputs,completeness,timesketch,migrations,ipc-security}.test.js
tests/flair-phase5-{archive-safety,ipc-hardening,recovery,release}.test.js
```

Modified:

```
electron/ipc/index.js                  register phase5 handlers
electron/preload.js                    6 phase5 methods
electron/cases/case-service.js         exportCase/cancelExport/exportStatus/listExports
electron/db/canonical-writer.js        bumpCaseRevision/caseRevision
electron/storage/metadata-migrations.js v9 phase5-export-ledger
electron/storage/analytics-migrations.js v3 phase5-case-state-revision
electron/main.js                       safeHandle applies the IPC sender guard
electron/analyzers/sigma/node-io-utils.js bounded archive extraction
electron/export/partition-writer.js    injectable fs, buffered writes, JSON fast path
electron/export/stage3-exporter.js     injectable fs, batch size, facet probe
WINDOWS.md                             native runtime prerequisite
tests/flair-phase1-foundation.test.js
tests/flair-phase3-memprocfs-{mount-leases,normalizer}.test.js
tests/flair-phase4-canonical-schema.test.js
```

## 5. Known limitations

- JSONL is written uncompressed; §9.2 does not yet define a compressed form, and
  compressing would change the per-file hashes the manifest records.
- `data/memory/*` partitions are not yet produced: Phase 3 writes memory records to
  the canonical event/artifact tables, and splitting them into memory-specific
  partitions is a Phase 6 concern.
- The exporter takes a read snapshot but does not block ingestion; a long export will
  report the revisions it *started* from, which is what the manifest records.
- `manifest.options.part_max_records` / `part_max_bytes` reflect the effective
  values, including caller overrides inside the IPC bounds.
- Export throughput was measured on Linux with an in-memory DuckDB; a file-backed 50M
  case is I/O bound and the projected figures in `PHASE5_PERFORMANCE.md` are projections,
  not results.
- The IPC sender guard trusts an origin allow-list resolved at runtime. A compromised
  main process can widen it; the guard defends against a compromised *renderer*, which is
  the threat it is written for.
- `buffers@0.1.1` (transitive via `unzipper` ← `exceljs`) ships without a declared
  licence or licence file. It is surfaced in `docs/SBOM.md` rather than allow-listed;
  removing it means replacing or pinning that chain and re-running the parser suite.
- Windows signing, NSIS installation and the upgrade scenarios are unverified; the
  checklist and commands are in `docs/PHASE5_WINDOWS_QUALIFICATION.md`.
