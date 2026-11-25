# FLAIR Stage 2 Implementation Plan

Status: Phase 3 contract implementation in progress, updated 2026-11-23. The consolidated `P3-004`–`P3-016` pass is code-complete where documented, but real-build/vendor-fixture qualification gates remain. This plan does not authorize acquisition, AI, reporting automation, or work outside the selected implementation phase. Current implementation status and remaining gates are tracked in [`docs/PHASE1_IMPLEMENTATION_STATUS.md`](docs/PHASE1_IMPLEMENTATION_STATUS.md), [`docs/PHASE2_IMPLEMENTATION_STATUS.md`](docs/PHASE2_IMPLEMENTATION_STATUS.md), and [`docs/PHASE3_IMPLEMENTATION_STATUS.md`](docs/PHASE3_IMPLEMENTATION_STATUS.md).

Companion documents:

- [`docs/FLAIR_ARCHITECTURE.md`](docs/FLAIR_ARCHITECTURE.md)
- [`docs/FLAIR_TOOL_INTEGRATION.md`](docs/FLAIR_TOOL_INTEGRATION.md)
- [`docs/FLAIR_DATA_MODEL.md`](docs/FLAIR_DATA_MODEL.md)

## 1. Baseline and objective

The target is a Windows-first, local/offline forensic case-processing and investigation application built by extending IRFlow Timeline Windows. The assessed upstream baseline is commit [`56017798bf5f539bdefb8be8c15f7a2dd61f1437`](https://github.com/Yamato-Security/irflow-timeline-windows/tree/56017798bf5f539bdefb8be8c15f7a2dd61f1437), version 1.0.16.

Do not begin feature implementation until the upstream adoption strategy is decided: vendor source, subtree/submodule, or fork history. The current FLAIR repository does not contain that source.

Stage 2 definition of done:

- analysts can create, reopen, relocate and archive multi-host cases;
- imported evidence is inventoried, hash-verifiable, read-only by policy and provenance-linked;
- compatible parsers/tools run through a durable, cancellable, recoverable orchestrator;
- native outputs are preserved and normalized records are searchable at scale;
- notes/findings/bookmarks survive reopen and link to stable records;
- complete processed data exports conform to `flair.stage3/1.0.0`;
- the application works with network access denied.

## 2. Delivery rules

- Every work item has a unique immutable task ID. Split work gets a suffix (`FLAIR-P2-005a`) without reusing IDs.
- “Done” includes tests, failure behaviour, provenance, documentation and migration impact.
- No tool is bundled until its exact version, hashes, licence decision and Windows matrix are recorded.
- One canonical parser/detector per artifact by default; cross-validation is explicit.
- New renderer features use domain IPC; no forensic processing logic in React.
- Native evidence and completed native outputs are never modified in place.

## 3. Phase 0 — Repository and decision foundation

Goal: make the assessed upstream source and governance reproducible before product work.

| ID | Task | Dependencies | Acceptance criteria |
|---|---|---|---|
| FLAIR-P0-001 | Choose upstream adoption/update strategy and pin baseline | None | ADR explains fork/subtree/vendor choice, update cadence, conflict policy and exact commit |
| FLAIR-P0-002 | Import upstream source without functional changes | P0-001 | Clean Windows x64 build/test matches upstream; provenance retained; no dependency version changes |
| FLAIR-P0-003 | Establish architecture decision record template and verified/assumed labelling | P0-001 | ADR template requires evidence paths, alternatives, security/licence/migration impact |
| FLAIR-P0-004 | Build third-party component and licence inventory | P0-001 | SBOM-style manifest lists code, binaries, rules, maps, fonts, licences, hashes and redistribution decision |
| FLAIR-P0-005 | Define supported Windows matrix | P0-002 | Windows 10/11 x64 minimums and ARM64 status documented; long-path and filesystem assumptions included |
| FLAIR-P0-006 | Create forensic fixture governance | P0-002 | Synthetic/licensed fixtures, expected hashes, chain-of-custody and sanitization rules documented |

Phase acceptance:

- Upstream tests pass on the supported Windows CI image.
- The FLAIR build is reproducible from documented inputs.
- No binary/ruleset with an unresolved redistribution decision ships.
- Current limitations from the architecture assessment remain visible in release docs.

## 4. Phase 1 — Case, storage and evidence foundation

Goal: replace the transient tab/session boundary with a durable case boundary while preserving existing investigation features.

| ID | Task | Dependencies | Acceptance criteria |
|---|---|---|---|
| FLAIR-P1-001 | Implement global case catalog design | P0-002 | Catalog can rebuild from workspaces; corrupt/missing entries do not lose case data |
| FLAIR-P1-002 | Implement case workspace creation/open/lock | P1-001 | Atomic create; single-writer lock; read-only fallback; case metadata validates before open |
| FLAIR-P1-003 | Add SQLite/DuckDB migration framework | P1-002 | Ordered transactional migrations, backup, downgrade refusal and recovery tests |
| FLAIR-P1-004 | Implement cases/assets/aliases metadata | P1-003 | Multi-host case works; alias merge/split is audited; no hostname-only automatic merge |
| FLAIR-P1-005 | Implement evidence collection/item manifest | P1-003 | Paths, stat data, artifact type, hashes, collection/asset links and discovery reason persist |
| FLAIR-P1-006 | Implement streaming hash and verification service | P1-005 | SHA-256 is cancellable, bounded-memory, resumable by whole item, and records changed/missing states |
| FLAIR-P1-007 | Implement relocation/missing-media workflow | P1-005 | Exact/file-ID/relative/hash matching works; changed evidence cannot be silently accepted |
| FLAIR-P1-008 | Wrap current imports with evidence/provenance context | P1-005 | EVTX/MFT/USN/CSV/XLSX/Plaso rows retain stable evidence/source IDs |
| FLAIR-P1-009 | Introduce routed case shell and Case Dashboard | P1-004 | Existing timeline still works; case switch releases handles/jobs; no case truth stored only in Zustand |
| FLAIR-P1-010 | Evidence & Artifact Explorer MVP | P1-005, P1-009 | Inventory facets, availability/hash status, discovery reasons and source path are visible |
| FLAIR-P1-011 | Network-offline forensic profile | P0-002 | Update/VT/download calls are disabled by default and network-denied integration test passes |

Phase acceptance:

- Create two cases, close/reopen, move one workspace and reconnect evidence from a changed drive letter.
- Existing timeline search, bookmarks, tags and analyzers remain usable inside a case.
- A test proves imports do not open original evidence for write.
- Case migration failure restores the pre-migration workspace.
- A missing external drive produces a clear degraded state without deleting records.

## 5. Phase 2 — Durable processing engine and core tools

Goal: create durable, reproducible processing with Hayabusa and Takajo as the first executable adapters.

| ID | Task | Dependencies | Acceptance criteria |
|---|---|---|---|
| FLAIR-P2-001 | Define adapter JSON/TypeScript contracts | P1-003 | Schema covers capabilities, platform, inputs/outputs, resources, preflight, validation and normalization |
| FLAIR-P2-002 | Implement durable job/dependency/attempt store | P1-003 | All required states/transitions enforced; attempt history immutable |
| FLAIR-P2-003 | Implement scheduler/resource tokens | P2-002 | CPU/memory/I/O/exclusive limits prevent conflicting heavy work; queue is deterministic |
| FLAIR-P2-004 | Implement subprocess supervisor | P2-002 | `shell:false`, hidden window, stdout/stderr capture, cancellation kills process tree, timeout policy |
| FLAIR-P2-005 | Implement startup recovery/reconciliation | P2-002 | Orphan `running` jobs become `interrupted`; staged/committed data is reconciled without duplication |
| FLAIR-P2-006 | Implement native-output catalog and immutability | P2-004 | Output hashes/validation required before completion; completed output modification is detected |
| FLAIR-P2-007 | Refactor existing Hayabusa path into adapter | P2-001, P2-004 | Existing options/results retained; tool/rules hashes and version captured; verbose JSONL preserved |
| FLAIR-P2-008 | Add Hayabusa normalization and source linking | P2-007, P1-008 | Every hit links to source event when resolvable; unresolved links report coverage, not disappear |
| FLAIR-P2-009 | Implement Takajo dependent adapter | P2-007 | Accepts only compatible Hayabusa JSONL; does not rescan EVTX; outputs catalogued/parsed |
| FLAIR-P2-010 | Processing Dashboard | P2-002 | Queue/state/progress/logs/errors/dependencies/retry/cancel visible; stale UI cannot mutate wrong case |
| FLAIR-P2-011 | Tool trust/settings UI | P2-001 | Shows path, version, hash, signer, licence status and last probe; analyst explicitly approves external tools |

Phase acceptance:

- Kill the application during a long job; reopen shows `interrupted`, preserves logs/partial outputs, and offers safe retry.
- Cancellation stops the complete process tree and never marks partial output complete.
- Same input/tool/rules/config yields stable normalized IDs and equivalent results.
- Hayabusa runs once and feeds both FLAIR normalization and Takajo.
- Offline execution performs no download/update.

## 6. Phase 3 — Windows artifact breadth, native memory analysis and scanner imports

Goal: extend artifact coverage after canonical-parser and licence decisions.

| ID | Task | Dependencies | Acceptance criteria |
|---|---|---|---|
| FLAIR-P3-001 | Build parser parity benchmark (IRFlow/Juntei/EZ/Plaso) | P1-008, P0-006 | Fixture matrix compares counts, fields, timestamps, errors, speed and memory per artifact |
| FLAIR-P3-002 | Decide canonical parser per artifact | P3-001, P0-004 | ADR for EVTX, MFT, USN, registry, Prefetch, Amcache, SRUM, LNK, Jump Lists, browser |
| FLAIR-P3-003 | Add selected Juntei adapter/import | P3-002, P2-001 | RPL legal gate recorded; manifest/output schemas validated; no duplicate automatic parsing |
| FLAIR-P3-004 | Add selected EZ Tools adapters/importers | P3-002 | Per-tool licence/version review; Unicode/long-path/output-schema tests |
| FLAIR-P3-005 | Add Chainsaw unique-capability adapter | P2-001 | Gap/SRUM/Shimcache use cases work; EVTX Sigma remains opt-in cross-validation |
| FLAIR-P3-006 | Qualify Plaso storage versions/import | P1-008 | Supported schema versions explicit; unknown versions fail safely; provenance retained |
| FLAIR-P3-007 | Volatility 3 managed external adapter | P2-001 | Offline symbols, plugin sets, JSON/CSV normalization, failure/timeout and VSL gate tested |
| FLAIR-P3-008 | Decide packaged memory engine and licence boundary | P0-004, P2-001 | ADR qualifies the exact MemProcFS executable package and optional C API; confirms source/distribution obligations, required DLLs/Dokany, dump types, privileges, crash isolation and no-Analyzer-script rule |
| FLAIR-P3-008a | Implement managed MemProcFS engine runner | P3-008, P2-004 | FLAIR directly invokes allowlisted `MemProcFS.exe` without PowerShell; validates package hashes/signature; read-only input, unique mount, progress, cancellation, job-object cleanup and crash recovery pass |
| FLAIR-P3-008b | Implement core memory extractors and normalization | P3-008a, P1-003 | OS/process/module/VAD/handle/network records stream into typed tables with stable IDs, address locators and coverage |
| FLAIR-P3-008b-01 | Pin and preserve MemProcFS forensic-output contract | P3-008a | v5.19 progress and core CSV headers are source-cited; completion requires stable validated outputs; raw outputs are copied before unmount with SHA-256 and unknown appended columns preserved |
| FLAIR-P3-008b-02 | Normalize preserved core MemProcFS records | P3-008b-01, P1-003 | Process, module, handle and network CSVs stream into typed metadata tables with stable IDs, EPROCESS-aware joins, UTC handling, file/row locators, coverage and unmapped fields |
| FLAIR-P3-008b-03 | Qualify and normalize MemProcFS VAD regions | P3-008b-02 | Pinned v5.19 forensic JSON records stream into `memory_regions`; address/size consistency, process linkage, protection/type/path, commit/page counts, raw fields and invalid/orphan coverage are preserved |
| FLAIR-P3-008c | Implement process tree and anomaly analytics | P3-008b | Independently implemented parent/child, count, user-context, WMI, path/name masquerading and suspicious-port rules are versioned, explainable and fixture-tested |
| FLAIR-P3-008d | Implement memory artifact recovery routing | P3-008b, P3-002 | Recovered EVTX/registry/Amcache/Shimcache/LNK/browser artifacts use canonical FLAIR parsers and preserve dump/address/extraction provenance; no EZ/Zircolite subprocess |
| FLAIR-P3-008e | Add optional managed YARA memory scanning | P3-008a, P0-004 | Use approved MemProcFS YARA capability/rules; bounded scanning, cancellation, hashes and match addresses; disabled unless analyst selects a ruleset |
| FLAIR-P3-008f | Add Memory Investigation workspace | P3-008b, P3-008c | Process tree, modules, regions, network, findings, coverage and hex/extraction pivots stay inside the FLAIR UI without an external viewer |
| FLAIR-P3-008g | Add legacy MemProcFS-Analyzer output importer | P3-009 | Prior CSV/XLSX/native outputs can be imported with tool attribution; importer is clearly secondary and never treated as a native run |
| FLAIR-P3-009 | Generic scanner result model/import wizard | P1-010 | CSV/JSON schema mapping, preserved native file, unmapped-field view and provenance |
| FLAIR-P3-010 | THOR result importer | P3-009 | Sample schemas/vendor terms validated; no THOR binary/signatures bundled |
| FLAIR-P3-011 | Autoruns/Registry Hunter/Persistence result imports | P3-009 | CSV/XML/JSON fixtures normalize; source/tool ambiguity is retained |
| FLAIR-P3-012 | Artifact viewers and reusable detail panels | P3-002 | Registry, execution, filesystem, memory and scanner records use shared table/detail primitives |
| FLAIR-P3-013 | Qualify Triager collection profiles and coverage | P1-005, P3-002 | Velociraptor/UAC/Aralez fixture layouts discover the expected evidence; overlap report identifies Triager-only coverage; no nested Triager parser execution |
| FLAIR-P3-014 | Add Triager processed-package importer | P3-009, P3-013 | Categorized CSV/log packages import with machine/tool/source attribution, malformed-file isolation and no dependency on Triager's SQLite/web schema |
| FLAIR-P3-015 | Qualify bulk_extractor optional adapter/importer | P2-001, P0-004 | Windows execution path or import-only fallback decided; feature/DFXML outputs preserve offsets; GPL/transitive licence, cancellation, disk growth and sensitive-data tests pass |
| FLAIR-P3-016 | RegRipper registry parity and importer | P3-002 | Selected plugins benchmarked against Juntei/RECmd with replayed-hive fixtures; textual/TLN output retains plugin identity; no automatic duplicate records |

Implementation checkpoint (2026-11-23): the consolidated code pass provides the versioned profile catalog, fail-closed managed command plans, profile-attributed canonical imports, schema v7 memory findings/recovery records, explainable memory analytics, opt-in YARA policy, Memory workspace, and reusable detail panel. This does **not** waive the acceptance criteria above. Exact third-party builds, real output corpora, legal approvals, bulk_extractor DFXML/feature normalization, RegRipper TLN/text normalization, Triager recursive-package qualification, Registry Hunter producer identification, and memory extraction/YARA execution remain explicit release gates. See [`docs/PHASE3_IMPLEMENTATION_STATUS.md`](docs/PHASE3_IMPLEMENTATION_STATUS.md) for the per-task split.

Phase acceptance:

- Each supported artifact has positive, malformed, truncated and unsupported-version fixtures.
- No artifact is automatically parsed by multiple tools unless an analyst selected cross-validation.
- All normalized records resolve to original evidence and native output.
- Memory analysis works without network and reports missing symbols as coverage gaps.
- Canonical memory processing launches only the pinned `MemProcFS.exe` engine; it launches no PowerShell, Analyzer script, EZ tool, Zircolite, ClamAV, Elasticsearch or external viewer.
- A malformed dump or native engine crash fails only its worker/job and cannot corrupt committed case data or terminate the renderer.
- KAPE, Velociraptor, UAC and Aralez fixture collections resolve to the same canonical artifact routes; importing a processed Triager package does not rerun its tools.
- bulk_extractor is disabled by default; selected scans preserve offsets and cannot exhaust configured scratch/disk budgets.
- RegRipper or an EZ registry parser can be selected for cross-validation without replacing or merging away the canonical Juntei observation.
- Proprietary/non-commercial tool bytes are absent from the distributable unless separately approved.

## 7. Phase 4 — Unified investigation and analyst workflow

Goal: turn imported/processed data into a coherent multi-host investigation without changing source evidence.

| ID | Task | Dependencies | Acceptance criteria |
|---|---|---|---|
| FLAIR-P4-001 | Implement canonical event/artifact/detection schema | P1-008, P2-008 | Schema from data-model doc, migrations, constraints and provenance checks pass |
| FLAIR-P4-002 | Add case-wide query service and keyset pagination | P4-001 | Multi-million row queries paginate/cancel; renderer cannot submit arbitrary SQL |
| FLAIR-P4-003 | Extend Timeline to cross-host/evidence facets | P4-002 | Asset/evidence/category/detection filters preserve stable selections and source links |
| FLAIR-P4-004 | Detection Explorer | P4-001 | Cross-tool hits remain distinct; rule/tool facets; pivot to supporting records/native hit |
| FLAIR-P4-005 | Persist process/lateral/persistence/ransomware results | P4-001 | Algorithm/version/parameters and evidence links survive reopen |
| FLAIR-P4-006 | Notes and findings service/UI | P1-004 | Revision history, severity/status/confidence, assignment, stable record links and audit |
| FLAIR-P4-007 | Case-wide bookmarks/tags migration | P4-001 | No dependency on tab rowid; existing imported session annotations can be mapped or reported |
| FLAIR-P4-008 | Correlation model and explainable groups | P4-001 | Correlations are versioned records; members/support are inspectable; no source deletion |
| FLAIR-P4-009 | Investigation activity/audit view | P4-006 | Evidence/job/export/analyst mutations are filterable and append-only |
| FLAIR-P4-010 | Accessibility/keyboard/large-grid UX pass | P4-003 | Keyboard paths, focus, contrast, reduced motion and screen-size tests meet defined standard |
| FLAIR-P4-011 | Native authentication/logon graph | P4-001, P4-002 | Account-host-session edges cover the qualified LogonTracer event set; every edge pivots to source EVTX; graph works without Neo4j/Elasticsearch and records algorithm version |

Phase acceptance:

- An analyst traces any detection/finding to original evidence, source record, job, tool version and native output in no more than three pivots.
- Cross-host timeline supports millions of records without loading all rows in renderer memory.
- Notes/findings/bookmarks persist through close/reopen, case relocation and export.
- Two tools matching one event display two hits and one shared supporting event.
- Authentication graph edges remain reproducible from canonical EVTX and require no separate graph server.

## 8. Phase 5 — Stage 3 export, integrity and release hardening

Goal: ship a complete, validated offline data handoff and harden the product.

| ID | Task | Dependencies | Acceptance criteria |
|---|---|---|---|
| FLAIR-P5-001 | Implement export snapshot service | P4-001 | Consistent case revision while live work continues; snapshot metadata recorded |
| FLAIR-P5-002 | Implement `flair.stage3/1.0.0` serializers/schemas | P5-001 | Every record validates; stable IDs and provenance resolve |
| FLAIR-P5-003 | Implement streaming partition writer | P5-002 | 250k/256 MiB thresholds, bounded memory, unknown timestamp partition, no truncation |
| FLAIR-P5-004 | Implement manifest/checksums/root hash | P5-003 | File/record counts and hashes verify; one-byte mutation fails validation |
| FLAIR-P5-005 | Implement completeness/coverage export | P2-005, P5-002 | Failed/skipped/unsupported/missing evidence appears in manifest and coverage records |
| FLAIR-P5-006 | Native-output inclusion/exclusion policy | P2-006, P5-002 | Excluded bytes still catalogued with hash/reason; included paths cannot escape export root |
| FLAIR-P5-007 | Redaction profile framework | P5-002 | Versioned, explicit, non-destructive redaction; output identifies every redaction |
| FLAIR-P5-008 | Reference Stage 3 validator/reader | P5-004 | Rejects unsupported major, validates hashes/schemas/references/counts, ignores unknown optional fields |
| FLAIR-P5-009 | Safe archive extraction hardening | P1-005 | Traversal, reparse/symlink, ADS/device names, bomb and count/size tests pass |
| FLAIR-P5-010 | IPC/security hardening | P1-009 | Sender/frame validation, runtime schemas, capability checks, CSP and hostile-renderer tests |
| FLAIR-P5-011 | Database/crash/disk-full recovery suite | P5-001 | No false-complete jobs/exports; backups and recovery paths verified |
| FLAIR-P5-012 | Windows installer/signing/upgrade qualification | P0-005 | Signed build if certificates available; clean install/upgrade/uninstall; data preserved |
| FLAIR-P5-013 | Performance qualification | P4-002, P5-003 | 1M/10M/50M benchmark report; minimum hardware and safe defaults documented |
| FLAIR-P5-014 | Final licence/SBOM/release audit | All tool tasks | Exact shipped artifacts match approvals/hashes/notices; no forbidden binary/ruleset included |
| FLAIR-P5-015 | Timesketch-compatible export projection | P5-002 | Versioned JSONL contains required message/datetime/timestamp description, retains FLAIR IDs, passes an import fixture and does not upload automatically |
| FLAIR-P5-016 | DFIR-IRIS/Kuiper interchange spike | P5-002 | Exact target versions and loss mapping documented; offline fixture export/import tested or integration explicitly deferred; external databases never become case truth |

Phase acceptance:

- Reference reader validates a multi-host export with events, artifacts, hits, notes, native outputs and explicit failures.
- Disk-full/cancel/crash never produces a valid-looking incomplete export.
- Network-denied end-to-end case workflow passes.
- Hostile evidence strings cannot execute script/HTML or escape output roots.
- Signed release upgrade preserves cases and can reopen the previous-version case after migration backup.
- Timesketch fixture import accepts the optional projection and resolves every projected row to its FLAIR source record.
- IRIS/Kuiper interchange is either version-pinned and fixture-tested or explicitly absent from the release; no connector silently transmits case data.

## 9. Test strategy

### 9.1 Unit

- discovery signatures/path rules and confidence reasons;
- stable ID canonicalization and timestamp handling;
- state-transition guards and retry attempt numbers;
- argv construction and redaction;
- output validators/normalizers;
- SQL query specifications and keyset cursors;
- manifest/root-hash and partition thresholds;
- archive path and size policies.

### 9.2 Contract

- IPC request/response/event schemas;
- adapter descriptor, preflight, progress and result schemas;
- Hayabusa-to-Takajo JSONL compatibility;
- each external output fixture to canonical records;
- SQLite/DuckDB batch/outbox reconciliation;
- Stage 3 schemas and reference-reader compatibility;
- Timesketch, IRIS and Kuiper projections have pinned target-version fixtures and documented lossy mappings.

### 9.3 Integration

- import real synthetic EVTX/MFT/USN/KAPE/VHDX/Plaso fixtures;
- case create/open/lock/relocate/archive/reopen;
- external drive missing/changed/reconnected;
- subprocess success/non-zero/hang/cancel/child process;
- crash at every commit boundary;
- offline symbols/rules/tool paths;
- long paths, Unicode, spaces, UNC and removable volumes.

### 9.4 Security

- malicious CSV formulas, HTML/script strings and oversized fields;
- archive traversal, symlink/reparse and decompression bombs;
- renderer attempts unauthorized IPC/path access/navigation;
- command injection payloads in filenames/options;
- tampered tools/rules/native outputs/evidence/exports;
- secrets in logs, argv and exports;
- update/VT/download denied in forensic profile.

### 9.5 Performance and soak

- 1M/10M/50M rows, wide schemas and high-cardinality filters;
- concurrent heavy job + grid query + hashing under resource budget;
- multi-hour tool run, cancellation and restart;
- export larger than available RAM;
- repeated open/close cases and worker-handle leak checks.

## 10. Risk register

| ID | Risk | Likelihood / impact | Mitigation / exit criterion |
|---|---|---|---|
| FLAIR-R-001 | Upstream changes rapidly; baseline drift | High / High | Pin commit, isolate adapters/domain layer, scheduled merge qualification |
| FLAIR-R-002 | Reciprocal/copyleft licences conflict with distribution | High / High | External-tool mode; counsel decision before bundle; SBOM gate |
| FLAIR-R-003 | Proprietary/non-commercial tools used in paid DFIR | Medium / Critical | Do not bundle; vendor/customer entitlement; import-only fallback |
| FLAIR-R-004 | Source schemas change across tool versions | High / High | Exact version allowlist, fixture contracts, safe unsupported-version failure |
| FLAIR-R-005 | Evidence mutated by a parser/tool | Low / Critical | Read-only handles/mounts/copies, pre/post hash, adapter assurance declaration |
| FLAIR-R-006 | SQLite/DuckDB inconsistency after crash | Medium / High | Outbox/import batch reconciliation and fault-injection tests |
| FLAIR-R-007 | Per-tab identity leaks into case records | Medium / High | Stable deterministic IDs; reject rowid-only provenance |
| FLAIR-R-008 | Tool fan-out overwhelms workstation | High / High | Weighted resource tokens, one-heavy default, disk preflight |
| FLAIR-R-009 | Huge imports/exports exhaust memory/disk | High / High | Streaming, batching, partitioning, quotas and disk headroom |
| FLAIR-R-010 | E01/raw/VHD support claimed prematurely | Medium / High | Explicit unsupported status until fixture/read-only qualification |
| FLAIR-R-011 | Memory analysis needs online symbols | High / Medium | Pre-seeded symbol packs and explicit coverage gaps; no silent downloads |
| FLAIR-R-012 | Malicious evidence exploits renderer/archive/parser | Medium / Critical | Treat all content as untrusted; sandbox/CSP/escaping/extraction guards/fuzzing |
| FLAIR-R-013 | AV/EDR quarantines forensic binaries/rules | High / Medium | Signed hashes, external-tool mode, transparent preflight/error recovery |
| FLAIR-R-014 | ARM64 tool availability is incomplete | High / Medium | Per-adapter architecture flags; x64 baseline; no emulation assumption |
| FLAIR-R-015 | Stage 3 consumer needs a different format | Medium / High | Versioned JSONL baseline, reference reader, optional additive Parquet later |
| FLAIR-R-016 | Scope expands into AI/acquisition/reporting | High / High | Stage gates; reject Stage 1/3/4 work from Stage 2 backlog |
| FLAIR-R-017 | Packaged MemProcFS engine or copied Analyzer logic creates incompatible AGPL/GPL obligations | High / Critical | Licence/packaging ADR before implementation; pin source and notices; independently implement FLAIR analytics; replace engine if terms conflict |
| FLAIR-R-018 | MemProcFS crash, stale mount or malformed dump destabilizes FLAIR | Medium / Critical | Windows Job Object, mount lease/reconciliation, watchdog, resource limits, staged commits and hostile fixture corpus |
| FLAIR-R-019 | “Internal” memory scope expands into rebuilding every Analyzer dependency | High / High | Fixed capability matrix; reuse canonical FLAIR parsers; exclude ELK/Excel/ClamAV/IPinfo/external viewers from MVP |
| FLAIR-R-020 | Running Triager inside FLAIR duplicates orchestration, detectors and case truth | High / High | Implement collection-profile compatibility and processed-output import only; route artifacts through FLAIR's canonical parser matrix |
| FLAIR-R-021 | Embedding Timesketch, IRIS, Kuiper or LogonTracer turns the desktop product into a server stack | High / High | Interoperate through versioned files/APIs; implement only needed local views; keep external services optional and separately administered |
| FLAIR-R-022 | bulk_extractor produces huge, highly sensitive feature sets | High / High | Explicit opt-in, scanner allowlist, resource/disk limits, sensitivity labels, selective export and offset-preserving streaming import |
| FLAIR-R-023 | External platform APIs and schemas drift | High / Medium | Pin target versions, contract fixtures, lossy-field reports and safe refusal for unknown major versions |

## 11. Release gates

### MVP gate

- Phases 0-2 complete.
- Case/evidence provenance, EVTX/MFT/USN/KAPE/VHDX/Plaso imports and Hayabusa/Takajo workflow pass.
- No unresolved Critical security or licence risk in shipped components.

### Investigator beta gate

- Phases 3-4 selected scope complete.
- Canonical parser decisions and multi-host investigation workflow validated by DFIR users.
- Recovery, offline and 10M-row tests pass.

### Stage 2 production gate

- Phase 5 complete.
- `flair.stage3/1.0.0` reference validation passes.
- Windows install/upgrade/signing, SBOM/licences, security review and 50M-row qualification complete.
- Known coverage gaps are visible in UI/export/release notes.

## 12. Explicit non-goals

- Evidence acquisition/live response, WELA configuration, live HollowsHunter/Moneta/PersistenceSniper execution.
- AI/LLM calls, embeddings, agents, automated investigation or cloud upload.
- Automated final forensic report generation.
- Central server, Elasticsearch, PostgreSQL or mandatory internet service.
- Automatic redistribution of third-party tools without legal approval.
- Silent deduplication of cross-tool evidence.

## 13. Concise technical summary

FLAIR should be an evolutionary restructure of IRFlow, not a rewrite. Reuse its DuckDB timeline engine, parsers, analyzers, workers, virtualized grid and Hayabusa integration. Introduce a transactional SQLite case/control plane, a case-wide DuckDB analytical plane, immutable native outputs, stable provenance IDs and a durable resource-aware orchestrator. Use one canonical processing pipeline per artifact, make Volatility 3, selected Zimmerman tools, RegRipper and bulk_extractor explicit optional adapters or cross-validation paths, and implement the useful LogonTracer-style authentication graph natively. Treat Timesketch, DFIR-IRIS and Kuiper as versioned interoperability targets rather than embedded server stacks. Block bundling until each exact binary/ruleset licence is approved. The production boundary is a complete, hashed, coverage-aware `flair.stage3/1.0.0` export that operates offline and resolves every record back to its source evidence and processing history.

