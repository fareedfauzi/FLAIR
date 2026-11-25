# FLAIR Architecture Assessment and Target Design

Status: planning baseline with implemented Phase 1–3 slices, updated 2026-11-23. Sections labelled verified describe the pinned source baseline; implemented additions are called out explicitly and do not imply third-party release qualification.

## 1. Evidence standard and scope

This assessment distinguishes:

- **Verified**: observed in source at the pinned revision or in an upstream project's source/licence.
- **Proposed**: the recommended FLAIR design; it does not exist yet.
- **Unverified**: an assumption that needs a spike, legal review, or Windows qualification.

Primary baseline: `Yamato-Security/irflow-timeline-windows` at commit [`56017798bf5f539bdefb8be8c15f7a2dd61f1437`](https://github.com/Yamato-Security/irflow-timeline-windows/tree/56017798bf5f539bdefb8be8c15f7a2dd61f1437), application version 1.0.16. The local FLAIR repository contains no application source at the time of this assessment.

The source review covered the Electron main/preload/IPC layers, React/Zustand renderer, imports and parsers, DuckDB adapter, workers, analyzers, packaging, tests, and third-party launch paths. README claims were accepted only when supported by source or tests.

## 2. Executive architecture finding

IRFlow is a capable single-workspace forensic timeline application, not a case-management platform. Its strongest reusable assets are:

- streaming and worker-based import;
- a DuckDB-backed, paginated timeline grid;
- direct EVTX, `$MFT`, `$J`, Plaso, VHDX and KAPE/triage ingestion;
- Hayabusa execution and result handling;
- process, lateral-movement, persistence, ransomware and NTFS analyses;
- hardened Electron defaults and an explicit preload API;
- bookmarks, tags, session recovery, exports and extensive tests.

FLAIR requires a **major domain-layer restructure but not a rewrite**. Keep the parsers, analyzers, DuckDB query engine, virtualized grid and worker patterns. Add case/evidence/provenance services, durable orchestration, tool adapters, migrations, case-scoped storage and a versioned export service. The renderer must call narrow domain APIs rather than own forensic workflows.

## 3. Verified current architecture

### 3.1 Runtime and packaging

- Electron main is `electron/main.js`; React 18 and Zustand render through Vite. Dependencies and Windows x64/ARM64 packaging are declared in [`package.json`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/package.json).
- `createWindow()` enables `contextIsolation`, disables Node integration, enables sandbox and web security, rejects renderer navigation, and denies child windows ([`electron/main.js#L478-L515`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/main.js#L478-L515)).
- The preload exposes a broad but explicit `window.tle` facade ([`electron/preload.js`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/preload.js)). IPC registration is split by concern in [`electron/ipc/index.js`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/ipc/index.js).
- `safeHandle()` normalizes IPC errors but does not itself validate the sender URL or schema ([`electron/main.js#L112-L124`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/main.js#L112-L124)). Individual handlers and `PathAuthorizer` provide partial input/path controls.
- The Windows packager bundles Hayabusa, rules, bmc-tools and embedded Python through [`scripts/bundle-windows-tools.cjs`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/scripts/bundle-windows-tools.cjs) and [`electron-builder.windows.cjs`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron-builder.windows.cjs).

### 3.2 Database and query layer

- **Verified**: the primary timeline engine is DuckDB, not SQLite. `TimelineDB` wraps `electron/db/duckdb` and creates per-tab `data`, `bookmarks`, `tags`, and `color_rules` tables ([`electron/db.js#L142-L230`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/db.js#L142-L230)).
- A better-sqlite3-shaped compatibility API translates legacy SQLite-flavoured queries to DuckDB ([`electron/db/duckdb/index.js`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/db/duckdb/index.js), [`electron/db/duckdb/sql.js`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/db/duckdb/sql.js)). A single DuckDB host thread serves the main process and workers through message ports ([`electron/db/duckdb/host.js`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/db/duckdb/host.js)).
- SQLite remains a dependency for some source-artifact readers and small caches/stores, including VirusTotal cache and AI-history SQLite snapshots. It is not the main timeline database.
- Per-tab databases are temporary analytical stores. There is no case schema, migration registry, evidence manifest, asset table, or durable processing ledger. Search and aggregation live in [`electron/db/query-store.js`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/db/query-store.js) and [`electron/db/timeline-analytics.js`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/db/timeline-analytics.js).

### 3.3 Import and background work

- Imports are serialized by an in-memory queue; index work is separately capped at two concurrent workers ([`electron/main.js#L200-L396`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/main.js#L200-L396)).
- `JobManager` runs Node worker threads with light/heavy budgets, keyed concurrency, progress, cancellation and hard termination ([`electron/jobs/job-manager.js#L8-L127`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/jobs/job-manager.js#L8-L127), [`#L175-L310`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/jobs/job-manager.js#L175-L310)). Jobs are in-memory and are not resumable after restart.
- Direct parsers exist for EVTX, MFT, USN, Plaso, CSV/TSV, XLSX and AI artifacts under [`electron/parsers`](https://github.com/Yamato-Security/irflow-timeline-windows/tree/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/parsers).
- Triage discovery classifies raw artifacts and KAPE/EZ-Tools CSVs using names plus bounded header probes ([`electron/parsers/triage.js#L51-L142`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/parsers/triage.js#L51-L142), [`#L187-L275`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/parsers/triage.js#L187-L275)).
- VHDX is parsed read-only in JavaScript and recognized artifacts are extracted to scratch; differencing chains are unsupported ([`electron/parsers/vhdx.js`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/parsers/vhdx.js), [`electron/parsers/vhdx-triage.js#L140-L322`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/parsers/vhdx-triage.js#L140-L322)). No verified E01 or raw-image reader exists.

### 3.4 Investigation UI

- The application is a single large `App.jsx` timeline workspace with menu, tabs, a virtual grid, details and modal analyzers ([`src/App.jsx#L3980-L4115`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/src/App.jsx#L3980-L4115)). It does not use a route-based case shell.
- Zustand stores tabs, grid interaction, UI state, confirmations and toasts under [`src/store`](https://github.com/Yamato-Security/irflow-timeline-windows/tree/56017798bf5f539bdefb8be8c15f7a2dd61f1437/src/store).
- Session save/autosave is versioned JSON with atomic replace and backup recovery ([`electron/utils/session-persistence.js`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/utils/session-persistence.js), [`electron/ipc/session-handlers.js#L435-L510`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/ipc/session-handlers.js#L435-L510)). A session references tabs and source paths; it is not a complete portable case.

## 4. Evidence-based feature gap matrix

| Feature | Existing implementation and source | Status | Reuse decision | Required FLAIR work |
|---|---|---:|---|---|
| Case management | No case entities found; `.tle` session persistence only | Missing | Replace domain model | Case catalog, per-case metadata, lifecycle, archive/relocate validation |
| Multi-host/assets | Host inference in triage/lateral movement | Partial | Extend | Durable `assets`, aliases, host-confidence and evidence associations |
| Evidence inventory | Triage discovery returns a transient manifest | Partial | Extend | Persist hashes, stat data, availability, source/acquisition metadata and verification history |
| EVTX import | `parsers/evtx.js`, import worker, `@ts-evtx/core` | Complete for direct timeline import | Reuse | Add evidence/provenance IDs, immutable native record reference and parser version |
| Hayabusa | External binary manager, command builder, scan runner, output parser, result store | Substantial | Extend | Convert to adapter contract; pin tool/rules hashes; case-scoped outputs and execution ledger |
| Takajo | Templates exist, but no Takajo executor was found | Missing execution | Add | Hayabusa JSONL compatibility contract, adapter, result parsers; do not duplicate Hayabusa scan |
| `$MFT` | `parsers/mft.js`, NTFS reader, ransomware/timestomp/ADS analyzers | Complete for supported layouts | Reuse | Normalize provenance; cross-link `$MFT` file reference numbers to `$J` and artifacts |
| `$J` / USN | `parsers/usn.js`, `analyzers/usn-journal.js` | Complete/advanced | Reuse | Persist path-resolution method and unresolved-parent coverage metrics |
| Plaso | `parsers/plaso.js` reads Plaso storage | Partial | Extend | Validate supported Plaso schema versions; import provenance and coverage; external generation remains separate |
| KAPE discovery | `parsers/triage.js`, triage worker/IPC/UI | Substantial | Reuse | Evidence manifest persistence, archive safety, host/collection review, no silent path caps |
| Velociraptor/UAC/Aralez collections | No verified first-class profiles in IRFlow | Missing | Add compatible profiles | Use Triager layouts as assessed evidence; route to FLAIR/Juntei canonical parsers rather than running a second orchestrator |
| VHDX | Direct read-only VHDX+NTFS artifact extraction | Partial | Extend | Preserve image/partition provenance; reject unsupported differencing/encrypted cases explicitly |
| E01/raw image | No implementation found | Missing | Add via adapter/spike | Prefer tested read-only extraction/mount path; never advertise native support before qualification |
| Memory dumps | No native memory engine found | Missing | Add internal subsystem | FLAIR-owned workflow/UI; directly supervise a pinned `MemProcFS.exe` package (or later its library API), never launch MemProcFS-Analyzer |
| Process tree | `analyzers/process-tree/index.js`, worker, React provider/components | Substantial | Reuse | Case/asset scope, stable source links, durable analyst decisions |
| Lateral movement | Multi-source detectors/graph/triage store | Substantial | Reuse | Asset identity service, provenance, case-wide persisted findings |
| Authentication graph | No dedicated case-wide logon graph | Partial | Add internal view | Derive account/host/session edges from canonical EVTX; use LogonTracer for parity without Neo4j runtime |
| Persistence | Rules, raw EVTX, KAPE, multi-source analysis | Substantial | Reuse | Consolidate with artifact parsers/scanner imports; store method and evidence links |
| Ransomware | `$MFT`/USN analytics and report export | Substantial | Reuse | Durable result model, algorithm version, reproducible parameters |
| Sigma/detections | Internal Sigma plus Hayabusa path; results link to source tab/row | Substantial | Extend | One canonical detection model, rule snapshots/hashes, cross-tool attribution |
| Search/filter | DuckDB pagination, filters, virtual grid, histogram/stacking | Complete | Reuse | Case-wide partitions/views, asset/evidence facets and query cancellation |
| Bookmarks/tags | Per-tab DuckDB tables | Partial | Extend | Case-stable record IDs, notes, findings, audit trail; migrate away from rowid-only identity |
| Notes/findings | Tags and analyzer-specific triage; no general finding entity | Missing | Add | Rich notes, manual findings, status, severity, evidence links and history |
| Export | Filtered CSV, reports, analyzer-specific packages | Partial | Extend | Implement the complete Stage 3 contract in `FLAIR_DATA_MODEL.md` |
| External platform interchange | CSV/JSONL/Plaso cover fragments; no Timesketch/IRIS/Kuiper contract | Partial | Add projections | Keep FLAIR authoritative; version each external mapping and require explicit transfer |
| Byte-level feature extraction | No bulk_extractor integration found | Missing | Optional adapter | Qualify Windows build/licence/performance; preserve byte offsets and treat output as sensitive supplemental evidence |
| Job orchestration | In-memory worker queue and Hayabusa subprocess runner | Partial | Extend/replace service | Durable states, dependencies, retry, recovery, logs, resource tokens and output validation |
| Migrations | No case schema/migration framework | Missing | Add | Transactional versioned migrations with backup and compatibility gates |

## 5. Constraints and technical debt

1. `App.jsx` is thousands of lines and coordinates import/analyzer/UI state. Adding case workflows there would increase coupling. Extract a routed application shell and feature modules before adding major screens.
2. The preload surface is very large and contains a stale “SQLite-backed” comment even though the runtime migrated to DuckDB. Treat comments/docs as non-authoritative and add generated IPC contract tests.
3. `safeHandle()` catches errors but does not enforce sender origin or runtime schemas. Add a central `secureHandle(channel, schema, capability, handler)` wrapper.
4. Per-tab `rowid` is not a durable forensic identifier. Closing/reimporting a tab can change identity. FLAIR IDs must derive from immutable case/evidence/source coordinates plus parser namespace/version.
5. Jobs and import queues disappear on crash. “Completed” currently means a worker returned, not that outputs are durably catalogued, hashed and transactionally committed.
6. Analyzer result stores are inconsistent: some are transient, some are separate DuckDB/SQLite files, and some live only in renderer state.
7. The current app includes optional network features (updates, VirusTotal, rule/tool download). FLAIR offline mode needs an explicit network policy that disables all outbound paths by default.
8. The current source has broad, mature tests, but the FLAIR case/evidence/export invariants do not exist.

### 5.1 Incomplete, duplicated and dead-code findings

- **Verified incomplete**: durable case entities, schema migrations, evidence hashes/manifests, resumable jobs, general notes/findings and complete case export are absent. Existing sessions, tabs and analyzer stores cover only parts of those needs.
- **Verified duplication/overlap**: IRFlow contains both an internal JavaScript Sigma path and an external Hayabusa path; third-party candidates add more EVTX detectors. The target design selects Hayabusa as the default EVTX detection pipeline and retains alternatives only for explicit cross-validation.
- **Verified duplication/overlap**: bookmarks/tags, Sigma triage, lateral-movement triage, AI-history findings and report packages use separate persistence shapes. FLAIR needs one case-wide analyst/provenance model with typed extensions.
- **Verified stale compatibility residue**: `electron/preload.js` still labels queries “SQLite-backed,” while `electron/db.js` and the DuckDB adapter show that the timeline engine has migrated. The better-sqlite3-shaped wrapper is intentional compatibility code, not proof of a SQLite timeline.
- **Not claimed**: no module is labelled dead solely because static search found no caller. Proving dead code requires build coverage, runtime feature tests and bundler analysis. Candidate legacy paths should be measured and removed only after upstream parity tests; this assessment does not invent a dead-code list.

## 6. Proposed FLAIR component architecture

```text
React renderer (untrusted presentation)
  | typed, schema-validated IPC commands/events
Electron main (composition + OS capability boundary)
  |-- Case Service
  |-- Evidence Service / Artifact Discovery
  |-- Orchestrator / Scheduler
  |-- Tool Registry + Adapters
  |-- Normalization / Provenance Service
  |-- Query Service
  |-- Notes / Findings Service
  `-- Export Service
        |
        | worker_threads / child_process.spawn(shell:false)
        v
Parser workers     Tool processes     Hash/export workers
        \               |               /
         +-------- case workspace -----+
                  metadata.sqlite
                  analytics.duckdb
                  evidence-manifest/
                  native-outputs/
                  logs/
                  exports/
```

### 6.1 Responsibility boundaries

| Component | Owns | Must not own |
|---|---|---|
| Case Service | create/open/archive/relocate, case lock, metadata DB migrations | parsing or UI state |
| Evidence Service | references, hashing, availability, read-only handles, discovery | executing arbitrary tools |
| Discovery | bounded probes, artifact candidates, confidence/reasons | claiming proof from extension alone |
| Orchestrator | durable DAG/jobs, state transitions, resource tokens, cancellation/retry | tool-specific arguments |
| Tool Adapter | capability declaration, preflight, safe argv, result validation/parser | generic scheduling or UI |
| Normalizer | canonical IDs, event/artifact/detection records, provenance | deleting native output |
| Query Service | prepared/validated case queries, pagination, cancellation | renderer-provided raw SQL |
| Notes/Findings | analyst content, links, revisions, audit | changing source records |
| Export Service | snapshot, partitioning, manifests, hashes, completeness | AI or external upload |

### 6.2 Proposed source layout

```text
electron/
  app/                 # composition root, lifecycle, secure IPC registration
  cases/               # catalog and case workspace services
  evidence/            # import, hashing, availability, discovery
  memory/              # internal dump engine bridge, extraction and memory-specific analytics
    engine/            # supervised MemProcFS package and optional later native ABI wrapper
    extractors/        # processes, modules, VADs, handles, network, registry and files
    analysis/          # FLAIR-owned rules/heuristics inspired by qualified requirements
  orchestrator/        # durable jobs, scheduler, recovery, resource policy
  tools/
    contracts/         # adapter schemas and validation
    adapters/          # one directory per executable/import-only format
  normalize/           # canonical transforms and provenance
  storage/             # SQLite metadata, DuckDB analytics, migrations
  exports/             # Stage 3 snapshot/export implementation
  workers/             # CPU/I/O work entry points
  ipc/                 # narrow feature handlers; no business logic
src/
  app/                 # route shell, case context, error boundaries
  features/
    cases/ evidence/ processing/ timeline/ artifacts/
    detections/ notes/ export/ settings/
  components/          # reusable grid, detail panel, primitives
  stores/              # ephemeral UI only
```

Existing parser/analyzer folders can be moved incrementally behind services; they need not be rewritten first.

The normative artifact-to-tool routing and ASCII workflow are maintained in [`FLAIR_TOOL_INTEGRATION.md#7-canonical-artifact-processing-workflow`](FLAIR_TOOL_INTEGRATION.md#7-canonical-artifact-processing-workflow). Architecture changes that alter a canonical parser must update that workflow and its qualification evidence in the same change.

## 7. Case and evidence design

Use a hybrid model:

- a small global SQLite catalog under application data for recent cases and user preferences;
- one case workspace with `metadata.sqlite` for transactional control-plane entities;
- one `analytics.duckdb` for high-volume events, artifacts and detection joins;
- immutable native outputs and logs on the filesystem, referenced and hashed by metadata.

SQLite is recommended for cases/jobs/notes because it provides simple transactions, constraints, migrations and WAL recovery for many small writes. DuckDB is recommended for large append/bulk analytical data and cross-source queries. The orchestrator is the single writer coordinating both: stage files/tables, validate, commit DuckDB batch, then commit metadata state and an outbox record. Recovery reconciles uncommitted staging batches and outbox entries. Do not attempt distributed two-phase commit.

Evidence defaults to **referenced in place**, not copied. Store canonical path, volume identity, file ID where available, size/times and hashes. Reopen uses ordered relocation matching: exact path -> volume serial/file ID -> user-selected root + relative path -> hash verification. Mark missing media without deleting metadata.

All parser/tool reads must use handles opened without write access where the platform permits. A read-only promise is not equivalent to a write blocker for every external tool; adapters must declare whether they can guarantee read-only behaviour and should run against a read-only mount or controlled copy when they cannot.

## 8. Disk-image support plan

| Format | Verified baseline | Stage 2 plan |
|---|---|---|
| VHDX | Direct parser supports fixed/dynamic standalone VHDX and NTFS extraction | Reuse; add partition/image provenance and explicit unsupported-state diagnostics |
| VHD | No verified reader | Spike Windows read-only mount and libyal/dfVFS-style extraction; import-only until qualified |
| E01 | No verified reader | Adapter to a redistributable, read-only library/tool after licence and corruption tests; no automatic mount driver dependency in MVP |
| raw/dd | No verified reader | Same extractor abstraction as E01; support GPT/MBR/NTFS only after fixture qualification |
| BitLocker/differencing/encrypted | Not supported by IRFlow | Detect and report; require analyst-supplied unlocked/extracted view in initial release |

Direct access is preferred for deterministic, least-privilege extraction. OS mounting is optional and must use read-only flags, capture mount metadata, and always unmount on cancellation/crash recovery. Extracted artifacts retain image ID, partition offset, filesystem path and source byte/range where the parser exposes it.

### 8.1 Internal memory-analysis subsystem

The requested target is **FLAIR-owned processing**, not an adapter that starts MemProcFS-Analyzer or PowerShell. A pinned `MemProcFS.exe` and its required runtime files may be packaged as the low-level engine. MemProcFS-Analyzer is verified to be a large PowerShell orchestration layer: it defines executable paths for MemProcFS, EvtxECmd, RECmd, YARA, Zircolite and other utilities ([`MemProcFS-Analyzer.ps1#L261-L310`](https://github.com/LETHAL-FORENSICS/MemProcFS-Analyzer/blob/b9cf0c0431dc146ccf735cd39a2593e5fa2a70fd/MemProcFS-Analyzer.ps1#L261-L310)); it then consumes MemProcFS forensic outputs such as `process.csv`, `net.csv`, timelines and `findevil.csv` ([`#L1723-L1842`](https://github.com/LETHAL-FORENSICS/MemProcFS-Analyzer/blob/b9cf0c0431dc146ccf735cd39a2593e5fa2a70fd/MemProcFS-Analyzer.ps1#L1723-L1842), [`#L2355-L2594`](https://github.com/LETHAL-FORENSICS/MemProcFS-Analyzer/blob/b9cf0c0431dc146ccf735cd39a2593e5fa2a70fd/MemProcFS-Analyzer.ps1#L2355-L2594)). Copying that orchestration would preserve its dependency sprawl rather than create an internal capability.

The proposed boundary is:

1. The MVP uses FLAIR's subprocess supervisor to invoke the exact packaged `MemProcFS.exe` with an argument array (`shell:false`), hidden window, isolated job object, captured logs and a FLAIR-assigned mount/output location. The upstream Analyzer demonstrates the required `-device`, optional `-pagefile0`, `-forensic`, logging and YARA switches ([`MemProcFS-Analyzer.ps1#L1246-L1430`](https://github.com/LETHAL-FORENSICS/MemProcFS-Analyzer/blob/b9cf0c0431dc146ccf735cd39a2593e5fa2a70fd/MemProcFS-Analyzer.ps1#L1246-L1430)). FLAIR must build arguments itself and must not execute the script's command strings.
2. The engine opens raw physical-memory and supported Windows crash dumps read-only, optionally associates pagefiles, and exposes system identity, processes, modules, VADs, handles, network state, registry, services, users, files, timeline records and engine findings. If the executable workflow requires Dokany and a drive letter, FLAIR allocates a collision-free mount, records it, restricts access, monitors forensic progress, copies selected outputs into the job's immutable native-output directory and guarantees unmount/process-tree cleanup on success, failure, cancellation and restart recovery.
3. FLAIR implements normalization, process trees, unusual parent/child and user-context checks, path/name masquerading, suspicious-port checks, injected-region presentation and coverage reporting in its own TypeScript/native modules. These are versioned FLAIR algorithms, not shell translations. Analyzer examples of parent/child and name-distance logic are evidence for requirements, not permission to copy code ([`MemProcFS-Analyzer.ps1#L3640-L4112`](https://github.com/LETHAL-FORENSICS/MemProcFS-Analyzer/blob/b9cf0c0431dc146ccf735cd39a2593e5fa2a70fd/MemProcFS-Analyzer.ps1#L3640-L4112)).
4. EVTX, Amcache, Shimcache, registry, LNK and browser artifacts recovered from memory are handed to FLAIR's canonical artifact parsers. The memory subsystem must not launch EvtxECmd, RECmd, AmcacheParser, Zircolite, Elasticsearch, ClamAV or Timeline Explorer.
5. YARA is an optional internal scanning capability only after its engine and every rule pack pass separate licence, provenance and performance gates. GeoIP enrichment is disabled in the offline profile and must never send recovered addresses to a service without explicit analyst action.

This is not a promise to reimplement the MemProcFS decoding engine from scratch. The feasible MVP includes and directly supervises a reviewed MemProcFS executable package. A later hardening/performance iteration may replace the mount workflow with `vmmdll.h`/`vmm.dll`, because MemProcFS exposes the same engine through a native C/C++ API ([MemProcFS C API](https://github.com/ufrisk/MemProcFS/wiki/API_C)). MemProcFS and MemProcFS-Analyzer are AGPL-3.0 and GPL-3.0 respectively, so distribution and source-obligation decisions are release blockers. If those terms are incompatible with FLAIR's chosen distribution, the engine boundary must be replaced with a legally compatible library; the FLAIR-owned data contracts and analytics remain unchanged.

Memory jobs are first-class durable jobs. They record image/pagefile hashes, engine build/hash, symbol source/hash, enabled modules, rules/allowlists, output coverage, native crash details and deterministic record counts. Raw memory and extracted secrets are never copied into logs. Symbol lookup is cache-only in the forensic profile; a missing symbol produces an explicit coverage gap.

## 9. Durable job lifecycle

Required states: `pending`, `queued`, `running`, `completed`, `failed`, `cancelled`, `interrupted`, `skipped`.

Allowed transitions:

```text
pending -> queued | skipped | cancelled
queued -> running | cancelled | skipped
running -> completed | failed | cancelled | interrupted
failed -> queued (explicit retry with incremented attempt)
interrupted -> queued | cancelled | skipped
completed/cancelled/skipped -> terminal
```

On startup, any persisted `running` job whose process lease is absent becomes `interrupted`. A job reaches `completed` only after exit-code policy, expected outputs, output hashes, parser validation and database commit all succeed. Tool exit 0 alone is insufficient.

Resource policy uses weighted tokens: CPU, memory, disk I/O and exclusive resources. Defaults should permit one heavy tool plus light hashing/query work, configurable per workstation. Disk-space preflight includes estimated native output, scratch, database growth and export headroom.

## 10. UI architecture

Recommended navigation:

1. Case Dashboard
2. Evidence & Artifacts (combined inventory/explorer)
3. Processing
4. Timeline
5. Detections
6. Notes & Findings
7. Export
8. Settings

Keep the existing virtual grid, detail panel, timeline filtering and analyzer views. Put case/asset/evidence facets above the grid and use reusable record-detail sections. Evidence and artifact browsing belong in one section with raw/parsed tabs; separate screens would duplicate navigation.

Use route-level lazy loading and feature error boundaries. Zustand stores only ephemeral presentation state; case truth comes from the main-process services. Use Plus Jakarta Sans and JetBrains Mono locally packaged, dark surfaces, restrained yellow, subtle borders and resizable panels. Never render imported HTML as active content; reports and artifact strings require escaping and strict CSP.

## 11. Security, reliability and integrity requirements

- Central IPC schema validation, sender-frame validation and per-channel capability checks.
- `child_process.spawn(executable, argv, { shell: false, windowsHide: true })`; no command strings; canonicalize and authorize every path.
- Tool allowlist keyed by adapter ID and verified binary hash; record Authenticode status when available.
- Safe archive extraction: reject traversal, absolute paths, ADS/device names, symlinks/reparse escapes, decompression bombs and size/count limits.
- SHA-256 for evidence/native outputs/exports; optional faster hash only as additional metadata.
- Original evidence never mutated; native tool output is append-only after completion.
- Database backups before migration; `PRAGMA integrity_check` for SQLite and DuckDB reopen/checkpoint validation.
- Local crash reporter only; updates, VirusTotal and downloads disabled by default in forensic/offline profile.
- Renderer CSP blocks remote scripts, inline execution and arbitrary navigation.
- Structured append-only audit events for case/evidence/job/export/analyst mutations.
- Redact secrets from logs and argv displays; store full argv locally only when it cannot contain credentials.

## 12. Verified versus unverified conclusions

Verified:

- IRFlow is DuckDB-backed at the pinned revision.
- Core imports/analyzers and Hayabusa integration are real source implementations with tests, not UI-only placeholders.
- There is no FLAIR-style case model or durable orchestration ledger.
- VHDX direct extraction exists; E01/raw/VHD support does not.
- The current Electron window has strong baseline isolation settings.

Unverified until implementation spikes:

- throughput and file-size limits on target investigator hardware;
- E01/raw/VHD extraction or mount choices and redistribution terms;
- Windows ARM64 availability for every proposed tool;
- legal acceptability of bundling reciprocal/copyleft/non-commercial tools;
- stable schemas for proprietary scanner outputs;
- exact migration path from future user-created IRFlow sessions to FLAIR cases.

## 13. Implemented Phase 3 integration slice

The consolidated Phase 3 tool layer now has three hard-separated paths:

```text
                         +--> managed external plan --> trust/hash approval --> durable supervisor
Selected profile --------+--> import-only -----------> preserve/hash --------> canonical records
                         +--> profile-only ----------> blocked with reason

MemProcFS typed run --> process/VAD/network joins --> versioned findings --> Memory workspace
                    +--> recovered artifact route --> preserved-root check --> canonical parser queue
                    +--> optional YARA policy ------> explicit local rules; disabled by default
```

The profile catalog and validator are implemented in [`qualification/phase3-tool-profiles-v1.json`](../qualification/phase3-tool-profiles-v1.json) and [`electron/tools/phase3-profile-catalog.js`](../electron/tools/phase3-profile-catalog.js). Schema v7 stores profile attribution, explainable memory findings, and recovered-artifact routing. The UI consumes only narrow case-service/IPC methods and uses one provenance-aware detail component for scanner and memory artifacts ([`electron/ipc/phase3-integration-handlers.js`](../electron/ipc/phase3-integration-handlers.js), [`src/components/ArtifactDetailPanel.jsx`](../src/components/ArtifactDetailPanel.jsx)).

This slice does not broaden trust: no profile downloads a tool, rules, symbols, or signatures; import-only tools cannot reach process execution; unknown recovered file types remain unsupported; and a profile contract is not evidence that a producer version has passed real-corpus qualification. The exact task-by-task implementation/release-gate split is maintained in [`PHASE3_IMPLEMENTATION_STATUS.md`](PHASE3_IMPLEMENTATION_STATUS.md).

