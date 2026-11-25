# Phase 3 implementation status

Date: 2026-11-23

Phase 3 implementation is substantially complete at the contract and synthetic-fixture level; release qualification remains open where real third-party builds, licensed signatures, symbols, or representative corpora are required. No third-party parser, memory engine, rule pack, proprietary scanner, or external Plaso runtime was downloaded or bundled.

## Consolidated integration pass — 2026-11-23

The requested `P3-004` through `P3-016` integration batch is implemented behind one versioned, offline profile boundary in [`qualification/phase3-tool-profiles-v1.json`](../qualification/phase3-tool-profiles-v1.json). The loader rejects duplicate/invalid profiles, missing governance, and any network-enabled entry ([`electron/tools/phase3-profile-catalog.js`](../electron/tools/phase3-profile-catalog.js)). “Implemented” below means the application contract, fail-closed route, persistence, UI, and synthetic tests exist. “Release gate” means a claim of compatibility still requires the named producer build and real fixtures.

| Task | Implemented finding | Release gate / caveat |
|---|---|---|
| `P3-004` | Profile-backed CSV import contracts for PECmd, MFTECmd, RECmd, EvtxECmd, AmcacheParser, AppCompatCacheParser, SrumECmd, JLECmd/LECmd; original and unmapped columns remain preserved. | Pin each executable and CSV schema; review each tool's current redistribution terms. FLAIR does not bundle or invoke these tools. |
| `P3-005` | Chainsaw v2 offline command plan uses argv arrays, `shell:false`, local rules and JSON output ([`phase3-command-plans.js`](../electron/tools/adapters/phase3-command-plans.js)). | Execute compatibility/timeout/cancellation tests against an approved exact v2 build and rules snapshot. Chainsaw v1 is deliberately unsupported. |
| `P3-007` | Volatility 3 command plan requires local symbols, a validated plugin identifier, JSON renderer, and no network. | Pin Volatility build/plugin schemas and symbol packs; legal approval is required for the Volatility Software License. Output redirection is a supervisor responsibility and is not yet a production adapter run. |
| `P3-008c` | Deterministic process-tree derivation and versioned orphan-parent, timestamp, unbacked-executable-region and remote-endpoint findings are persisted with explanations/evidence ([`memory-analytics.js`](../electron/memory/memory-analytics.js)). | Expand fixture corpus before enabling higher-confidence masquerading/WMI/port rules. Current remote endpoint rule is informational, not a malicious verdict. |
| `P3-008d` | Allowlisted recovered EVTX, Prefetch, LNK, Jump List and registry-candidate routing binds every route to preserved-root and source provenance ([`recovered-artifact-router.js`](../electron/memory/recovered-artifact-router.js)). | Parser queue execution and byte/address extraction records still require the MemProcFS recovery producer implementation; unknown types stay unsupported. |
| `P3-008e` | Managed memory YARA policy is disabled by default and requires analyst approval, local rules, SHA-256, licence, offline mode, timeout and match limit ([`memory-yara-policy.js`](../electron/memory/memory-yara-policy.js)). | Connect the approved plan to the MemProcFS lifecycle only after cancellation and address-level result fixtures pass. No rules ship with FLAIR. |
| `P3-008f` | Memory Investigation workspace exposes run selection, coverage, processes and explainable findings; scanner and memory views share [`ArtifactDetailPanel.jsx`](../src/components/ArtifactDetailPanel.jsx). | Hex view and one-click extraction pivots remain gated on safe recovered-byte APIs; the workspace does not invent unavailable bytes. |
| `P3-008g` | Legacy MemProcFS-Analyzer is an import-only attributed profile and cannot be submitted as a native run. | Real legacy CSV/JSON/XLSX fixture inventory is needed; XLSX is not accepted by the canonical profile importer yet. |
| `P3-010` | THOR JSON v2 and limited legacy CSV profiles are import-only; no binary or signatures are bundled. | Validate real vendor samples and commercial terms. Legacy CSV must not be represented as complete THOR coverage. |
| `P3-011` | Autorunsc CSV profile is available. “Registry Hunter” is deliberately `profile-only` and disabled. | Confirm which Registry Hunter producer/repository the project means before enabling it; XML and producer-specific Registry Hunter semantics remain unqualified. |
| `P3-012` | Reusable mapped/raw/provenance detail panel is used for scanner and memory records. | Registry/filesystem-specific renderers can extend the same primitive without changing provenance semantics. |
| `P3-013` | Triager profile records the seven documented collection categories and its external-tool boundary. | Qualify real Windows Velociraptor/UAC/Aralez layouts and produce the overlap report; Triager orchestrates tools whose licences and schemas remain separate. |
| `P3-014` | Triager processed packages are import-only and profile-discoverable; they do not depend on Triager's web/SQLite implementation. | Recursive package discovery, per-file malformed isolation and machine attribution need representative packages before release. |
| `P3-015` | bulk_extractor 2.2 plan uses a dedicated output directory, explicit scanner allowlist, offline execution, and forbids destructive `-Z`; TSV/DFXML are declared native formats. | Implement/qualify feature-file and DFXML normalization with offsets, disk quotas and cancellation against an approved Windows build. The generic canonical importer does not claim DFXML parsing. |
| `P3-016` | RegRipper 3 is import-only with text/TLN declared and custom-licence review required. | Add the TLN/text parser and parity corpus; transaction logs are not automatically replayed and no parity with RECmd/Juntei is claimed yet. |

Schema v7 persists profile-import attribution, memory findings and memory-recovered-artifact routing ([`metadata-migrations.js`](../electron/storage/metadata-migrations.js)). IPC is deliberately narrow ([`phase3-integration-handlers.js`](../electron/ipc/phase3-integration-handlers.js)); import-only and profile-only tools cannot reach the durable subprocess orchestrator.

### `FLAIR-P3-001` — parser parity benchmark (framework implemented; evidence matrix blocked)

- Added a versioned qualification manifest, benchmark runner and JSON result schema.
- Results measure counts, required-field coverage, timestamp validity/ambiguity, errors, duration and memory.
- Comparisons require the exact same source SHA-256.
- The current report detects that stored Juntei 1.0.0 contracts do not qualify the pinned Juntei 1.1.0 target.
- All 55 stored Juntei 1.0.0 CSV templates pass exact and column-order-independent contract recognition, but this is import-contract evidence, not parser parity.
- Real same-source Juntei/EZ/Plaso fixtures are absent, so all six artifact-family parity cells remain blocked.

### `FLAIR-P3-002` — canonical parser routing (safe current-baseline decision recorded)

- ADR-003 retains IRFlow direct parsing for EVTX, MFT and USN in the current baseline.
- Plaso remains an import route, not an automatically executed parser.
- Unqualified raw Prefetch/registry and broader artifact routes remain disabled.
- Juntei 1.1.0 and individual EZ tools cannot become canonical until their versioned same-source cells and licence gates pass.

### `FLAIR-P3-003` — selected Juntei integration (import-only path implemented; execution blocked)

- Analysts can select an existing Juntei output folder; renderer-supplied paths are rejected unless authorized by the folder picker.
- Discovery is bounded, skips symbolic links and accepts only CSV files matching an exact stored Juntei output contract.
- `manifest.csv` is schema-validated and its status/error coverage is summarized without executing its `Command` field.
- The analyst explicitly selects outputs. FLAIR hashes and copies each selected file into `native-imports/juntei/<package-id>/` before timeline import.
- The case records the source path, preserved path, SHA-256, package ID, template, reported producer version, contract state and audit event.
- UTF-16LE output headers, unknown CSV isolation, selection escape rejection and preserved-file provenance are tested.
- This does **not** invoke or bundle Juntei. The stored contracts target Juntei 1.0.0/main `ad90313`; Juntei 1.1.0 execution remains blocked on refreshed contracts, same-source qualification and RPL-1.5 legal review.

### `FLAIR-P3-008` — MemProcFS engine boundary (architecture accepted; package approval pending)

- ADR-004 pins the engineering target to MemProcFS `v5.19` on Windows x64 while keeping redistribution and execution blocked until the exact archive, full file inventory, hashes, signatures, notices and licence decision are approved.
- A non-executing package policy validates the exact release/platform, complete manifest inventory and every per-file SHA-256. Missing, extra, changed, duplicate, traversal and symbolic-link entries fail closed.
- The run-plan builder accepts only regular absolute memory/pagefile inputs and emits an argument array with a unique drive-letter input, forensic mode 4, offline symbols, Python disabled, YARA disabled and FLAIR-owned logging.
- Metadata schema v4 adds durable mount leases. Allocation skips Windows-occupied and active/stale letters, binds leases to case jobs, and refuses `A:`, `B:` and `C:`. Release requires confirmed drive absence.
- Orchestrator startup reconciliation releases absent mounts and quarantines a still-present mount as `stale`; stale letters cannot be reused automatically.
- A first-party native Windows host creates the engine suspended, assigns it to a Job Object with `KILL_ON_JOB_CLOSE`, then resumes it. The supervisor has an explicit `windows-job` mode whose cancellation terminates the host instead of relying on `taskkill`.
- A native Windows test compiles the source temporarily and verifies that a descendant cannot survive host termination. MemProcFS run plans require this mode and cannot fall back to ordinary process-tree supervision.
- The native helper also performs offline `WinVerifyTrust` verification without PowerShell or network retrieval. Its own executable is hashed against `flair.windows-bundle/1.0.0` before its verdict is trusted.
- Package PE files declare either `valid` or explicitly reviewed `unsigned` policy. Observed invalid signatures, hash changes and signature-policy mismatches block run-plan creation.
- The Windows bundle trust loader rejects architecture drift, unsafe paths, duplicate IDs and mutated helper bytes.
- Dokany qualification is pinned to `v2.2.0.1000` and checks `dokan2.dll`, `dokan2.sys`, exact file versions, offline signatures, the `Dokan2` service state and current token elevation without modifying the system.
- Readiness is fail-closed: `missing`, `version-mismatch`, `signature-failed`, `service-not-running`, and `service-query-denied` are distinct. Passing static checks yields only `ready-for-mount-test`, not production approval.
- A MemProcFS lifecycle controller now composes durable leasing, last-moment collision detection, mandatory Job Object launch, mount readiness, bounded forensic-completion observation, controlled termination, unmount confirmation and lease release.
- Synthetic lifecycle tests cover success, analyst cancellation, early engine exit, mount timeout, a surviving stale drive and attempts to bypass Job Object containment. A stale drive is quarantined rather than reused.
- `FLAIR-P3-008b-01` pins the MemProcFS v5.19 forensic boundary to upstream source-defined headers/envelopes for processes, modules, handles, network records and `general.json`. Completion requires documented progress `100`, five validated regular files and two unchanged observations.
- Raw CSV bytes are copied and SHA-256 re-verified before the lifecycle stops the engine. The preservation manifest retains observed headers and appended unknown columns; missing, reordered, truncated, linked or copy-mutated output fails closed.
- `FLAIR-P3-008b-02` adds metadata schema v5 and bounded streaming normalization for the four preserved CSVs. Stable image/run/source and record IDs, EPROCESS-aware process identity, typed address/port/time fields, raw/unmapped values and file/row locators are retained.
- PID-based module, handle and network links resolve only when exactly one process matches. Orphan and ambiguous joins, invalid timestamps and fallback addresses are explicit run coverage warnings. Cancellation removes partial typed/source rows and records a failed run.
- `FLAIR-P3-008b-03` adds schema v6 `memory_regions` and bounded forensic JSONL processing. Only pinned `GEN`/`vad` records become typed regions; range-size consistency, unique process linkage, VAD address, protection, type, mapped description, commit/page counts, raw fields and JSON line locators are preserved.
- Invalid VAD ranges are counted and excluded from trusted typed rows while their original bytes remain in the hash-verified `general.json`. Non-VAD general records are counted but deliberately ignored by this extractor.
- No MemProcFS, MemProcFS-Analyzer or Dokany bytes were downloaded, installed, bundled or executed. Actual execution remains blocked until the helper and engine package are built for the release architecture, entered into production manifests, and a bounded mount/unmount/crash matrix passes.

## Implemented and verified

### `FLAIR-P3-006` — Plaso storage qualification (partial)

- `electron/parsers/plaso.js` now has an explicit `SUPPORTED_PLASO_FORMATS` allowlist (`20230327`, `20260512`).
- A file that contains Plaso metadata but reports an unknown version fails with an unsupported-version error instead of being parsed opportunistically.
- The existing 20230327 end-to-end Plaso fixture still validates event joins, zlib data, EVTX bodies and canonical timestamps.
- The 20260512 entry reflects the inherited parser's documented supplied-image work and the same storage profile; a redistributable real-world regression fixture is still required before `FLAIR-P3-006` can be marked complete.

### `FLAIR-P3-009` — generic scanner result model/import wizard (substantially implemented)

- Metadata schema v3 adds `scanner_imports` and `scanner_records` with case/evidence/asset provenance.
- CSV/TSV and JSONL stream records; JSON documents are capped at 64 MiB and direct larger inputs to JSONL.
- The source file is hashed, copied under the case `native-imports` directory, re-hashed, made read-only where supported, and referenced by a record locator.
- Mapping covers record ID, type, timestamp, severity, title, message and category. All unused top-level source fields are retained in `unmapped_json`.
- Ambiguous local timestamps are preserved but not represented as UTC. Explicit offsets are normalized to UTC.
- Stable IDs include case, evidence, tool, source key and mapping identity. An identical completed import is reused.
- The renderer provides file inspection, suggested/manual mappings, import history, and a mapped/unmapped field viewer.

## Tests run

```text
node --test tests/flair-phase1-foundation.test.js tests/flair-phase2-orchestrator.test.js tests/flair-phase3-imports.test.js tests/plaso-parser.test.js
32 passed, 0 failed

pnpm run build:renderer
passed (existing main-chunk size warning remains)

node --test tests/flair-phase3-parser-parity.test.js tests/juntei-templates.test.js tests/flair-phase3-imports.test.js tests/plaso-parser.test.js
25 passed, 0 failed

node --test tests/flair-phase3-juntei-import.test.js tests/flair-phase3-parser-parity.test.js tests/juntei-templates.test.js
19 passed, 0 failed

node --test tests/flair-phase3-memprocfs-policy.test.js
6 passed, 0 failed

node --test tests/flair-phase3-memprocfs-mount-leases.test.js tests/flair-phase3-memprocfs-policy.test.js
12 passed, 0 failed

node --test tests/flair-phase3-windows-job-host.test.js tests/flair-phase3-memprocfs-mount-leases.test.js tests/flair-phase3-memprocfs-policy.test.js
15 passed, 0 failed

node --test tests/flair-phase3-windows-bundle-trust.test.js tests/flair-phase3-authenticode.test.js tests/flair-phase3-memprocfs-policy.test.js tests/flair-phase3-memprocfs-mount-leases.test.js tests/flair-phase3-windows-job-host.test.js
22 passed, 0 failed

node --test tests/flair-phase3-dokany-qualification.test.js tests/flair-phase3-windows-bundle-trust.test.js tests/flair-phase3-authenticode.test.js tests/flair-phase3-memprocfs-policy.test.js tests/flair-phase3-memprocfs-mount-leases.test.js tests/flair-phase3-windows-job-host.test.js
25 passed, 0 failed

node --test tests/flair-phase3-memprocfs-lifecycle.test.js tests/flair-phase3-dokany-qualification.test.js tests/flair-phase3-windows-bundle-trust.test.js tests/flair-phase3-authenticode.test.js tests/flair-phase3-memprocfs-policy.test.js tests/flair-phase3-memprocfs-mount-leases.test.js tests/flair-phase3-windows-job-host.test.js
31 passed, 0 failed

node --test tests/flair-phase3-memprocfs-output-contract.test.js tests/flair-phase3-memprocfs-lifecycle.test.js
13 passed, 0 failed

Phase 1-3 targeted regression suite before typed normalization
89 passed, 0 failed

node --test tests/flair-phase3-memprocfs-normalizer.test.js tests/flair-phase3-memprocfs-output-contract.test.js tests/flair-phase3-memprocfs-mount-leases.test.js
18 passed, 0 failed

Phase 1-3 targeted regression suite including typed normalization
95 passed, 0 failed

pnpm run benchmark:parser-parity
benchmark executed successfully; qualification state is blocked on declared evidence gaps
```

The Phase 3 tests cover source preservation, hashing, malformed JSONL isolation, stable/idempotent imports, unmapped fields, severity/timestamp normalization and unknown Plaso version refusal.

## Still open

- Complete `FLAIR-P3-001` with redistributable same-source IRFlow/Juntei/EZ/Plaso fixtures. Revise `FLAIR-P3-002` only if those results justify a parser switch.
- Complete `FLAIR-P3-003` execution only after Juntei 1.1.0 contract refresh, same-source fixtures and RPL approval. `P3-004` imports and the `P3-005` command-plan boundary are implemented, with release qualification gates listed above.
- Complete `FLAIR-P3-006` with redistributable old/new/malformed/truncated Plaso fixtures and measured large-file coverage.
- `FLAIR-P3-007` and `P3-008c` through `P3-008g` now have code contracts, analytics/policies, persistence and workspace surfaces. Actual release builds/manifests, real-output fixtures and isolated mount/unmount/crash/privilege tests remain release gates.
- `FLAIR-P3-010`, `P3-011`, `P3-014`, and `P3-016` profiles exist but still need the real vendor/sample schemas identified above. A declared profile must not be described as semantic qualification.
- `FLAIR-P3-012` is implemented. `P3-013` and `P3-015` have qualification contracts and safe boundaries, while real-corpus qualification remains open.
- Full packaged-Electron validation remains blocked by the pre-existing runtime smoke failure documented in Phase 2.

## Verified findings versus assumptions

Verified in code/tests: schema v3 scanner migration, schema v4 mount-lease migration/reconciliation, schema v5 typed memory migration, schema v6 VAD regions, immutable copy/hash verification, supported formats, field preservation, stable IDs, idempotency, timestamp behavior, renderer compilation, unknown Plaso rejection, synthetic MemProcFS completion stability, v5.19 header/envelope rejection, pre-unmount output preservation, typed core-memory normalization and VAD range validation.

Unverified: third-party output behavior beyond synthetic fixtures, production-scale scanner or memory imports, UTF-16 scanner exports, nested-field unmapped reconstruction, real 20260512 regression corpus redistribution, the exact MemProcFS v5.19 Windows archive/inventory/signatures, real v5.19 CSV bytes, live Dokany mount/unmount/crash behavior, and every remaining third-party licence/runtime decision.
