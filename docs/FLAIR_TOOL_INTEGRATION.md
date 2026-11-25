# FLAIR Third-Party Tool Integration Assessment

Status: planning baseline, 2026-11-22. Integration classifications apply to the pinned source revisions below, not future releases. No binary was executed or installed during this assessment.

## 1. Classification and legal warning

Classifications:

- **Ready**: CLI, Windows build/input/output and an integration path are verified; legal approval may still be required.
- **Feasible**: technically suitable but needs parser, packaging, privilege or compatibility work.
- **Import-only**: FLAIR should ingest existing output rather than execute the tool.
- **Investigate**: Windows/runtime/output stability needs a spike.
- **Blocked**: licence, redistribution, commercial-use or architectural constraints prevent default integration.

“Open source” does not mean “safe to bundle.” AGPL/GPL/RPL/Commons Clause, rule licences, model/signature packs and proprietary EULAs must be reviewed independently. The recommendation is an installer-neutral tool registry: built-in open adapters, analyst-supplied executable locations by default, and a separately approved distribution manifest for any bundled binaries.

## 2. Standard adapter contract

Every executable or import-only integration implements the following conceptual interface:

```ts
interface ToolAdapter {
  descriptor(): {
    id: string; name: string; adapterVersion: string;
    execution: "direct" | "import-only";
    platforms: Array<{ os: "win32"; arch: "x64" | "arm64" | "x86" }>;
    inputKinds: string[]; outputKinds: string[];
    resourceClass: "light" | "cpu" | "memory" | "io" | "exclusive";
    requiresElevation: boolean; redistribution: "approved" | "external" | "blocked";
  };
  discoverInstallation(): Candidate[];
  probe(candidate): ToolIdentity; // version, SHA-256, signer, capabilities
  preflight(ctx): PreflightResult;
  buildInvocation(ctx): { executable: string; argv: string[]; cwd: string; env: Record<string,string> };
  parseProgress(line): Progress | null;
  validateResult(ctx): ValidationResult;
  enumerateOutputs(ctx): NativeOutput[];
  normalize(ctx): AsyncIterable<NormalizedRecord>;
}
```

Invocations use `spawn` with `shell:false`; adapters never concatenate analyst-controlled command strings. Inputs are evidence IDs resolved by the Evidence Service, and outputs are forced into a fresh job directory. Capture executable/rules hashes, version output, argv, environment allowlist, timestamps, exit code, stdout/stderr and output hashes.

## 3. Core tools

### 3.1 Hayabusa

| Field | Assessment |
|---|---|
| Purpose | Sigma-based Windows EVTX threat hunting and DFIR timelines |
| Windows | Native x64/x86/ARM64 release jobs are present; current pinned crate is 4.4.0 |
| Execution | Direct Rust CLI |
| Inputs | EVTX file/directory; current source also contains VHDX catalog support |
| Outputs | CSV, JSON, JSONL, HTML report and metrics/search command outputs |
| Dependencies | Standalone release plus rules/config; build requires Rust |
| Licence | AGPL-3.0; bundled rules also carry Detection Rule License terms |
| Integration | Extend existing IRFlow adapter |
| Priority | Core |
| Feasibility | **Ready technically; redistribution requires legal approval** |

Evidence: Hayabusa at [`3a1767eace5f5dd06a75970a6b945de03eeee1d9`](https://github.com/Yamato-Security/hayabusa/tree/3a1767eace5f5dd06a75970a6b945de03eeee1d9); CLI/output code in [`src/main.rs`](https://github.com/Yamato-Security/hayabusa/blob/3a1767eace5f5dd06a75970a6b945de03eeee1d9/src/main.rs) and [`src/timeline`](https://github.com/Yamato-Security/hayabusa/tree/3a1767eace5f5dd06a75970a6b945de03eeee1d9/src/timeline); licence in [`LICENSE.txt`](https://github.com/Yamato-Security/hayabusa/blob/3a1767eace5f5dd06a75970a6b945de03eeee1d9/LICENSE.txt). IRFlow already builds version-aware v4 `dfir-timeline` argv without a shell ([`command-builder.js#L31-L100`](https://github.com/Yamato-Security/irflow-timeline-windows/blob/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/analyzers/sigma/evtx-scanner/command-builder.js#L31-L100)) and has scan, progress, output parsing and persistence modules in [`electron/analyzers/sigma/evtx-scanner`](https://github.com/Yamato-Security/irflow-timeline-windows/tree/56017798bf5f539bdefb8be8c15f7a2dd61f1437/electron/analyzers/sigma/evtx-scanner).

FLAIR decision: preserve this single EVTX detection pipeline. Store verbose JSONL as the stable Takajo handoff and normalize detections separately. Pin Hayabusa and rule-set hashes per execution; do not silently update rules in offline cases.

### 3.2 Takajo

| Field | Assessment |
|---|---|
| Purpose | Post-process Hayabusa results: indicators, metrics, focused timelines, process trees, reports |
| Windows | Native Nim executable; Windows use is documented |
| Execution | Direct CLI after Hayabusa |
| Inputs | Hayabusa JSONL file or directory; some split commands accept CSV |
| Outputs | CSV/TXT/JSON and HTML/report database assets; current changelog documents DuckDB default for HTML report/server |
| Dependencies | Standalone release or Nim 2.2.4+ and Nim packages |
| Licence | AGPL-3.0 |
| Integration | Dependent adapter consuming the exact Hayabusa JSONL native output |
| Priority | Core, after Hayabusa |
| Feasibility | **Feasible; contract-test every supported Hayabusa version/profile** |

Evidence: pinned [`6f6197433a5a8b600d440cc6bf6898e42a9a49be`](https://github.com/Yamato-Security/takajo/tree/6f6197433a5a8b600d440cc6bf6898e42a9a49be); package/dependencies in [`takajo.nimble`](https://github.com/Yamato-Security/takajo/blob/6f6197433a5a8b600d440cc6bf6898e42a9a49be/takajo.nimble); `automagic` consumes a Hayabusa JSONL timeline and emits multiple reports ([`src/takajopkg/automagic.nim`](https://github.com/Yamato-Security/takajo/blob/6f6197433a5a8b600d440cc6bf6898e42a9a49be/src/takajopkg/automagic.nim)); input contract in [`website/docs/commands/automation.md`](https://github.com/Yamato-Security/takajo/blob/6f6197433a5a8b600d440cc6bf6898e42a9a49be/website/docs/commands/automation.md); licence in [`LICENSE.txt`](https://github.com/Yamato-Security/takajo/blob/6f6197433a5a8b600d440cc6bf6898e42a9a49be/LICENSE.txt).

FLAIR must not re-run Hayabusa for Takajo. Model Takajo jobs as children of a successful compatible Hayabusa JSONL job.

### 3.3 Chainsaw

| Field | Assessment |
|---|---|
| Purpose | EVTX search/Sigma hunt; Shimcache+Amcache timeline; event-log gap analysis; SRUM analysis; MFT dump/search |
| Windows | Native Windows release workflow |
| Execution | Direct Rust CLI |
| Inputs | EVTX/JSON/XML; Sigma and Chainsaw rules; SYSTEM/Amcache hives; SRUDB+SOFTWARE; MFT |
| Outputs | Table, CSV, JSON/log formats depending on command |
| Dependencies | Standalone binary; external Sigma rules/mappings for Sigma mode |
| Licence | GPL-3.0; rules/mappings may have separate terms |
| Integration | Adapter for unique artifact functions; avoid duplicate default EVTX Sigma scan |
| Priority | Extended |
| Feasibility | **Ready technically; external executable by default pending GPL review** |

Evidence: pinned v2.18.0 [`76a4d6f2e4d7fd3614686abf2db6817f50776467`](https://github.com/WithSecureOpenSource/chainsaw/tree/76a4d6f2e4d7fd3614686abf2db6817f50776467); capabilities/CLI in [`README.md`](https://github.com/WithSecureOpenSource/chainsaw/blob/76a4d6f2e4d7fd3614686abf2db6817f50776467/README.md), source commands in [`src`](https://github.com/WithSecureOpenSource/chainsaw/tree/76a4d6f2e4d7fd3614686abf2db6817f50776467/src), GPL in [`LICENCE`](https://github.com/WithSecureOpenSource/chainsaw/blob/76a4d6f2e4d7fd3614686abf2db6817f50776467/LICENCE).

Default policy: Hayabusa owns EVTX Sigma. Offer Chainsaw for analyst-selected cross-validation, gap analysis, SRUM or Shimcache/Amcache only where it adds distinct evidence.

### 3.4 APT-Hunter

| Field | Assessment |
|---|---|
| Purpose | Rule/statistics-based EVTX compromise assessment with timelines and reports |
| Windows | Python-compatible on Windows; not a native standalone binary by default |
| Execution | Python CLI/web application |
| Inputs | EVTX folder/files and its rule sets |
| Outputs | XLSX, CSV/Timesketch-ready reports, dedicated report files; optional web/LLM features |
| Dependencies | Python plus `evtx`, pandas, numpy, openpyxl and web/LLM packages |
| Licence | GPL-3.0 |
| Integration | Import existing CSV/XLSX first; direct execution only in a managed offline Python environment |
| Priority | Extended/optional |
| Feasibility | **Import-only recommended for MVP** |

Evidence: pinned [`e7e5ec2d574822712140c36ce2267494302584fb`](https://github.com/ahmedkhlief/APT-Hunter/tree/e7e5ec2d574822712140c36ce2267494302584fb); CLI in [`APT-Hunter.py`](https://github.com/ahmedkhlief/APT-Hunter/blob/e7e5ec2d574822712140c36ce2267494302584fb/APT-Hunter.py); runtime in [`requirements.txt`](https://github.com/ahmedkhlief/APT-Hunter/blob/e7e5ec2d574822712140c36ce2267494302584fb/requirements.txt); GPL in [`LICENSE`](https://github.com/ahmedkhlief/APT-Hunter/blob/e7e5ec2d574822712140c36ce2267494302584fb/LICENSE). Its new optional LLM/web paths are explicitly out of Stage 2 and must not be invoked.

### 3.5 Juntei

| Field | Assessment |
|---|---|
| Purpose | Broad Windows artifact parser with auto-discovery and timeline output |
| Windows | Native x64 release workflow; source claims Windows/Linux/macOS without mount/elevation for supported VHDX path |
| Execution | Direct Rust CLI |
| Inputs | KAPE/triage folders, VHDX, registry hives, NTFS artifacts, Prefetch, SRUM, LNK/Jump Lists, browser, mail and other artifacts |
| Outputs | CSV, JSON, JSONL, SIEM JSONL, manifests/logs |
| Dependencies | Standalone binary; artifact-specific Rust dependencies |
| Licence | Reciprocal Public License 1.5; legal implications are material |
| Integration | High-value direct adapter or import of its manifest/results |
| Priority | Core candidate for Windows artifacts |
| Feasibility | **Technically ready; bundling blocked pending RPL legal review** |

Evidence: pinned v1.1.0 [`c6377419fa7b839e616500da43002176aeaef626`](https://github.com/Yamato-Security/juntei/tree/c6377419fa7b839e616500da43002176aeaef626); 42-artifact inventory and auto-parse/VHDX claims in [`README.md`](https://github.com/Yamato-Security/juntei/blob/c6377419fa7b839e616500da43002176aeaef626/README.md); orchestration/manifest implementation in [`src/auto_parse.rs`](https://github.com/Yamato-Security/juntei/blob/c6377419fa7b839e616500da43002176aeaef626/src/auto_parse.rs); RPL in [`LICENSE`](https://github.com/Yamato-Security/juntei/blob/c6377419fa7b839e616500da43002176aeaef626/LICENSE).

Implementation status (2026-11-23): FLAIR has an explicit **import-only** Juntei package path in [`electron/imports/juntei-package-importer.js`](../electron/imports/juntei-package-importer.js). It validates stored CSV contracts and `manifest.csv`, preserves selected outputs with SHA-256 and provenance, and never executes manifest commands or a Juntei binary. The stored contracts still identify Juntei 1.0.0/main `ad90313`; therefore output compatibility with the pinned 1.1.0 target is reported as unqualified until the contracts and same-source fixtures are refreshed. Invocation and redistribution remain disabled.

This overlaps heavily with IRFlow direct MFT/USN/KAPE/VHDX parsing and Eric Zimmerman tools. The recommended sequence is a parity benchmark, then select one canonical parser per artifact. Preserve cross-validation as an explicit analyst action, not an automatic duplicate pipeline.

### 3.6 WELA

| Field | Assessment |
|---|---|
| Purpose | Audit and configure Windows event-log/audit settings and assess rule coverage |
| Windows | Windows PowerShell, live-system oriented |
| Execution | PowerShell commands (`audit-settings`, `audit-filesize`, `configure`, `configure-sacl`, `update-rules`) |
| Inputs | Current Windows event-log/audit configuration and Sigma rules |
| Outputs | CSV audits and MITRE Navigator JSON |
| Dependencies | PowerShell, Windows APIs/tools, privileges for some commands |
| Licence | MIT |
| Integration | Import audit outputs only in Stage 2 |
| Priority | Optional |
| Feasibility | **Import-only; execution is acquisition/configuration and out of scope** |

Evidence: pinned [`83cfa9d659d9f4520b840d2613b76007cb4b91b0`](https://github.com/Yamato-Security/WELA/tree/83cfa9d659d9f4520b840d2613b76007cb4b91b0); live audit/config implementation in [`WELA.ps1`](https://github.com/Yamato-Security/WELA/blob/83cfa9d659d9f4520b840d2613b76007cb4b91b0/WELA.ps1); MIT in [`LICENSE`](https://github.com/Yamato-Security/WELA/blob/83cfa9d659d9f4520b840d2613b76007cb4b91b0/LICENSE).

## 4. Extended Windows tools

| Tool | Purpose / verified inputs and outputs | Windows/dependencies | Licence caveat | Recommended integration and feasibility |
|---|---|---|---|---|
| Eric Zimmerman tools | Per-artifact parsers (EVTX, MFT/USN, Prefetch, Amcache, Registry, LNK, Jump Lists, ShellBags, SRUM, etc.); commonly CSV | Native .NET Windows executables; each tool/version has its own package | Do not assume one suite-wide licence; verify each repository/binary and maps/batch files | Import KAPE/EZ CSV is already partly supported by IRFlow; add tool-specific adapters only after selecting canonical parsers. **Feasible** |
| Volatility 3 | RAM framework; Windows plugins; `TreeGrid` renderers can support text/CSV/SQLite/JSON in callers | Python 3.8+; Windows symbols may be downloaded/cached unless pre-seeded | Custom Volatility Software License 1.0, not OSI-standard; symbols/plugins separate | Analyst-supplied managed Python environment, pre-seeded offline symbols, one job per plugin group. **Feasible, investigate licence/offline symbols** |
| MemProcFS-Analyzer | Automated Windows memory workflow over raw/crash dumps; PowerShell orchestrates MemProcFS output and many other tools | Upstream uses PowerShell, admin, Dokany, MemProcFS, ClamAV, .NET, Python and auto-installed tools | Analyzer is GPL-3.0; MemProcFS is AGPL-3.0; every optional engine/rule pack has separate terms | **Reimplement the useful workflow inside FLAIR**; do not launch the Analyzer script. Include and supervise pinned `MemProcFS.exe` as the decoding engine, then use FLAIR-owned normalization, analytics and UI |
| THOR / THOR Lite | IOC/YARA scanner; THOR Lite has filesystem/process/autoruns subset and JSON/syslog outputs | Proprietary precompiled Windows/Linux/macOS; licensing and signatures | THOR Lite forbids some third-party/paid-engagement uses; proprietary redistribution; full THOR licence required for broader modules | User-supplied output importer first. **Blocked for bundling without vendor agreement** |
| HollowsHunter | Live multi-process PE-sieve memory implant scanning/dumping; JSON summary source exists | Native Windows, typically elevation; live endpoint only | BSD-2-Clause; PE-sieve/components must also be checked | Stage 1/live response, not offline dump processing. Import JSON if supplied. **Import-only in Stage 2** |
| Moneta | Live user-mode memory IOC scanner/dumper | Native Windows C++; live process access | GPL-3.0 | Out of scope for acquired memory dumps; import console/log only if available. **Import-only/optional** |
| Autoruns/Autorunsc | Live or offline-Windows autostart inventory; CSV, TSV or XML; `-z` offline system | Native Windows; optional signature/VT features | Proprietary Sysinternals terms explicitly prohibit third-party redistribution | Allow user-selected `autorunsc.exe` or import CSV/XML; disable VT upload by default. **Feasible external, bundling blocked** |
| Registry Hunter (“RegHunter”) | Velociraptor VQL rules for live, collected hives and dead-disk registry hunting; raw JSON via CLI | Requires Velociraptor and artifact definition; not a standalone FLAIR parser | MIT for Registry Hunter, separate Velociraptor terms | Import Velociraptor result JSON or execute only through a user-managed Velociraptor. **Import-only recommended** |
| PersistenceSniper | Live PowerShell persistence hunting | Windows PowerShell; normally live/remoting | Commons Clause condition forbids selling the software; not open source under OSI definition | Commercial DFIR use/bundling risk and live scope. **Blocked for default integration; import-only if customer supplies results** |
| Plaso/log2timeline | Broad super-timeline extraction from files/directories/images; writes Plaso storage, consumed by `psort` | Python and many native forensic dependencies; Docker is documented for Windows hosts | Apache-2.0, but dependencies have separate licences | IRFlow already imports Plaso; retain import path, add schema/version qualification. External generation initially. **Ready import-only; direct execution later** |
| Triager | Orchestration and investigation platform for KAPE, Velociraptor, UAC and Aralez collections; produces categorized CSV and a per-case SQLite/FTS workspace | Python 3.10+, web backend and approximately 208 MB of bundled parsers/rules at the assessed commit | Triager code is MIT; bundled executables, mappings and rules retain separate terms and are not covered merely by the root licence | **Compatibility/import source, not a nested canonical runner**. Adopt qualified collection profiles and import processed packages; do not duplicate its web console/database or automatically run its full parser fan-out |

Source evidence:

- Volatility 3 pinned [`77ff0b1932d77527f850c8ced01d85805ea7bf97`](https://github.com/volatilityfoundation/volatility3/tree/77ff0b1932d77527f850c8ced01d85805ea7bf97), quick start in [`README.md`](https://github.com/volatilityfoundation/volatility3/blob/77ff0b1932d77527f850c8ced01d85805ea7bf97/README.md), VSL in [`LICENSE.txt`](https://github.com/volatilityfoundation/volatility3/blob/77ff0b1932d77527f850c8ced01d85805ea7bf97/LICENSE.txt).
- MemProcFS-Analyzer pinned [`b9cf0c0431dc146ccf735cd39a2593e5fa2a70fd`](https://github.com/LETHAL-FORENSICS/MemProcFS-Analyzer/tree/b9cf0c0431dc146ccf735cd39a2593e5fa2a70fd), workflow/dependencies in [`README.md`](https://github.com/LETHAL-FORENSICS/MemProcFS-Analyzer/blob/b9cf0c0431dc146ccf735cd39a2593e5fa2a70fd/README.md), GPL in [`LICENSE`](https://github.com/LETHAL-FORENSICS/MemProcFS-Analyzer/blob/b9cf0c0431dc146ccf735cd39a2593e5fa2a70fd/LICENSE).
- MemProcFS exposes a native C/C++ API through `vmmdll.h` and `vmm.dll` ([official API documentation](https://github.com/ufrisk/MemProcFS/wiki/API_C)); its repository is AGPL-3.0 ([official repository/licence](https://github.com/ufrisk/MemProcFS)). ADR-004 now pins the engineering target to `v5.19` on Windows x64 and defines a complete per-file manifest/hash gate. The exact release archive, Authenticode state and redistribution decision remain unapproved, so no engine bytes are bundled or executable yet.

### 4.1 Native MemProcFS-Analyzer capability plan

“Inside FLAIR” means FLAIR owns the job lifecycle, configuration, UI, normalized models, heuristics and export. It does **not** run `MemProcFS-Analyzer.ps1` or PowerShell. The approved exception is a pinned, packaged `MemProcFS.exe` engine invoked directly by FLAIR's supervisor. The MVP may use its mounted forensic filesystem; a later native-library bridge can remove the mount requirement.

| Upstream capability | Verified source of capability | FLAIR implementation decision |
|---|---|---|
| Dump/crash/pagefile decoding, compressed memory, Windows structures | MemProcFS engine, not the Analyzer script | Package and directly supervise pinned `MemProcFS.exe`; evaluate its C API as a later mount-free optimization; do not rewrite the decoder |
| Process/module/network/registry/filesystem records and engine `FindEvil` | MemProcFS forensic/VFS outputs consumed by the script | Extract typed records directly through the engine API/VFS calls, normalize into FLAIR tables and preserve engine finding attribution |
| Process tree and call chain | Analyzer post-processing over process data | Implement as a FLAIR analysis module using stable memory process identities |
| Unusual parents, process counts/users, WMI parent anomalies | Analyzer heuristics/config | Specify, test and implement independent versioned FLAIR rules; record rule version and rationale |
| Path/name masquerading and edit distance | Analyzer post-processing | Implement independently in FLAIR with explicit normalization and false-positive tests |
| YARA | Separate YARA engine and rule packs | Optional internal scanner with independent engine/rule licences, hashes and analyst-selected rules |
| EVTX/Amcache/Shimcache/registry/LNK/browser artifacts | MemProcFS extraction plus EvtxECmd/EZ tools/other utilities | Extract bytes through the memory engine, then route them to FLAIR's canonical parsers; do not duplicate or invoke upstream utilities |
| Sigma detection | Zircolite over extracted EVTX | Route recovered EVTX into the existing Hayabusa pipeline once; retain memory provenance |
| ClamAV, Elasticsearch/Kibana, Excel, Timeline Explorer, IPinfo | External products/services | Excluded from the internal memory MVP; FLAIR search/grid/export replaces presentation features |
| Secure archive | 7-Zip orchestration | Use the case native-output/export services and their encryption policy; do not copy the password convention |

Managed engine requirements:

- only the main-process memory service may start the allowlisted engine; no renderer-selected executable, switches, drive letter or arbitrary VFS path;
- read-only image handles and pre/post evidence verification;
- bounded streaming, cancellation, watchdog, Windows Job Object and complete engine process-tree termination;
- executable version/hash/signature probe before opening evidence; validate all required DLL/runtime hashes;
- collision-free mount allocation and guaranteed unmount/reconciliation after crashes;
- network denied; symbols come only from an analyst-approved cache;
- image, pagefile, engine, symbol, configuration and rules hashes in provenance;
- a legacy MemProcFS-Analyzer output importer may remain for prior cases, but it is not the primary processing path.

Licence gate: directly porting or adapting GPL-3.0 Analyzer code creates GPL obligations; linking/distributing AGPL-3.0 MemProcFS also requires a product-level compatibility decision. The plan therefore treats upstream source as behavioral evidence and requires an explicit legal/packaging ADR before code reuse. This document is technical planning, not legal advice.

Current implementation status: [`ADR-004-MEMPROCFS-ENGINE-BOUNDARY.md`](ADR-004-MEMPROCFS-ENGINE-BOUNDARY.md) records the engine boundary. Package/hash/signature policy, release-manifest trust bootstrap, durable mount leasing and the first-party native Job Object host are implemented and tested; MemProcFS plans cannot fall back to ordinary supervision. Authenticode is checked offline by a helper whose own hash must match the Windows bundle manifest. This remains a prerequisite control, not a completed runner. Execution is blocked until architecture-specific helper/engine builds are entered into production manifests and Dokany behavior is qualified.

Dokany qualification now pins `v2.2.0.1000` and read-only checks the exact library/driver versions, offline signatures, `Dokan2` service state and token elevation. The checker never installs or changes the driver. Passing these static checks means only `ready-for-mount-test`; MemProcFS execution remains blocked until isolated non-elevated/elevated mount, unmount, cancellation and crash-cleanup tests pass.

The mount lifecycle state machine is implemented independently of the real engine. It requires a durable drive lease and Job Object plan, waits for explicit mount and forensic-completion signals, terminates the contained engine, and confirms drive disappearance before releasing the letter. Crashes that leave a drive present produce a quarantined stale lease. Current tests use synthetic probes/supervisors; no claim of real MemProcFS/Dokany compatibility is made yet.

The completion signal is no longer an unspecified callback. [`qualification/memprocfs-output-contract-v5.19.json`](../qualification/memprocfs-output-contract-v5.19.json) pins the upstream v5.19 `process.csv`, `modules.csv`, `handles.csv`, `net.csv`, and forensic `general.json` sources to source paths and blob hashes. [`electron/memory/memprocfs-output-contract.js`](../electron/memory/memprocfs-output-contract.js) requires documented progress `100`, validates regular newline-complete files and their CSV/JSON envelope, observes an unchanged size/mtime snapshot twice, and then copies the raw files before unmount. The copy is re-hashed, made read-only where supported, and described by `flair.memprocfs-preserved-output/1.0.0`; appended unknown fields and their bytes are retained. A missing, reordered, truncated, linked or hash-mutated output fails closed.

`FLAIR-P3-008b-02` now streams a valid preserved package into typed SQLite control/evidence tables through [`electron/memory/memprocfs-normalizer.js`](../electron/memory/memprocfs-normalizer.js). It creates stable memory image/run/source identities and typed process, module, handle and network rows. Process identity is `EPROCESS`-anchored; PID joins are never silently treated as unique. Source paths, row numbers, complete raw values and appended fields remain queryable, while coverage records orphans, ambiguity and invalid values. This is synthetic-fixture verified and does not yet qualify real v5.19 output or enable the engine.

`FLAIR-P3-008b-03` extends that normalizer with bounded JSONL processing and schema v6 `memory_regions`. It imports only v5.19 `GEN`/`vad` records, validates that `end - start + 1` equals the declared size, and retains VAD object address, process link, protection, region type, mapped description, commit charge, page count and original JSON. Invalid ranges are counted and left in the preserved native file rather than inserted as trusted typed facts.

## Phase 3 consolidated tool boundary

The machine-readable source of truth is [`qualification/phase3-tool-profiles-v1.json`](../qualification/phase3-tool-profiles-v1.json). Profiles are one of:

- `managed-external`: FLAIR may build a reviewed argv plan for an analyst-approved exact executable hash. Chainsaw v2, Volatility 3, and bulk_extractor are the only entries in this batch.
- `import-only`: FLAIR accepts previously produced files but cannot start the producer. This covers EZ Tools, MemProcFS-Analyzer legacy output, THOR, Autorunsc, Triager packages, and RegRipper.
- `profile-only`: a placeholder contract that cannot import or execute. Registry Hunter stays here because the producer identity is not verified.

The catalog validation and lookup code is [`electron/tools/phase3-profile-catalog.js`](../electron/tools/phase3-profile-catalog.js); managed command construction is isolated in [`electron/tools/adapters/phase3-command-plans.js`](../electron/tools/adapters/phase3-command-plans.js). Every plan uses an executable plus an argv array, `shell:false`, absolute paths, and `network:false`. Import-only/profile-only entries fail before command construction.

```text
Evidence / prior tool output
  |
  +-- EVTX directory --------> Chainsaw v2 plan -----> JSON/JSONL --+
  |                                                                 |
  +-- Memory image ----------> MemProcFS native ----> typed memory --+--> provenance/detail panels
  |        |                       |                    |             |
  |        +--> Volatility 3 plan -+--> plugin JSON ---+             +--> findings and pivots
  |                                +--> recovered files --> allowlisted canonical parsers
  |                                +--> optional YARA (explicit local rules only)
  |
  +-- Windows artifact ------> EZ Tools (outside FLAIR) --> profile CSV ----+
  +-- Scanner output --------> THOR / Autorunsc ----------> profile files --+--> canonical scanner records
  +-- Triage package --------> Triager (outside FLAIR) ---> categories -----+
  +-- Registry hives --------> RegRipper (outside FLAIR) -> text/TLN gate --+
  +-- Disk/image ------------> bulk_extractor plan -------> feature/DFXML gate
```

Verified code behavior:

- Profile imports preserve the original source via the existing canonical importer, retain unmapped fields, and add a `tool_profile_imports` qualification record ([`tool-profile-importer.js`](../electron/imports/tool-profile-importer.js), [`scanner-result-importer.js`](../electron/imports/scanner-result-importer.js)).
- The UI exposes enabled profiles in Scanner Imports. A disabled `profile-only` entry communicates the Registry Hunter block rather than guessing ([`CaseShell.jsx`](../src/app/CaseShell.jsx)).
- Chainsaw requires local rules and JSON output. Volatility requires a local symbol directory and validated plugin identifier. bulk_extractor accepts only simple scanner names and never emits destructive `-Z` ([command-plan tests](../tests/flair-phase3-integration-batch.test.js)).
- MemProcFS-Analyzer legacy data is never recorded as a MemProcFS native analysis run. Its producer identity remains visible in the profile import record.

Unverified/release-gated assumptions:

- EZ Tools frequently append CSV columns, but each selected tool/build still needs a fixture and licence review; FLAIR does not redistribute those binaries.
- THOR JSON v2 is the intended complete interchange; the legacy CSV profile is limited and must not be presented as complete scan coverage. THOR binaries and signatures are proprietary and are never bundled.
- Autorunsc CSV is the implemented interchange. VirusTotal switches must not be used in the offline profile. XML is not qualified by this implementation.
- Triager is treated as a collector/orchestrator. Its nested KAPE, Velociraptor, UAC, Aralez, and other tool outputs retain their own licences and schemas. The seven category names are a discovery contract, not evidence that every category exists in every package.
- bulk_extractor feature rows and DFXML still require real v2.2 fixtures, disk-growth/cancellation testing, and a GPL/transitive packaging decision before its command plan becomes a runnable adapter.
- RegRipper's textual/TLN plugin output needs exact-commit fixtures and parity measurement against Juntei/RECmd. Transaction logs are not assumed to have been replayed.

Authoritative upstream references used for these boundaries: [Chainsaw](https://github.com/WithSecureLabs/chainsaw), [Volatility 3](https://github.com/volatilityfoundation/volatility3), [Triager](https://github.com/cristianzsh/triager), [bulk_extractor](https://github.com/simsong/bulk_extractor), [RegRipper 3.0](https://github.com/keydet89/RegRipper3.0), [Microsoft Autoruns](https://learn.microsoft.com/sysinternals/downloads/autoruns), [THOR manual](https://www.nextron-systems.com/wp-content/uploads/2024/01/THOR_Manual.pdf), and [Eric Zimmerman tools](https://ericzimmerman.github.io/#!index.md).

### 4.2 Triager compatibility decision

Triager overlaps with the intended FLAIR product boundary rather than filling one narrow parser gap. Verified source findings:

- it accepts KAPE, Velociraptor, UAC and Aralez-style collections through embedded or custom path profiles;
- it launches many parser executables and, for EVTX, runs Hayabusa, APT-Hunter, Chainsaw and EvtxECmd in one workflow;
- it organizes results as categorized CSV files;
- its web layer imports machine CSVs into per-case SQLite tables with FTS indexes and adds case management, findings, AI and reporting;
- the assessed checkout contains 9,594 files and about 208 MB, largely because parsers and rules are stored under `tools/`.

FLAIR should not invoke the full Triager runner as a child orchestrator. That would create nested progress and cancellation, duplicate case truth, automatically run overlapping detectors and weaken per-tool provenance. The useful integration is:

1. qualify compatible collection-layout profiles for Velociraptor, UAC and Aralez in FLAIR's evidence-discovery service;
2. add a Triager processed-package importer that preserves original CSV paths, tool labels and logs;
3. compare Triager-only artifact coverage against Juntei and FLAIR before adopting a parser capability;
4. reuse MIT code only after attribution and focused review; never copy bundled executables or rules under the assumption that the root MIT licence covers them;
5. keep Triager's web console, SQLite schema, AI path, updater and reporting implementation outside the FLAIR runtime.

### 4.3 Additional platforms and specialized analyzers

| Project | Verified role and dependencies | FLAIR decision |
|---|---|---|
| Timesketch | Apache-2.0 collaborative timeline server. Its maintained deployment uses Linux/Docker with Timesketch web/workers, PostgreSQL, OpenSearch, Redis and Nginx; it imports Plaso, CSV and JSONL | **Interoperability target, not embedded runtime.** Provide an optional Timesketch-compatible JSONL projection and later an explicitly configured API upload connector. FLAIR remains authoritative for evidence/provenance |
| Volatility 3 | Python memory-forensics framework with plugin-based results and offline-symbol considerations; custom Volatility Software License 1.0 | Already planned as an **optional managed cross-validation adapter** beside the canonical MemProcFS workflow. Never automatically run both engines; preserve plugin, layer, symbol and renderer provenance |
| DFIR-IRIS | LGPL-3.0 collaborative incident-response/case-management platform. Current v3 architecture is a Docker stack with Flask workers, PostgreSQL, RabbitMQ, Nginx and SvelteKit and exposes an API | **External case-management integration only.** Map selected FLAIR findings, IOCs, assets and evidence references to an IRIS exchange/connector after Stage 2; do not embed or duplicate its server stack |
| Kuiper | GPL-3.0 Linux/Docker investigation platform using Flask, Elasticsearch, MongoDB, Redis, Celery, Nginx and NFS; parsers carry individual licences | **Coverage/reference and optional result exchange only.** Do not embed the platform or import its database as case truth. Evaluate unique parsers individually under their own licences |
| bulk_extractor | Byte-oriented feature extraction from images/files/directories without filesystem parsing; produces feature text/histograms and DFXML-style reports. Current official validation is Ubuntu/macOS, not Windows | **Optional heavy scanner after Windows qualification.** Run only when selected, preserve forensic offsets/feature files, normalize typed feature hits, and gate packaging on GPL-3.0-or-later and transitive licences |
| Eric Zimmerman tools | Focused Windows artifact parsers including AmcacheParser, AppCompatCacheParser, EvtxECmd, JLECmd, LECmd, MFTECmd, PECmd, RBCmd, RECmd, SQLECmd and others | Already planned. Select tools only after Juntei/IRFlow parity testing; never install the entire suite by default or duplicate a canonical parser. Review each binary, maps and batch files separately |
| LogonTracer | BSD-3-Clause Windows authentication graph/analytics platform using Python, Neo4j 5, Flask and optional Elasticsearch/AI; covers logon/account/Kerberos event IDs and optional Sigma | **Implement the useful graph inside FLAIR.** Build account-host-session edges from canonical EVTX records in DuckDB and FLAIR UI; use LogonTracer as algorithm/UX validation, not a Neo4j/web dependency |
| RegRipper 3.0 | MIT Perl/plugin registry-hive analyzer; `rip -a` runs applicable plugins and emits textual/TLN results; it does not replay hive transaction logs automatically | **Optional registry coverage benchmark and result importer.** Juntei remains the canonical registry parser unless fixtures prove a gap; selected RegRipper plugins may become explicit cross-validation, not automatic duplicate records |

Evidence pins and caveats:

- Timesketch pinned [`68392c22762c2de0dba391ff5b35219174b73df4`](https://github.com/google/timesketch/tree/68392c22762c2de0dba391ff5b35219174b73df4); project purpose in [`README.md`](https://github.com/google/timesketch/blob/68392c22762c2de0dba391ff5b35219174b73df4/README.md), supported upload formats in [`docs/developers/api-upload-data.md`](https://github.com/google/timesketch/blob/68392c22762c2de0dba391ff5b35219174b73df4/docs/developers/api-upload-data.md), deployment services in [`docker/dev/docker-compose.yml`](https://github.com/google/timesketch/blob/68392c22762c2de0dba391ff5b35219174b73df4/docker/dev/docker-compose.yml), Apache-2.0 in [`LICENSE`](https://github.com/google/timesketch/blob/68392c22762c2de0dba391ff5b35219174b73df4/LICENSE).
- Volatility 3 remains pinned [`77ff0b1932d77527f850c8ced01d85805ea7bf97`](https://github.com/volatilityfoundation/volatility3/tree/77ff0b1932d77527f850c8ced01d85805ea7bf97); VSL terms are in [`LICENSE.txt`](https://github.com/volatilityfoundation/volatility3/blob/77ff0b1932d77527f850c8ced01d85805ea7bf97/LICENSE.txt).
- DFIR-IRIS pinned [`37c5521ac009bd018a2fac7bc01d70735d130c6c`](https://github.com/dfir-iris/iris-web/tree/37c5521ac009bd018a2fac7bc01d70735d130c6c); the coordinated v3 services and API are described in [`README.md`](https://github.com/dfir-iris/iris-web/blob/37c5521ac009bd018a2fac7bc01d70735d130c6c/README.md), with LGPL-3.0 in [`LICENSE`](https://github.com/dfir-iris/iris-web/blob/37c5521ac009bd018a2fac7bc01d70735d130c6c/LICENSE).
- Kuiper pinned [`3798c381495dbf2c20f8ec71841923a8df6b4970`](https://github.com/DFIRKuiper/Kuiper/tree/3798c381495dbf2c20f8ec71841923a8df6b4970); components, Linux/Docker requirements and parser-specific licensing are documented in [`README.md`](https://github.com/DFIRKuiper/Kuiper/blob/3798c381495dbf2c20f8ec71841923a8df6b4970/README.md).
- bulk_extractor pinned [`e86383947ee016c825599887334cacf011736abf`](https://github.com/simsong/bulk_extractor/tree/e86383947ee016c825599887334cacf011736abf); byte-scanning scope and tested platforms are in [`README.md`](https://github.com/simsong/bulk_extractor/blob/e86383947ee016c825599887334cacf011736abf/README.md), and the current GPL-3.0-or-later/mixed-component notice is in [`LICENSE.md`](https://github.com/simsong/bulk_extractor/blob/e86383947ee016c825599887334cacf011736abf/LICENSE.md). It must not be described as wholly public domain or MIT.
- LogonTracer pinned [`638c1a4e6095cbf530ada057e7403ff8636f601c`](https://github.com/JPCERTCC/LogonTracer/tree/638c1a4e6095cbf530ada057e7403ff8636f601c); event coverage and Neo4j/Python requirements are in [`README.md`](https://github.com/JPCERTCC/LogonTracer/blob/638c1a4e6095cbf530ada057e7403ff8636f601c/README.md), BSD-3-Clause in [`LICENSE.txt`](https://github.com/JPCERTCC/LogonTracer/blob/638c1a4e6095cbf530ada057e7403ff8636f601c/LICENSE.txt).
- RegRipper pinned [`ec96dd4a6a5c3ea70d8fece9b47a374f83582335`](https://github.com/keydet89/RegRipper3.0/tree/ec96dd4a6a5c3ea70d8fece9b47a374f83582335); plugin modes and transaction-log limitation are in [`README.md`](https://github.com/keydet89/RegRipper3.0/blob/ec96dd4a6a5c3ea70d8fece9b47a374f83582335/README.md), MIT terms in [`license.txt`](https://github.com/keydet89/RegRipper3.0/blob/ec96dd4a6a5c3ea70d8fece9b47a374f83582335/license.txt).
- Zimmerman tool versions and runtime requirements change independently; the authoritative current catalog is the [official forensic-tools page](https://ericzimmerman.github.io/#forensic-tools). Pin each selected binary and its documentation at qualification time.

Remaining source evidence:

- HollowsHunter pinned [`cd694375bbc810e9b0faa93530568953118278ce`](https://github.com/hasherezade/hollows_hunter/tree/cd694375bbc810e9b0faa93530568953118278ce), purpose in [`README.md`](https://github.com/hasherezade/hollows_hunter/blob/cd694375bbc810e9b0faa93530568953118278ce/README.md), JSON handling in [`hh_scanner.cpp`](https://github.com/hasherezade/hollows_hunter/blob/cd694375bbc810e9b0faa93530568953118278ce/hh_scanner.cpp), BSD licence in [`LICENSE`](https://github.com/hasherezade/hollows_hunter/blob/cd694375bbc810e9b0faa93530568953118278ce/LICENSE).
- Moneta pinned [`5b65395e5765c1c8541ace5b038c29794b08f92d`](https://github.com/forrest-orr/moneta/tree/5b65395e5765c1c8541ace5b038c29794b08f92d), CLI in [`README.txt`](https://github.com/forrest-orr/moneta/blob/5b65395e5765c1c8541ace5b038c29794b08f92d/README.txt), GPL in [`LICENSE`](https://github.com/forrest-orr/moneta/blob/5b65395e5765c1c8541ace5b038c29794b08f92d/LICENSE).
- Registry Hunter pinned [`f01799f1de9018103b4b08f19d99f7acdda76e30`](https://github.com/Velocidex/registry_hunter/tree/f01799f1de9018103b4b08f19d99f7acdda76e30); rule compiler and usage in [`README.md`](https://github.com/Velocidex/registry_hunter/blob/f01799f1de9018103b4b08f19d99f7acdda76e30/README.md). The user-supplied name “RegHunter” is ambiguous; this plan means Velocidex Registry Hunter, not the unrelated commercial registry-cleaner product.
- PersistenceSniper pinned [`13006aa8aa311cb593bb5cf43aa7b3cff8ece1b0`](https://github.com/last-byte/PersistenceSniper/tree/13006aa8aa311cb593bb5cf43aa7b3cff8ece1b0), PowerShell usage in [`README.md`](https://github.com/last-byte/PersistenceSniper/blob/13006aa8aa311cb593bb5cf43aa7b3cff8ece1b0/README.md), restriction in [`LICENSE`](https://github.com/last-byte/PersistenceSniper/blob/13006aa8aa311cb593bb5cf43aa7b3cff8ece1b0/LICENSE).
- Plaso pinned [`5324758ecb167382c1a748dc77b43e36081b8150`](https://github.com/log2timeline/plaso/tree/5324758ecb167382c1a748dc77b43e36081b8150), tools/source in [`plaso/cli`](https://github.com/log2timeline/plaso/tree/5324758ecb167382c1a748dc77b43e36081b8150/plaso/cli), Apache licence in [`LICENSE`](https://github.com/log2timeline/plaso/blob/5324758ecb167382c1a748dc77b43e36081b8150/LICENSE).
- Triager pinned [`0d20ab13db5379aa59e08824fdf6fa882075f21f`](https://github.com/cristianzsh/triager/tree/0d20ab13db5379aa59e08824fdf6fa882075f21f). Collection profiles and path mappings are implemented in [`triager.py#L361-L508`](https://github.com/cristianzsh/triager/blob/0d20ab13db5379aa59e08824fdf6fa882075f21f/triager.py#L361-L508); parser orchestration, including the simultaneous Hayabusa/APT-Hunter/Chainsaw/EvtxECmd event-log path, is in [`triager.py#L1176-L2825`](https://github.com/cristianzsh/triager/blob/0d20ab13db5379aa59e08824fdf6fa882075f21f/triager.py#L1176-L2825). Its root code is MIT ([`LICENSE`](https://github.com/cristianzsh/triager/blob/0d20ab13db5379aa59e08824fdf6fa882075f21f/LICENSE)); this does not override bundled-tool or rule licences.
- Microsoft documents Autorunsc CSV/XML and offline `-z` usage in [Autoruns documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns/) and explicitly disallows redistribution in the [Sysinternals licensing FAQ](https://learn.microsoft.com/en-us/sysinternals/license-faq).
- Nextron describes THOR Lite features, JSON/syslog outputs and use restrictions on the [official THOR Lite page](https://www.nextron-systems.com/thor-lite/).

## 5. Additional Yamato tools

| Tool | Actual scope | Windows/output | Licence | FLAIR decision |
|---|---|---|---|---|
| Suzaku | Sigma threat hunting/timelines for AWS CloudTrail, Azure/Entra/M365 and Google Workspace | Windows releases; CSV/JSON/JSONL/DuckDB depending on command | AGPL-3.0 plus rule terms | Optional cloud-log adapter/importer. Technically **feasible** but outside Windows-host artifact core |
| Senrigan | Offline CloudTrail/VPC platform using Rust ingest, DuckDB, Streamlit/OpenAI agent, Superset and Docker | Docker/WSL2 architecture; DuckDB outputs/readers | AGPL-3.0 | Do not embed. Import its DuckDB/CSV only if demanded; AI path is Stage 3. **Import-only/optional** |
| Iwatobi | Sigma timelines for copied Linux logs; live mode Linux-only | Windows builds can scan copied logs; CSV/JSON/JSONL | RPL-1.5 plus rule terms | Optional non-Windows evidence adapter after RPL review. **Feasible, low Stage 2 priority** |

Evidence: Suzaku pinned v3.0.0 [`c88eca3a03227a0d9a55d59a1c45677315cf4fc8`](https://github.com/Yamato-Security/suzaku/tree/c88eca3a03227a0d9a55d59a1c45677315cf4fc8), CLI formats in [`src/option/cli.rs`](https://github.com/Yamato-Security/suzaku/blob/c88eca3a03227a0d9a55d59a1c45677315cf4fc8/src/option/cli.rs), DuckDB contract in [`src/core/duckdb_out.rs`](https://github.com/Yamato-Security/suzaku/blob/c88eca3a03227a0d9a55d59a1c45677315cf4fc8/src/core/duckdb_out.rs). Senrigan pinned [`8d925119fc8b8ec921132cfb33220fd2e0a31c87`](https://github.com/Yamato-Security/senrigan/tree/8d925119fc8b8ec921132cfb33220fd2e0a31c87), architecture in [`doc/ARCHITECTURE.md`](https://github.com/Yamato-Security/senrigan/blob/8d925119fc8b8ec921132cfb33220fd2e0a31c87/doc/ARCHITECTURE.md). Iwatobi pinned v1.0.0 [`f3b966199cd4b7ceb6d7b3012eafcd04058725cc`](https://github.com/Yamato-Security/iwatobi/tree/f3b966199cd4b7ceb6d7b3012eafcd04058725cc), Windows/live limitations and output in [`README.md`](https://github.com/Yamato-Security/iwatobi/blob/f3b966199cd4b7ceb6d7b3012eafcd04058725cc/README.md), RPL in [`LICENSE`](https://github.com/Yamato-Security/iwatobi/blob/f3b966199cd4b7ceb6d7b3012eafcd04058725cc/LICENSE).

## 6. Overlap and canonical-pipeline decisions

| Capability | Canonical default | Alternatives | Rule |
|---|---|---|---|
| EVTX parse/timeline | IRFlow direct parser | EvtxECmd, Plaso | Direct parser for investigation; alternatives only for explicit cross-validation/import |
| EVTX Sigma detection | Hayabusa | Chainsaw, APT-Hunter, Zircolite | Hayabusa once; store native verbose JSONL; never silently run all engines |
| Hayabusa post-analysis | Takajo | FLAIR views | Takajo consumes the same native JSONL; FLAIR normalizes only outputs that add value |
| MFT/USN | IRFlow direct parser initially | Juntei, MFTECmd, Plaso | Benchmark correctness/performance; select one parser per release |
| Broad Windows artifacts | Juntei candidate | EZ tools/KAPE, Plaso | Decide per artifact using fixture matrix, licence and schema stability |
| Memory dump | FLAIR memory subsystem directly supervising packaged `MemProcFS.exe` | MemProcFS native API later; Volatility 3; legacy Analyzer output | No Analyzer/PowerShell invocation; only the pinned engine executable is canonical. Volatility is explicit cross-validation and legacy output is import-only |
| Authentication/logon graph | FLAIR graph derived from canonical EVTX | LogonTracer | Implement account/host/session edges internally; use LogonTracer only for fixture parity or explicit result exchange, not Neo4j runtime |
| Registry hives | Juntei candidate | RECmd, RegRipper | Replay transaction logs before parsing where supported; choose one canonical result, retain alternatives as attributed cross-validation |
| Byte-level feature scan | None by default | bulk_extractor | Analyst-selected heavy scan for images/files; feature hits supplement rather than replace filesystem/artifact parsers |
| Persistence | FLAIR multi-source analyzer + parsed artifacts | Autoruns, PersistenceSniper | Import external results; do not execute live-response tools in Stage 2 |
| Scanner results | Generic importer | THOR-specific parser | Native output preserved; normalize findings without pretending scanner parity |
| Triage collection layouts | FLAIR discovery profiles + Juntei/canonical parsers | Triager processed package | Support KAPE/Velociraptor/UAC/Aralez layouts; import prior Triager output but do not run its complete parser fan-out |
| Collaborative platforms | FLAIR local case model | Timesketch, DFIR-IRIS, Kuiper | Export explicit projections/connectors; never make their server databases authoritative FLAIR storage |

Every normalized hit retains `tool_execution_id`, `native_output_id`, rule identity and original record locator. Cross-tool correlation creates a new relationship; it never deduplicates away supporting reports.

## 7. Canonical artifact-processing workflow

This is the implementation routing contract. `[C]` is the canonical path, `[O]` is analyst-selected cross-validation and `[I]` imports an already produced result. FLAIR must never silently expand an `[O]` or `[I]` path into automatic processing.

```text
Evidence
   |
   v
+------------------------------+
| Register + SHA-256 + host ID |
+------------------------------+
   |
   v
+------------------------------+
| Classify container/artifacts |
+------------------------------+
   |
   +-- E01/Ex01 --------> [C] Juntei image reader --------+
   +-- VHDX ------------> [C] Juntei/qualified reader ----+
   +-- raw/dd -----------> [C] qualified extractor -------+--> artifact router
   +-- KAPE -------------> [C] FLAIR KAPE profile --------+
   +-- Velociraptor -----> [C] FLAIR compatible profile --+
   +-- UAC/Aralez -------> [C] FLAIR compatible profile --+
   +-- loose files ------> [C] type detection ------------+
   +-- Triager package --> [I] Triager importer ----------+
```

```text
Artifact router
   |
   +-- EVTX
   |     +--> [C] IRFlow direct parser --> normalized events --> Timeline
   |     +--> [C] Hayabusa --> verbose JSONL --> detections
   |                                  `------> Takajo post-analysis
   |     +--> [O] Chainsaw unique hunts/cross-validation
   |     `--> [I] APT-Hunter, Triager or Plaso results
   |
   +-- $MFT / $UsnJrnl:$J
   |     +--> [C] IRFlow direct parsers --> file timeline
   |     |                               --> timestomp/ransomware analysis
   |     `--> [O] Juntei parity validation
   |
   +-- $LogFile / $I30 / $Secure / $Boot
   |     `--> [C] Juntei --> filesystem artifacts
   |
   +-- Prefetch / SRUM / Amcache / ShimCache / BAM-DAM / UserAssist
   |     `--> [C] Juntei --> execution artifacts --> correlation
   |
   +-- Registry hives / BCD
   |     `--> [C] Juntei --> system, accounts, USB, network, persistence
   |                                  `--> FLAIR persistence analyzer
   |     `--> [O] RegRipper or selected EZ parser for explicit parity checks
   |
   +-- LNK / Jump Lists / MRUs / ShellBags / Office / RDP traces
   |     `--> [C] Juntei --> user activity + lateral-movement pivots
   |
   +-- Browser SQLite/ESE / PST/OST/MSG
   |     `--> [C] Juntei --> browser and communication artifacts
   |
   +-- Raw/crash memory + optional pagefile
   |     `--> [C] FLAIR-supervised MemProcFS.exe
   |                 +--> processes/modules/VADs/network/engine findings
   |                 +--> FLAIR process tree and anomaly analytics
   |                 `--> recovered artifacts --> artifact router
   |     `--> [O] Volatility 3
   |
   +-- Disk image / raw files
   |     `--> [O] bulk_extractor --> offset-based feature hits/histograms
   |
   +-- Authentication EVTX subset
   |     `--> [C] FLAIR account-host-session graph
   |                 `--> LogonTracer fixture/UX parity, no Neo4j dependency
   |
   +-- Existing .plaso ----------> [I] Plaso importer
   +-- THOR/Autoruns/RegHunter --> [I] scanner/result importers
   +-- Cloud logs ---------------> [O] Suzaku / [I] Senrigan
   `-- Copied Linux logs --------> [O] Iwatobi or qualified FLAIR parser
```

```text
Parser/detector/native result
             |
             v
+--------------------------------------+
| FLAIR normalization                  |
| stable IDs + provenance + coverage   |
+--------------------------------------+
             |
             +--> metadata.sqlite: case, evidence, jobs, hashes, notes
             `--> analytics.duckdb: events, artifacts, detections, memory
                                      |
                                      v
                      Investigation UI + Stage 3 export
                                      |
                                      +--> optional Timesketch JSONL projection
                                      +--> optional DFIR-IRIS case/finding mapping
                                      `--> optional Kuiper-compatible result mapping
```

Canonicality rule:

```text
one artifact --> one default parser/detector
                         |
                         +--> optional alternative creates a separate observation
                         `--> correlation links results; it never deletes provenance
```

## 8. Qualification gates for every adapter

1. Pinned version and SHA-256; Authenticode result where applicable.
2. Licence/redistribution decision recorded by counsel or product owner.
3. Windows 10/11 x64 test; ARM64 only when an upstream release exists and passes fixtures.
4. Paths with spaces, Unicode and long-path tests.
5. Malformed/truncated input and non-zero/partial-output tests.
6. Cancellation and child-process-tree termination test.
7. Offline test with network denied.
8. Determinism test: same input/tool/rules/config produces equivalent normalized records.
9. Output schema contract and forward-compatibility failure mode.
10. Provenance completeness and hash verification.

## 9. Unverified assumptions

- No legal conclusion is made by this technical assessment.
- Tool release availability and licensing can change; re-run the manifest review at each upgrade.
- Eric Zimmerman suite-wide redistribution rights were not verified because the suite spans separate projects; each selected binary must be reviewed.
- THOR native schemas and commercial licence entitlements require vendor documentation/sample outputs.
- ARM64 compatibility is unverified for most extended tools.
- Performance and antivirus/EDR false-positive behaviour require testing on the intended deployment image.

