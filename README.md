# FLAIR

**A local, offline-first DFIR workstation for Windows evidence.** FLAIR takes raw triage output — event logs, $MFT, $J, KAPE collections, memory images, AI-assistant stores — and turns it into one searchable case timeline with detection, provenance and a verifiable export. Nothing leaves the machine.

![FLAIR capability launcher: drop a timeline anywhere, or launch Process Inspector, Lateral Movement, Persistence, Sigma/Hayabusa, AI Artifacts, $MFT, $J, or plain-file exploration](assets/IRFlow-Timeline-Home.png)

Built on the IRFlow Timeline engine (DuckDB-backed, built for 30–50 GB+ evidence), extended with a transactional SQLite case plane, a canonical event/artifact schema, a supervised processing orchestrator, and a hashed `flair.stage3` export.

> **Status: pre-release development build.** The analyst-facing workflow below is usable today. Phase 4/5 machinery (canonical plane, Stage 3 export) is complete and tested on the backend but not yet wired into the normal import path or given screens — see [Known limits](#known-limits). The Windows package is unsigned and has no installer yet.

---

## Contents

- [Why this exists](#why-this-exists)
- [Requirements](#requirements)
- [Get and run FLAIR](#get-and-run-flair)
- [Your first case in five minutes](#your-first-case-in-five-minutes)
- [The case workspace](#the-case-workspace)
- [Importing evidence](#importing-evidence)
- [Working the timeline](#working-the-timeline)
- [Detection](#detection)
- [Windows investigation tools](#windows-investigation-tools)
- [Scanner and tool-output imports](#scanner-and-tool-output-imports)
- [Memory investigation](#memory-investigation)
- [AI assistant artifacts](#ai-assistant-artifacts)
- [Export and reporting](#export-and-reporting)
- [Preferences and storage](#preferences-and-storage)
- [Keyboard shortcuts](#keyboard-shortcuts)
- [Evidence handling and privacy](#evidence-handling-and-privacy)
- [Troubleshooting](#troubleshooting)
- [Known limits](#known-limits)
- [Building, testing and packaging](#building-testing-and-packaging)
- [Documentation](#documentation)
- [Licence and third-party components](#licence-and-third-party-components)

---

## Why this exists

Most timelines are a spreadsheet of rows with no memory of where the rows came from. FLAIR is built so that every finding can answer three questions: **which evidence file produced this row, what processed it, and what did the analyst do to it.**

- **Case-first, not file-first.** A case owns its evidence identity (path, SHA-256, availability), processing history and analyst state. Rows imported from the timeline are registered as evidence automatically.
- **Read-only evidence.** Original files are opened for reading and never rewritten. Native tool output is kept as immutable evidence, not replaced by a parsed copy.
- **Offline by default.** A forensic profile is on unless you turn it off: no update checks, no enrichment calls, no external links. See [Evidence handling and privacy](#evidence-handling-and-privacy).
- **Provenance over guesses.** Where a hypothesis cannot be verified from the data, FLAIR shows the gap rather than filling it.

---

## Requirements

| | |
| --- | --- |
| **OS** | Windows 10 (1809 or later) or Windows 11 — x64, or arm64 on Windows on ARM |
| **Runtime** | Microsoft Visual C++ 2015-2022 Redistributable (present on current Windows; install it if startup reports a missing `VCRUNTIME140.dll`) |
| **RAM** | 8 GB minimum, 16 GB recommended for multi-GB evidence |
| **Disk** | Room for the app plus a temporary DuckDB workspace; large imports need roughly 1–2× the source size |
| **Privileges** | None. No installer, no administrator rights, no Node.js or Python needed at runtime |

macOS-specific artifacts can be analysed when supplied as evidence — they are not acquired from a live Mac.

---

## Get and run FLAIR

### Run the packaged folder

Extract the **complete** distribution folder and double-click **`IRFlow Timeline.exe`**. Keep `resources`, `locales`, the DLLs and the other files beside the executable — the bundled DuckDB/SQLite native modules and tools live there. Portable: copy the folder to a USB drive and run it.

On first run Windows SmartScreen may warn, because the build is unsigned — **More info → Run anyway**.

### Open evidence straight away

```powershell
& '.\IRFlow Timeline.exe' 'C:\Evidence\timeline.csv'
```

A path passed this way opens on launch, and a second path opens in the already-running window.

### Build from source

Install **Node.js 22.14 or later**, then from the repository root:

```powershell
npm ci --ignore-scripts
npx patch-package
node node_modules/electron/install.js
npm run dist:win:x64        # or: npm run dist:win:arm64
```

The folder build is written under `release/windows/`. The packaging step bundles Hayabusa 4.1.0 with rules, bmc-tools, and embedded CPython 3.13.12, verifies their published checksums, and records versions and hashes in `resources/bundle-manifest.json`. No C++ toolchain is needed — SQLite and DuckDB ship prebuilt Node-API binaries for each target.

For a development loop with hot reload:

```powershell
npm install
npm run dev
```

Check the produced package before shipping it:

```powershell
npm run verify:win-package   # exit 2 = nothing built, never a false pass
```

---

## Your first case in five minutes

1. **Create a case.** On the start screen, type a name and choose **Create case**, then pick the folder that will hold the case workspace (SQLite control plane plus working files). **Open folder…** reopens an existing case; recent cases are listed below.
2. **Open evidence.** In **Timeline**, drag files onto the window, use **File → Open**, or **File → Open Triage Collection…** for a KAPE folder or VHDX. Import progress shows per-file status; large EVTX sets stream rather than loading whole.
3. **Search and filter.** The grid is virtualised — millions of rows scroll, only a window of rows is materialised. Search with `Ctrl+F` (Mixed, LIKE, Fuzzy, Regex), filter from column headers (text, checkbox, date range).
4. **Look for the anomaly.** Toggle the histogram to see event density over time and brush-select a window; run **Tools → Detection → Sigma Scan** on raw EVTX or on the open tab.
5. **Record what you found.** Bookmark rows (`Ctrl+B` filters to bookmarks), add tags, then **File → Save Session** to keep the state as a `.tle` file.
6. **Export.** **File → Export** writes the filtered view to CSV, TSV or XLSX; **Tools → Export → Generate Report** produces a self-contained HTML report.

---

## The case workspace

The header switches between six views:

| View | What it is for |
| --- | --- |
| **Case** | Dashboard: assets, collections, evidence items and unavailable-evidence counts, plus entry points into the timeline and evidence explorer. |
| **Timeline** | The full investigation surface — launcher, grid, search, analyzers, tools. |
| **Evidence** | Every registered evidence item with source path, SHA-256, availability. **Verify** re-hashes the file; **Reconnect** repoints an item that moved (external drive, new letter). |
| **Processing** | Supervised tool runs: approve a specific tool build (path + SHA-256 + licence), then submit a Hayabusa or Takajo job, watch state, cancel or retry. |
| **Memory** | Select a normalised memory run, run explainable analytics, inspect processes and findings with provenance. |
| **Scanner imports** | Bring in results another tool already produced (CSV/JSON/JSONL) with an explicit field mapping. |

A case already open in another window is **read-only** here rather than silently corrupted — the header shows the mode.

---

## Importing evidence

| Source | Typical files | Notes |
| --- | --- | --- |
| CSV / TSV / TXT / LOG | `*.csv`, `*.tsv`, `*.txt`, `*.log` | Encoding, delimiter and header detection; timestamp column detection with multiple formats. |
| Excel | `*.xlsx`, `*.xls`, `*.xlsm` | OpenXML and legacy binary workbooks. |
| Windows event logs | `*.evtx` | Native parsing with an offline message catalog, so no online lookup is needed for message text. |
| Plaso / log2timeline | `*.plaso`, `*.timeline` | Forensic timeline database import. |
| Raw `$MFT` | `$MFT`, `*.mft` | Full attribute extraction, resident data, ADS, timestomping. |
| Raw `$J` | `$J`, `$UsnJrnl:$J` | USN journal parsing: renames, deletions, staging. |
| KAPE collections | triage folder, `*.vhdx` | **File → Open Triage Collection…** inventories the collection and lets you choose artifacts. VHDX images are mounted for reading. |
| RDP bitmap cache | `bcache*.bmc`, `Cache0000.bin` | Tile extraction for viewing rebuilt screens. |
| AI assistant stores | profile folders | See [AI assistant artifacts](#ai-assistant-artifacts). |

Full per-format details, including extracted columns for $MFT and $J, are in [`docs/getting-started/supported-formats.md`](docs/getting-started/supported-formats.md).

---

## Working the timeline

**Grid navigation.** Click a header to sort, drag a border to resize, double-click a border to auto-fit, drag a header to group. **Freeze First Column** keeps the timestamp visible while scrolling. Full-width and narrow-width cell modes (`Tools` menu) make long paths and short codes readable in one pass.

**Search modes** (dropdown beside the search bar):

| Mode | Behaviour |
| --- | --- |
| **Mixed** | Every word, anywhere in the row, case-insensitive — the right default. |
| **LIKE** | Substring match. |
| **Fuzzy** | Tolerates typos and near-misses. |
| **Regex** | Regular expressions, for patterned hunting. |

**Filters.** Column filters offer text, checkbox (unique values) and date range. Filters combine; **Filter Presets** saves a useful combination for reuse, and **Edit Filter** exposes the underlying expression. **Cross-tab search** (`Ctrl+Shift+F`) runs one term across every open tab — the fastest way to find a hostname in twelve artifacts.

**Time analysis.** The **histogram** shows density per day/hour/minute and brush-selects a range. **Gap Analysis** finds silences in a source, **Burst Detection** finds spikes, **Stack Values** counts value combinations, **Log Sources** summarises coverage per source, **Pivot ±N Minutes** pulls everything around a chosen row. Datetime format and timezone are set in the native **Tools** menu (`Alt` reveals it) — set them before you interpret timestamps, and note the format applies to display, not to how values are stored.

**Analyst state.** Bookmark rows, apply colour-coded tags (Suspicious, Lateral Movement, Exfiltration, Persistence, C2, or your own), and use **Bulk Tag / Bookmark** for selections. **Color Rules** highlights patterns automatically. **Merge Tabs** combines artifacts into one timeline; **Diff Tabs** and **Diff Explorer** show what changed between two states — useful for before/after comparisons.

---

## Detection

**Tools → Detection → Sigma Scan** runs in two modes:

- **Raw directory** — point it at a folder of `.evtx` files and the bundled **Hayabusa 4.1.0** engine with its rule set scans without importing anything. Best for a fast first pass on a triage collection.
- **Current tab** — the in-app JavaScript engine evaluates Sigma rules against the timeline already loaded, so detections land next to the events they describe.

Results open in a triage dashboard mapped to MITRE ATT&CK, sorted so high-confidence findings surface first. Every hit keeps the rule identity (key and hash) and the evidence it matched — a detection is a lead with provenance, not a verdict.

**Actions → IOC Matching** sweeps loaded data for indicators from a file (`txt`, `csv`, `tsv`, `xlsx`, `.ioc`): IPs, domains, hashes, paths.

**VirusTotal enrichment** is available for hashes and is **off under the forensic profile**; supplying an API key (native **Tools** menu) does not override that.

---

## Windows investigation tools

Under **Tools → Platforms → Windows**:

| Tool | What it answers |
| --- | --- |
| **Process Inspector** | Execution chains from Sysmon and 4688: process tree, story view, graph, rule health and a filter grid, with threat scoring per chain. |
| **Lateral Movement Tracker** | Cross-host pivots: RDP, WinRM, admin shares, explicit credentials, remote execution — clustered into campaigns with confidence. |
| **Persistence Analyzer** | Autostarts, services, scheduled tasks, WMI subscriptions, COM hijacks, IFEO, drivers, credential providers, GPO scripts. |
| **Master File Table** | Ransomware mass-encryption patterns, in-place rewrites, recovery-target deletion, **File Activity Heatmap**, **Timestomping Detector**, **ADS Analyzer**, and **Extract Resident Data** for small files held inside the record. |
| **USN Journal** | Renames, deletions, exfiltration staging and self-deletion from `$J`. |
| **RDP Bitmap Cache** | Rebuild cached remote-desktop tiles into viewable screens. |
| **Ransomware Analysis** | Encryption-oriented view across file activity for a case. |

Findings are grouped as **high confidence**, **corroborated** or **heuristic**, and each one carries the rule identity, version and the records that produced it.

---

## Linux, macOS and cloud logs

Under **Tools → Platforms → Linux / macOS / Cloud**, each entry opens the normal file dialog; the format is detected from the file's contents, so `.json`, `.jsonl`, `.log`, `.txt` and extensionless exports all work.

| Family | Formats |
| --- | --- |
| **Linux** | `/var/log/auth.log`, `/var/log/secure`, rsyslog text, `journalctl` text output, and `journalctl -o json` |
| **macOS** | `log show --style json` unified-log exports |
| **Cloud** | AWS CloudTrail, Azure/Entra ID sign-in, GCP Cloud Audit, Okta system log, Microsoft 365 unified audit |

Rows become a normal timeline tab: sortable, filterable, exportable, and part of the case-wide **Case timeline**. SSH, sudo, su and cloud sign-in events are classified and produce authentication facets, so they appear in the **Logons** graph beside Windows 4624s. Derived values are labelled — syslog has no year, so the year comes from the file's modification time and every affected row says `year from file time`.

Shell history, auditd records, FSEvents, quarantine, TCC databases and Azure *activity* logs are **not** parsed. See [docs/PLATFORM_LOG_PARSERS.md](docs/PLATFORM_LOG_PARSERS.md) for the exact column sets, derivation rules and limits.

---

## Scanner and tool-output imports

**Scanner imports** ingests results another tool already produced, instead of re-running anything:

1. Choose a profile (or let FLAIR detect the format) and a CSV/JSON/JSONL file.
2. Review the suggested field mapping; unmapped fields are preserved, not dropped.
3. Import, then browse the imported records with the original file kept as evidence.

Use this for Hayabusa and Takajo output, EZ Tools exports, Juntei packages and other scanner results. Where a tool cannot yet be treated as canonical (unverified version, licence gate), FLAIR imports it as a clearly-labelled source rather than pretending the parse is authoritative.

**Processing** runs tools under supervision instead: approve the exact build you intend to run (path, SHA-256, licence), then submit the job and watch its state. Nothing executes unapproved.

---

## Memory investigation

**Memory** works on normalised memory runs: select a run, then **Run explainable analytics**. The view shows coverage counts per artifact class, processes with parent, path, command line, user, modules and network endpoints, and findings that explain themselves in sentences rather than scores.

A finding is a pivot — evidence to look at next — not an automatic malware verdict. Memory acquisition and live response are deliberately out of scope; FLAIR reads images you already have. MemProcFS support is pinned to a qualified version (`5.19`, win32-x64) by policy in `electron/memory/memprocfs-policy.js`.

---

## AI assistant artifacts

Modern investigations include what the *developer or insider* did with an assistant. **Tools → Analysis → AI Artifacts** reads local stores from:

Claude Code · OpenAI Codex (including **ChatGPT Computer History**) · ChatGPT Desktop · Gemini CLI · Cursor · GitHub Copilot · Windsurf · Continue · Grok Build · Grok Bot

- **Collect AI Artifacts** merges every store it finds into one AI history timeline; single apps can be opened individually.
- **View AI Extraction Coverage** reports what was read, what was skipped and what failed — absence of results is never silently reported as absence of activity.
- **Tools → Detection → AI Secret Hunt** finds credentials and keys pasted into prompts or emitted in responses, on an AI history tab.
- **Tools → Export → Export AI History Package** produces a shareable package; **Export Source Manifest** exports sources only, which is what you want when the content itself is sensitive.

---

## Export and reporting

| Output | How | Format |
| --- | --- | --- |
| Filtered view | **File → Export** (`Ctrl+E`) | CSV, TSV, or streamed XLSX — millions of rows without exhausting memory |
| HTML report | **Tools → Export → Generate Report** | Self-contained `.html` with bookmarks, tags, annotations and enrichment |
| Session | **File → Save Session** / **Load Session** (`Ctrl+S`, `Ctrl+Shift+O`) | `.tle` — tabs, filters, bookmarks, tags, layout |
| AI history | **Tools → Export** on an AI tab | Package, or source manifest only |

**Stage 3 export (`flair.stage3/1.0.0`)** — the production boundary described in the implementation plan — produces a directory of partitioned JSONL events, artifacts, detections and analyst records, a manifest with per-file SHA-256 and a Merkle root hash, a completeness/coverage report, and an atomic rename out of `.incomplete`.

It is implemented end-to-end and validated, but **it has no menu item yet**; the IPC surface (`exportCase`, `exportStatus`, `listExports`, `validateExport`, `cancelExport`, `listRedactionProfiles`) is exposed on `window.tle`. If you want to try it from a case, open DevTools (`Ctrl+Shift+I`) in the timeline view:

```js
await window.tle.exportCase({ destinationDirectory: "D:\\Cases\\EXPORT-1" });
await window.tle.validateExport("D:\\Cases\\EXPORT-1");
```

Read [Known limits](#known-limits) first: imports do not populate the canonical plane yet, so a Stage 3 export of a freshly imported case is not yet representative.

---

## Preferences and storage

The native **Tools** menu (`Alt`) holds:

- **Datetime format** — raw, ISO variants, US/EU styles, date only; **Timezone** — UTC, several fixed zones, or system local.
- **Color Scheme** — eight palettes: Dark, Light, Spring, Sakura, Summer, Autumn, Winter, Christmas.
- **VirusTotal API Key…** — only used when the forensic profile is off.
- **Set Temp Storage Folder…** — where the DuckDB working files go. Point this at a large, fast, non-forensic disk. **Use Default** restores it.

Settings, caches and recent files live in the current user's application-data directory. To keep a separate or portable workspace:

```powershell
$env:IRFLOW_USER_DATA_DIR = 'D:\FLAIR-work'
```

---

## Keyboard shortcuts

Windows uses `Ctrl` where older macOS documentation on this engine says `Cmd`.

| Shortcut | Action |
| --- | --- |
| `Ctrl+O` | Open file |
| `Ctrl+E` | Export filtered view |
| `Ctrl+S` / `Ctrl+Shift+O` | Save / load session |
| `Ctrl+F` / `Ctrl+Shift+F` | Find in tab / find in all tabs |
| `F3` / `Shift+F3` | Next / previous match |
| `Ctrl+B` | Show bookmarked rows only |
| `Ctrl+W` / `Ctrl+Shift+Q` | Close tab / close all tabs |
| `Ctrl+1…9`, `Ctrl+Tab` | Switch tabs |
| Up / Down, `Shift+Click` | Row navigation, range select |
| `Ctrl+Shift+C` / `Ctrl+Shift+L` | Column Manager / Conditional Formatting |
| `Ctrl+R` | Reset column widths |
| `Ctrl+Plus` / `Ctrl+Minus` | Font size |
| `Ctrl+Shift+I` | Toggle Developer Tools (also **View → Toggle Developer Tools**) |
| `Alt` | Reveal the native menu |

Right-click any cell for the context menu (copy, filter in/out, hide column, tags, VirusTotal). `Shift+F10` opens it from the keyboard. The full list is in [`docs/reference/keyboard-shortcuts.md`](docs/reference/keyboard-shortcuts.md) and under **Help → Keyboard Shortcuts**.

---

## Evidence handling and privacy

- **Local only.** No server, no account, no telemetry, no cloud upload. Case data stays in the case workspace you created.
- **Evidence is read-only.** Original files are never modified. Per-item SHA-256 is recorded at registration and can be re-verified at any time from **Evidence → Verify**.
- **Forensic profile is on by default.** It disables update checks, VirusTotal lookups and external link opening. Setting `FLAIR_FORENSIC_PROFILE=0` enables them for a session — do that deliberately, and never on an internet-facing machine mid-investigation.
- **Native outputs are preserved.** Results from third-party tools are kept exactly as produced, alongside — never instead of — the parsed rows.
- **No silent deduplication.** Cross-tool duplicates stay visible so that agreement between tools remains evidence.
- **Deletes and edits are history, not erasure.** Analyst changes are recorded with revisions; audit entries are append-only.

---

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Startup fails with missing `VCRUNTIME140.dll` | Install the Microsoft Visual C++ 2015-2022 Redistributable (x64 or arm64 to match the build). |
| SmartScreen blocks the app | Unsigned development build — **More info → Run anyway**. |
| Import reports fewer rows than the file contains | Check the delimiter/encoding preview and the timestamp column choice; malformed lines are reported rather than guessed. |
| Very large EVTX import is slow | It streams; raise the temp folder to a fast disk and watch free space — DuckDB needs headroom for indexes. |
| Evidence shows **unavailable** | The source moved. Use **Reconnect** in the Evidence view to repoint it; verify afterwards. |
| Second window shows a case read-only | A case is locked by the first window — intended, to prevent concurrent writes. |
| Antivirus flags a bundled tool | Hayabusa, bmc-tools and the embedded Python runtime are bundled unmodified and checksum-verified; add a local exclusion rather than disabling protection. |
| Sigma Scan finds nothing on a tab | Confirm the tab has the fields the rules expect (e.g. Sysmon channels); scan the raw EVTX directory with Hayabusa instead. |

---

## Known limits

Stated plainly, because a forensic tool that overstates itself is dangerous:

1. **Imports do not yet populate the canonical plane.** The Phase 4 canonical writer, facets, detection graph and query service exist and are tested, but the importers still write the legacy per-tab tables. Until that wiring lands, canonical queries and Stage 3 exports see less than the timeline does.
2. **No screens yet for the Phase 4 surfaces.** Timeline facet rail, Detection Explorer and the logon graph are queryable over IPC but not drawn. The Phase 4 accessibility/keyboard pass is not started.
3. **Windows packaging is unqualified.** No installer (NSIS), no Authenticode signature, no install/upgrade testing — those need a Windows host and a code-signing certificate. `docs/PHASE5_WINDOWS_QUALIFICATION.md` is the checklist.
4. **Export qualification stops at 1M events.** Measured 7.6–7.8k events/s flat from 100k to 1M; the 10M and 50M runs need hardware that can hold the output (50M projects to ~52 GiB). See `docs/PHASE5_PERFORMANCE.md`.
5. **Interchange with DFIR-IRIS / Kuiper is deliberately absent.** An unspecified target mapping would look authoritative and import incorrectly; conditions for adding it are in `docs/PHASE5_INTERCHANGE.md`.
6. **Linux, macOS and cloud analyzers are placeholders.** Windows is the implemented platform.
7. **One licence gap:** `buffers@0.1.1` (transitive, via `unzipper` ← `exceljs`) declares no licence. Documented rather than papered over in `docs/SBOM.md`.

Out of scope by design: evidence acquisition and live response, AI/LLM calls or automated investigation, automated final report writing, a central server or mandatory internet service, and redistributing third-party tools without licence approval.

---

## Building, testing and packaging

```powershell
npm test                    # full suite: node --test tests/*.test.js
npm run build:renderer      # Vite renderer build
npm run dev                 # hot-reload development
npm run dist:win:x64        # Windows folder build (x64)
npm run dist:win:arm64      # Windows folder build (arm64)
npm run verify:win-package  # verify the produced package contents
npm run benchmark:export    # Stage 3 export throughput harness
npm run sbom                # regenerate docs/SBOM.md + docs/sbom.cdx.json
npm run sbom:check          # release gate: licences and integrity
```

Expect the full suite to report a small number of failures that also fail on the untouched base commit — they are environment-dependent (timezone fixtures, a macOS-only fixture). Compare against the base before assuming a regression.

Contributor-facing details: [`WINDOWS.md`](WINDOWS.md) (Windows build and validation), [`FLAIR_IMPLEMENTATION_PLAN.md`](FLAIR_IMPLEMENTATION_PLAN.md) (scope, gates, non-goals), [`docs/PHASE4_IMPLEMENTATION_STATUS.md`](docs/PHASE4_IMPLEMENTATION_STATUS.md), [`docs/PHASE5_IMPLEMENTATION_STATUS.md`](docs/PHASE5_IMPLEMENTATION_STATUS.md).

---

## Documentation

| Topic | Document |
| --- | --- |
| Formats and extracted columns | [`docs/getting-started/supported-formats.md`](docs/getting-started/supported-formats.md) |
| Quick start | [`docs/getting-started/quick-start.md`](docs/getting-started/quick-start.md) |
| Architecture | [`docs/getting-started/architecture.md`](docs/getting-started/architecture.md), [`docs/FLAIR_ARCHITECTURE.md`](docs/FLAIR_ARCHITECTURE.md) |
| Data model | [`docs/FLAIR_DATA_MODEL.md`](docs/FLAIR_DATA_MODEL.md) |
| Stage 3 export contract | [`docs/PHASE5_INTERCHANGE.md`](docs/PHASE5_INTERCHANGE.md) |
| Performance measurements | [`docs/PHASE5_PERFORMANCE.md`](docs/PHASE5_PERFORMANCE.md), [`docs/PHASE4_PERFORMANCE.md`](docs/PHASE4_PERFORMANCE.md) |
| Platform log parsers | [`docs/PLATFORM_LOG_PARSERS.md`](docs/PLATFORM_LOG_PARSERS.md) |
| Keyboard map | [`docs/KEYBOARD_MAP.md`](docs/KEYBOARD_MAP.md) |
| Windows qualification | [`docs/PHASE5_WINDOWS_QUALIFICATION.md`](docs/PHASE5_WINDOWS_QUALIFICATION.md) |
| Phase status | [`docs/PHASE1_IMPLEMENTATION_STATUS.md`](docs/PHASE1_IMPLEMENTATION_STATUS.md), [`docs/PHASE2_IMPLEMENTATION_STATUS.md`](docs/PHASE2_IMPLEMENTATION_STATUS.md), [`docs/PHASE3_IMPLEMENTATION_STATUS.md`](docs/PHASE3_IMPLEMENTATION_STATUS.md) |
| Parser routing decisions | [`docs/PHASE3_PARSER_ROUTING.md`](docs/PHASE3_PARSER_ROUTING.md), [`docs/ADR-003-PARSER-ROUTING.md`](docs/ADR-003-PARSER-ROUTING.md) |
| Third-party components | [`docs/THIRD_PARTY_COMPONENTS.md`](docs/THIRD_PARTY_COMPONENTS.md), [`docs/SBOM.md`](docs/SBOM.md) |
| Feature guides | [`docs/features/`](docs/features), [`docs/workflows/`](docs/workflows), [`docs/reference/`](docs/reference) |

| Upstream baseline | [`docs/UPSTREAM_BASELINE.md`](docs/UPSTREAM_BASELINE.md) |
| Tool integration | [`docs/FLAIR_TOOL_INTEGRATION.md`](docs/FLAIR_TOOL_INTEGRATION.md) |

---

## Licence and third-party components

FLAIR source: [Apache License 2.0](LICENSE). Based on IRFlow Timeline (© Renzon Cruz, `@r3nzsec`) with revisions from Yamato Security's fork; the upstream baseline is recorded in [`docs/UPSTREAM_BASELINE.md`](docs/UPSTREAM_BASELINE.md).

Bundled third-party binaries keep their own licences and are redistributed only where that is permitted — Hayabusa 4.1.0, Takajo, ANSSI-FR bmc-tools, CPython 3.13.12 and the offline EVTX message catalog are inventoried with pinned versions and hashes in [`docs/THIRD_PARTY_COMPONENTS.md`](docs/THIRD_PARTY_COMPONENTS.md).
