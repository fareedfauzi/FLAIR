# Phase 1 implementation status

Status date: 2026-11-22. Phase 1 is implemented as a testable vertical foundation but is not yet declared production-complete.

| Task | Status | Implemented evidence | Remaining gate |
|---|---|---|---|
| FLAIR-P1-001 catalog | Implemented | `electron/cases/catalog.js`; corrupt catalog quarantine and workspace rebuild test | UI for adding additional catalog search roots |
| FLAIR-P1-002 workspace/lock | Implemented | atomic staging/rename, validated `case.json`, single-writer lock, read-only fallback | multi-process packaged acceptance test |
| FLAIR-P1-003 migrations | Implemented foundation | transactional SQLite migration/backup/restore and DuckDB migration registry | connect analytics migration to the first persistent case DuckDB open |
| FLAIR-P1-004 assets/aliases | Implemented service | assets, aliases, merge/split/retirement and audit events | analyst-facing asset identity UI and fixtures for merge/split |
| FLAIR-P1-005 evidence manifest | Implemented | collections/items, stat identity, availability, discovery reason, inventory UI | signed manifest snapshots are later export work |
| FLAIR-P1-006 hashing | Implemented | bounded streaming SHA-256, cancellation, before/after identity check, verification history | packaged large-file/cancellation soak test |
| FLAIR-P1-007 relocation | Implemented | exact/original/selected-root candidates; file identity or SHA-256 acceptance; reconnect UI | changed-drive packaged acceptance test |
| FLAIR-P1-008 import provenance | Implemented foundation | imports register evidence IDs; each DuckDB tab stores case/evidence/parser identity context; deterministic UUIDv5 record-ID utility | artifact-specific source record keys beyond the current row-ordinal strategy |
| FLAIR-P1-009 case shell | Implemented | case start screen, dashboard, timeline route and safe case switch cleanup | packaged GUI acceptance and larger route-level refactor |
| FLAIR-P1-010 Evidence Explorer | Implemented MVP | inventory table, availability/hash state, verification and reconnect actions | facets, asset assignment and artifact-family detail panels |
| FLAIR-P1-011 offline profile | Implemented default | updates, VirusTotal, external links and website menu actions are blocked by default | network-denied packaged end-to-end test |

## Verification performed

- Renderer production build passed with Vite.
- Phase 1, import-queue, session-persistence and VirusTotal regression selection passed: 19 tests after the provenance addition.
- JavaScript syntax validation passed for the new main-process modules.
- The full inherited upstream test suite was executed but is not green in this environment. Observed unrelated/baseline blockers include tests requiring Windows symlink privileges, case-sensitive temporary-path assertions, live/local network access, an undeclared `unzipper` test dependency, platform-specific fixture expectations, and Electron-runtime setup failures.
- Electron 43.8.12 downloaded successfully, but `smoke:electron` exited with Windows status `2147483651` before emitting its runtime report. This remains an explicit acceptance blocker; no packaged-runtime success is claimed.

## Phase exit blockers

1. Diagnose the Electron smoke-process crash and run the packaged Windows acceptance path.
2. Add persistent case analytics opening and invoke the DuckDB migration registry there.
3. Replace row-ordinal source keys with qualified artifact-native keys for EVTX, MFT, USN, CSV/XLSX and Plaso.
4. Add UI and tests for asset merge/split and multi-host alias decisions.
5. Run large-file hashing cancellation, changed-drive relocation and network-denied end-to-end tests.
