# Phase 3 implementation status

Date: 2026-11-22

Phase 3 has started; it is not complete. This slice implements the shared scanner-import foundation and closes the inherited Plaso fail-open version behavior. No third-party parser, memory engine, rule pack, proprietary scanner, or external Plaso runtime was downloaded or bundled.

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
```

The Phase 3 tests cover source preservation, hashing, malformed JSONL isolation, stable/idempotent imports, unmapped fields, severity/timestamp normalization and unknown Plaso version refusal.

## Still open

- `FLAIR-P3-001` and `FLAIR-P3-002`: build the real IRFlow/Juntei/EZ/Plaso artifact fixture benchmark and issue the final canonical-parser ADR.
- `FLAIR-P3-003` through `P3-005`: no Juntei, EZ Tools, or Chainsaw adapter is implemented.
- Complete `FLAIR-P3-006` with redistributable old/new/malformed/truncated Plaso fixtures and measured large-file coverage.
- `FLAIR-P3-007` through `P3-008g`: Volatility and the FLAIR-owned MemProcFS subsystem remain unimplemented. `MemProcFS.exe` packaging, AGPL boundary, required DLLs/Dokany, privileges and crash isolation remain release gates.
- `FLAIR-P3-010`, `P3-011`, `P3-014`, and `P3-016`: tool-specific THOR, Autoruns/Registry Hunter, Triager and RegRipper import profiles still need real vendor/sample schemas. The generic importer must not be described as semantic qualification for those tools.
- `FLAIR-P3-012`, `P3-013`, and `P3-015`: reusable artifact details, collection-profile qualification, and bulk_extractor qualification remain open.
- Full packaged-Electron validation remains blocked by the pre-existing runtime smoke failure documented in Phase 2.

## Verified findings versus assumptions

Verified in code/tests: schema v3 migration, immutable copy/hash verification, supported formats, field preservation, stable IDs, idempotency, timestamp behavior, renderer compilation, and unknown Plaso rejection.

Unverified: third-party output schemas beyond synthetic fixtures, production-scale scanner imports, UTF-16 scanner exports, nested-field unmapped reconstruction, real 20260512 regression corpus redistribution, MemProcFS packaging and every remaining third-party licence/runtime decision.
