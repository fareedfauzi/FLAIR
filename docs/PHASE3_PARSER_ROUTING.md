# Phase 3 canonical parser routing register

Status: active routing register, 2026-11-23. The benchmark framework is implemented but the external same-source matrix remains blocked. The safe current-baseline decision is recorded in [`ADR-003-PARSER-ROUTING.md`](ADR-003-PARSER-ROUTING.md).

## Decision rule

FLAIR automatically selects at most one parser for an artifact. A second parser is available only as an analyst-selected cross-validation route, and its records retain their own parser identity. Importing results from a tool does not make that tool the canonical parser.

## Verified current routes

| Artifact/input | Current route | Confidence | Evidence and limitation |
|---|---|---:|---|
| EVTX | IRFlow direct parser | Current-baseline canonical | `electron/parsers/index.js` dispatches `.evtx` to `parseEvtxFile`; Phase 2 separately uses Hayabusa for detections, not duplicate canonical parsing. Parity fixtures against Juntei/EvtxECmd/Plaso remain open. |
| `$MFT` | IRFlow direct parser | Current-baseline canonical | `electron/parsers/index.js` uses extension/name plus `FILE` magic detection before CSV fallback. Juntei and MFTECmd parity remains open. |
| `$J` / USN | IRFlow direct parser | Current-baseline canonical | `electron/parsers/index.js` uses name/probe detection before CSV fallback. End-to-end IRFlow and cross-tool fixtures remain open. |
| Existing Plaso storage | FLAIR Plaso importer | Qualified import route only | `electron/parsers/plaso.js` accepts only the explicit `SUPPORTED_PLASO_FORMATS` allowlist and checks the storage shape. FLAIR does not run external Plaso in this phase. |
| Generic CSV/JSON/JSONL scanner output | FLAIR scanner-result importer | Implemented generic route | `electron/imports/scanner-result-importer.js` preserves and hashes the native file, records mapping, retains unmapped fields and uses stable record IDs. Tool-specific schema qualification remains separate. |
| Prefetch, registry, Amcache, SRUM, LNK, Jump Lists, browser | No automatic canonical route yet | Blocked on benchmark | `electron/parsers/index.js` explicitly refuses direct `.pf` and `.hve` parsing. Juntei/EZ/Plaso fixture parity and licensing decisions are still required. |
| Memory dump | No production route yet | Blocked on engine ADR | The intended route is FLAIR-managed `MemProcFS.exe`; no MemProcFS or Analyzer bytes are present and no runner has been enabled. |

## Assumptions that are not verified

- Juntei will be canonical for broad Windows artifacts. It remains a candidate until fixture parity and RPL review are complete.
- A selected Eric Zimmerman tool will replace a direct parser. EZ tools remain per-artifact alternatives and require individual version/licence qualification.
- Plaso files outside the allowlist are compatible because their tables look similar. They are rejected until a real fixture is added.
- A generic scanner mapping establishes semantic parity with a tool-specific importer. It does not; it only preserves and normalizes analyst-selected fields.

Any change to a route must update this register, the workflow in `FLAIR_TOOL_INTEGRATION.md`, the tool/version evidence, and the relevant positive/malformed/truncated/unsupported fixture tests in one change.

Qualification evidence and missing cells are maintained in [`PHASE3_PARSER_QUALIFICATION.md`](PHASE3_PARSER_QUALIFICATION.md) and [`../qualification/parser-parity-current.json`](../qualification/parser-parity-current.json).
