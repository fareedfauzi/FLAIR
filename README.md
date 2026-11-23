# FLAIR

FLAIR is a Windows-first DFIR case-processing and investigation application built from the IRFlow Timeline Windows codebase.

Phase 3 is in progress. Phases 1 and 2 established the durable case/evidence boundary and supervised processing foundation. Current Phase 3 work includes qualified Plaso version gates, provenance-preserving scanner and Juntei output importers, and a same-source parser-parity benchmark with fail-closed canonical routing.

Architecture and delivery documents:

- [`docs/FLAIR_ARCHITECTURE.md`](docs/FLAIR_ARCHITECTURE.md)
- [`docs/FLAIR_TOOL_INTEGRATION.md`](docs/FLAIR_TOOL_INTEGRATION.md)
- [`docs/FLAIR_DATA_MODEL.md`](docs/FLAIR_DATA_MODEL.md)
- [`FLAIR_IMPLEMENTATION_PLAN.md`](FLAIR_IMPLEMENTATION_PLAN.md)
- [`docs/PHASE1_IMPLEMENTATION_STATUS.md`](docs/PHASE1_IMPLEMENTATION_STATUS.md)
- [`docs/PHASE2_IMPLEMENTATION_STATUS.md`](docs/PHASE2_IMPLEMENTATION_STATUS.md)
- [`docs/PHASE3_IMPLEMENTATION_STATUS.md`](docs/PHASE3_IMPLEMENTATION_STATUS.md)
- [`docs/PHASE3_PARSER_ROUTING.md`](docs/PHASE3_PARSER_ROUTING.md)
- [`docs/PHASE3_PARSER_QUALIFICATION.md`](docs/PHASE3_PARSER_QUALIFICATION.md)
- [`docs/ADR-003-PARSER-ROUTING.md`](docs/ADR-003-PARSER-ROUTING.md)

The vendored application baseline is IRFlow Timeline Windows 1.0.16 at commit `56017798bf5f539bdefb8be8c15f7a2dd61f1437`. See [`docs/UPSTREAM_BASELINE.md`](docs/UPSTREAM_BASELINE.md).

Development validation:

```powershell
pnpm install
pnpm run build:renderer
pnpm run benchmark:parser-parity
node --test tests/flair-phase1-foundation.test.js tests/flair-phase2-orchestrator.test.js tests/flair-phase3-imports.test.js tests/plaso-parser.test.js
```

The forensic profile is enabled by default. Set `FLAIR_FORENSIC_PROFILE=0` only when an analyst explicitly intends to allow update checks, VirusTotal requests, and external web links.
