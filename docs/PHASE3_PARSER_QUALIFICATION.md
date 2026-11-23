# Phase 3 parser qualification benchmark

Date: 2026-11-23  
Tasks: `FLAIR-P3-001` (partial), `FLAIR-P3-002` (safe routing decision recorded)

## Outcome

FLAIR now has a repeatable, versioned parser-parity benchmark contract. It measures row counts, required-field coverage, timestamp quality, parser errors, elapsed time and process memory. A comparison is refused unless both results use the same qualification case, artifact family and exact source SHA-256.

The current report is intentionally **blocked**, not passed. The repository has no redistributable same-source fixture set processed by IRFlow, Juntei 1.1.0, selected Eric Zimmerman tools and Plaso. It also contains a verified Juntei contract mismatch: [`electron/juntei-templates.json`](../electron/juntei-templates.json) identifies Juntei 1.0.0/main `ad90313`, while the approved qualification target in [`parser-qualification-manifest.json`](../qualification/parser-qualification-manifest.json) is Juntei 1.1.0 at `c6377419fa7b839e616500da43002176aeaef626`.

This blocks a claim of parser parity, but it no longer blocks a safe routing decision: FLAIR keeps its currently tested direct parsers and leaves unqualified artifact families disabled rather than automatically selecting Juntei or an EZ tool.

## Implemented benchmark components

- [`electron/qualification/parser-parity.js`](../electron/qualification/parser-parity.js) defines manifest validation, bounded memory/time measurement, row/field/timestamp summaries, same-source enforcement and material-difference reporting.
- [`qualification/parser-qualification-manifest.json`](../qualification/parser-qualification-manifest.json) pins tool/commit/licence state, candidate parsers, required fields, timestamp fields, unique qualification case IDs and missing fixture conditions.
- [`scripts/run-parser-parity.cjs`](../scripts/run-parser-parity.cjs) performs the non-invasive contract audit and writes the current JSON report. It does not execute or download third-party forensic tools.
- [`qualification/parser-parity-current.json`](../qualification/parser-parity-current.json) is the latest measured snapshot.
- [`tests/flair-phase3-parser-parity.test.js`](../tests/flair-phase3-parser-parity.test.js) verifies IDs, drift blocking, timestamp ambiguity, measurements, same-source hashes and parity differences.

Run it with:

```powershell
pnpm run benchmark:parser-parity
```

The command returning report state `blocked` is expected until qualified external outputs are supplied. It exits nonzero only when the benchmark itself or a measured contract fails.

## Current measured evidence

| Evidence | Result | What it proves | What it does not prove |
|---|---:|---|---|
| Juntei CSV import contracts | 55/55 exact and column-order-independent matches | FLAIR recognizes all 55 currently stored Juntei 1.0.0 output templates; 1,348 declared columns and 165 timestamp-column declarations are covered | Juntei 1.1.0 output compatibility or source-artifact parsing correctness |
| IRFlow EVTX tests | Existing automated evidence | Direct parser has schema/stream tests referenced by the manifest | Parity with Juntei, EvtxECmd or Plaso on the same EVTX files |
| IRFlow MFT tests | Existing automated evidence | Direct parser handles the tested MFT record/ADS cases | Whole-volume parity with Juntei, MFTECmd or Plaso |
| IRFlow USN tests | Unit evidence only | Helper semantics are tested | End-to-end raw `$J` parity |
| Plaso 20230327 import | Existing automated evidence | Supported storage imports into FLAIR | External `log2timeline` generation or parser parity |

## Required fixture package

Each `FLAIR-QC-*` case must contain:

1. a source artifact and SHA-256;
2. positive, malformed, truncated and unsupported-version variants where the format permits;
3. native outputs from each exact tool build, plus executable SHA-256 and full argv;
4. expected record count and adjudicated exceptions;
5. required-field and timestamp expectations;
6. Windows version, architecture, locale and timezone;
7. execution duration, peak RSS/heap and parser errors;
8. redistribution status for every fixture and native output.

Registry qualification additionally requires clean versus transaction-log-replayed hives. Results created from different source hashes are never parity-comparable.

## Verified findings versus assumptions

Verified: benchmark code behavior, unique case IDs, exact-source enforcement, Juntei contract drift, 55 stored contract matches, existing IRFlow/Plaso test locations and missing matrix cells.

Unverified: Juntei 1.1.0 schemas, current EZ tool schemas/versions, same-source count/field/timestamp parity, malformed-input behavior of external tools, production throughput and legal permission to redistribute fixtures or Juntei binaries.
