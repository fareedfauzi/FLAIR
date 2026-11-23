# ADR-003: Canonical parser routing while parity is incomplete

Status: accepted for the current development baseline  
Date: 2026-11-23  
Related tasks: `FLAIR-P3-001`, `FLAIR-P3-002`

## Context

The parser qualification matrix is incomplete and the stored Juntei CSV contracts target an older build than the pinned Juntei qualification version. Automatically replacing an existing parser would therefore be an unverified forensic behavior change. Automatically running multiple parsers would create duplicate observations and ambiguous provenance.

## Decision

1. Raw EVTX, `$MFT` and `$J` continue to use the existing IRFlow direct parsers for this baseline. Their selection is verified in [`electron/parsers/index.js`](../electron/parsers/index.js); this decision does not claim cross-tool parity.
2. Existing qualified Plaso storage uses the FLAIR Plaso importer. FLAIR does not execute external Plaso and Plaso does not replace a direct artifact parser.
3. Prefetch and registry hives remain fail-closed in [`electron/parsers/index.js`](../electron/parsers/index.js). Amcache, SRUM, LNK, Jump Lists and browser artifacts have no new automatic raw-parser route until their same-source qualification cells pass.
4. Juntei 1.1.0 is not invoked or bundled. Existing Juntei 1.0.0 CSV template recognition is import compatibility only. RPL-1.5 legal review and refreshed 1.1.0 output contracts are mandatory before an adapter can advance.
5. No Eric Zimmerman executable is selected suite-wide. Each proposed tool requires its own pinned version, licence review and same-source fixture result.
6. Cross-validation is explicit analyst action. Its records retain parser/tool identity and are never silently merged into the canonical observation.
7. The machine-readable matrix and current report are authoritative qualification state; documentation cannot upgrade a `blocked` cell.

## Consequences

- Current raw-parser behavior remains stable while evidence is gathered.
- Broad artifact coverage advances more slowly, but unsupported input cannot be mistaken for qualified evidence.
- Juntei can still be evaluated through supplied outputs without distributing or invoking the executable.
- A future parser switch requires a new ADR revision referencing completed same-source results and adjudicated differences.

## Rejected alternatives

- **Make Juntei canonical immediately:** rejected because the stored contracts are version-stale, same-source results are absent and redistribution remains legally blocked.
- **Use Plaso for everything:** rejected because FLAIR currently qualifies storage import, not external generation, and broad dependency/runtime costs remain.
- **Install all EZ tools and choose dynamically:** rejected because versions, licences and schemas are per-tool and automatic overlap would violate the one-canonical-parser rule.
- **Run every parser and deduplicate afterward:** rejected because superficially similar rows are not necessarily equivalent forensic observations.
