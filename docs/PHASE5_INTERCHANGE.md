# Phase 5 interoperability note — DFIR-IRIS and Kuiper (FLAIR-P5-016)

Status: **deferred, and absent from the release.** Nothing in this repository can
transmit case data to another system.

## 1. Decision

`FLAIR_DATA_MODEL.md` §9.2 lists two optional interoperability outputs:

```text
interoperability/dfir-iris-1/case-findings.json
interoperability/kuiper-1/records.jsonl
```

Both remain unimplemented. The plan requires them to be "either version-pinned and
fixture-tested or explicitly absent from the release; no connector silently
transmits case data." This note is the explicit absence.

## 2. Why not a best-effort mapping

A mapping written against an unspecified target version produces a file that looks
authoritative and imports incorrectly — an investigator would then be diagnosing a
tool defect that is really a schema mismatch. Both targets are moving:

- DFIR-IRIS version 2.x changed its module/asset/finding API surface and its
  attribute typing; the JSON export shape is not a stable public contract.
- Kuiper's ingestion schema is driven by analyst-defined query/output columns, so a
  "canonical" mapping would need per-deployment configuration.

Qualifying either one requires pinning an exact target version, capturing a fixture
from that version, and testing import in the target application. None of that can be
done from this environment.

## 3. What is safe to do today

The Stage 3 export is lossless and self-describing, which is the precondition for any
mapping:

- `data/events/`, `data/artifacts/type=`, `data/detections/`,
  `data/relationships/` carry full provenance (`source_locator`,
  `source_record_key`, parser id/version, import batch, job/tool execution, native
  output id);
- `analyst/{notes,findings}.jsonl` carry the analyst narrative with revisions and
  authorship;
- `manifest.json` records the contract, schema version, snapshot revisions, per-file
  counts and hashes, completeness status and every gap;
- `interoperability/timesketch-1/events.jsonl` demonstrates the projection pattern
  (derived file, declared loss, FLAIR ids retained, local write only).

Anyone who needs IRIS or Kuiper today can read those files directly; the export is
the interchange format, and an adapter can be written outside FLAIR without touching
case truth.

## 4. Conditions for implementing P5-016

1. Pin the target: DFIR-IRIS release (for example `2.4.x`) or Kuiper version, recorded
   in the manifest as `target.version`.
2. Capture a fixture export from that exact release and check it into
   `tests/fixtures/interchange/`.
3. Implement the mapping as a pure projection in
   `electron/export/interoperability/<target>.js`, in the shape of
   `timesketch.js`: no I/O, declared `lossy` list, `flair_*` identifiers retained.
4. Extend `stage3-reader.js` to validate the new projection shape the way it
   validates the Timesketch file.
5. Add a round-trip fixture test that imports the projected file into the target
   application (or a recorded schema validator for it) and resolves every imported
   row back to its FLAIR record id.
6. Keep transmission out of FLAIR. A future upload/integration feature needs its own
   plan item, an explicit user action, and an audit record — a projection file is not
   a connector.

## 5. Risk of leaving it unimplemented

Low and bounded: the release contains no network egress for case data, so the failure
mode is "the analyst exports FLAIR data and maps it manually", not "data silently went
somewhere". The manifest makes the absence explicit, so a consumer never has to guess
whether an IRIS file was supposed to be there.
