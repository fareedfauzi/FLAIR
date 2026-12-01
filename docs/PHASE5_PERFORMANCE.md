# Stage 3 export performance qualification (FLAIR-P5-013)

Status: **harness delivered and measured at 1,000,000 events; 10M and 50M runs still
need qualification hardware.** This document records what was measured, what it
implies, and exactly how to reproduce and extend it.

## 1. Harness

`scripts/bench-export.js` seeds a synthetic case into a throwaway workspace and runs
the shipping `Stage3Exporter` against it — snapshot, keyset pagination, facet reads,
streaming partition writer, hashing, manifest, atomic rename. It measures the release
code path, not a micro-benchmark.

```bash
node scripts/bench-export.js --events 100000
node scripts/bench-export.js --events 1000000 --json
node scripts/bench-export.js --events 1000000 --keep   # keep the workspace to inspect output
```

Fixture properties that make this an honest worst case:

- every event has a distinct timestamp spread across 12 months, so the writer rotates
  parts constantly instead of appending to one file;
- categories cycle through five kinds so partitions are realistic;
- every record carries a source locator, message, summary and raw record, so
  serialization and hashing do real work (~1.1 kB per exported record).

Seeding uses a single `INSERT … SELECT FROM range(n)`, so fixture construction does not
inflate the export measurement (seeding 1M took 13.8 s; it is reported separately).

## 2. Measured

| Events | Export time | Throughput | Output | Files | Peak RSS |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 100,000 | 13.1 s | 7,647 events/s | 105 MiB | 156 | 349 MiB |
| 1,000,000 | 128.3 s | 7,797 events/s | 1,051 MiB | 1,388 | 1,575 MiB |

Measured on this workspace VM (4 vCPU, 8 GiB, Linux x64, Node 22.22.1, DuckDB in
memory, tmpfs-backed temp directory). Throughput is flat between 100k and 1M, which is
the property that matters: cost per record does not grow with case size, so the export
is linear rather than quadratic in events.

Peak RSS at 1M is ~1.5 GiB for 1.05 GiB of output — the row batch (10,000 events with
raw records) plus the V8 heap. RSS is not proportional to case size: the writer streams,
and only one batch is resident.

### Optimisations made during qualification

Two changes were needed to reach the numbers above; both are in the shipping code.

1. **Batch size 2,000 → 10,000** (`EVENT_BATCH_SIZE`). Profiling showed the export was
   dominated by DuckDB round trips, not by row volume or serialization: each batch cost
   one event query plus up to five facet queries. Raising the batch was a 3x improvement
   (2,497 → 7,647 events/s at 100k).
2. **Facet-table probe once per export.** A single `EXISTS` query per facet table now
   decides whether any rows exist for the case; empty facet tables are skipped for every
   batch. A case whose events carry no typed facets no longer pays five empty round trips
   per batch.
3. **Buffered part writes and a replacer-free JSON fast path.** Records are buffered
   (256 KiB / 4,096 records) before each write syscall, and `jsonLine` only falls back to
   the BigInt replacer when serialization actually fails. These are secondary (about 10%)
   but they also removed a per-record syscall.

Buffering changes nothing about the output: `tests/flair-phase5-recovery.test.js` asserts
that the concatenated part bytes and every part SHA-256 match a per-record write, and that
a write failure abandons the buffered records rather than publishing them later.

## 3. Extrapolation to 10M and 50M

Linear fit at 7,800 events/s:

| Events | Projected export time | Projected output |
| ---: | ---: | ---: |
| 10,000,000 | ~21 min | ~10.5 GiB |
| 50,000,000 | ~1 h 47 min | ~52 GiB |

These are projections, **not** qualification results. Three separate reasons they must
be re-measured on the target hardware rather than quoted:

1. **Free disk.** 50M events need ~52 GiB of output plus the export's own temp copy;
   the destination must have it, or the run fails as `incomplete`.
2. **Defender and NTFS.** A Windows qualification run pays real-time scanning per file
   write and NTFS metadata costs that the Linux figure does not include; the 1M run wrote
   1,388 files, and 50M writes roughly 70,000.
3. **DuckDB cold cache.** The 1M run reads from an in-memory database. A real 50M case
   reads a file-backed analytics database, where the keyset query becomes I/O bound.

## 4. Qualification procedure (to run on the target machine)

```powershell
# 1. Deterministic fixture, same generator as CI
node scripts/bench-export.js --events 10000000 --json | Tee-Object bench-10m.json

# 2. Second run to separate cold from warm cache
node scripts/bench-export.js --events 10000000 --json | Tee-Object bench-10m-warm.json

# 3. Full-scale run (needs >= 120 GiB free and 32 GiB RAM)
node scripts/bench-export.js --events 50000000 --json | Tee-Object bench-50m.json

# 4. Validate what was produced with the reference reader, not by eye
<app> --validate-export .\Case-BENCH\exports\FLAIR-...
```

Record for each run: wall time, throughput, peak RSS, output bytes, file count, and the
reference-reader verdict. Any run whose reference validation fails is a failed
qualification regardless of speed.

## 5. Acceptance thresholds proposed for the Stage 2 gate

| Metric | Threshold | Rationale |
| --- | --- | --- |
| Throughput | ≥ 5,000 events/s | Leaves 35% headroom over the measured 7.8k so a scan-heavy laptop still qualifies |
| Scaling | within 15% of linear from 1M to 10M | A superlinear result means an O(n²) path was introduced |
| Peak RSS | < 4 GiB at 50M | The app must co-exist with analysis tooling on a 32 GiB workstation |
| Failure behaviour | disk-full at any point leaves exactly one `.incomplete`, ledger `failed`, no published directory | Automated today by `tests/flair-phase5-recovery.test.js` |

A run that misses a threshold blocks the Stage 2 production gate; the numbers go in this
document rather than in a release note, because the next release must be compared against
a recorded baseline.
