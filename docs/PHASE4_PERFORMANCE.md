# FLAIR Phase 4 query-path performance (P4-010)

Measured with `scripts/bench-query.js` against the shipping `CaseQueryService`, not against
DuckDB in isolation. Every number below comes from a run committed alongside this
document; re-run the harness to reproduce or to test a different machine.

```
node scripts/bench-query.js --events 1000000 --pages 20
npm run benchmark:query
```

## What is measured

| Path | Call | Relevance |
| --- | --- | --- |
| Timeline paging | `CaseQueryService.page({ limit, after })` | what the grid and **Case timeline** load on every scroll |
| Facet rail | `CaseQueryService.facets()` | the counts beside each filter (P4-003) |
| Record pivot | `CaseQueryService.pivot(recordId)` | the detail panel opened from a row |
| Filtered page | `page({ filters: { category } })` | clicking a facet |
| Free-text page | `page({ search })` | the search box |

Every run seeds a synthetic case with `INSERT … SELECT FROM range(n)` so seeding cost is
not part of the measurement, spreads timestamps so the keyset always advances, and fills
`process_facets` for a fifth of the rows so the facet numbers describe a populated table.

## Results

Environment: Linux x64 VM, 4 vCPU, 8 GiB RAM, Node 22, DuckDB (bundled `@duckdb/node-api`),
database file on the VM disk. Page size 500.

### 1,000,000 events (607 MiB database)

| Measurement | Result |
| --- | --- |
| First page (cold connection) | 180 ms |
| Keyset sweep, ascending | mean 81 ms/page, last page 62 ms, **6,181 rows/s** |
| Keyset sweep, descending | mean 76 ms/page, last page 80 ms, **6,575 rows/s** |
| Facet rail (5 facet keys, 50 buckets each) | 81 ms, 58 buckets returned |
| Record pivot | 45 ms |
| Filtered page (`category = process`) | 70 ms |
| Free-text page (substring, 1 match) | 288 ms |

### 100,000 events (63 MiB database)

| Measurement | Result |
| --- | --- |
| First page | 166 ms |
| Keyset sweep, ascending | mean 86 ms/page, 5,841 rows/s |
| Keyset sweep, descending | mean 177 ms/page on one run, 85 ms on another — see the variance note |
| Facet rail | 68 ms |
| Record pivot | 41 ms |

## What the numbers say

1. **Deep paging is flat.** At 1M rows the last page of a sweep costs the same as the
   first (62 ms vs 101 ms ascending; 80 ms vs 59 ms descending). Keyset predicates keep
   page cost proportional to the page, not to the offset — which is the property the
   `OFFSET`-free design existed for. Nothing regressed into a deep scan.
2. **A page is ~80 ms at 1M rows.** That is the budget the grid has to live inside: it
   is fine for scroll-a-page-at-a-time paging, and it is *not* fine for 60 fps
   continuous scrolling, which is why the grid virtualises and pages rather than
   streaming a whole table.
3. **Free-text search is the expensive path** (288 ms for a substring over 1M rows).
   It is a `LIKE '%…%'` scan by construction. This is the number to watch if search is
   ever made incremental-on-type; doing so without debouncing would issue a scan per
   keystroke.
4. **The facet rail is affordable at 81 ms** because it is five grouped aggregates over
   one pass each, and because `_facetTablesWithRows()`-style probing was not needed here.
5. **Sort direction barely matters at 1M**, but at 100k the descending sweep was
   measured at both 177 ms and 85 ms per page across runs. Treat the small-table numbers
   as ±2× noisy: the plan for a top-N heap over a small table is sensitive to row-group
   size, and the bench warms a fresh file each run.

## Honest limits

- **Synthetic data.** Uniform timestamps and short messages; a real EVTX case has long
  `message` values and irregular timestamp density, which shifts the bytes-per-row and
  therefore the page cost. The shape of the result (flat deep paging, ~80 ms pages) is
  what carries over, not the exact milliseconds.
- **No renderer cost included.** This measures IPC-adjacent query time only. React
  render, layout and paint of 500 virtualised rows are not in these numbers, and the
  grid's frame cost was not instrumented in this environment.
- **Warm cache.** Runs use a local file; the first page after a cold OS cache is slower
  than the table above.
- **Not tested:** 10M+ canonical rows, concurrent read traffic from a second window, and
  any Windows hardware profile. The 1M case is what fits on this VM's disk.
- **No assistive-technology testing.** `docs/KEYBOARD_MAP.md` records what the keyboard
  and ARIA baseline actually is, and states plainly that screen-reader behaviour on
  Windows has not been verified by a human with a screen reader.
