#!/usr/bin/env node
"use strict";

/**
 * Canonical-plane read path harness (FLAIR-P4-010, performance half).
 *
 * Measures the code the grid and the new views actually call — `CaseQueryService.page`,
 * `facets`, `pivot`, `authGraph` — against a seeded canonical plane, so the numbers are
 * a statement about the shipping query path rather than about DuckDB in isolation.
 *
 * The point of the run is the paging shape: the timeline never does `OFFSET`, it walks
 * `(timestamp_utc, record_id)` keyset predicates, so a full sweep should cost roughly
 * the same per page at row 900,000 as at row 0. If that stops being true, deep paging
 * has regressed into a scan and the bench says so.
 *
 * Usage:
 *   node scripts/bench-query.js --events 100000
 *   node scripts/bench-query.js --events 1000000 --json
 */

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { DuckDBInstance } = require("@duckdb/node-api");

const { migrateAnalytics } = require("../electron/storage/analytics-migrations");
const { CaseQueryService } = require("../electron/db/case-query-service");

const CASE_ID = "11111111-1111-7111-8111-111111111111";
const ASSET_ID = "22222222-2222-7222-8222-222222222222";
const COLLECTION_ID = "33333333-3333-7333-8333-333333333333";
const EVIDENCE_ID = "55555555-5555-7555-8555-555555555555";
const PAGE_SIZE = 500;

function parseArgs(argv) {
  const args = { events: 100000, json: false, pages: 100 };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--events") args.events = Math.max(1, Number(argv[++i]) || args.events);
    else if (arg === "--pages") args.pages = Math.max(2, Number(argv[++i]) || args.pages);
    else if (arg === "--json") args.json = true;
    else if (arg === "--help" || arg === "-h") args.help = true;
  }
  return args;
}

async function seed(connection, events) {
  await connection.run(
    `INSERT INTO forensic_events(
       record_id, case_id, asset_id, evidence_id, collection_id, import_batch_id,
       timestamp_utc, timestamp_original, timezone_original, timestamp_precision,
       timestamp_status, category, action, outcome, source_product, source_provider,
       source_channel, source_event_code, severity, user_name, computer_name, message,
       summary, source_locator, source_record_key, parser_id, parser_version,
       raw_record_json, created_at_utc)
     SELECT
       printf('%08x-0000-7000-8000-%012x', i, i),
       ?, ?, ?, ?, 'bench-batch',
       strftime(TIMESTAMP '2026-01-01 00:00:00' + to_seconds(i), '%Y-%m-%d %H:%M:%S'),
       strftime(TIMESTAMP '2026-01-01 00:00:00' + to_seconds(i), '%Y-%m-%d %H:%M:%S'),
       'UTC', 'seconds', 'parsed',
       CASE i % 5 WHEN 0 THEN 'process' WHEN 1 THEN 'network' WHEN 2 THEN 'authentication'
                   WHEN 3 THEN 'registry' ELSE 'file' END,
       CASE i % 5 WHEN 0 THEN 'start' WHEN 1 THEN 'connect' WHEN 2 THEN 'logon'
                   WHEN 3 THEN 'set-value' ELSE 'create' END,
       'success', 'windows', 'Microsoft-Windows-Sysmon',
       'Microsoft-Windows-Sysmon/Operational', CAST(1 + (i % 30) AS VARCHAR),
       'info', 'WS01\\analyst', 'WS01-' || CAST(i % 50 AS VARCHAR),
       'benchmark event ' || CAST(i AS VARCHAR) || ' from the query path fixture',
       'event ' || CAST(i AS VARCHAR),
       'evtx/Security.evtx#record=' || CAST(i AS VARCHAR),
       'record:' || CAST(i AS VARCHAR),
       'irflow.evtx', '1', '{"EventID":1}', '2026-01-01T00:00:05.000Z'
     FROM range(0, ?) AS t(i)`,
    [CASE_ID, ASSET_ID, EVIDENCE_ID, COLLECTION_ID, events],
  );
  // Facet rows are what the rail reads; without them the facet numbers describe an
  // empty table instead of a realistic one.
  await connection.run(
    `INSERT INTO process_facets(record_id, process_id, image, command_line)
     SELECT printf('%08x-0000-7000-8000-%012x', i, i), i, 'proc' || CAST(i % 200 AS VARCHAR), 'cmd /c bench ' || CAST(i AS VARCHAR)
     FROM range(0, ?) AS t(i) WHERE i % 5 = 0`,
    [events],
  );
}

async function timed(fn) {
  const started = process.hrtime.bigint();
  const value = await fn();
  return { ms: Number(process.hrtime.bigint() - started) / 1e6, value };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    process.stdout.write("Usage: node scripts/bench-query.js [--events N] [--json]\n");
    return;
  }

  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-bench-query-"));
  const dbPath = path.join(root, "analytics.duckdb");
  const instance = await DuckDBInstance.create(dbPath);
  const connection = await instance.connect();
  await migrateAnalytics(connection);

  const seedResult = await timed(() => seed(connection, args.events));

  const service = new CaseQueryService({ connect: async () => connection, caseId: CASE_ID });

  const firstPage = await timed(() => service.page({ limit: PAGE_SIZE }));
  const facets = await timed(() => service.facets({}, { limit: 50 }));
  const pivot = await timed(() => service.pivot(firstPage.value.rows[0].record_id));

  /**
   * Walk `pages` pages in one direction, timing each. The comparison that matters is
   * first page against last page: with keyset paging the two should be within noise,
   * and if they are not, the deep-paging regression is visible here.
   */
  const sweep = async (sortDirection) => {
    const timings = [];
    let spec = { limit: PAGE_SIZE, sortDirection };
    for (let index = 0; index < args.pages; index += 1) {
      const result = await timed(() => service.page(spec));
      timings.push(result.ms);
      const page = result.value;
      if (!page.hasMore || !page.nextCursor) break;
      // The service owns the cursor format on purpose; the bench consumes it the way
      // the renderer does rather than reaching into the row shape.
      spec = { limit: PAGE_SIZE, sortDirection, after: page.nextCursor };
    }
    const total = timings.reduce((sum, value) => sum + value, 0);
    return {
      pages: timings.length,
      rows: timings.length * PAGE_SIZE,
      firstMs: Number(timings[0].toFixed(1)),
      lastMs: Number(timings[timings.length - 1].toFixed(1)),
      meanMs: Number((total / timings.length).toFixed(1)),
      worstMs: Number(Math.max(...timings).toFixed(1)),
      totalMs: Number(total.toFixed(1)),
      rowsPerSecond: Math.round(((timings.length * PAGE_SIZE) / total) * 1000),
    };
  };

  const ascending = await sweep("asc");
  const descending = await sweep("desc");

  // The two shapes an analyst actually types: a facet filter and a free-text search.
  // Free-text is a substring scan by construction, so it is the honest worst case.
  const filtered = await timed(() => service.page({ limit: PAGE_SIZE, filters: { category: "process" }, sortDirection: "desc" }));
  const searched = await timed(() => service.page({ limit: PAGE_SIZE, search: "event 999999", sortDirection: "desc" }));

  const summary = {
    events: args.events,
    seedSeconds: Number((seedResult.ms / 1000).toFixed(2)),
    pageSize: PAGE_SIZE,
    firstPageMs: Number(firstPage.ms.toFixed(1)),
    sweepAscending: ascending,
    sweepDescending: descending,
    filteredPageMs: Number(filtered.ms.toFixed(1)),
    filteredRows: filtered.value.rows.length,
    searchPageMs: Number(searched.ms.toFixed(1)),
    searchRows: searched.value.rows.length,
    facetsMs: Number(facets.ms.toFixed(1)),
    // facets() returns one array of {value,count,label?} rows per requested key.
    facetBuckets: Object.values(facets.value || {}).reduce((sum, buckets) => sum + (Array.isArray(buckets) ? buckets.length : 0), 0),
    pivotMs: Number(pivot.ms.toFixed(1)),
    dbMiB: Number((fs.statSync(dbPath).size / 1024 / 1024).toFixed(1)),
    sampledAt: new Date().toISOString(),
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
  };

  if (args.json) process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
  else {
    process.stdout.write(
      `Canonical query path: ${summary.events.toLocaleString("en-US")} events, page size ${PAGE_SIZE}\n`
      + `  first page   ${summary.firstPageMs} ms\n`
      + `  sweep asc    ${ascending.pages} pages (${ascending.rows.toLocaleString("en-US")} rows), first ${ascending.firstMs} ms,`
      + ` last ${ascending.lastMs} ms, mean ${ascending.meanMs} ms, ${ascending.rowsPerSecond.toLocaleString("en-US")} rows/s\n`
      + `  sweep desc   ${descending.pages} pages (${descending.rows.toLocaleString("en-US")} rows), first ${descending.firstMs} ms,`
      + ` last ${descending.lastMs} ms, mean ${descending.meanMs} ms, ${descending.rowsPerSecond.toLocaleString("en-US")} rows/s\n`
      + `  filtered     ${summary.filteredPageMs} ms (category=process, ${summary.filteredRows} rows)\n`
      + `  search       ${summary.searchPageMs} ms (substring, ${summary.searchRows} rows)\n`
      + `  facets       ${summary.facetsMs} ms (${summary.facetBuckets} buckets)\n`
      + `  pivot        ${summary.pivotMs} ms\n`
      + `  db           ${summary.dbMiB} MiB\n`,
    );
  }

  try { service.close(); } catch { /* closed */ }
  try { connection.closeSync(); } catch { /* closed */ }
  try { instance.closeSync(); } catch { /* closed */ }
  fs.rmSync(root, { recursive: true, force: true });
}

main().catch((error) => {
  process.stderr.write(`${error?.stack || error}\n`);
  process.exit(1);
});
