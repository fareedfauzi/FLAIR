#!/usr/bin/env node
"use strict";

/**
 * Stage 3 export throughput harness (FLAIR-P5-013).
 *
 * Seeds a synthetic case of N events into a throwaway workspace and runs the real
 * `Stage3Exporter` against it, so the numbers describe the shipping code path —
 * snapshot, streaming partition writer, hashing, manifest — rather than a
 * micro-benchmark of one function.
 *
 * Usage:
 *   node scripts/bench-export.js --events 100000
 *   node scripts/bench-export.js --events 1000000 --json
 *
 * Events are inserted with one `INSERT … SELECT FROM range(n)` rather than a row
 * loop, so seeding cost does not dominate the measurement. Every event carries a
 * distinct timestamp (spread over 12 months) and a per-record unique key, which is
 * the worst case for partitioning: the writer rotates parts instead of appending to
 * one file.
 */

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { DuckDBInstance } = require("@duckdb/node-api");

const { migrateAnalytics } = require("../electron/storage/analytics-migrations");
const { migrateMetadata } = require("../electron/storage/metadata-migrations");
const { openSqlite } = require("../electron/storage/sqlite");
const { Stage3Exporter } = require("../electron/export/stage3-exporter");

const CASE_ID = "11111111-1111-7111-8111-111111111111";
const ASSET_ID = "22222222-2222-7222-8222-222222222222";
const COLLECTION_ID = "33333333-3333-7333-8333-333333333333";
const EVIDENCE_ID = "55555555-5555-7555-8555-555555555555";

function parseArgs(argv) {
  const args = { events: 100000, json: false, keep: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--events") args.events = Math.max(1, Number(argv[++i]) || args.events);
    else if (arg === "--json") args.json = true;
    else if (arg === "--keep") args.keep = true;
    else if (arg === "--help" || arg === "-h") args.help = true;
  }
  return args;
}

function directoryBytes(dir) {
  let total = 0;
  let files = 0;
  const walk = (current) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile()) {
        files += 1;
        total += fs.statSync(full).size;
      }
    }
  };
  walk(dir);
  return { bytes: total, files };
}

async function seedAnalytics(connection, events) {
  // A deterministic UUID-shaped id per row keeps the fixture canonical without
  // generating a million UUIDs in JavaScript.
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
       strftime(TIMESTAMP '2026-01-01 00:00:00' + to_hours(i), '%Y-%m-%d %H:%M:%S'),
       strftime(TIMESTAMP '2026-01-01 00:00:00' + to_hours(i), '%Y-%m-%d %H:%M:%S'),
       'UTC', 'seconds', 'parsed',
       CASE i % 5 WHEN 0 THEN 'process' WHEN 1 THEN 'network' WHEN 2 THEN 'authentication'
                   WHEN 3 THEN 'registry' ELSE 'file' END,
       CASE i % 5 WHEN 0 THEN 'start' WHEN 1 THEN 'connect' WHEN 2 THEN 'logon'
                   WHEN 3 THEN 'set-value' ELSE 'create' END,
       'success', 'windows', 'Microsoft-Windows-Sysmon',
       'Microsoft-Windows-Sysmon/Operational', CAST(1 + (i % 30) AS VARCHAR),
       'info', 'WS01\\analyst', 'WS01',
       'benchmark event ' || CAST(i AS VARCHAR),
       'event ' || CAST(i AS VARCHAR) || ' of the throughput fixture',
       'evtx/Security.evtx#record=' || CAST(i AS VARCHAR),
       'record:' || CAST(i AS VARCHAR),
       'irflow.evtx', '1', '{"EventID":1}', '2026-01-01T00:00:05.000Z'
     FROM range(0, ?) AS t(i)`,
    [CASE_ID, ASSET_ID, EVIDENCE_ID, COLLECTION_ID, events],
  );
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    process.stdout.write("Usage: node scripts/bench-export.js [--events N] [--json] [--keep]\n");
    return;
  }

  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-bench-export-"));
  const workspacePath = path.join(root, "Case-BENCH");
  fs.mkdirSync(workspacePath, { recursive: true });

  const dbPath = path.join(workspacePath, "metadata.sqlite");
  migrateMetadata(dbPath);
  const metadataDb = openSqlite(dbPath);

  const instance = await DuckDBInstance.create(":memory:");
  const analytics = await instance.connect();
  await migrateAnalytics(analytics);

  metadataDb.prepare(
    `INSERT INTO cases(case_id, name, status, created_at_utc, updated_at_utc, default_timezone, workspace_format_version)
     VALUES (?, 'Benchmark case', 'open', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', 'UTC', 1)`,
  ).run(CASE_ID);
  metadataDb.prepare(
    `INSERT INTO assets(asset_id, case_id, asset_type, display_name, created_at_utc, updated_at_utc, metadata_json)
     VALUES (?, ?, 'workstation', 'WS01', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', '{}')`,
  ).run(ASSET_ID, CASE_ID);
  metadataDb.prepare(
    `INSERT INTO evidence_collections(collection_id, case_id, name, collector, acquired_at_utc, imported_at_utc, source_timezone, metadata_json)
     VALUES (?, ?, 'Benchmark collection', 'synthetic', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', 'UTC', '{}')`,
  ).run(COLLECTION_ID, CASE_ID);
  metadataDb.prepare(
    `INSERT INTO evidence_items(evidence_id, collection_id, asset_id, artifact_type, original_path, current_path, relative_path,
       size_bytes, availability, metadata_json, created_at_utc, updated_at_utc)
     VALUES (?, ?, ?, 'evtx', 'C:/bench/Security.evtx', ?, 'Security.evtx', 0, 'available', '{}',
       '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')`,
  ).run(EVIDENCE_ID, COLLECTION_ID, ASSET_ID, path.join(workspacePath, "Security.evtx"));

  const seedStarted = process.hrtime.bigint();
  await seedAnalytics(analytics, args.events);
  const seedMs = Number(process.hrtime.bigint() - seedStarted) / 1e6;

  const exporter = new Stage3Exporter({
    metadataDb,
    analyticsConnection: analytics,
    caseId: CASE_ID,
    workspacePath,
    generator: { name: "FLAIR", version: "bench" },
  });

  let peakRss = 0;
  const sampleRss = () => { peakRss = Math.max(peakRss, process.memoryUsage().rss); };
  const rssTimer = setInterval(sampleRss, 50);

  const runStarted = process.hrtime.bigint();
  const result = await exporter.run({ destinationDirectory: path.join(workspacePath, "exports") });
  const runMs = Number(process.hrtime.bigint() - runStarted) / 1e6;
  clearInterval(rssTimer);
  sampleRss();

  const output = directoryBytes(result.directory);
  const summary = {
    events: args.events,
    seedSeconds: Number((seedMs / 1000).toFixed(2)),
    exportSeconds: Number((runMs / 1000).toFixed(2)),
    eventsPerSecond: Math.round((args.events / runMs) * 1000),
    outputBytes: output.bytes,
    outputMiB: Number((output.bytes / 1024 / 1024).toFixed(1)),
    files: output.files,
    peakRssMiB: Number((peakRss / 1024 / 1024).toFixed(0)),
    bytesPerEvent: Math.round(output.bytes / args.events),
    status: result.status,
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
  };

  if (args.json) process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
  else {
    process.stdout.write(
      `Stage 3 export: ${summary.events.toLocaleString("en-US")} events\n`
      + `  export      ${summary.exportSeconds}s (${summary.eventsPerSecond.toLocaleString("en-US")} events/s)\n`
      + `  output      ${summary.outputMiB} MiB in ${summary.files} files (${summary.bytesPerEvent} B/event)\n`
      + `  peak RSS    ${summary.peakRssMiB} MiB\n`
      + `  completeness ${summary.status}\n`,
    );
  }

  try { metadataDb.close(); } catch { /* closed */ }
  try { analytics.closeSync(); } catch { /* closed */ }
  try { instance.closeSync(); } catch { /* closed */ }
  if (args.keep) process.stdout.write(`  workspace kept at ${root}\n`);
  else fs.rmSync(root, { recursive: true, force: true });
}

main().catch((err) => {
  process.stderr.write(`bench-export failed: ${err?.stack || err}\n`);
  process.exit(1);
});
