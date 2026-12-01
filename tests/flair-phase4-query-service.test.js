/**
 * FLAIR-P4-002 — case-wide canonical query service.
 *
 * The interesting properties are not "does SELECT work" but:
 *  - a full walk of the result set returns every row exactly once, even with
 *    heavy timestamp ties and rows whose timestamp is NULL (NULLS LAST);
 *  - the renderer cannot widen a query: unknown spec keys, fields, ops, sorts and
 *    facet keys are rejected, and there is no SQL entry point;
 *  - a cancelled query never yields a partial page that looks complete.
 */
const test = require("node:test");
const assert = require("node:assert/strict");

const { DuckDBInstance } = require("@duckdb/node-api");
const { migrateAnalytics } = require("../electron/storage/analytics-migrations");
const {
  CaseQueryService,
  QuerySpecError,
  compileQuery,
  decodeCursor,
  PAGE_SIZE_MAX,
} = require("../electron/db/case-query-service");

const CASE_ID = "case-q";

async function seed(t, { rows = 1200, ties = 10, nulls = 25 } = {}) {
  const instance = await DuckDBInstance.create(":memory:");
  const connection = await instance.connect();
  await migrateAnalytics(connection);
  t.after(() => {
    try { connection.closeSync(); } catch {}
    try { instance.closeSync(); } catch {}
  });

  // Every `ties` rows share a timestamp, so a keyset that ignores record_id loses rows.
  await connection.run(
    `INSERT INTO forensic_events(record_id, case_id, asset_id, evidence_id, import_batch_id, timestamp_utc, timestamp_status,
                                category, action, severity, computer_name, user_name, message, source_locator,
                                source_record_key, parser_id, parser_version, created_at_utc)
     SELECT 'rec-' || lpad(i::VARCHAR, 6, '0'), '${CASE_ID}', 'asset-' || (i % 3), 'ev-' || (i % 2), 'batch-1',
            TIMESTAMP '2026-01-01 00:00:00' + (i // ${ties}) * INTERVAL 1 MINUTE, 'parsed',
            CASE WHEN i % 5 = 0 THEN 'network' ELSE 'process' END, 'act', CASE WHEN i % 7 = 0 THEN 'high' ELSE 'info' END,
            'WS0' || (i % 4), 'user' || (i % 6), 'message ' || i, 'loc/' || i, 'key-' || i, 'irflow.evtx', '1',
            TIMESTAMP '2026-01-02 00:00:00'
     FROM range(0, ${rows}) t(i)`,
  );
  // Rows with no parseable timestamp must sort last and still be reachable by paging.
  await connection.run(
    `INSERT INTO forensic_events(record_id, case_id, asset_id, evidence_id, import_batch_id, timestamp_utc, timestamp_original,
                                timestamp_status, category, message, source_locator, source_record_key, parser_id, parser_version, created_at_utc)
     SELECT 'null-' || lpad(i::VARCHAR, 4, '0'), '${CASE_ID}', 'asset-0', 'ev-0', 'batch-1', NULL, 'not a date', 'invalid',
            'registry', 'unparsed ' || i, 'loc/null/' || i, 'nullkey-' || i, 'irflow.evtx', '1', TIMESTAMP '2026-01-02 00:00:00'
     FROM range(0, ${nulls}) t(i)`,
  );
  await connection.run(
    `INSERT INTO process_facets(record_id, process_id, image, command_line)
     SELECT 'rec-' || lpad(i::VARCHAR, 6, '0'), i, 'C:\\Windows\\System32\\cmd.exe', 'cmd.exe /c echo ' || i
     FROM range(0, ${rows}) t(i)`,
  );
  await connection.run(
    `INSERT INTO source_provenance(record_id, case_id, evidence_id, source_locator, source_record_key, parser_id, parser_version, batch_id)
     SELECT 'rec-' || lpad(i::VARCHAR, 6, '0'), '${CASE_ID}', 'ev-0', 'loc/' || i, 'key-' || i, 'irflow.evtx', '1', 'batch-1'
     FROM range(0, 12) t(i)`,
  );
  await connection.run(
    `INSERT INTO detection_rules(rule_key, rule_sha256, title, ruleset_name, level) VALUES ('rule-1', 'sha-1', 'Suspicious Command', 'builtin', 'high')`,
  );
  await connection.run(
    `INSERT INTO detection_hits(detection_hit_id, case_id, asset_id, evidence_id, tool_execution_id, rule_key, rule_sha256,
                                timestamp_utc, severity, title, source_locator, native_hit_key)
     VALUES ('hit-1', '${CASE_ID}', 'asset-0', 'ev-0', 'exec-hayabusa', 'rule-1', 'sha-1', TIMESTAMP '2026-01-01 00:00:00',
             'high', 'Suspicious Command', 'out/hayabusa/1', 'hayabusa:1'),
            ('hit-2', '${CASE_ID}', 'asset-0', 'ev-0', 'exec-chainsaw', 'rule-1', 'sha-1', TIMESTAMP '2026-01-01 00:00:00',
             'high', 'Suspicious Command', 'out/chainsaw/1', 'chainsaw:1')`,
  );
  await connection.run(
    `INSERT INTO detection_evidence(detection_hit_id, record_type, record_id, relationship)
     VALUES ('hit-1', 'forensic_event', 'rec-000005', 'supports'), ('hit-2', 'forensic_event', 'rec-000005', 'supports')`,
  );

  return { connection, service: new CaseQueryService({ connect: () => connection, caseId: CASE_ID }) };
}

async function walk(service, spec, { pageSize = 97 } = {}) {
  const seen = [];
  let cursor = null;
  let pages = 0;
  for (;;) {
    const page = await service.page({ ...spec, limit: pageSize, after: cursor });
    pages += 1;
    seen.push(...page.rows.map((row) => row.record_id));
    if (!page.hasMore) {
      assert.equal(page.nextCursor, null, "the last page must not advertise a cursor");
      break;
    }
    assert.ok(page.nextCursor, "a page with more rows must return a cursor");
    cursor = page.nextCursor;
    assert.ok(pages < 200, "paging did not terminate");
  }
  return { seen, pages };
}

test("a keyset walk returns every row exactly once, ties and NULL timestamps included", async (t) => {
  const { service } = await seed(t);
  const { seen, pages } = await walk(service, {});
  assert.equal(seen.length, 1225);
  assert.equal(new Set(seen).size, 1225, "no row may be returned twice or skipped");
  assert.equal(pages, Math.ceil(1225 / 97));
  // NULL timestamps are last, not first (no epoch-zero coercion).
  assert.ok(seen.slice(-25).every((id) => id.startsWith("null-")));
  assert.deepEqual(seen.slice(0, 3), ["rec-000000", "rec-000001", "rec-000002"]);
});

test("descending order pages the same population without gaps", async (t) => {
  const { service } = await seed(t);
  const { seen } = await walk(service, { sortDirection: "desc" }, { pageSize: 113 });
  assert.equal(new Set(seen).size, 1225);
  assert.equal(seen[0], "rec-001199", "descending starts at the newest timestamp");
  assert.ok(seen.slice(-25).every((id) => id.startsWith("null-")), "descending also keeps NULLS LAST");
});

test("page size is capped and defaults are applied", async (t) => {
  const { service } = await seed(t, { rows: 30, nulls: 0 });
  const capped = await service.page({ limit: 999999 });
  assert.equal(capped.limit, PAGE_SIZE_MAX);
  const fallback = await service.page({});
  assert.equal(fallback.limit, 500);
  assert.equal(fallback.rows.length, 30);
  assert.equal(fallback.hasMore, false);
});

test("cursors are opaque and invalid cursors are rejected, not ignored", async (t) => {
  const { service } = await seed(t, { rows: 40, nulls: 0 });
  const page = await service.page({ limit: 5 });
  assert.equal(typeof page.nextCursor, "string");
  assert.ok(!page.nextCursor.includes("rec-"), "cursor must not leak a raw record id");
  assert.deepEqual(Object.keys(decodeCursor(page.nextCursor)).sort(), ["recordId", "timestamp"]);
  await assert.rejects(() => service.page({ after: "not-a-cursor" }), QuerySpecError);
  await assert.rejects(() => service.page({ after: Buffer.from("{}").toString("base64url") }), QuerySpecError);
});

test("the spec is whitelisted: no SQL, no unknown keys, fields, ops, sorts or facet keys", async (t) => {
  const { service } = await seed(t, { rows: 20, nulls: 0 });

  await assert.rejects(() => service.page({ sql: "SELECT * FROM forensic_events" }), /does not accept "sql"/);
  await assert.rejects(() => service.page({ filters: { "record_id); DROP TABLE forensic_events; --": { op: "eq", value: "x" } } }), /unknown filter field/);
  await assert.rejects(() => service.page({ filters: { computer_name: { op: "regex", value: ".*" } } }), /unsupported op/);
  await assert.rejects(() => service.page({ sort: "message; DROP TABLE forensic_events" }), /cannot sort by/);
  await assert.rejects(() => service.facets({}, { keys: ["password_hash"] }), /unknown facet key/);
  await assert.rejects(() => service.page({ filters: { computer_name: { op: "in", value: [] } } }), /non-empty array/);
  await assert.rejects(() => service.page({ filters: { computer_name: { op: "eq", value: { evil: 1 } } } }), /needs a string/);

  // The compiled statement keeps user input in parameters, never in the text.
  const { sql, params } = compileQuery({ filters: { computer_name: { op: "eq", value: "WS01'; DROP TABLE forensic_events; --" } } }, CASE_ID);
  assert.ok(!sql.includes("DROP TABLE"), "input must not be interpolated into SQL");
  assert.equal(params.at(-2), "WS01'; DROP TABLE forensic_events; --");
  assert.equal(params[0], CASE_ID, "every query is scoped to one case");
});

test("filters cover envelope columns, facet tables and free text", async (t) => {
  const { service } = await seed(t);

  const byHost = await service.page({ filters: { computer_name: "WS01" }, limit: 5000 });
  assert.ok(byHost.rows.length > 0);
  assert.ok(byHost.rows.every((row) => row.computer_name === "WS01"));

  const byList = await service.page({ filters: { category: { op: "in", value: ["network"] } }, limit: 5000 });
  assert.ok(byList.rows.every((row) => row.category === "network"));

  const byFacet = await service.page({ filters: { "process.image": { op: "contains", value: "CMD.EXE" } }, limit: 5000 });
  assert.equal(byFacet.rows.length, 1200, "facet filters use LIKE case-insensitively and do not multiply rows");

  const byPrefix = await service.page({ filters: { "process.command_line": { op: "prefix", value: "cmd.exe /c echo 1" } }, limit: 5000 });
  assert.ok(byPrefix.rows.length >= 1);

  const nullTime = await service.page({ filters: { timestamp_utc: { op: "is_null" } }, limit: 5000 });
  assert.equal(nullTime.rows.length, 25);
  assert.ok(nullTime.rows.every((row) => row.timestamp_utc === null && row.timestamp_status === "invalid"));

  const text = await service.page({ search: "message 1199", limit: 10 });
  assert.deepEqual(text.rows.map((row) => row.record_id), ["rec-001199"]);

  const wildcard = await service.page({ search: "%", limit: 10 });
  assert.equal(wildcard.rows.length, 0, "LIKE wildcards in search text are escaped");
});

test("facets count the filtered population per asset, evidence, category, severity, host and rule", async (t) => {
  const { service } = await seed(t);
  const facets = await service.facets({}, { keys: ["asset_id", "evidence_id", "category", "severity", "computer_name", "detection_rule"] });
  for (const key of ["asset_id", "evidence_id", "category", "severity", "computer_name"]) {
    assert.ok(Array.isArray(facets[key]) && facets[key].length > 0, `facet ${key} is empty`);
    const summed = facets[key].reduce((total, row) => total + Number(row.count), 0);
    assert.equal(summed, 1225, `facet ${key} must count every matching event exactly once`);
  }
  assert.equal(facets.detection_rule.length, 1);
  assert.equal(Number(facets.detection_rule[0].count), 2, "two tools, one rule, two hits");
  assert.equal(facets.detection_rule[0].label, "Suspicious Command");

  // Facets respect the active filter, so a drill-down never shows irrelevant values.
  const filtered = await service.facets({ filters: { computer_name: "WS01" } }, { keys: ["computer_name"] });
  assert.deepEqual(filtered.computer_name.map((row) => row.value), ["WS01"]);
});

test("pivot returns the event, its typed facet, every detecting tool and its provenance", async (t) => {
  const { service } = await seed(t);
  const pivot = await service.pivot("rec-000005");
  assert.equal(pivot.event.record_id, "rec-000005");
  assert.equal(pivot.facets.process.process_id, 5);
  assert.deepEqual(pivot.detections.map((hit) => hit.detection_hit_id), ["hit-1", "hit-2"]);
  assert.deepEqual(pivot.detections.map((hit) => hit.tool_execution_id), ["exec-hayabusa", "exec-chainsaw"]);
  assert.ok(pivot.detections.every((hit) => hit.relationship === "supports"));
  assert.equal(pivot.provenance.source_locator, "loc/5");
  assert.equal(await service.pivot("does-not-exist"), null);
  await assert.rejects(() => service.pivot(""), QuerySpecError);
});

test("detections stay distinct per tool and page by hit id", async (t) => {
  const { service } = await seed(t);
  const all = await service.detections({});
  assert.equal(all.rows.length, 2);
  assert.ok(all.rows.every((hit) => Number(hit.supporting_record_count) === 1));
  const one = await service.detections({ filters: { toolId: "chainsaw" } });
  assert.deepEqual(one.rows.map((hit) => hit.detection_hit_id), ["hit-2"]);
  const paged = await service.detections({ limit: 1 });
  assert.equal(paged.hasMore, true);
  assert.equal(paged.nextCursor, "hit-1");
  const rest = await service.detections({ limit: 10, after: paged.nextCursor });
  assert.deepEqual(rest.rows.map((hit) => hit.detection_hit_id), ["hit-2"]);
  assert.equal(rest.hasMore, false);
});

test("a cancelled query raises instead of returning a partial page", async (t) => {
  const { connection } = await seed(t, { rows: 50, nulls: 0 });
  let service;
  const cancelling = {
    runAndReadAll: async (sql, params) => {
      const result = await connection.runAndReadAll(sql, params);
      // Simulate the analyst hitting Cancel while DuckDB was still working.
      await service.cancel("query-1");
      return result;
    },
    interrupt() {},
  };
  service = new CaseQueryService({ connect: () => cancelling, caseId: CASE_ID, now: () => "2026-01-01T00:00:00.000Z" });
  await assert.rejects(() => service.page({ limit: 10 }, { queryId: "query-1" }), (error) => error.code === "E_QUERY_CANCELLED");
  assert.deepEqual(await service.cancel("never-started"), { queryId: "never-started", cancelled: false });
});
