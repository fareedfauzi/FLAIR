const ANALYTICS_MIGRATIONS = Object.freeze([
  {
    version: 1,
    name: "analytics-control-plane",
    sql: `
      CREATE TABLE IF NOT EXISTS analytics_batches (
        batch_id VARCHAR PRIMARY KEY,
        case_id VARCHAR NOT NULL,
        state VARCHAR NOT NULL,
        staged_record_count UBIGINT NOT NULL DEFAULT 0,
        committed_record_count UBIGINT,
        created_at_utc TIMESTAMP NOT NULL,
        committed_at_utc TIMESTAMP
      );
      CREATE TABLE IF NOT EXISTS source_provenance (
        record_id VARCHAR PRIMARY KEY,
        case_id VARCHAR NOT NULL,
        evidence_id VARCHAR NOT NULL,
        source_locator VARCHAR NOT NULL,
        source_record_key VARCHAR NOT NULL,
        parser_id VARCHAR NOT NULL,
        parser_version VARCHAR NOT NULL,
        batch_id VARCHAR NOT NULL
      );
    `,
  },
]);

async function migrateAnalytics(connection, migrations = ANALYTICS_MIGRATIONS) {
  await connection.run(`CREATE TABLE IF NOT EXISTS flair_schema_migrations (
    version INTEGER PRIMARY KEY, name VARCHAR NOT NULL, applied_at_utc TIMESTAMP NOT NULL
  )`);
  const rows = await connection.runAndReadAll("SELECT version FROM flair_schema_migrations ORDER BY version");
  const appliedRows = typeof rows.getRowObjects === "function" ? rows.getRowObjects() : rows;
  const applied = new Set((appliedRows || []).map((row) => Number(row.version)));
  const latest = migrations.reduce((max, item) => Math.max(max, item.version), 0);
  const current = applied.size ? Math.max(...applied) : 0;
  if (current > latest) throw new Error(`Analytics schema v${current} is newer than supported v${latest}`);
  for (const migration of migrations) {
    if (applied.has(migration.version)) continue;
    await connection.run("BEGIN TRANSACTION");
    try {
      await connection.run(migration.sql);
      await connection.run("INSERT INTO flair_schema_migrations VALUES (?, ?, current_timestamp)", [migration.version, migration.name]);
      await connection.run("COMMIT");
    } catch (error) {
      try { await connection.run("ROLLBACK"); } catch {}
      throw error;
    }
  }
  return { version: latest };
}

module.exports = { ANALYTICS_MIGRATIONS, migrateAnalytics };
