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
  {
    // FLAIR-P4-001: canonical event/artifact/detection schema from docs/FLAIR_DATA_MODEL.md §5.
    // Additive only — no existing table is rewritten, so a v1 case upgrades in place.
    version: 2,
    name: "phase4-canonical-investigation-schema",
    sql: `
      CREATE TABLE IF NOT EXISTS forensic_events (
        record_id VARCHAR PRIMARY KEY,
        case_id VARCHAR NOT NULL,
        asset_id VARCHAR,
        evidence_id VARCHAR NOT NULL,
        collection_id VARCHAR,
        import_batch_id VARCHAR NOT NULL,
        tool_execution_id VARCHAR,
        native_output_id VARCHAR,
        timestamp_utc TIMESTAMP,
        timestamp_original VARCHAR,
        timezone_original VARCHAR,
        timestamp_precision VARCHAR,
        timestamp_status VARCHAR NOT NULL CHECK (timestamp_status IN ('parsed','missing','invalid','ambiguous','derived')),
        category VARCHAR NOT NULL,
        action VARCHAR,
        outcome VARCHAR,
        source_product VARCHAR,
        source_provider VARCHAR,
        source_channel VARCHAR,
        source_event_code VARCHAR,
        severity VARCHAR,
        user_name VARCHAR,
        computer_name VARCHAR,
        message VARCHAR,
        summary VARCHAR,
        source_locator VARCHAR NOT NULL,
        source_record_key VARCHAR NOT NULL,
        parser_id VARCHAR NOT NULL,
        parser_version VARCHAR NOT NULL,
        raw_record_json JSON,
        created_at_utc TIMESTAMP NOT NULL,
        UNIQUE (evidence_id, parser_id, source_record_key)
      );
      CREATE INDEX IF NOT EXISTS forensic_events_case_time_idx ON forensic_events (case_id, timestamp_utc, record_id);
      CREATE INDEX IF NOT EXISTS forensic_events_asset_time_idx ON forensic_events (asset_id, timestamp_utc, record_id);
      CREATE INDEX IF NOT EXISTS forensic_events_evidence_idx ON forensic_events (evidence_id, timestamp_utc, record_id);
      CREATE INDEX IF NOT EXISTS forensic_events_category_idx ON forensic_events (category, timestamp_utc);
      CREATE INDEX IF NOT EXISTS forensic_events_host_idx ON forensic_events (computer_name, timestamp_utc);
      CREATE INDEX IF NOT EXISTS forensic_events_user_idx ON forensic_events (user_name, timestamp_utc);
      CREATE INDEX IF NOT EXISTS forensic_events_batch_idx ON forensic_events (import_batch_id);
      CREATE INDEX IF NOT EXISTS forensic_events_action_idx ON forensic_events (action, outcome);

      CREATE TABLE IF NOT EXISTS process_facets (
        record_id VARCHAR PRIMARY KEY,
        process_id BIGINT,
        parent_process_id BIGINT,
        process_guid VARCHAR,
        parent_guid VARCHAR,
        image VARCHAR,
        command_line VARCHAR,
        working_directory VARCHAR,
        integrity_level VARCHAR,
        hashes_json JSON
      );
      CREATE TABLE IF NOT EXISTS file_facets (
        record_id VARCHAR PRIMARY KEY,
        path VARCHAR,
        file_name VARCHAR,
        extension VARCHAR,
        size_bytes BIGINT,
        file_reference VARCHAR,
        operation VARCHAR,
        hashes_json JSON,
        entropy DOUBLE
      );
      CREATE INDEX IF NOT EXISTS file_facets_path_idx ON file_facets (path);
      CREATE INDEX IF NOT EXISTS file_facets_name_idx ON file_facets (file_name);
      CREATE TABLE IF NOT EXISTS network_facets (
        record_id VARCHAR PRIMARY KEY,
        direction VARCHAR,
        protocol VARCHAR,
        source_ip VARCHAR,
        source_port INTEGER,
        destination_ip VARCHAR,
        destination_port INTEGER,
        destination_hostname VARCHAR
      );
      CREATE INDEX IF NOT EXISTS network_facets_src_idx ON network_facets (source_ip, source_port);
      CREATE INDEX IF NOT EXISTS network_facets_dst_idx ON network_facets (destination_ip, destination_port);
      CREATE TABLE IF NOT EXISTS registry_facets (
        record_id VARCHAR PRIMARY KEY,
        hive VARCHAR,
        key_path VARCHAR,
        value_name VARCHAR,
        value_type VARCHAR,
        value_data VARCHAR
      );
      CREATE INDEX IF NOT EXISTS registry_facets_key_idx ON registry_facets (key_path);
      CREATE TABLE IF NOT EXISTS authentication_facets (
        record_id VARCHAR PRIMARY KEY,
        logon_id VARCHAR,
        logon_type VARCHAR,
        source_account VARCHAR,
        target_account VARCHAR,
        source_host VARCHAR,
        target_host VARCHAR,
        source_ip VARCHAR
      );
      CREATE INDEX IF NOT EXISTS authentication_facets_logon_idx ON authentication_facets (logon_id);

      CREATE TABLE IF NOT EXISTS parsed_artifacts (
        artifact_record_id VARCHAR PRIMARY KEY,
        case_id VARCHAR NOT NULL,
        asset_id VARCHAR,
        evidence_id VARCHAR NOT NULL,
        import_batch_id VARCHAR NOT NULL,
        artifact_type VARCHAR NOT NULL,
        artifact_schema_version VARCHAR NOT NULL,
        primary_timestamp_utc TIMESTAMP,
        source_locator VARCHAR NOT NULL,
        parser_id VARCHAR NOT NULL,
        parser_version VARCHAR NOT NULL,
        payload_json JSON NOT NULL
      );
      CREATE INDEX IF NOT EXISTS parsed_artifacts_case_type_idx ON parsed_artifacts (case_id, artifact_type, primary_timestamp_utc);
      CREATE INDEX IF NOT EXISTS parsed_artifacts_evidence_idx ON parsed_artifacts (evidence_id, artifact_type);

      CREATE TABLE IF NOT EXISTS record_observations (
        record_id VARCHAR NOT NULL,
        import_batch_id VARCHAR NOT NULL,
        native_output_id VARCHAR,
        observed_at_utc TIMESTAMP NOT NULL,
        PRIMARY KEY (record_id, import_batch_id)
      );

      CREATE TABLE IF NOT EXISTS detection_rules (
        rule_key VARCHAR NOT NULL,
        rule_sha256 VARCHAR NOT NULL,
        rule_id VARCHAR,
        title VARCHAR NOT NULL,
        namespace VARCHAR,
        ruleset_name VARCHAR,
        rule_version VARCHAR,
        level VARCHAR,
        status VARCHAR,
        author VARCHAR,
        tags_json JSON,
        source_uri VARCHAR,
        PRIMARY KEY (rule_key, rule_sha256)
      );

      CREATE TABLE IF NOT EXISTS detection_hits (
        detection_hit_id VARCHAR PRIMARY KEY,
        case_id VARCHAR NOT NULL,
        asset_id VARCHAR,
        evidence_id VARCHAR,
        tool_execution_id VARCHAR NOT NULL,
        native_output_id VARCHAR,
        rule_key VARCHAR NOT NULL,
        rule_sha256 VARCHAR NOT NULL,
        timestamp_utc TIMESTAMP,
        severity VARCHAR,
        title VARCHAR NOT NULL,
        source_locator VARCHAR NOT NULL,
        native_hit_key VARCHAR NOT NULL,
        details_json JSON,
        UNIQUE (tool_execution_id, native_hit_key)
      );
      CREATE INDEX IF NOT EXISTS detection_hits_case_time_idx ON detection_hits (case_id, timestamp_utc, detection_hit_id);
      CREATE INDEX IF NOT EXISTS detection_hits_rule_idx ON detection_hits (rule_key, rule_sha256);
      CREATE INDEX IF NOT EXISTS detection_hits_severity_idx ON detection_hits (severity, timestamp_utc);

      CREATE TABLE IF NOT EXISTS detection_evidence (
        detection_hit_id VARCHAR NOT NULL,
        record_type VARCHAR NOT NULL,
        record_id VARCHAR NOT NULL,
        relationship VARCHAR NOT NULL,
        match_detail_json JSON,
        PRIMARY KEY (detection_hit_id, record_type, record_id, relationship)
      );
      CREATE INDEX IF NOT EXISTS detection_evidence_record_idx ON detection_evidence (record_type, record_id);

      CREATE TABLE IF NOT EXISTS correlations (
        correlation_id VARCHAR PRIMARY KEY,
        case_id VARCHAR NOT NULL,
        type VARCHAR NOT NULL,
        algorithm_id VARCHAR NOT NULL,
        algorithm_version VARCHAR NOT NULL,
        parameters_json JSON NOT NULL,
        score DOUBLE,
        created_at_utc TIMESTAMP NOT NULL,
        created_by VARCHAR
      );
      CREATE INDEX IF NOT EXISTS correlations_case_type_idx ON correlations (case_id, type, created_at_utc);

      CREATE TABLE IF NOT EXISTS correlation_members (
        correlation_id VARCHAR NOT NULL,
        member_type VARCHAR NOT NULL,
        member_id VARCHAR NOT NULL,
        role VARCHAR NOT NULL,
        PRIMARY KEY (correlation_id, member_type, member_id, role)
      );
      CREATE INDEX IF NOT EXISTS correlation_members_member_idx ON correlation_members (member_type, member_id);

      CREATE TABLE IF NOT EXISTS authentication_entities (
        auth_entity_id VARCHAR PRIMARY KEY,
        case_id VARCHAR NOT NULL,
        entity_type VARCHAR NOT NULL CHECK (entity_type IN ('account','host')),
        normalized_value VARCHAR NOT NULL,
        display_value VARCHAR NOT NULL,
        asset_id VARCHAR,
        first_seen_utc TIMESTAMP,
        last_seen_utc TIMESTAMP,
        UNIQUE (case_id, entity_type, normalized_value)
      );

      CREATE TABLE IF NOT EXISTS authentication_edges (
        auth_edge_id VARCHAR PRIMARY KEY,
        case_id VARCHAR NOT NULL,
        source_entity_id VARCHAR NOT NULL,
        target_entity_id VARCHAR NOT NULL,
        edge_type VARCHAR NOT NULL,
        first_seen_utc TIMESTAMP,
        last_seen_utc TIMESTAMP,
        event_count BIGINT NOT NULL DEFAULT 0,
        success_count BIGINT NOT NULL DEFAULT 0,
        failure_count BIGINT NOT NULL DEFAULT 0,
        algorithm_version VARCHAR NOT NULL,
        parameters_json JSON NOT NULL,
        UNIQUE (case_id, source_entity_id, target_entity_id, edge_type, algorithm_version)
      );

      CREATE TABLE IF NOT EXISTS authentication_edge_events (
        auth_edge_id VARCHAR NOT NULL,
        record_id VARCHAR NOT NULL,
        relationship VARCHAR NOT NULL,
        PRIMARY KEY (auth_edge_id, record_id, relationship)
      );
    `,
  },
  {
    // FLAIR-P5-001: analytics-plane revision for the export snapshot.
    // Kept separate from the metadata revision because the two planes are written by
    // different processes; a reader compares both to detect a mid-export change.
    version: 3,
    name: "phase5-case-state-revision",
    sql: `
      CREATE TABLE IF NOT EXISTS case_state (
        case_id VARCHAR PRIMARY KEY,
        revision BIGINT NOT NULL DEFAULT 0,
        updated_at_utc TIMESTAMP NOT NULL
      );
    `,
  },
  {
    // FLAIR-P4-001 ingest staging. docs/FLAIR_DATA_MODEL.md §7 merges a batch in one
    // transaction after validation, so records land here first: a failed or abandoned
    // import leaves diagnosable rows instead of a half-written canonical plane.
    version: 4,
    name: "phase4-ingest-staging",
    sql: `
      CREATE TABLE IF NOT EXISTS ingest_staging_events (
        import_batch_id VARCHAR NOT NULL,
        record_id VARCHAR NOT NULL,
        evidence_id VARCHAR NOT NULL,
        source_record_key VARCHAR NOT NULL,
        timestamp_utc TIMESTAMP,
        timestamp_original VARCHAR,
        timestamp_status VARCHAR NOT NULL,
        category VARCHAR NOT NULL,
        action VARCHAR,
        outcome VARCHAR,
        source_product VARCHAR,
        source_provider VARCHAR,
        source_channel VARCHAR,
        source_event_code VARCHAR,
        severity VARCHAR,
        user_name VARCHAR,
        computer_name VARCHAR,
        message VARCHAR,
        summary VARCHAR,
        source_locator VARCHAR NOT NULL,
        parser_id VARCHAR NOT NULL,
        parser_version VARCHAR NOT NULL,
        tool_execution_id VARCHAR,
        native_output_id VARCHAR,
        raw_record_json VARCHAR,
        facet_kind VARCHAR,
        facet_json VARCHAR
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
