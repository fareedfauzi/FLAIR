const fs = require("fs");
const path = require("path");
const { openSqlite, transaction } = require("./sqlite");

const METADATA_MIGRATIONS = Object.freeze([
  {
    version: 1,
    name: "case-assets-evidence",
    sql: `
      CREATE TABLE cases (
        case_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT,
        status TEXT NOT NULL DEFAULT 'open',
        created_at_utc TEXT NOT NULL,
        updated_at_utc TEXT NOT NULL,
        default_timezone TEXT NOT NULL DEFAULT 'UTC',
        workspace_format_version INTEGER NOT NULL,
        archived_at_utc TEXT
      );
      CREATE TABLE assets (
        asset_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(case_id),
        asset_type TEXT NOT NULL,
        display_name TEXT NOT NULL,
        created_at_utc TEXT NOT NULL,
        updated_at_utc TEXT NOT NULL,
        metadata_json TEXT NOT NULL DEFAULT '{}'
      );
      CREATE TABLE asset_aliases (
        alias_id TEXT PRIMARY KEY,
        asset_id TEXT NOT NULL REFERENCES assets(asset_id),
        alias_type TEXT NOT NULL,
        alias_value TEXT NOT NULL,
        source_evidence_id TEXT,
        created_at_utc TEXT NOT NULL,
        retired_at_utc TEXT,
        UNIQUE(asset_id, alias_type, alias_value)
      );
      CREATE TABLE evidence_collections (
        collection_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(case_id),
        name TEXT NOT NULL,
        collector TEXT,
        acquired_at_utc TEXT,
        imported_at_utc TEXT NOT NULL,
        source_timezone TEXT,
        metadata_json TEXT NOT NULL DEFAULT '{}'
      );
      CREATE TABLE evidence_items (
        evidence_id TEXT PRIMARY KEY,
        collection_id TEXT NOT NULL REFERENCES evidence_collections(collection_id),
        asset_id TEXT REFERENCES assets(asset_id),
        parent_evidence_id TEXT REFERENCES evidence_items(evidence_id),
        artifact_type TEXT NOT NULL,
        original_path TEXT NOT NULL,
        current_path TEXT,
        relative_path TEXT,
        volume_id TEXT,
        file_id TEXT,
        size_bytes INTEGER,
        mtime_utc TEXT,
        availability TEXT NOT NULL DEFAULT 'unverified',
        discovery_reason TEXT,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        created_at_utc TEXT NOT NULL,
        updated_at_utc TEXT NOT NULL
      );
      CREATE INDEX evidence_items_collection_idx ON evidence_items(collection_id);
      CREATE INDEX evidence_items_asset_idx ON evidence_items(asset_id);
      CREATE INDEX evidence_items_path_idx ON evidence_items(current_path);
      CREATE TABLE evidence_hashes (
        evidence_hash_id TEXT PRIMARY KEY,
        evidence_id TEXT NOT NULL REFERENCES evidence_items(evidence_id),
        algorithm TEXT NOT NULL,
        digest_hex TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        computed_at_utc TEXT NOT NULL,
        path_at_verification TEXT NOT NULL,
        UNIQUE(evidence_id, algorithm, digest_hex)
      );
      CREATE TABLE verification_runs (
        verification_id TEXT PRIMARY KEY,
        evidence_id TEXT NOT NULL REFERENCES evidence_items(evidence_id),
        checked_at_utc TEXT NOT NULL,
        state TEXT NOT NULL,
        path_checked TEXT,
        observed_size_bytes INTEGER,
        observed_mtime_utc TEXT,
        expected_digest_hex TEXT,
        observed_digest_hex TEXT,
        details_json TEXT NOT NULL DEFAULT '{}'
      );
      CREATE TABLE audit_events (
        audit_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(case_id),
        occurred_at_utc TEXT NOT NULL,
        action TEXT NOT NULL,
        entity_type TEXT NOT NULL,
        entity_id TEXT NOT NULL,
        details_json TEXT NOT NULL DEFAULT '{}'
      );
    `,
  },
  {
    version: 2,
    name: "durable-processing",
    sql: `
      CREATE TABLE processing_jobs (
        job_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(case_id),
        adapter_id TEXT NOT NULL,
        adapter_version TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('queued','blocked','running','cancelling','completed','failed','cancelled','interrupted')),
        priority INTEGER NOT NULL DEFAULT 0,
        resource_json TEXT NOT NULL,
        input_json TEXT NOT NULL,
        config_json TEXT NOT NULL,
        progress_json TEXT NOT NULL DEFAULT '{}',
        error_json TEXT,
        created_at_utc TEXT NOT NULL,
        updated_at_utc TEXT NOT NULL,
        completed_at_utc TEXT
      );
      CREATE INDEX processing_jobs_case_state_idx ON processing_jobs(case_id, state, priority, created_at_utc);
      CREATE TABLE job_dependencies (
        job_id TEXT NOT NULL REFERENCES processing_jobs(job_id),
        depends_on_job_id TEXT NOT NULL REFERENCES processing_jobs(job_id),
        PRIMARY KEY(job_id, depends_on_job_id),
        CHECK(job_id <> depends_on_job_id)
      );
      CREATE TABLE job_attempts (
        attempt_id TEXT PRIMARY KEY,
        job_id TEXT NOT NULL REFERENCES processing_jobs(job_id),
        attempt_number INTEGER NOT NULL,
        state TEXT NOT NULL,
        started_at_utc TEXT NOT NULL,
        ended_at_utc TEXT,
        process_id INTEGER,
        exit_code INTEGER,
        signal TEXT,
        stdout_path TEXT,
        stderr_path TEXT,
        error_json TEXT,
        UNIQUE(job_id, attempt_number)
      );
      CREATE TABLE tool_executions (
        execution_id TEXT PRIMARY KEY,
        attempt_id TEXT NOT NULL REFERENCES job_attempts(attempt_id),
        tool_id TEXT NOT NULL,
        tool_version TEXT,
        executable_path TEXT NOT NULL,
        executable_sha256 TEXT NOT NULL,
        argv_json TEXT NOT NULL,
        working_directory TEXT NOT NULL,
        rules_sha256 TEXT,
        started_at_utc TEXT NOT NULL,
        ended_at_utc TEXT,
        exit_code INTEGER
      );
      CREATE TABLE native_outputs (
        native_output_id TEXT PRIMARY KEY,
        job_id TEXT NOT NULL REFERENCES processing_jobs(job_id),
        attempt_id TEXT NOT NULL REFERENCES job_attempts(attempt_id),
        relative_path TEXT NOT NULL,
        media_type TEXT,
        size_bytes INTEGER NOT NULL,
        sha256 TEXT NOT NULL,
        validation_state TEXT NOT NULL,
        immutable_at_utc TEXT NOT NULL,
        UNIQUE(job_id, attempt_id, relative_path)
      );
      CREATE TABLE tool_trust (
        tool_id TEXT NOT NULL,
        executable_path TEXT NOT NULL,
        executable_sha256 TEXT NOT NULL,
        version TEXT,
        signer TEXT,
        licence_id TEXT,
        approval_state TEXT NOT NULL CHECK(approval_state IN ('pending','approved','rejected','revoked')),
        approved_at_utc TEXT,
        last_probe_at_utc TEXT NOT NULL,
        probe_json TEXT NOT NULL,
        PRIMARY KEY(tool_id, executable_path, executable_sha256)
      );
    `,
  },
  {
    version: 3,
    name: "scanner-result-imports",
    sql: `
      CREATE TABLE scanner_imports (
        scanner_import_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(case_id),
        evidence_id TEXT NOT NULL REFERENCES evidence_items(evidence_id),
        asset_id TEXT REFERENCES assets(asset_id),
        tool_name TEXT NOT NULL,
        tool_version TEXT,
        source_format TEXT NOT NULL CHECK(source_format IN ('csv','json','jsonl')),
        original_source_path TEXT NOT NULL,
        preserved_relative_path TEXT NOT NULL,
        source_sha256 TEXT NOT NULL,
        source_size_bytes INTEGER NOT NULL,
        mapping_json TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('importing','completed','failed')),
        record_count INTEGER NOT NULL DEFAULT 0,
        malformed_count INTEGER NOT NULL DEFAULT 0,
        created_at_utc TEXT NOT NULL,
        completed_at_utc TEXT,
        error_json TEXT
      );
      CREATE INDEX scanner_imports_case_created_idx ON scanner_imports(case_id, created_at_utc);
      CREATE TABLE scanner_records (
        scanner_record_id TEXT PRIMARY KEY,
        scanner_import_id TEXT NOT NULL REFERENCES scanner_imports(scanner_import_id),
        evidence_id TEXT NOT NULL REFERENCES evidence_items(evidence_id),
        asset_id TEXT REFERENCES assets(asset_id),
        source_record_key TEXT NOT NULL,
        record_type TEXT NOT NULL,
        timestamp_utc TEXT,
        severity TEXT,
        title TEXT,
        message TEXT,
        category TEXT,
        source_locator TEXT NOT NULL,
        mapped_json TEXT NOT NULL,
        unmapped_json TEXT NOT NULL,
        UNIQUE(scanner_import_id, source_record_key)
      );
      CREATE INDEX scanner_records_import_idx ON scanner_records(scanner_import_id);
      CREATE INDEX scanner_records_timestamp_idx ON scanner_records(timestamp_utc);
      CREATE INDEX scanner_records_severity_idx ON scanner_records(severity);
    `,
  },
  {
    version: 4,
    name: "memory-mount-leases",
    sql: `
      CREATE TABLE memory_mount_leases (
        lease_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(case_id),
        job_id TEXT REFERENCES processing_jobs(job_id),
        mount_letter TEXT NOT NULL CHECK(length(mount_letter)=1),
        state TEXT NOT NULL CHECK(state IN ('leased','mounted','releasing','released','stale')),
        owner_pid INTEGER,
        acquired_at_utc TEXT NOT NULL,
        updated_at_utc TEXT NOT NULL,
        released_at_utc TEXT,
        details_json TEXT NOT NULL DEFAULT '{}'
      );
      CREATE UNIQUE INDEX memory_mount_leases_active_letter_idx
        ON memory_mount_leases(mount_letter)
        WHERE state IN ('leased','mounted','releasing','stale');
      CREATE INDEX memory_mount_leases_case_state_idx ON memory_mount_leases(case_id, state, acquired_at_utc);
      CREATE INDEX memory_mount_leases_job_idx ON memory_mount_leases(job_id);
    `,
  },
  {
    version: 5,
    name: "typed-memory-analysis",
    sql: `
      CREATE TABLE memory_images (
        memory_image_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(case_id),
        evidence_id TEXT NOT NULL REFERENCES evidence_items(evidence_id),
        asset_id TEXT REFERENCES assets(asset_id),
        image_format TEXT NOT NULL,
        architecture TEXT,
        os_family TEXT NOT NULL DEFAULT 'Windows',
        os_version TEXT,
        build_number TEXT,
        acquisition_time_utc TEXT,
        image_sha256 TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        created_at_utc TEXT NOT NULL,
        UNIQUE(case_id, evidence_id, image_sha256)
      );
      CREATE TABLE memory_analysis_runs (
        memory_run_id TEXT PRIMARY KEY,
        memory_image_id TEXT NOT NULL REFERENCES memory_images(memory_image_id),
        job_id TEXT REFERENCES processing_jobs(job_id),
        engine_id TEXT NOT NULL,
        engine_version TEXT NOT NULL,
        engine_sha256 TEXT NOT NULL,
        execution_mode TEXT NOT NULL,
        engine_package_manifest_sha256 TEXT NOT NULL,
        output_contract_id TEXT NOT NULL,
        configuration_sha256 TEXT NOT NULL,
        preserved_output_root TEXT NOT NULL,
        started_at_utc TEXT NOT NULL,
        completed_at_utc TEXT,
        status TEXT NOT NULL CHECK(status IN ('importing','completed','failed')),
        coverage_json TEXT NOT NULL DEFAULT '{}',
        counts_json TEXT NOT NULL DEFAULT '{}',
        warning_count INTEGER NOT NULL DEFAULT 0,
        error_count INTEGER NOT NULL DEFAULT 0,
        error_json TEXT
      );
      CREATE INDEX memory_runs_image_status_idx ON memory_analysis_runs(memory_image_id, status, started_at_utc);
      CREATE TABLE memory_source_files (
        memory_source_file_id TEXT PRIMARY KEY,
        memory_run_id TEXT NOT NULL REFERENCES memory_analysis_runs(memory_run_id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        preserved_path TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        header_json TEXT NOT NULL,
        extra_columns_json TEXT NOT NULL DEFAULT '[]',
        UNIQUE(memory_run_id, name)
      );
      CREATE TABLE memory_processes (
        memory_process_id TEXT PRIMARY KEY,
        memory_run_id TEXT NOT NULL REFERENCES memory_analysis_runs(memory_run_id) ON DELETE CASCADE,
        asset_id TEXT REFERENCES assets(asset_id),
        process_object_address TEXT NOT NULL,
        pid INTEGER NOT NULL,
        parent_pid INTEGER,
        create_time_utc TEXT,
        exit_time_utc TEXT,
        image_name TEXT NOT NULL,
        image_path TEXT,
        command_line TEXT,
        user_identity TEXT,
        integrity_level TEXT,
        wow64 INTEGER,
        state TEXT,
        source_locator TEXT NOT NULL,
        raw_fields_json TEXT NOT NULL,
        unmapped_json TEXT NOT NULL DEFAULT '{}',
        UNIQUE(memory_run_id, process_object_address)
      );
      CREATE INDEX memory_processes_run_pid_idx ON memory_processes(memory_run_id, pid);
      CREATE TABLE memory_modules (
        memory_module_id TEXT PRIMARY KEY,
        memory_run_id TEXT NOT NULL REFERENCES memory_analysis_runs(memory_run_id) ON DELETE CASCADE,
        memory_process_id TEXT REFERENCES memory_processes(memory_process_id),
        source_pid INTEGER,
        base_address TEXT NOT NULL,
        size_bytes INTEGER,
        module_name TEXT NOT NULL,
        path TEXT,
        wow64 INTEGER,
        source_locator TEXT NOT NULL,
        raw_fields_json TEXT NOT NULL,
        unmapped_json TEXT NOT NULL DEFAULT '{}'
      );
      CREATE INDEX memory_modules_process_idx ON memory_modules(memory_process_id, base_address);
      CREATE TABLE memory_handles (
        memory_handle_id TEXT PRIMARY KEY,
        memory_run_id TEXT NOT NULL REFERENCES memory_analysis_runs(memory_run_id) ON DELETE CASCADE,
        memory_process_id TEXT REFERENCES memory_processes(memory_process_id),
        source_pid INTEGER,
        handle_value TEXT NOT NULL,
        object_address TEXT,
        object_type TEXT,
        object_name TEXT,
        granted_access TEXT,
        source_locator TEXT NOT NULL,
        raw_fields_json TEXT NOT NULL,
        unmapped_json TEXT NOT NULL DEFAULT '{}'
      );
      CREATE INDEX memory_handles_process_idx ON memory_handles(memory_process_id, handle_value);
      CREATE TABLE memory_network (
        memory_network_id TEXT PRIMARY KEY,
        memory_run_id TEXT NOT NULL REFERENCES memory_analysis_runs(memory_run_id) ON DELETE CASCADE,
        memory_process_id TEXT REFERENCES memory_processes(memory_process_id),
        source_pid INTEGER,
        protocol TEXT NOT NULL,
        local_address TEXT,
        local_port INTEGER,
        remote_address TEXT,
        remote_port INTEGER,
        state TEXT,
        create_time_utc TEXT,
        object_address TEXT,
        source_locator TEXT NOT NULL,
        raw_fields_json TEXT NOT NULL,
        unmapped_json TEXT NOT NULL DEFAULT '{}'
      );
      CREATE INDEX memory_network_run_time_idx ON memory_network(memory_run_id, create_time_utc);
      CREATE INDEX memory_network_process_idx ON memory_network(memory_process_id);
    `,
  },
  {
    version: 6,
    name: "memory-vad-regions",
    sql: `
      CREATE TABLE memory_regions (
        memory_region_id TEXT PRIMARY KEY,
        memory_run_id TEXT NOT NULL REFERENCES memory_analysis_runs(memory_run_id) ON DELETE CASCADE,
        memory_process_id TEXT REFERENCES memory_processes(memory_process_id),
        source_pid INTEGER,
        vad_object_address TEXT,
        start_address TEXT NOT NULL,
        end_address TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        protection TEXT,
        region_type TEXT,
        mapped_path TEXT,
        commit_charge INTEGER,
        page_count INTEGER,
        source_index INTEGER,
        source_locator TEXT NOT NULL,
        raw_fields_json TEXT NOT NULL,
        unmapped_json TEXT NOT NULL DEFAULT '{}'
      );
      CREATE INDEX memory_regions_process_start_idx ON memory_regions(memory_process_id, start_address);
      CREATE INDEX memory_regions_run_type_idx ON memory_regions(memory_run_id, region_type);
    `,
  },
  {
    version: 7,
    name: "phase3-integrations-and-memory-investigation",
    sql: `
      CREATE TABLE tool_profile_imports (
        tool_profile_import_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(case_id),
        profile_id TEXT NOT NULL,
        profile_contract_version INTEGER NOT NULL,
        producer_version TEXT,
        scanner_import_id TEXT REFERENCES scanner_imports(scanner_import_id),
        qualification_state TEXT NOT NULL,
        created_at_utc TEXT NOT NULL,
        details_json TEXT NOT NULL DEFAULT '{}'
      );
      CREATE INDEX tool_profile_imports_case_profile_idx ON tool_profile_imports(case_id, profile_id, created_at_utc);
      CREATE TABLE memory_findings (
        memory_finding_id TEXT PRIMARY KEY,
        memory_run_id TEXT NOT NULL REFERENCES memory_analysis_runs(memory_run_id) ON DELETE CASCADE,
        memory_process_id TEXT REFERENCES memory_processes(memory_process_id),
        rule_id TEXT NOT NULL,
        rule_version TEXT NOT NULL,
        severity TEXT NOT NULL CHECK(severity IN ('info','low','medium','high','critical')),
        title TEXT NOT NULL,
        explanation TEXT NOT NULL,
        evidence_json TEXT NOT NULL,
        created_at_utc TEXT NOT NULL,
        UNIQUE(memory_run_id, memory_process_id, rule_id, evidence_json)
      );
      CREATE INDEX memory_findings_run_severity_idx ON memory_findings(memory_run_id, severity, rule_id);
      CREATE TABLE memory_recovered_artifacts (
        memory_recovered_artifact_id TEXT PRIMARY KEY,
        memory_run_id TEXT NOT NULL REFERENCES memory_analysis_runs(memory_run_id) ON DELETE CASCADE,
        memory_process_id TEXT REFERENCES memory_processes(memory_process_id),
        evidence_id TEXT REFERENCES evidence_items(evidence_id),
        artifact_type TEXT NOT NULL,
        parser_id TEXT NOT NULL,
        preserved_path TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        source_locator TEXT NOT NULL,
        routing_state TEXT NOT NULL CHECK(routing_state IN ('catalogued','queued','unsupported','rejected')),
        details_json TEXT NOT NULL DEFAULT '{}',
        created_at_utc TEXT NOT NULL,
        UNIQUE(memory_run_id, sha256, source_locator)
      );
      CREATE INDEX memory_recovered_run_type_idx ON memory_recovered_artifacts(memory_run_id, artifact_type, routing_state);
    `,
  },
  {
    // FLAIR-P4-001/P4-005/P4-006/P4-007/P4-008/P4-009: analyst workflow tables from
    // docs/FLAIR_DATA_MODEL.md §4.4 and §6.3. Case truth lives here, not in a tab rowid.
    version: 8,
    name: "phase4-analyst-workflow",
    sql: `
      CREATE TABLE notes (
        note_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(case_id),
        asset_id TEXT REFERENCES assets(asset_id),
        title TEXT NOT NULL,
        body_markdown TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL,
        created_at_utc TEXT NOT NULL,
        modified_at_utc TEXT NOT NULL,
        revision INTEGER NOT NULL DEFAULT 1,
        deleted_at_utc TEXT
      );
      CREATE INDEX notes_case_modified_idx ON notes(case_id, modified_at_utc DESC);
      CREATE TABLE findings (
        finding_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(case_id),
        title TEXT NOT NULL,
        summary TEXT NOT NULL DEFAULT '',
        severity TEXT NOT NULL CHECK(severity IN ('info','low','medium','high','critical')),
        status TEXT NOT NULL CHECK(status IN ('open','triaged','in_progress','closed','false_positive')),
        confidence TEXT NOT NULL CHECK(confidence IN ('low','medium','high')),
        disposition TEXT,
        created_by TEXT NOT NULL,
        assigned_to TEXT,
        created_at_utc TEXT NOT NULL,
        modified_at_utc TEXT NOT NULL,
        revision INTEGER NOT NULL DEFAULT 1,
        deleted_at_utc TEXT
      );
      CREATE INDEX findings_case_severity_idx ON findings(case_id, severity, status, modified_at_utc DESC);
      CREATE INDEX findings_assignee_idx ON findings(case_id, assigned_to);
      CREATE TABLE analyst_revisions (
        revision_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(case_id),
        subject_type TEXT NOT NULL,
        subject_id TEXT NOT NULL,
        revision_number INTEGER NOT NULL,
        snapshot_json TEXT NOT NULL,
        change_summary TEXT,
        created_by TEXT NOT NULL,
        created_at_utc TEXT NOT NULL,
        UNIQUE(subject_type, subject_id, revision_number)
      );
      CREATE INDEX analyst_revisions_subject_idx ON analyst_revisions(subject_type, subject_id, revision_number DESC);
      CREATE TABLE record_links (
        link_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(case_id),
        subject_type TEXT NOT NULL,
        subject_id TEXT NOT NULL,
        object_type TEXT NOT NULL,
        object_id TEXT NOT NULL,
        relationship TEXT NOT NULL,
        rationale TEXT,
        created_by TEXT NOT NULL,
        created_at_utc TEXT NOT NULL,
        UNIQUE(case_id, subject_type, subject_id, object_type, object_id, relationship)
      );
      CREATE INDEX record_links_subject_idx ON record_links(case_id, subject_type, subject_id);
      CREATE INDEX record_links_object_idx ON record_links(case_id, object_type, object_id);
      CREATE TABLE bookmarks (
        bookmark_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(case_id),
        record_id TEXT NOT NULL,
        label TEXT,
        created_by TEXT NOT NULL,
        created_at_utc TEXT NOT NULL,
        UNIQUE(case_id, record_id)
      );
      CREATE INDEX bookmarks_case_idx ON bookmarks(case_id, created_at_utc DESC);
      CREATE TABLE tags (
        tag_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(case_id),
        normalized_name TEXT NOT NULL,
        display_name TEXT NOT NULL,
        color TEXT,
        created_by TEXT NOT NULL,
        created_at_utc TEXT NOT NULL,
        UNIQUE(case_id, normalized_name)
      );
      CREATE TABLE tag_assignments (
        tag_id TEXT NOT NULL REFERENCES tags(tag_id),
        target_type TEXT NOT NULL,
        target_id TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at_utc TEXT NOT NULL,
        PRIMARY KEY(tag_id, target_type, target_id)
      );
      CREATE INDEX tag_assignments_target_idx ON tag_assignments(target_type, target_id);
      CREATE TABLE analysis_result_sets (
        result_set_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(case_id),
        analyzer_id TEXT NOT NULL,
        analyzer_version TEXT NOT NULL,
        algorithm_version TEXT NOT NULL,
        parameters_json TEXT NOT NULL,
        parameters_sha256 TEXT NOT NULL,
        evidence_ids_json TEXT NOT NULL DEFAULT '[]',
        job_id TEXT REFERENCES processing_jobs(job_id),
        record_count INTEGER NOT NULL DEFAULT 0,
        summary_json TEXT NOT NULL DEFAULT '{}',
        created_at_utc TEXT NOT NULL,
        UNIQUE(case_id, analyzer_id, algorithm_version, parameters_sha256)
      );
      CREATE INDEX analysis_result_sets_case_idx ON analysis_result_sets(case_id, analyzer_id, created_at_utc DESC);
      CREATE TABLE analysis_result_records (
        result_record_id TEXT PRIMARY KEY,
        result_set_id TEXT NOT NULL REFERENCES analysis_result_sets(result_set_id) ON DELETE CASCADE,
        record_type TEXT NOT NULL,
        record_key TEXT NOT NULL,
        severity TEXT,
        title TEXT,
        score REAL,
        source_locator TEXT,
        payload_json TEXT NOT NULL,
        UNIQUE(result_set_id, record_type, record_key)
      );
      CREATE INDEX analysis_result_records_set_sev_idx ON analysis_result_records(result_set_id, severity, score DESC);
      CREATE TABLE correlations (
        correlation_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(case_id),
        type TEXT NOT NULL,
        algorithm_id TEXT NOT NULL,
        algorithm_version TEXT NOT NULL,
        parameters_json TEXT NOT NULL,
        score REAL,
        created_by TEXT NOT NULL,
        created_at_utc TEXT NOT NULL
      );
      CREATE INDEX correlations_case_type_idx ON correlations(case_id, type, created_at_utc DESC);
      CREATE TABLE correlation_members (
        correlation_id TEXT NOT NULL REFERENCES correlations(correlation_id) ON DELETE CASCADE,
        member_type TEXT NOT NULL,
        member_id TEXT NOT NULL,
        role TEXT NOT NULL,
        PRIMARY KEY(correlation_id, member_type, member_id, role)
      );
      CREATE INDEX correlation_members_member_idx ON correlation_members(member_type, member_id);
    `,
  },
  {
    // FLAIR-P5-001/P5-004: export ledger plus a monotonic case revision.
    // The revision is what the Stage 3 manifest records for its snapshot, and the
    // CHECK constraint makes a "completed" export without a manifest unrepresentable.
    version: 9,
    name: "phase5-export-ledger",
    sql: `
      ALTER TABLE cases ADD COLUMN case_revision INTEGER NOT NULL DEFAULT 0;

      CREATE TABLE export_snapshots (
        export_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
        status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed', 'cancelled')),
        case_revision INTEGER NOT NULL DEFAULT 0,
        analytics_revision INTEGER NOT NULL DEFAULT 0,
        contract TEXT NOT NULL,
        schema_version TEXT NOT NULL,
        destination_path TEXT,
        manifest_sha256 TEXT,
        root_hash TEXT,
        options_json TEXT,
        error_json TEXT,
        started_at_utc TEXT NOT NULL,
        completed_at_utc TEXT,
        CHECK (status <> 'completed' OR (manifest_sha256 IS NOT NULL AND root_hash IS NOT NULL AND destination_path IS NOT NULL))
      );

      CREATE INDEX export_snapshots_case_idx ON export_snapshots(case_id, started_at_utc DESC);

      CREATE TRIGGER cases_revision_on_audit AFTER INSERT ON audit_events
      BEGIN
        UPDATE cases SET case_revision = case_revision + 1 WHERE case_id = NEW.case_id;
      END;

      CREATE TRIGGER cases_revision_on_analyst_revision AFTER INSERT ON analyst_revisions
      BEGIN
        UPDATE cases SET case_revision = case_revision + 1 WHERE case_id = NEW.case_id;
      END;

      CREATE TRIGGER cases_revision_on_export AFTER INSERT ON export_snapshots
      BEGIN
        UPDATE cases SET case_revision = case_revision + 1 WHERE case_id = NEW.case_id;
      END;
    `,
  },

  {
    // FLAIR-P4-001 ingest ledger: docs/FLAIR_DATA_MODEL.md §7 requires a metadata
    // outbox so a completed import batch can be reconciled against the analytics
    // plane instead of being inferred from a worker exit code.
    version: 10,
    name: "phase4-import-ledger",
    sql: `
      CREATE TABLE import_batches (
        import_batch_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
        evidence_id TEXT NOT NULL REFERENCES evidence_items(evidence_id),
        parser_id TEXT NOT NULL,
        parser_version TEXT NOT NULL,
        source_locator TEXT NOT NULL,
        mode TEXT NOT NULL CHECK (mode IN ('canonical', 'legacy-only')),
        state TEXT NOT NULL CHECK (state IN ('staging', 'committed', 'failed', 'abandoned')),
        staged_record_count INTEGER NOT NULL DEFAULT 0,
        committed_record_count INTEGER,
        skipped_record_count INTEGER,
        details_json TEXT NOT NULL DEFAULT '{}',
        created_at_utc TEXT NOT NULL,
        committed_at_utc TEXT
      );

      CREATE INDEX import_batches_case_idx ON import_batches(case_id, created_at_utc DESC);
      CREATE INDEX import_batches_evidence_idx ON import_batches(evidence_id, created_at_utc DESC);

      CREATE TABLE analytics_outbox (
        outbox_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
        import_batch_id TEXT NOT NULL REFERENCES import_batches(import_batch_id) ON DELETE CASCADE,
        state TEXT NOT NULL CHECK (state IN ('prepared', 'committed', 'failed')),
        expected_record_count INTEGER NOT NULL DEFAULT 0,
        committed_record_count INTEGER,
        error_json TEXT,
        created_at_utc TEXT NOT NULL,
        updated_at_utc TEXT NOT NULL,
        UNIQUE(import_batch_id)
      );

      CREATE INDEX analytics_outbox_state_idx ON analytics_outbox(case_id, state);
    `,
  },

]);

function migrateMetadata(dbPath, { migrations = METADATA_MIGRATIONS, open = openSqlite } = {}) {
  const existed = fs.existsSync(dbPath);
  const backupPath = existed
    ? path.join(path.dirname(dbPath), "backups", `metadata-before-v${migrations.at(-1)?.version || 0}-${Date.now()}.sqlite`)
    : null;
  if (backupPath) {
    fs.mkdirSync(path.dirname(backupPath), { recursive: true });
    fs.copyFileSync(dbPath, backupPath);
  }

  let db;
  try {
    db = open(dbPath);
    db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at_utc TEXT NOT NULL
      );
    `);
    const applied = new Set(db.prepare("SELECT version FROM schema_migrations").all().map((row) => Number(row.version)));
    const latestSupported = migrations.reduce((max, item) => Math.max(max, item.version), 0);
    const current = applied.size ? Math.max(...applied) : 0;
    if (current > latestSupported) {
      throw new Error(`Case schema v${current} is newer than supported v${latestSupported}`);
    }
    for (const migration of migrations) {
      if (applied.has(migration.version)) continue;
      transaction(db, () => {
        db.exec(migration.sql);
        db.prepare("INSERT INTO schema_migrations(version, name, applied_at_utc) VALUES (?, ?, ?)")
          .run(migration.version, migration.name, new Date().toISOString());
      });
    }
    const integrity = db.prepare("PRAGMA integrity_check").get();
    const result = integrity?.integrity_check || integrity?.[Object.keys(integrity || {})[0]];
    if (result !== "ok") throw new Error(`SQLite integrity check failed: ${String(result)}`);
    db.close();
    return { version: latestSupported, backupPath };
  } catch (error) {
    try { db?.close(); } catch {}
    if (backupPath && fs.existsSync(backupPath)) fs.copyFileSync(backupPath, dbPath);
    else if (!existed) {
      for (const suffix of ["", "-wal", "-shm"]) {
        try { fs.unlinkSync(`${dbPath}${suffix}`); } catch {}
      }
    }
    throw error;
  }
}

module.exports = { METADATA_MIGRATIONS, migrateMetadata };
