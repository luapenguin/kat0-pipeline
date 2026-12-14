// SPDX-License-Identifier: AGPL-3.0-only

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kat0_pipeline_engine::EngineError;
use rusqlite::{Connection, Transaction, TransactionBehavior, params};

use super::{HISTORY_SCHEMA_VERSION, is_sqlite_busy_or_locked, sql_err, u64_to_i64};

const STATUS_CHECK_VALUES: &str =
    "'pending', 'running', 'passed', 'failed', 'skipped', 'cancelled'";
const FAILURE_KIND_CHECK_VALUES: &str = "'startup', 'assertion', 'timeout', 'execution'";
const SKIP_REASON_CHECK_VALUES: &str =
    "'condition_false', 'dependency_failed', 'fail_fast', 'filtered', 'shard_excluded'";
const ORIGIN_KIND_CHECK_VALUES: &str = "'static', 'dynamic'";

pub(super) fn enable_wal_mode(conn: &Connection) -> Result<(), EngineError> {
    const MAX_WAL_ATTEMPTS: u32 = 25;
    for attempt in 0..MAX_WAL_ATTEMPTS {
        let mode: Result<String, rusqlite::Error> =
            conn.query_row("PRAGMA journal_mode", [], |row| row.get(0));
        if matches!(mode.as_deref(), Ok(m) if m.eq_ignore_ascii_case("wal")) {
            return Ok(());
        }
        match conn.query_row("PRAGMA journal_mode = WAL", [], |row| {
            row.get::<_, String>(0)
        }) {
            Ok(actual) if actual.eq_ignore_ascii_case("wal") => return Ok(()),
            Ok(actual) => {
                return Err(EngineError::new(format!(
                    "Failed to enable SQLite WAL mode: SQLite reported journal_mode={actual:?} instead of \"wal\""
                )));
            }
            Err(err) if is_sqlite_busy_or_locked(&err) && attempt + 1 < MAX_WAL_ATTEMPTS => {
                std::thread::sleep(Duration::from_millis(u64::from(attempt + 1) * 5));
            }
            Err(err) => return Err(sql_err("Failed to configure SQLite WAL mode")(err)),
        }
    }
    Err(EngineError::new(
        "Failed to configure SQLite WAL mode: database remained locked",
    ))
}

pub(super) fn parse_schema_version(raw: Option<i64>) -> Result<u32, EngineError> {
    match raw {
        None => Ok(0),
        Some(value) => u32::try_from(value).map_err(|_| {
            EngineError::new(format!(
                "Invalid history database schema version {value} in schema_migrations"
            ))
        }),
    }
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn read_current_schema_version(conn: &Connection) -> Result<Option<u32>, EngineError> {
    let has_table: bool =
        conn.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM sqlite_master
                 WHERE type = 'table' AND name = 'schema_migrations'
             )",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map_err(sql_err(
            "Failed to inspect sqlite_master for schema_migrations",
        ))? != 0;
    if !has_table {
        return Ok(None);
    }
    let version: Option<i64> = conn
        .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
            row.get(0)
        })
        .map_err(sql_err("Failed to inspect schema_migrations"))?;
    parse_schema_version(version).map(Some)
}

pub(super) fn migrate(conn: &mut Connection) -> Result<(), EngineError> {
    // Fast read-only check before toggling `foreign_keys` or acquiring `BEGIN IMMEDIATE`, so
    // opening an up-to-date WAL database never blocks behind a concurrent writer.
    match read_current_schema_version(conn)? {
        Some(current) if current == HISTORY_SCHEMA_VERSION => return Ok(()),
        Some(current) if current > HISTORY_SCHEMA_VERSION => {
            return Err(EngineError::new(format!(
                "History database schema version {current} is newer than supported version {HISTORY_SCHEMA_VERSION}"
            )));
        }
        _ => {}
    }

    // SQLite forbids toggling `PRAGMA foreign_keys` inside a transaction; disable around the
    // table-rebuilding migration transaction (per SQLite's 12-step ALTER TABLE procedure) and
    // unconditionally re-enable afterwards.
    conn.execute_batch("PRAGMA foreign_keys = OFF;")
        .map_err(sql_err("Failed to suspend foreign keys for migration"))?;
    let outcome = migrate_in_tx(conn);
    let restore = conn
        .execute_batch("PRAGMA foreign_keys = ON;")
        .map_err(sql_err("Failed to restore foreign keys after migration"));
    let applied_any = outcome?;
    restore?;
    if applied_any && let Err(err) = conn.execute_batch("PRAGMA optimize;") {
        eprintln!("[kat0] warning: SQLite PRAGMA optimize after migration failed: {err}");
    }
    Ok(())
}

fn migrate_in_tx(conn: &mut Connection) -> Result<bool, EngineError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sql_err("Failed to begin history migration transaction"))?;

    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
             version INTEGER PRIMARY KEY,
             applied_at_ms INTEGER NOT NULL
         );",
    )
    .map_err(sql_err("Failed to create schema_migrations table"))?;

    let current: Option<i64> = tx
        .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
            row.get(0)
        })
        .map_err(sql_err("Failed to inspect schema_migrations"))?;
    let current = parse_schema_version(current)?;

    if current > HISTORY_SCHEMA_VERSION {
        return Err(EngineError::new(format!(
            "History database schema version {current} is newer than supported version {HISTORY_SCHEMA_VERSION}"
        )));
    }
    if current == HISTORY_SCHEMA_VERSION {
        tx.commit()
            .map_err(sql_err("Failed to commit history migrations"))?;
        return Ok(false);
    }

    let applied_at_ms = u64_to_i64(current_unix_ms());

    if current < 1 {
        migrate_v1(&tx, applied_at_ms)?;
    }
    if current < 2 {
        migrate_v2(&tx, applied_at_ms)?;
    }
    if current < 3 {
        migrate_v3(&tx, applied_at_ms)?;
    }
    if current < 4 {
        migrate_v4(&tx, applied_at_ms)?;
    }
    if current < 5 {
        migrate_v5(&tx, applied_at_ms)?;
    }
    if current < 6 {
        migrate_v6(&tx, applied_at_ms)?;
    }
    if current < 7 {
        migrate_v7(&tx, applied_at_ms)?;
    }

    tx.commit()
        .map_err(sql_err("Failed to commit history migrations"))?;
    Ok(true)
}

fn record_migration(
    tx: &Transaction<'_>,
    version: u32,
    applied_at_ms: i64,
) -> Result<(), EngineError> {
    tx.execute(
        "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (?1, ?2)",
        params![i64::from(version), applied_at_ms],
    )
    .map_err(|err| {
        EngineError::new(format!(
            "Failed to record history migration v{version}: {err}"
        ))
    })?;
    Ok(())
}

fn migrate_v1(tx: &Transaction<'_>, applied_at_ms: i64) -> Result<(), EngineError> {
    let sql = format!(
        "CREATE TABLE IF NOT EXISTS runs (
             run_id TEXT PRIMARY KEY,
             started_at_ms INTEGER NOT NULL,
             duration_ms INTEGER NOT NULL,
             status TEXT NOT NULL CHECK (status IN ({STATUS_CHECK_VALUES})),
             title TEXT NOT NULL,
             description TEXT NOT NULL,
             git_sha TEXT,
             git_branch TEXT,
             trigger TEXT NOT NULL,
             snapshot_path TEXT,
             parent_run_id TEXT,
             cases_total INTEGER NOT NULL,
             cases_passed INTEGER NOT NULL,
             cases_failed INTEGER NOT NULL,
             cases_skipped INTEGER NOT NULL,
             cases_cancelled INTEGER NOT NULL,
             cases_flaky INTEGER NOT NULL,
             retries_total INTEGER NOT NULL,
             jobs_skipped INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_runs_started ON runs(started_at_ms DESC);
         CREATE INDEX IF NOT EXISTS idx_runs_status ON runs(status);

         CREATE TABLE IF NOT EXISTS job_runs (
             run_id TEXT NOT NULL,
             job_id TEXT NOT NULL,
             title TEXT NOT NULL,
             is_test INTEGER NOT NULL CHECK (is_test IN (0, 1)),
             status TEXT NOT NULL CHECK (status IN ({STATUS_CHECK_VALUES})),
             started_ms INTEGER,
             duration_ms INTEGER,
             attempt_count INTEGER NOT NULL,
             flaky INTEGER NOT NULL CHECK (flaky IN (0, 1)),
             failure_kind TEXT CHECK (failure_kind IS NULL OR failure_kind IN ({FAILURE_KIND_CHECK_VALUES})),
             skip_reason TEXT CHECK (skip_reason IS NULL OR skip_reason IN ({SKIP_REASON_CHECK_VALUES})),
             PRIMARY KEY (run_id, job_id),
             FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
         );

         CREATE TABLE IF NOT EXISTS case_runs (
             run_id TEXT NOT NULL,
             job_id TEXT NOT NULL,
             case_id TEXT NOT NULL,
             title TEXT NOT NULL,
             status TEXT NOT NULL CHECK (status IN ({STATUS_CHECK_VALUES})),
             started_ms INTEGER,
             duration_ms INTEGER,
             attempt_count INTEGER NOT NULL,
             flaky INTEGER NOT NULL CHECK (flaky IN (0, 1)),
             failure_kind TEXT CHECK (failure_kind IS NULL OR failure_kind IN ({FAILURE_KIND_CHECK_VALUES})),
             skip_reason TEXT CHECK (skip_reason IS NULL OR skip_reason IN ({SKIP_REASON_CHECK_VALUES})),
             PRIMARY KEY (run_id, job_id, case_id),
             FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
         );
         CREATE INDEX IF NOT EXISTS idx_case_runs_lookup ON case_runs(job_id, case_id);

         CREATE TABLE IF NOT EXISTS run_artifacts (
             run_id TEXT NOT NULL,
             job_id TEXT NOT NULL,
             name TEXT NOT NULL,
             sha256 TEXT NOT NULL,
             size_bytes INTEGER NOT NULL,
             original_rel_path TEXT NOT NULL,
             created_at_ms INTEGER NOT NULL,
             ttl_secs INTEGER,
             PRIMARY KEY (run_id, job_id, name),
             FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
         );

         CREATE TABLE IF NOT EXISTS secret_audit (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             run_id TEXT NOT NULL,
             job_id TEXT NOT NULL,
             secret_name TEXT NOT NULL,
             provider TEXT NOT NULL,
             accessed_at_ms INTEGER NOT NULL,
             FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
         );"
    );
    tx.execute_batch(&sql)
        .map_err(sql_err("Failed to apply history migration v1"))?;
    record_migration(tx, 1, applied_at_ms)
}

fn migrate_v2(tx: &Transaction<'_>, applied_at_ms: i64) -> Result<(), EngineError> {
    // Legacy migration slot reserved for historical schema continuity (v1 -> v2 -> v3).
    record_migration(tx, 2, applied_at_ms)
}

fn migrate_v3(tx: &Transaction<'_>, applied_at_ms: i64) -> Result<(), EngineError> {
    tx.execute_batch(
        "ALTER TABLE job_runs ADD COLUMN origin_kind TEXT NOT NULL DEFAULT 'static';
         ALTER TABLE job_runs ADD COLUMN parent_job_id TEXT;
         ALTER TABLE job_runs ADD COLUMN payload_sha256 TEXT;",
    )
    .map_err(sql_err("Failed to apply history migration v3"))?;
    record_migration(tx, 3, applied_at_ms)
}

fn migrate_v4(tx: &Transaction<'_>, applied_at_ms: i64) -> Result<(), EngineError> {
    tx.execute_batch("CREATE INDEX IF NOT EXISTS idx_secret_audit_run ON secret_audit(run_id);")
        .map_err(sql_err("Failed to apply history migration v4"))?;
    record_migration(tx, 4, applied_at_ms)
}

fn migrate_v5(tx: &Transaction<'_>, applied_at_ms: i64) -> Result<(), EngineError> {
    let sql = format!(
        "CREATE TABLE runs_v5 (
             run_id TEXT PRIMARY KEY,
             started_at_ms INTEGER NOT NULL,
             duration_ms INTEGER NOT NULL,
             status TEXT NOT NULL CHECK (status IN ({STATUS_CHECK_VALUES})),
             title TEXT NOT NULL,
             description TEXT NOT NULL,
             git_sha TEXT,
             git_branch TEXT,
             trigger TEXT NOT NULL,
             snapshot_path TEXT,
             parent_run_id TEXT,
             cases_total INTEGER NOT NULL,
             cases_passed INTEGER NOT NULL,
             cases_failed INTEGER NOT NULL,
             cases_skipped INTEGER NOT NULL,
             cases_cancelled INTEGER NOT NULL,
             cases_flaky INTEGER NOT NULL,
             retries_total INTEGER NOT NULL,
             jobs_skipped INTEGER NOT NULL
         ) STRICT;
         INSERT INTO runs_v5 (
             run_id, started_at_ms, duration_ms, status, title, description,
             git_sha, git_branch, trigger, snapshot_path, parent_run_id,
             cases_total, cases_passed, cases_failed, cases_skipped, cases_cancelled,
             cases_flaky, retries_total, jobs_skipped
         )
         SELECT
             run_id, started_at_ms, duration_ms, status, title, description,
             git_sha, git_branch, trigger, snapshot_path, parent_run_id,
             cases_total, cases_passed, cases_failed, cases_skipped, cases_cancelled,
             cases_flaky, retries_total, jobs_skipped
         FROM runs;

         CREATE TABLE job_runs_v5 (
             run_id TEXT NOT NULL,
             job_id TEXT NOT NULL,
             title TEXT NOT NULL,
             is_test INTEGER NOT NULL CHECK (is_test IN (0, 1)),
             status TEXT NOT NULL CHECK (status IN ({STATUS_CHECK_VALUES})),
             started_ms INTEGER,
             duration_ms INTEGER,
             attempt_count INTEGER NOT NULL,
             flaky INTEGER NOT NULL CHECK (flaky IN (0, 1)),
             failure_kind TEXT CHECK (failure_kind IS NULL OR failure_kind IN ({FAILURE_KIND_CHECK_VALUES})),
             skip_reason TEXT CHECK (skip_reason IS NULL OR skip_reason IN ({SKIP_REASON_CHECK_VALUES})),
             origin_kind TEXT NOT NULL DEFAULT 'static',
             parent_job_id TEXT,
             payload_sha256 TEXT,
             PRIMARY KEY (run_id, job_id),
             FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
         ) STRICT;
         INSERT INTO job_runs_v5 (
             run_id, job_id, title, is_test, status, started_ms, duration_ms,
             attempt_count, flaky, failure_kind, skip_reason,
             origin_kind, parent_job_id, payload_sha256
         )
         SELECT
             run_id, job_id, title, is_test, status, started_ms, duration_ms,
             attempt_count, flaky, failure_kind, skip_reason,
             origin_kind, parent_job_id, payload_sha256
         FROM job_runs;

         CREATE TABLE case_runs_v5 (
             run_id TEXT NOT NULL,
             job_id TEXT NOT NULL,
             case_id TEXT NOT NULL,
             title TEXT NOT NULL,
             status TEXT NOT NULL CHECK (status IN ({STATUS_CHECK_VALUES})),
             started_ms INTEGER,
             duration_ms INTEGER,
             attempt_count INTEGER NOT NULL,
             flaky INTEGER NOT NULL CHECK (flaky IN (0, 1)),
             failure_kind TEXT CHECK (failure_kind IS NULL OR failure_kind IN ({FAILURE_KIND_CHECK_VALUES})),
             skip_reason TEXT CHECK (skip_reason IS NULL OR skip_reason IN ({SKIP_REASON_CHECK_VALUES})),
             PRIMARY KEY (run_id, job_id, case_id),
             FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
         ) STRICT;
         INSERT INTO case_runs_v5 (
             run_id, job_id, case_id, title, status, started_ms, duration_ms,
             attempt_count, flaky, failure_kind, skip_reason
         )
         SELECT
             run_id, job_id, case_id, title, status, started_ms, duration_ms,
             attempt_count, flaky, failure_kind, skip_reason
         FROM case_runs;

         CREATE TABLE run_artifacts_v5 (
             run_id TEXT NOT NULL,
             job_id TEXT NOT NULL,
             name TEXT NOT NULL,
             sha256 TEXT NOT NULL,
             size_bytes INTEGER NOT NULL,
             original_rel_path TEXT NOT NULL,
             created_at_ms INTEGER NOT NULL,
             ttl_secs INTEGER,
             PRIMARY KEY (run_id, job_id, name),
             FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
         ) STRICT;
         INSERT INTO run_artifacts_v5 (
             run_id, job_id, name, sha256, size_bytes, original_rel_path,
             created_at_ms, ttl_secs
         )
         SELECT
             run_id, job_id, name, sha256, size_bytes, original_rel_path,
             created_at_ms, ttl_secs
         FROM run_artifacts;

         CREATE TABLE secret_audit_v5 (
             id INTEGER PRIMARY KEY,
             run_id TEXT NOT NULL,
             job_id TEXT NOT NULL,
             secret_name TEXT NOT NULL,
             provider TEXT NOT NULL,
             accessed_at_ms INTEGER NOT NULL,
             FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
         ) STRICT;
         INSERT INTO secret_audit_v5 (
             id, run_id, job_id, secret_name, provider, accessed_at_ms
         )
         SELECT
             id, run_id, job_id, secret_name, provider, accessed_at_ms
         FROM secret_audit;

         DROP TABLE secret_audit;
         DROP TABLE run_artifacts;
         DROP TABLE case_runs;
         DROP TABLE job_runs;
         DROP TABLE runs;

         ALTER TABLE runs_v5 RENAME TO runs;
         ALTER TABLE job_runs_v5 RENAME TO job_runs;
         ALTER TABLE case_runs_v5 RENAME TO case_runs;
         ALTER TABLE run_artifacts_v5 RENAME TO run_artifacts;
         ALTER TABLE secret_audit_v5 RENAME TO secret_audit;

         CREATE INDEX idx_runs_started ON runs(started_at_ms DESC);
         CREATE INDEX idx_runs_status ON runs(status);
         CREATE INDEX idx_case_runs_lookup ON case_runs(job_id, case_id);
         CREATE INDEX idx_secret_audit_run ON secret_audit(run_id);"
    );
    tx.execute_batch(&sql)
        .map_err(sql_err("Failed to apply history migration v5"))?;

    verify_foreign_keys(tx, 5)?;
    record_migration(tx, 5, applied_at_ms)
}

fn migrate_v6(tx: &Transaction<'_>, applied_at_ms: i64) -> Result<(), EngineError> {
    tx.execute_batch(
        "DROP INDEX IF EXISTS idx_runs_started;
         DROP INDEX IF EXISTS idx_runs_status;
         DROP INDEX IF EXISTS idx_case_runs_lookup;
         CREATE INDEX IF NOT EXISTS idx_runs_started_id
             ON runs(started_at_ms DESC, run_id DESC);
         CREATE INDEX IF NOT EXISTS idx_runs_status_started
             ON runs(status, started_at_ms DESC, run_id DESC);",
    )
    .map_err(sql_err("Failed to apply history migration v6"))?;
    record_migration(tx, 6, applied_at_ms)
}

fn migrate_v7(tx: &Transaction<'_>, applied_at_ms: i64) -> Result<(), EngineError> {
    let sql = format!(
        "CREATE TABLE job_runs_v7 (
             run_id TEXT NOT NULL,
             job_id TEXT NOT NULL,
             title TEXT NOT NULL,
             is_test INTEGER NOT NULL CHECK (is_test IN (0, 1)),
             status TEXT NOT NULL CHECK (status IN ({STATUS_CHECK_VALUES})),
             started_ms INTEGER,
             duration_ms INTEGER,
             attempt_count INTEGER NOT NULL,
             flaky INTEGER NOT NULL CHECK (flaky IN (0, 1)),
             failure_kind TEXT CHECK (failure_kind IS NULL OR failure_kind IN ({FAILURE_KIND_CHECK_VALUES})),
             skip_reason TEXT CHECK (skip_reason IS NULL OR skip_reason IN ({SKIP_REASON_CHECK_VALUES})),
             origin_kind TEXT NOT NULL DEFAULT 'static' CHECK (origin_kind IN ({ORIGIN_KIND_CHECK_VALUES})),
             parent_job_id TEXT,
             payload_sha256 TEXT,
             CHECK (
                 (origin_kind = 'static' AND parent_job_id IS NULL AND payload_sha256 IS NULL)
                 OR (origin_kind = 'dynamic' AND parent_job_id IS NOT NULL AND payload_sha256 IS NOT NULL)
             ),
             PRIMARY KEY (run_id, job_id),
             FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
         ) STRICT;
         INSERT INTO job_runs_v7 (
             run_id, job_id, title, is_test, status, started_ms, duration_ms,
             attempt_count, flaky, failure_kind, skip_reason,
             origin_kind, parent_job_id, payload_sha256
         )
         SELECT
             run_id, job_id, title, is_test, status, started_ms, duration_ms,
             attempt_count, flaky, failure_kind, skip_reason,
             origin_kind, parent_job_id, payload_sha256
         FROM job_runs;

         DROP TABLE job_runs;
         ALTER TABLE job_runs_v7 RENAME TO job_runs;"
    );
    tx.execute_batch(&sql)
        .map_err(sql_err("Failed to apply history migration v7"))?;

    verify_foreign_keys(tx, 7)?;
    record_migration(tx, 7, applied_at_ms)
}

pub(super) fn verify_foreign_keys(tx: &Transaction<'_>, version: u32) -> Result<(), EngineError> {
    let mut stmt = tx
        .prepare("PRAGMA foreign_key_check")
        .map_err(sql_err("Failed to prepare foreign key check"))?;
    let rows = stmt
        .query_map([], |row| {
            let table: String = row.get(0)?;
            let rowid: Option<i64> = row.get(1)?;
            let parent: String = row.get(2)?;
            let fkid: i64 = row.get(3)?;
            Ok((table, rowid, parent, fkid))
        })
        .map_err(sql_err("Failed to verify foreign keys during migration"))?;

    let mut violations = Vec::new();
    for row in rows {
        let (table, rowid, parent, fkid) =
            row.map_err(sql_err("Failed to decode foreign key violation row"))?;
        let rowid_display = rowid.map_or_else(|| "NULL".to_owned(), |id| id.to_string());
        violations.push(format!(
            "{table}(rowid={rowid_display}, parent={parent}, fkid={fkid})"
        ));
    }
    if !violations.is_empty() {
        return Err(EngineError::new(format!(
            "Foreign key integrity check failed during history migration v{version} ({} violation(s)): {}",
            violations.len(),
            violations.join("; ")
        )));
    }
    Ok(())
}
