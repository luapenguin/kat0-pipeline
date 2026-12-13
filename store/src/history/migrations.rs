// SPDX-License-Identifier: AGPL-3.0-only

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kat0_pipeline_engine::EngineError;
use rusqlite::{Connection, TransactionBehavior, params};

use super::{HISTORY_SCHEMA_VERSION, sql_err, u64_to_i64};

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
            Ok(_) => return Ok(()),
            Err(rusqlite::Error::SqliteFailure(err, _))
                if matches!(
                    err.code,
                    rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                ) && attempt + 1 < MAX_WAL_ATTEMPTS =>
            {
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

pub(super) fn migrate(conn: &mut Connection) -> Result<(), EngineError> {
    // SQLite forbids toggling `PRAGMA foreign_keys` inside a transaction; disable around the
    // table-rebuilding migration transaction (per SQLite's 12-step ALTER TABLE procedure) and
    // unconditionally re-enable afterwards.
    conn.execute_batch("PRAGMA foreign_keys = OFF;")
        .map_err(sql_err("Failed to suspend foreign keys for migration"))?;
    let outcome = migrate_in_tx(conn);
    let restore = conn
        .execute_batch("PRAGMA foreign_keys = ON;")
        .map_err(sql_err("Failed to restore foreign keys after migration"));
    outcome?;
    restore
}

fn migrate_in_tx(conn: &mut Connection) -> Result<(), EngineError> {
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

    let applied_at_ms = u64_to_i64(current_unix_ms());

    if current < 1 {
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS runs (
                 run_id TEXT PRIMARY KEY,
                 started_at_ms INTEGER NOT NULL,
                 duration_ms INTEGER NOT NULL,
                 status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'passed', 'failed', 'skipped', 'cancelled')),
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
                 status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'passed', 'failed', 'skipped', 'cancelled')),
                 started_ms INTEGER,
                 duration_ms INTEGER,
                 attempt_count INTEGER NOT NULL,
                 flaky INTEGER NOT NULL CHECK (flaky IN (0, 1)),
                 failure_kind TEXT CHECK (failure_kind IS NULL OR failure_kind IN ('startup', 'assertion', 'timeout', 'execution')),
                 skip_reason TEXT CHECK (skip_reason IS NULL OR skip_reason IN ('condition_false', 'dependency_failed', 'fail_fast', 'filtered', 'shard_excluded')),
                 PRIMARY KEY (run_id, job_id),
                 FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
             );

             CREATE TABLE IF NOT EXISTS case_runs (
                 run_id TEXT NOT NULL,
                 job_id TEXT NOT NULL,
                 case_id TEXT NOT NULL,
                 title TEXT NOT NULL,
                 status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'passed', 'failed', 'skipped', 'cancelled')),
                 started_ms INTEGER,
                 duration_ms INTEGER,
                 attempt_count INTEGER NOT NULL,
                 flaky INTEGER NOT NULL CHECK (flaky IN (0, 1)),
                 failure_kind TEXT CHECK (failure_kind IS NULL OR failure_kind IN ('startup', 'assertion', 'timeout', 'execution')),
                 skip_reason TEXT CHECK (skip_reason IS NULL OR skip_reason IN ('condition_false', 'dependency_failed', 'fail_fast', 'filtered', 'shard_excluded')),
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
             );",
        )
        .map_err(sql_err("Failed to apply history migration v1"))?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (1, ?1)",
            params![applied_at_ms],
        )
        .map_err(sql_err("Failed to record history migration v1"))?;
    }
    if current < 2 {
        // Legacy migration slot reserved for historical schema continuity (v1 -> v2 -> v3).
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (2, ?1)",
            params![applied_at_ms],
        )
        .map_err(sql_err("Failed to apply history migration v2"))?;
    }
    if current < 3 {
        tx.execute_batch(
            "ALTER TABLE job_runs ADD COLUMN origin_kind TEXT NOT NULL DEFAULT 'static';
             ALTER TABLE job_runs ADD COLUMN parent_job_id TEXT;
             ALTER TABLE job_runs ADD COLUMN payload_sha256 TEXT;",
        )
        .map_err(sql_err("Failed to apply history migration v3"))?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (3, ?1)",
            params![applied_at_ms],
        )
        .map_err(sql_err("Failed to record history migration v3"))?;
    }
    if current < 4 {
        tx.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_secret_audit_run ON secret_audit(run_id);",
        )
        .map_err(sql_err("Failed to apply history migration v4"))?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (4, ?1)",
            params![applied_at_ms],
        )
        .map_err(sql_err("Failed to record history migration v4"))?;
    }
    if current < 5 {
        tx.execute_batch(
            "CREATE TABLE runs_v5 (
                 run_id TEXT PRIMARY KEY,
                 started_at_ms INTEGER NOT NULL,
                 duration_ms INTEGER NOT NULL,
                 status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'passed', 'failed', 'skipped', 'cancelled')),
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
                 status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'passed', 'failed', 'skipped', 'cancelled')),
                 started_ms INTEGER,
                 duration_ms INTEGER,
                 attempt_count INTEGER NOT NULL,
                 flaky INTEGER NOT NULL CHECK (flaky IN (0, 1)),
                 failure_kind TEXT CHECK (failure_kind IS NULL OR failure_kind IN ('startup', 'assertion', 'timeout', 'execution')),
                 skip_reason TEXT CHECK (skip_reason IS NULL OR skip_reason IN ('condition_false', 'dependency_failed', 'fail_fast', 'filtered', 'shard_excluded')),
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
                 status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'passed', 'failed', 'skipped', 'cancelled')),
                 started_ms INTEGER,
                 duration_ms INTEGER,
                 attempt_count INTEGER NOT NULL,
                 flaky INTEGER NOT NULL CHECK (flaky IN (0, 1)),
                 failure_kind TEXT CHECK (failure_kind IS NULL OR failure_kind IN ('startup', 'assertion', 'timeout', 'execution')),
                 skip_reason TEXT CHECK (skip_reason IS NULL OR skip_reason IN ('condition_false', 'dependency_failed', 'fail_fast', 'filtered', 'shard_excluded')),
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
             CREATE INDEX idx_secret_audit_run ON secret_audit(run_id);",
        )
        .map_err(sql_err("Failed to apply history migration v5"))?;

        let fk_violation: Option<String> = tx
            .query_row("PRAGMA foreign_key_check", [], |row| {
                row.get::<_, String>(0)
            })
            .map(Some)
            .or_else(|err| match err {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            })
            .map_err(sql_err("Failed to verify foreign keys after migration v5"))?;
        if let Some(table) = fk_violation {
            return Err(EngineError::new(format!(
                "Foreign key integrity check failed in table {table:?} during history migration v5"
            )));
        }

        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (5, ?1)",
            params![applied_at_ms],
        )
        .map_err(sql_err("Failed to record history migration v5"))?;
    }

    tx.commit()
        .map_err(sql_err("Failed to commit history migrations"))?;
    Ok(())
}
