// SPDX-License-Identifier: AGPL-3.0-only

//! Embedded SQLite run history index (`HistoryStore`) with WAL concurrency, versioned
//! migrations, parameterized queries, duration aggregation, flaky observation extraction,
//! diffing, and retention pruning.

use std::{
    fmt, fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use kat0_pipeline_engine::{EngineError, RunRecord};
use kat0_pipeline_protocol::model::{FailureKind, RunSummary, SkipReason, Status};
use rusqlite::Connection;

mod migrations;
mod prune;
mod query;
mod write;

#[cfg(test)]
mod tests;

use migrations::{enable_wal_mode, migrate, parse_schema_version};

/// Current SQLite schema migration version for `history.db`.
pub const HISTORY_SCHEMA_VERSION: u32 = 6;

/// Metadata supplied when recording a finished pipeline run in [`HistoryStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunMetadata {
    /// Unique run identifier (e.g., `run-1732890000123`).
    pub run_id: String,
    /// Run start timestamp in UNIX milliseconds.
    pub started_at_ms: u64,
    /// Optional Git commit SHA active for this run.
    pub git_sha: Option<String>,
    /// Optional Git branch name active for this run.
    pub git_branch: Option<String>,
    /// Execution trigger (`"exec"`, `"run"`, etc.).
    pub trigger: String,
    /// Optional filesystem path to the run's persisted `snapshot.json`.
    pub snapshot_path: Option<String>,
    /// Optional parent run ID when triggered via `--rerun-failed`.
    pub parent_run_id: Option<String>,
}

/// Summary returned by [`HistoryStore::prune`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PruneReport {
    /// Number of historical runs deleted from SQLite.
    pub runs_deleted: usize,
    /// Snapshot paths associated with pruned runs (for optional orphan cleanup).
    pub pruned_snapshot_paths: Vec<String>,
}

/// Embedded SQLite-backed run history store (WAL mode, persistent connection, parameterized SQL,
/// zero external server).
#[derive(Clone)]
pub struct HistoryStore {
    path: PathBuf,
    conn: Arc<Mutex<Connection>>,
}

impl fmt::Debug for HistoryStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HistoryStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl HistoryStore {
    /// Opens or initializes a SQLite history database at `path`, applying pending migrations.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, EngineError> {
        let path = path.into();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            crate::fs_util::create_dir_all_restricted(parent, "history database")?;
        }
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(EngineError::new(format!(
                        "History database path {} must be a regular file (symlinks rejected)",
                        path.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(EngineError::new(format!(
                    "Failed to inspect history database path {}: {err}",
                    path.display()
                )));
            }
        }
        #[cfg(unix)]
        ensure_private_db_file(&path)?;
        let mut conn = open_configured_connection(&path)?;
        migrate(&mut conn)?;
        #[cfg(unix)]
        enforce_private_db_and_sidecars(&path)?;
        Ok(Self {
            path,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Returns the filesystem path of this SQLite database.
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn lock_conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns the current applied schema migration version.
    pub fn schema_version(&self) -> Result<u32, EngineError> {
        let conn = self.lock_conn();
        let version: Option<i64> = conn
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
                row.get(0)
            })
            .map_err(sql_err("Failed to read schema version"))?;
        parse_schema_version(version)
    }
}

fn open_configured_connection(path: &Path) -> Result<Connection, EngineError> {
    let conn = Connection::open(path).map_err(|err| {
        EngineError::new(format!(
            "Failed to open SQLite history database {}: {err}",
            path.display()
        ))
    })?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(sql_err("Failed to set SQLite busy_timeout"))?;
    enable_wal_mode(&conn)?;
    conn.execute_batch(
        "PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA temp_store = MEMORY;
         PRAGMA journal_size_limit = 67108864;",
    )
    .map_err(sql_err("Failed to configure SQLite pragmas"))?;
    Ok(conn)
}

#[cfg(unix)]
fn ensure_private_db_file(path: &Path) -> Result<(), EngineError> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|perm_err| {
                EngineError::new(format!(
                    "Failed to enforce 0600 permissions on history database {}: {perm_err}",
                    path.display()
                ))
            })
        }
        Err(err) => Err(EngineError::new(format!(
            "Failed to pre-create private history database {}: {err}",
            path.display()
        ))),
    }
}

#[cfg(unix)]
fn enforce_private_db_and_sidecars(path: &Path) -> Result<(), EngineError> {
    use std::os::unix::fs::PermissionsExt as _;

    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|err| {
        EngineError::new(format!(
            "Failed to enforce 0600 permissions on history database {}: {err}",
            path.display()
        ))
    })?;
    for suffix in ["-wal", "-shm"] {
        let mut raw = path.as_os_str().to_os_string();
        raw.push(suffix);
        let sidecar = PathBuf::from(raw);
        match fs::symlink_metadata(&sidecar) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(EngineError::new(format!(
                        "SQLite sidecar {} must be a regular file (symlinks rejected)",
                        sidecar.display()
                    )));
                }
                fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o600)).map_err(
                    |err| {
                        EngineError::new(format!(
                            "Failed to enforce 0600 permissions on SQLite sidecar {}: {err}",
                            sidecar.display()
                        ))
                    },
                )?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(EngineError::new(format!(
                    "Failed to inspect SQLite sidecar {}: {err}",
                    sidecar.display()
                )));
            }
        }
    }
    Ok(())
}

pub(super) fn sql_err(context: &str) -> impl FnOnce(rusqlite::Error) -> EngineError + '_ {
    move |err| EngineError::new(format!("{context}: {err}"))
}

pub(super) fn parse_run_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RunRecord> {
    let duration_ms = i64_to_u64(row.get::<_, i64>(2)?);
    Ok(RunRecord {
        run_id: row.get(0)?,
        started_at_ms: i64_to_u64(row.get::<_, i64>(1)?),
        duration_ms,
        status: str_to_status(3, &row.get::<_, String>(3)?)?,
        title: row.get(4)?,
        description: row.get(5)?,
        git_sha: row.get(6)?,
        git_branch: row.get(7)?,
        trigger: row.get(8)?,
        snapshot_path: row.get(9)?,
        parent_run_id: row.get(10)?,
        summary: RunSummary {
            cases_total: i64_to_usize(row.get::<_, i64>(11)?),
            cases_passed: i64_to_usize(row.get::<_, i64>(12)?),
            cases_failed: i64_to_usize(row.get::<_, i64>(13)?),
            cases_skipped: i64_to_usize(row.get::<_, i64>(14)?),
            cases_cancelled: i64_to_usize(row.get::<_, i64>(15)?),
            cases_flaky: i64_to_usize(row.get::<_, i64>(16)?),
            retries_total: i64_to_usize(row.get::<_, i64>(17)?),
            jobs_skipped: i64_to_usize(row.get::<_, i64>(18)?),
            duration_ms,
        },
    })
}

pub(super) fn last_failure_kind(
    attempts: &[kat0_pipeline_protocol::model::AttemptRecord],
) -> Option<FailureKind> {
    attempts.iter().rev().find_map(|attempt| attempt.kind)
}

pub(super) fn status_to_str(status: Status) -> &'static str {
    match status {
        Status::Pending => "pending",
        Status::Running => "running",
        Status::Passed => "passed",
        Status::Failed => "failed",
        Status::Skipped => "skipped",
        Status::Cancelled => "cancelled",
        _ => "failed",
    }
}

#[derive(Debug)]
struct InvalidSqlEnumValue {
    column: &'static str,
    value: String,
}

impl fmt::Display for InvalidSqlEnumValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unrecognized SQLite {} value {:?}",
            self.column, self.value
        )
    }
}

impl std::error::Error for InvalidSqlEnumValue {}

fn invalid_enum_err(column_index: usize, column: &'static str, value: &str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        column_index,
        rusqlite::types::Type::Text,
        Box::new(InvalidSqlEnumValue {
            column,
            value: value.to_owned(),
        }),
    )
}

pub(super) fn str_to_status(column_index: usize, raw: &str) -> rusqlite::Result<Status> {
    match raw {
        "pending" => Ok(Status::Pending),
        "running" => Ok(Status::Running),
        "passed" => Ok(Status::Passed),
        "failed" => Ok(Status::Failed),
        "skipped" => Ok(Status::Skipped),
        "cancelled" => Ok(Status::Cancelled),
        _ => Err(invalid_enum_err(column_index, "status", raw)),
    }
}

pub(super) fn failure_kind_to_str(kind: FailureKind) -> &'static str {
    match kind {
        FailureKind::Startup => "startup",
        FailureKind::Assertion => "assertion",
        FailureKind::Timeout => "timeout",
        FailureKind::Execution => "execution",
        _ => "execution",
    }
}

pub(super) fn str_to_failure_kind(column_index: usize, raw: &str) -> rusqlite::Result<FailureKind> {
    match raw {
        "startup" => Ok(FailureKind::Startup),
        "assertion" => Ok(FailureKind::Assertion),
        "timeout" => Ok(FailureKind::Timeout),
        "execution" => Ok(FailureKind::Execution),
        _ => Err(invalid_enum_err(column_index, "failure_kind", raw)),
    }
}

pub(super) fn skip_reason_to_str(reason: SkipReason) -> &'static str {
    match reason {
        SkipReason::ConditionFalse => "condition_false",
        SkipReason::DependencyFailed => "dependency_failed",
        SkipReason::FailFast => "fail_fast",
        SkipReason::Filtered => "filtered",
        SkipReason::ShardExcluded => "shard_excluded",
        _ => "filtered",
    }
}

pub(super) fn str_to_skip_reason(column_index: usize, raw: &str) -> rusqlite::Result<SkipReason> {
    match raw {
        "condition_false" => Ok(SkipReason::ConditionFalse),
        "dependency_failed" => Ok(SkipReason::DependencyFailed),
        "fail_fast" => Ok(SkipReason::FailFast),
        "filtered" => Ok(SkipReason::Filtered),
        "shard_excluded" => Ok(SkipReason::ShardExcluded),
        _ => Err(invalid_enum_err(column_index, "skip_reason", raw)),
    }
}

pub(super) fn u64_to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

pub(super) fn i64_to_u64(value: i64) -> u64 {
    u64::try_from(value.max(0)).unwrap_or(0)
}

pub(super) fn usize_to_i64(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

pub(super) fn i64_to_usize(value: i64) -> usize {
    usize::try_from(value.max(0)).unwrap_or(0)
}
