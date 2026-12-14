// SPDX-License-Identifier: AGPL-3.0-only

//! Embedded SQLite run history index (`HistoryStore`) with WAL concurrency, versioned
//! migrations, parameterized queries, duration aggregation, flaky observation extraction,
//! diffing, and retention pruning.

use std::{
    fmt, fs,
    ops::{Deref, DerefMut},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use kat0_pipeline_engine::{EngineError, RunRecord};
use kat0_pipeline_protocol::model::{FailureKind, JobOrigin, RunSummary, SkipReason, Status};
use rusqlite::{Connection, OpenFlags};

mod migrations;
mod prune;
mod query;
mod write;

#[cfg(test)]
mod tests;

use migrations::{enable_wal_mode, migrate, parse_schema_version};

/// Current SQLite schema migration version for `history.db`.
pub const HISTORY_SCHEMA_VERSION: u32 = 7;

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

struct ManagedConnection {
    conn: Connection,
}

impl Deref for ManagedConnection {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        &self.conn
    }
}

impl DerefMut for ManagedConnection {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.conn
    }
}

impl Drop for ManagedConnection {
    fn drop(&mut self) {
        // Bound close-time optimization with a zero busy timeout so read-only CLI commands
        // closing under an active concurrent writer never stall waiting for a write lock.
        let _ = self.conn.busy_timeout(Duration::ZERO);
        if let Err(err) = self.conn.execute_batch("PRAGMA optimize;")
            && !is_sqlite_busy_or_locked(&err)
        {
            eprintln!("[kat0] warning: SQLite PRAGMA optimize on close failed: {err}");
        }
    }
}

/// Embedded SQLite-backed run history store (WAL mode, persistent connection, parameterized SQL,
/// zero external server).
#[derive(Clone)]
pub struct HistoryStore {
    path: PathBuf,
    conn: Arc<Mutex<ManagedConnection>>,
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
        let mut conn = open_configured_connection(&path, true)?;
        migrate(&mut conn)?;
        #[cfg(unix)]
        enforce_private_db_and_sidecars(&path)?;
        Ok(Self {
            path,
            conn: Arc::new(Mutex::new(ManagedConnection { conn })),
        })
    }

    /// Opens an existing SQLite history database at `path` without creating any file or parent
    /// directories.
    ///
    /// When the database is already at [`HISTORY_SCHEMA_VERSION`] and in WAL mode, this opens
    /// without acquiring any SQLite write lock so read-only CLI commands can proceed concurrently
    /// alongside an active writer.
    pub fn open_existing(path: impl Into<PathBuf>) -> Result<Self, EngineError> {
        let path = path.into();
        match crate::fs_util::open_regular_nofollow(&path) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(EngineError::new(format!(
                    "History database {} does not exist yet (run `kat0-pipeline exec --history-db {} ...` first)",
                    path.display(),
                    path.display()
                )));
            }
            Err(err) => {
                return Err(EngineError::new(format!(
                    "History database path {} must be a regular file (symlinks rejected): {err}",
                    path.display()
                )));
            }
        }
        let mut conn = open_configured_connection(&path, false)?;
        migrate(&mut conn)?;
        #[cfg(unix)]
        enforce_private_db_and_sidecars(&path)?;
        Ok(Self {
            path,
            conn: Arc::new(Mutex::new(ManagedConnection { conn })),
        })
    }

    /// Returns the filesystem path of this SQLite database.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock_conn(&self) -> MutexGuard<'_, ManagedConnection> {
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

fn open_configured_connection(path: &Path, create: bool) -> Result<Connection, EngineError> {
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    if create {
        flags |= OpenFlags::SQLITE_OPEN_CREATE;
    }
    let conn = Connection::open_with_flags(path, flags).map_err(|err| {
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
fn enforce_private_file_nofollow(
    path: &Path,
    label: &str,
    allow_missing: bool,
) -> Result<(), EngineError> {
    use rustix::fs::{Mode, fchmod};

    let file = match crate::fs_util::open_regular_nofollow(path) {
        Ok(file) => file,
        Err(err) if allow_missing && err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(EngineError::new(format!(
                "{label} {} must be a regular file (symlinks rejected): {err}",
                path.display()
            )));
        }
    };
    fchmod(&file, Mode::RUSR | Mode::WUSR).map_err(|err| {
        EngineError::new(format!(
            "Failed to enforce 0600 permissions on {label} {}: {err}",
            path.display()
        ))
    })
}

#[cfg(unix)]
fn ensure_private_db_file(path: &Path) -> Result<(), EngineError> {
    use std::os::unix::fs::OpenOptionsExt as _;

    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            enforce_private_file_nofollow(path, "History database", false)
        }
        Err(err) => Err(EngineError::new(format!(
            "Failed to pre-create private history database {}: {err}",
            path.display()
        ))),
    }
}

#[cfg(unix)]
fn enforce_private_db_and_sidecars(path: &Path) -> Result<(), EngineError> {
    enforce_private_file_nofollow(path, "History database", false)?;
    for suffix in ["-wal", "-shm"] {
        let mut raw = path.as_os_str().to_os_string();
        raw.push(suffix);
        let sidecar = PathBuf::from(raw);
        enforce_private_file_nofollow(&sidecar, "SQLite sidecar", true)?;
    }
    Ok(())
}

pub(super) fn is_sqlite_busy_or_locked(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(sqlite_err, _)
            if matches!(
                sqlite_err.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            )
    )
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

pub(super) fn status_to_str(status: Status) -> Result<&'static str, EngineError> {
    match status {
        Status::Pending => Ok("pending"),
        Status::Running => Ok("running"),
        Status::Passed => Ok("passed"),
        Status::Failed => Ok("failed"),
        Status::Skipped => Ok("skipped"),
        Status::Cancelled => Ok("cancelled"),
        other => Err(EngineError::new(format!(
            "Unsupported Status variant for SQLite history persistence: {other:?}"
        ))),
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

pub(super) fn failure_kind_to_str(kind: FailureKind) -> Result<&'static str, EngineError> {
    match kind {
        FailureKind::Startup => Ok("startup"),
        FailureKind::Assertion => Ok("assertion"),
        FailureKind::Timeout => Ok("timeout"),
        FailureKind::Execution => Ok("execution"),
        other => Err(EngineError::new(format!(
            "Unsupported FailureKind variant for SQLite history persistence: {other:?}"
        ))),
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

pub(super) fn skip_reason_to_str(reason: SkipReason) -> Result<&'static str, EngineError> {
    match reason {
        SkipReason::ConditionFalse => Ok("condition_false"),
        SkipReason::DependencyFailed => Ok("dependency_failed"),
        SkipReason::FailFast => Ok("fail_fast"),
        SkipReason::Filtered => Ok("filtered"),
        SkipReason::ShardExcluded => Ok("shard_excluded"),
        other => Err(EngineError::new(format!(
            "Unsupported SkipReason variant for SQLite history persistence: {other:?}"
        ))),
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

pub(super) fn job_origin_to_sql(
    origin: &JobOrigin,
) -> Result<(&'static str, Option<&str>, Option<&str>), EngineError> {
    match origin {
        JobOrigin::Static => Ok(("static", None, None)),
        JobOrigin::Dynamic {
            parent_job_id,
            payload_sha256,
        } => Ok((
            "dynamic",
            Some(parent_job_id.as_str()),
            Some(payload_sha256.as_str()),
        )),
        other => Err(EngineError::new(format!(
            "Unsupported JobOrigin variant for SQLite history persistence: {other:?}"
        ))),
    }
}

pub(super) fn sql_to_job_origin(
    column_index: usize,
    origin_kind: &str,
    parent_job_id: Option<String>,
    payload_sha256: Option<String>,
) -> rusqlite::Result<JobOrigin> {
    match (origin_kind, parent_job_id, payload_sha256) {
        ("static", None, None) => Ok(JobOrigin::Static),
        ("dynamic", Some(parent_job_id), Some(payload_sha256)) => Ok(JobOrigin::Dynamic {
            parent_job_id,
            payload_sha256,
        }),
        (kind, parent, payload) => Err(invalid_enum_err(
            column_index,
            "origin_kind",
            &format!(
                "{kind} (parent_job_id={}, payload_sha256={})",
                if parent.is_some() { "some" } else { "none" },
                if payload.is_some() { "some" } else { "none" }
            ),
        )),
    }
}

pub(super) fn i64_to_attempt_count(value: i64) -> u16 {
    if value < 1 {
        1
    } else {
        u16::try_from(value).unwrap_or(u16::MAX)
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
