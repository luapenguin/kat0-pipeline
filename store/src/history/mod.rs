// SPDX-License-Identifier: AGPL-3.0-only

//! Embedded SQLite run history index (`HistoryStore`) with WAL concurrency, versioned
//! migrations, parameterized queries, duration aggregation, flaky observation extraction,
//! diffing, and retention pruning.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use kat0_pipeline_engine::{
    ArtifactDescriptor, CaseRunObservation, CaseRunRecord, DiagnosticHistoryContext, EngineError,
    HistoryDiff, HistoryFilter, JobRunRecord, RunDetail, RunRecord, SecretAuditRecord,
    compute_history_diff,
};
use kat0_pipeline_protocol::{
    limits::{MAX_FLAKY_WINDOW, MAX_HISTORY_QUERY_LIMIT},
    model::{FailureKind, JobOrigin, RunSummary, SkipReason, Snapshot, Status},
};
use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, params};

/// Current SQLite schema migration version for `history.db`.
pub const HISTORY_SCHEMA_VERSION: u32 = 4;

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
        let mut conn = open_configured_connection(&path)?;
        migrate(&mut conn)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(|err| {
                EngineError::new(format!(
                    "Failed to enforce 0600 permissions on history database {}: {err}",
                    path.display()
                ))
            })?;
        }
        Ok(Self {
            path,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Returns the filesystem path of this SQLite database.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock_conn(&self) -> MutexGuard<'_, Connection> {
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

    /// Atomically persists a finished [`Snapshot`], its job/case execution rows, CAS artifacts,
    /// and name-only secret audit entries into SQLite.
    ///
    /// Duplicate `run_id` inserts fail fast instead of overwriting existing history rows.
    pub fn record_run(
        &self,
        meta: &RunMetadata,
        snapshot: &Snapshot,
        artifacts: &[ArtifactDescriptor],
        secret_audits: &[SecretAuditRecord],
    ) -> Result<(), EngineError> {
        let mut conn = self.lock_conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err("Failed to begin history transaction"))?;
        let summary = snapshot.summary();
        let def = snapshot.definition();

        {
            let mut stmt_run = tx
                .prepare_cached(
                    "INSERT INTO runs (
                        run_id, started_at_ms, duration_ms, status, title, description,
                        git_sha, git_branch, trigger, snapshot_path, parent_run_id,
                        cases_total, cases_passed, cases_failed, cases_skipped,
                        cases_cancelled, cases_flaky, retries_total, jobs_skipped
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
                )
                .map_err(sql_err("Failed to prepare run insert"))?;
            stmt_run
                .execute(params![
                    meta.run_id,
                    u64_to_i64(meta.started_at_ms),
                    u64_to_i64(snapshot.elapsed_ms),
                    status_to_str(snapshot.status),
                    def.title,
                    def.description,
                    meta.git_sha,
                    meta.git_branch,
                    meta.trigger,
                    meta.snapshot_path,
                    meta.parent_run_id,
                    usize_to_i64(summary.cases_total),
                    usize_to_i64(summary.cases_passed),
                    usize_to_i64(summary.cases_failed),
                    usize_to_i64(summary.cases_skipped),
                    usize_to_i64(summary.cases_cancelled),
                    usize_to_i64(summary.cases_flaky),
                    usize_to_i64(summary.retries_total),
                    usize_to_i64(summary.jobs_skipped),
                ])
                .map_err(sql_err("Failed to insert run record"))?;
        }

        {
            let mut stmt_job = tx
                .prepare_cached(
                    "INSERT INTO job_runs (
                        run_id, job_id, title, is_test, status, started_ms, duration_ms,
                        attempt_count, flaky, failure_kind, skip_reason,
                        origin_kind, parent_job_id, payload_sha256
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                )
                .map_err(sql_err("Failed to prepare job_run insert"))?;
            let mut stmt_case = tx
                .prepare_cached(
                    "INSERT INTO case_runs (
                        run_id, job_id, case_id, title, status, started_ms, duration_ms,
                        attempt_count, flaky, failure_kind, skip_reason
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                )
                .map_err(sql_err("Failed to prepare case_run insert"))?;

            for col in &def.columns {
                for job in &col.jobs {
                    let Some(job_state) = snapshot.jobs().get(&job.id) else {
                        continue;
                    };
                    let row = &job_state.row;
                    let failure_kind = last_failure_kind(row.attempts.as_slice());
                    let (origin_kind, parent_job_id, payload_sha256) = match &job.origin {
                        JobOrigin::Dynamic {
                            parent_job_id,
                            payload_sha256,
                        } => (
                            "dynamic",
                            Some(parent_job_id.as_str()),
                            Some(payload_sha256.as_str()),
                        ),
                        _ => ("static", None, None),
                    };
                    stmt_job
                        .execute(params![
                            meta.run_id,
                            job.id,
                            job.title,
                            i64::from(job.is_test),
                            status_to_str(row.status),
                            row.started_ms.map(u64_to_i64),
                            row.duration_ms.map(u64_to_i64),
                            i64::from(row.current_attempt()),
                            i64::from(row.is_flaky()),
                            failure_kind.map(failure_kind_to_str),
                            row.skip_reason.map(skip_reason_to_str),
                            origin_kind,
                            parent_job_id,
                            payload_sha256,
                        ])
                        .map_err(sql_err("Failed to insert job_run row"))?;

                    for case in &job.cases {
                        let Some(case_state) = job_state.cases.get(&case.id) else {
                            continue;
                        };
                        let crow = &case_state.row;
                        let c_failure_kind = last_failure_kind(crow.attempts.as_slice());
                        stmt_case
                            .execute(params![
                                meta.run_id,
                                job.id,
                                case.id,
                                case.title,
                                status_to_str(crow.status),
                                crow.started_ms.map(u64_to_i64),
                                crow.duration_ms.map(u64_to_i64),
                                i64::from(crow.current_attempt()),
                                i64::from(crow.is_flaky()),
                                c_failure_kind.map(failure_kind_to_str),
                                crow.skip_reason.map(skip_reason_to_str),
                            ])
                            .map_err(sql_err("Failed to insert case_run row"))?;
                    }
                }
            }
        }

        if !artifacts.is_empty() {
            let mut stmt_art = tx
                .prepare_cached(
                    "INSERT OR REPLACE INTO run_artifacts (
                        run_id, job_id, name, sha256, size_bytes, original_rel_path,
                        created_at_ms, ttl_secs
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                )
                .map_err(sql_err("Failed to prepare run_artifact insert"))?;
            for art in artifacts {
                stmt_art
                    .execute(params![
                        meta.run_id,
                        art.job_id,
                        art.name,
                        art.sha256,
                        u64_to_i64(art.size_bytes),
                        art.original_rel_path,
                        u64_to_i64(art.created_at_ms),
                        art.ttl_secs.map(u64_to_i64),
                    ])
                    .map_err(sql_err("Failed to insert run_artifact row"))?;
            }
        }

        if !secret_audits.is_empty() {
            let mut stmt_audit = tx
                .prepare_cached(
                    "INSERT INTO secret_audit (run_id, job_id, secret_name, provider, accessed_at_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .map_err(sql_err("Failed to prepare secret_audit insert"))?;
            for audit in secret_audits {
                stmt_audit
                    .execute(params![
                        meta.run_id,
                        audit.job_id,
                        audit.secret_name,
                        audit.provider,
                        u64_to_i64(audit.accessed_at_ms),
                    ])
                    .map_err(sql_err("Failed to insert secret_audit row"))?;
            }
        }

        tx.commit()
            .map_err(sql_err("Failed to commit history transaction"))
    }

    /// Lists recorded runs ordered newest-first, filtered by [`HistoryFilter`].
    pub fn list_runs(&self, filter: &HistoryFilter) -> Result<Vec<RunRecord>, EngineError> {
        let conn = self.lock_conn();
        let limit = filter.limit.unwrap_or(20).clamp(1, MAX_HISTORY_QUERY_LIMIT);
        let limit_i64 = usize_to_i64(limit);

        let mut records = Vec::new();
        if let Some(status) = filter.status {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT run_id, started_at_ms, duration_ms, status, title, description,
                            git_sha, git_branch, trigger, snapshot_path, parent_run_id,
                            cases_total, cases_passed, cases_failed, cases_skipped,
                            cases_cancelled, cases_flaky, retries_total, jobs_skipped
                     FROM runs
                     WHERE status = ?1
                     ORDER BY started_at_ms DESC, run_id DESC
                     LIMIT ?2",
                )
                .map_err(sql_err("Failed to prepare history query"))?;
            let rows = stmt
                .query_map(params![status_to_str(status), limit_i64], parse_run_row)
                .map_err(sql_err("Failed to query history runs"))?;
            for row in rows {
                records.push(row.map_err(sql_err("Failed to decode history run row"))?);
            }
        } else {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT run_id, started_at_ms, duration_ms, status, title, description,
                            git_sha, git_branch, trigger, snapshot_path, parent_run_id,
                            cases_total, cases_passed, cases_failed, cases_skipped,
                            cases_cancelled, cases_flaky, retries_total, jobs_skipped
                     FROM runs
                     ORDER BY started_at_ms DESC, run_id DESC
                     LIMIT ?1",
                )
                .map_err(sql_err("Failed to prepare history query"))?;
            let rows = stmt
                .query_map(params![limit_i64], parse_run_row)
                .map_err(sql_err("Failed to query history runs"))?;
            for row in rows {
                records.push(row.map_err(sql_err("Failed to decode history run row"))?);
            }
        }
        Ok(records)
    }

    /// Returns the most recently recorded run, if any.
    pub fn latest_run(&self) -> Result<Option<RunRecord>, EngineError> {
        let runs = self.list_runs(&HistoryFilter {
            limit: Some(1),
            status: None,
        })?;
        Ok(runs.into_iter().next())
    }

    /// Loads the full detail of a single recorded run (`jobs`, `cases`, `artifacts`, `secret_audits`).
    pub fn get_run(&self, run_id: &str) -> Result<Option<RunDetail>, EngineError> {
        let conn = self.lock_conn();
        let run = {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT run_id, started_at_ms, duration_ms, status, title, description,
                            git_sha, git_branch, trigger, snapshot_path, parent_run_id,
                            cases_total, cases_passed, cases_failed, cases_skipped,
                            cases_cancelled, cases_flaky, retries_total, jobs_skipped
                     FROM runs WHERE run_id = ?1",
                )
                .map_err(sql_err("Failed to prepare run query"))?;
            stmt.query_row(params![run_id], parse_run_row)
                .optional()
                .map_err(|err| EngineError::new(format!("Failed to query run {run_id:?}: {err}")))?
        };

        let Some(run) = run else {
            return Ok(None);
        };

        let mut jobs = Vec::new();
        {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT job_id, title, is_test, status, started_ms, duration_ms,
                            attempt_count, flaky, failure_kind, skip_reason,
                            origin_kind, parent_job_id, payload_sha256
                     FROM job_runs WHERE run_id = ?1 ORDER BY job_id ASC",
                )
                .map_err(sql_err("Failed to prepare job_runs query"))?;
            let rows = stmt
                .query_map(params![run_id], |row| {
                    let origin_kind: String = row.get(10)?;
                    let parent_job_id: Option<String> = row.get(11)?;
                    let payload_sha256: Option<String> = row.get(12)?;
                    let origin = match (origin_kind.as_str(), parent_job_id, payload_sha256) {
                        ("dynamic", Some(parent_job_id), Some(payload_sha256)) => {
                            JobOrigin::Dynamic {
                                parent_job_id,
                                payload_sha256,
                            }
                        }
                        _ => JobOrigin::Static,
                    };
                    Ok(JobRunRecord {
                        job_id: row.get(0)?,
                        title: row.get(1)?,
                        is_test: row.get::<_, i64>(2)? != 0,
                        status: str_to_status(&row.get::<_, String>(3)?),
                        started_ms: row.get::<_, Option<i64>>(4)?.map(i64_to_u64),
                        duration_ms: row.get::<_, Option<i64>>(5)?.map(i64_to_u64),
                        attempt_count: u16::try_from(row.get::<_, i64>(6)?.max(1)).unwrap_or(1),
                        flaky: row.get::<_, i64>(7)? != 0,
                        failure_kind: row
                            .get::<_, Option<String>>(8)?
                            .as_deref()
                            .and_then(str_to_failure_kind),
                        skip_reason: row
                            .get::<_, Option<String>>(9)?
                            .as_deref()
                            .and_then(str_to_skip_reason),
                        origin,
                    })
                })
                .map_err(sql_err("Failed to query job_runs"))?;
            for r in rows {
                jobs.push(r.map_err(sql_err("Decode job_run failed"))?);
            }
        }

        let mut cases = Vec::new();
        {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT job_id, case_id, title, status, started_ms, duration_ms,
                            attempt_count, flaky, failure_kind, skip_reason
                     FROM case_runs WHERE run_id = ?1 ORDER BY job_id ASC, case_id ASC",
                )
                .map_err(sql_err("Failed to prepare case_runs query"))?;
            let rows = stmt
                .query_map(params![run_id], |row| {
                    Ok(CaseRunRecord {
                        job_id: row.get(0)?,
                        case_id: row.get(1)?,
                        title: row.get(2)?,
                        status: str_to_status(&row.get::<_, String>(3)?),
                        started_ms: row.get::<_, Option<i64>>(4)?.map(i64_to_u64),
                        duration_ms: row.get::<_, Option<i64>>(5)?.map(i64_to_u64),
                        attempt_count: u16::try_from(row.get::<_, i64>(6)?.max(1)).unwrap_or(1),
                        flaky: row.get::<_, i64>(7)? != 0,
                        failure_kind: row
                            .get::<_, Option<String>>(8)?
                            .as_deref()
                            .and_then(str_to_failure_kind),
                        skip_reason: row
                            .get::<_, Option<String>>(9)?
                            .as_deref()
                            .and_then(str_to_skip_reason),
                    })
                })
                .map_err(sql_err("Failed to query case_runs"))?;
            for r in rows {
                cases.push(r.map_err(sql_err("Decode case_run failed"))?);
            }
        }

        let mut artifacts = Vec::new();
        {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT job_id, name, sha256, size_bytes, original_rel_path,
                            created_at_ms, ttl_secs
                     FROM run_artifacts WHERE run_id = ?1 ORDER BY job_id ASC, name ASC",
                )
                .map_err(sql_err("Failed to prepare run_artifacts query"))?;
            let rows = stmt
                .query_map(params![run_id], |row| {
                    Ok(ArtifactDescriptor {
                        job_id: row.get(0)?,
                        name: row.get(1)?,
                        sha256: row.get(2)?,
                        size_bytes: i64_to_u64(row.get::<_, i64>(3)?),
                        original_rel_path: row.get(4)?,
                        created_at_ms: i64_to_u64(row.get::<_, i64>(5)?),
                        ttl_secs: row.get::<_, Option<i64>>(6)?.map(i64_to_u64),
                    })
                })
                .map_err(sql_err("Failed to query run_artifacts"))?;
            for r in rows {
                artifacts.push(r.map_err(sql_err("Decode artifact failed"))?);
            }
        }

        let mut secret_audits = Vec::new();
        {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT job_id, secret_name, provider, accessed_at_ms
                     FROM secret_audit WHERE run_id = ?1 ORDER BY id ASC",
                )
                .map_err(sql_err("Failed to prepare secret_audit query"))?;
            let rows = stmt
                .query_map(params![run_id], |row| {
                    Ok(SecretAuditRecord {
                        job_id: row.get(0)?,
                        secret_name: row.get(1)?,
                        provider: row.get(2)?,
                        accessed_at_ms: i64_to_u64(row.get::<_, i64>(3)?),
                    })
                })
                .map_err(sql_err("Failed to query secret_audit"))?;
            for r in rows {
                secret_audits.push(r.map_err(sql_err("Decode secret_audit failed"))?);
            }
        }

        Ok(Some(RunDetail {
            run,
            jobs,
            cases,
            artifacts,
            secret_audits,
        }))
    }

    /// Computes a [`HistoryDiff`] comparing baseline `run_a` against `run_b`.
    pub fn diff_runs(&self, run_a: &str, run_b: &str) -> Result<HistoryDiff, EngineError> {
        let detail_a = self
            .get_run(run_a)?
            .ok_or_else(|| EngineError::new(format!("Run {run_a:?} not found in history")))?;
        let detail_b = self
            .get_run(run_b)?
            .ok_or_else(|| EngineError::new(format!("Run {run_b:?} not found in history")))?;
        Ok(compute_history_diff(&detail_a, &detail_b))
    }

    /// Computes average job durations (ms) across the most recent `window` runs to feed
    /// `ShardStrategy::DurationWeighted` automatically.
    pub fn recent_job_durations(
        &self,
        window: usize,
    ) -> Result<BTreeMap<String, u64>, EngineError> {
        let conn = self.lock_conn();
        let clamped = window.clamp(1, MAX_FLAKY_WINDOW);
        let mut stmt = conn
            .prepare_cached(
                "SELECT j.job_id, CAST(ROUND(AVG(j.duration_ms)) AS INTEGER)
                 FROM job_runs j
                 JOIN (
                     SELECT run_id FROM runs ORDER BY started_at_ms DESC, run_id DESC LIMIT ?1
                 ) r ON j.run_id = r.run_id
                 WHERE j.duration_ms IS NOT NULL AND j.status IN ('passed', 'failed')
                 GROUP BY j.job_id",
            )
            .map_err(sql_err("Failed to prepare duration query"))?;
        let rows = stmt
            .query_map(params![usize_to_i64(clamped)], |row| {
                Ok((row.get::<_, String>(0)?, i64_to_u64(row.get::<_, i64>(1)?)))
            })
            .map_err(sql_err("Failed to query job durations"))?;
        let mut durations = BTreeMap::new();
        for row in rows {
            let (job_id, avg_ms) = row.map_err(sql_err("Decode duration failed"))?;
            durations.insert(job_id, avg_ms.max(1));
        }
        Ok(durations)
    }

    /// Loads bounded recent pass/fail and flaky context across the most recent `window` runs
    /// (ordered most-recent-first) to feed [`kat0_pipeline_engine::diagnose_failures`].
    pub fn recent_diagnostic_context(
        &self,
        window: usize,
    ) -> Result<DiagnosticHistoryContext, EngineError> {
        let conn = self.lock_conn();
        let clamped = window.clamp(1, MAX_FLAKY_WINDOW);
        let mut ctx = DiagnosticHistoryContext::default();

        {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT j.run_id, j.job_id, j.status, j.flaky, r.git_sha
                     FROM job_runs j
                     JOIN (
                         SELECT run_id, started_at_ms, git_sha
                         FROM runs
                         ORDER BY started_at_ms DESC, run_id DESC
                         LIMIT ?1
                     ) r ON j.run_id = r.run_id
                     ORDER BY r.started_at_ms DESC, j.run_id DESC",
                )
                .map_err(sql_err("Failed to prepare job diagnostic query"))?;
            let rows = stmt
                .query_map(params![usize_to_i64(clamped)], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        str_to_status(&row.get::<_, String>(2)?),
                        row.get::<_, i64>(3)? != 0,
                        row.get::<_, Option<String>>(4)?,
                    ))
                })
                .map_err(sql_err("Failed to query job diagnostics"))?;
            for row in rows {
                let (run_id, job_id, status, flaky, git_sha) =
                    row.map_err(sql_err("Decode job diagnostic row failed"))?;
                let item = ctx.jobs.entry(job_id).or_default();
                item.recent_statuses.push(status);
                if flaky {
                    item.flaky_passes += 1;
                }
                if status == Status::Passed && item.last_passed_run_id.is_none() {
                    item.last_passed_run_id = Some(run_id);
                    item.last_passed_git_sha = git_sha;
                }
            }
        }

        {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT c.run_id, c.job_id, c.case_id, c.status, c.flaky, r.git_sha
                     FROM case_runs c
                     JOIN (
                         SELECT run_id, started_at_ms, git_sha
                         FROM runs
                         ORDER BY started_at_ms DESC, run_id DESC
                         LIMIT ?1
                     ) r ON c.run_id = r.run_id
                     ORDER BY r.started_at_ms DESC, c.run_id DESC",
                )
                .map_err(sql_err("Failed to prepare case diagnostic query"))?;
            let rows = stmt
                .query_map(params![usize_to_i64(clamped)], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        str_to_status(&row.get::<_, String>(3)?),
                        row.get::<_, i64>(4)? != 0,
                        row.get::<_, Option<String>>(5)?,
                    ))
                })
                .map_err(sql_err("Failed to query case diagnostics"))?;
            for row in rows {
                let (run_id, job_id, case_id, status, flaky, git_sha) =
                    row.map_err(sql_err("Decode case diagnostic row failed"))?;
                let item = ctx.cases.entry((job_id, case_id)).or_default();
                item.recent_statuses.push(status);
                if flaky {
                    item.flaky_passes += 1;
                }
                if status == Status::Passed && item.last_passed_run_id.is_none() {
                    item.last_passed_run_id = Some(run_id);
                    item.last_passed_git_sha = git_sha;
                }
            }
        }

        Ok(ctx)
    }

    /// Extracts recent per-case (and test-job fallback) observations across the last `window`
    /// runs for [`kat0_pipeline_engine::analyze_flaky_history`].
    pub fn recent_case_observations(
        &self,
        window: usize,
    ) -> Result<BTreeMap<(String, String), Vec<CaseRunObservation>>, EngineError> {
        let conn = self.lock_conn();
        let clamped = window.clamp(1, MAX_FLAKY_WINDOW);
        let mut out: BTreeMap<(String, String), Vec<CaseRunObservation>> = BTreeMap::new();
        let mut jobs_with_cases: BTreeSet<(String, String)> = BTreeSet::new();

        {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT c.run_id, c.job_id, c.case_id, r.git_sha, r.git_branch,
                            c.status, c.attempt_count, c.flaky, c.failure_kind,
                            c.duration_ms, r.started_at_ms
                     FROM case_runs c
                     JOIN (
                         SELECT run_id, git_sha, git_branch, started_at_ms
                         FROM runs
                         ORDER BY started_at_ms DESC, run_id DESC
                         LIMIT ?1
                     ) r ON c.run_id = r.run_id
                     ORDER BY r.started_at_ms ASC, c.run_id ASC",
                )
                .map_err(sql_err("Failed to prepare flaky case query"))?;
            let rows = stmt
                .query_map(params![usize_to_i64(clamped)], |row| {
                    Ok((
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        CaseRunObservation {
                            run_id: row.get(0)?,
                            commit_sha: row.get(3)?,
                            branch: row.get(4)?,
                            status: str_to_status(&row.get::<_, String>(5)?),
                            attempt_count: u16::try_from(row.get::<_, i64>(6)?.max(1)).unwrap_or(1),
                            flaky: row.get::<_, i64>(7)? != 0,
                            failure_kind: row
                                .get::<_, Option<String>>(8)?
                                .as_deref()
                                .and_then(str_to_failure_kind),
                            duration_ms: row.get::<_, Option<i64>>(9)?.map(i64_to_u64),
                            started_at_ms: i64_to_u64(row.get::<_, i64>(10)?),
                        },
                    ))
                })
                .map_err(sql_err("Failed to query flaky cases"))?;
            for row in rows {
                let (job_id, case_id, obs) = row.map_err(sql_err("Decode flaky row failed"))?;
                jobs_with_cases.insert((obs.run_id.clone(), job_id.clone()));
                out.entry((job_id, case_id)).or_default().push(obs);
            }
        }

        // Also include test jobs that do not declare nested sub-cases (e.g., declarative `exec` jobs).
        {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT j.run_id, j.job_id, r.git_sha, r.git_branch,
                            j.status, j.attempt_count, j.flaky, j.failure_kind,
                            j.duration_ms, r.started_at_ms
                     FROM job_runs j
                     JOIN (
                         SELECT run_id, git_sha, git_branch, started_at_ms
                         FROM runs
                         ORDER BY started_at_ms DESC, run_id DESC
                         LIMIT ?1
                     ) r ON j.run_id = r.run_id
                     WHERE j.is_test = 1
                     ORDER BY r.started_at_ms ASC, j.run_id ASC",
                )
                .map_err(sql_err("Failed to prepare flaky job query"))?;
            let rows = stmt
                .query_map(params![usize_to_i64(clamped)], |row| {
                    Ok((
                        row.get::<_, String>(1)?,
                        CaseRunObservation {
                            run_id: row.get(0)?,
                            commit_sha: row.get(2)?,
                            branch: row.get(3)?,
                            status: str_to_status(&row.get::<_, String>(4)?),
                            attempt_count: u16::try_from(row.get::<_, i64>(5)?.max(1)).unwrap_or(1),
                            flaky: row.get::<_, i64>(6)? != 0,
                            failure_kind: row
                                .get::<_, Option<String>>(7)?
                                .as_deref()
                                .and_then(str_to_failure_kind),
                            duration_ms: row.get::<_, Option<i64>>(8)?.map(i64_to_u64),
                            started_at_ms: i64_to_u64(row.get::<_, i64>(9)?),
                        },
                    ))
                })
                .map_err(sql_err("Failed to query flaky jobs"))?;
            for row in rows {
                let (job_id, obs) = row.map_err(sql_err("Decode flaky job failed"))?;
                if !jobs_with_cases.contains(&(obs.run_id.clone(), job_id.clone())) {
                    out.entry((job_id.clone(), job_id)).or_default().push(obs);
                }
            }
        }

        Ok(out)
    }

    /// Prunes historical runs exceeding `keep_last` (newest runs retained) and/or older than
    /// `max_age_ms` relative to `now_ms`. Cascade deletes associated job/case/artifact/audit rows.
    pub fn prune(
        &self,
        keep_last: Option<usize>,
        max_age_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<PruneReport, EngineError> {
        if keep_last.is_none() && max_age_ms.is_none() {
            return Err(EngineError::new(
                "History prune requires at least one of --keep-last or --max-age",
            ));
        }
        let mut conn = self.lock_conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err("Failed to begin prune transaction"))?;

        let cutoff_ms = max_age_ms.map(|age| u64_to_i64(now_ms.saturating_sub(age)));
        let mut report = PruneReport::default();

        {
            let mut collect_deleted = |stmt: &mut rusqlite::Statement<'_>,
                                       params: &[&dyn rusqlite::ToSql]|
             -> Result<(), EngineError> {
                let rows = stmt
                    .query_map(params, |row| row.get::<_, Option<String>>(0))
                    .map_err(sql_err("Failed to execute prune delete"))?;
                for row in rows {
                    let snapshot_path = row.map_err(sql_err("Decode pruned run failed"))?;
                    report.runs_deleted += 1;
                    if let Some(path) = snapshot_path {
                        report.pruned_snapshot_paths.push(path);
                    }
                }
                Ok(())
            };

            match (keep_last.map(usize_to_i64), cutoff_ms) {
                (Some(keep), Some(cutoff)) => {
                    let mut stmt = tx
                        .prepare(
                            "DELETE FROM runs
                             WHERE run_id IN (
                                 SELECT run_id FROM runs
                                 ORDER BY started_at_ms DESC, run_id DESC
                                 LIMIT -1 OFFSET ?1
                             )
                             OR started_at_ms <= ?2
                             RETURNING snapshot_path",
                        )
                        .map_err(sql_err("Failed to prepare prune delete"))?;
                    collect_deleted(&mut stmt, params![keep, cutoff])?;
                }
                (Some(keep), None) => {
                    let mut stmt = tx
                        .prepare(
                            "DELETE FROM runs
                             WHERE run_id IN (
                                 SELECT run_id FROM runs
                                 ORDER BY started_at_ms DESC, run_id DESC
                                 LIMIT -1 OFFSET ?1
                             )
                             RETURNING snapshot_path",
                        )
                        .map_err(sql_err("Failed to prepare prune delete"))?;
                    collect_deleted(&mut stmt, params![keep])?;
                }
                (None, Some(cutoff)) => {
                    let mut stmt = tx
                        .prepare(
                            "DELETE FROM runs
                             WHERE started_at_ms <= ?1
                             RETURNING snapshot_path",
                        )
                        .map_err(sql_err("Failed to prepare prune delete"))?;
                    collect_deleted(&mut stmt, params![cutoff])?;
                }
                (None, None) => {}
            }
        }

        tx.commit()
            .map_err(sql_err("Failed to commit prune transaction"))?;
        if report.runs_deleted > 0 {
            let _ = conn.execute_batch("PRAGMA optimize; PRAGMA wal_checkpoint(PASSIVE);");
        }
        Ok(report)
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
         PRAGMA foreign_keys = ON;",
    )
    .map_err(sql_err("Failed to configure SQLite pragmas"))?;
    Ok(conn)
}

fn sql_err(context: &str) -> impl FnOnce(rusqlite::Error) -> EngineError + '_ {
    move |err| EngineError::new(format!("{context}: {err}"))
}

fn parse_run_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RunRecord> {
    let duration_ms = i64_to_u64(row.get::<_, i64>(2)?);
    Ok(RunRecord {
        run_id: row.get(0)?,
        started_at_ms: i64_to_u64(row.get::<_, i64>(1)?),
        duration_ms,
        status: str_to_status(&row.get::<_, String>(3)?),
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

fn last_failure_kind(
    attempts: &[kat0_pipeline_protocol::model::AttemptRecord],
) -> Option<FailureKind> {
    attempts.iter().rev().find_map(|attempt| attempt.kind)
}

fn status_to_str(status: Status) -> &'static str {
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

fn str_to_status(raw: &str) -> Status {
    match raw {
        "pending" => Status::Pending,
        "running" => Status::Running,
        "passed" => Status::Passed,
        "failed" => Status::Failed,
        "skipped" => Status::Skipped,
        "cancelled" => Status::Cancelled,
        _ => Status::Failed,
    }
}

fn failure_kind_to_str(kind: FailureKind) -> &'static str {
    match kind {
        FailureKind::Startup => "startup",
        FailureKind::Assertion => "assertion",
        FailureKind::Timeout => "timeout",
        FailureKind::Execution => "execution",
        _ => "execution",
    }
}

fn str_to_failure_kind(raw: &str) -> Option<FailureKind> {
    match raw {
        "startup" => Some(FailureKind::Startup),
        "assertion" => Some(FailureKind::Assertion),
        "timeout" => Some(FailureKind::Timeout),
        "execution" => Some(FailureKind::Execution),
        _ => None,
    }
}

fn skip_reason_to_str(reason: SkipReason) -> &'static str {
    match reason {
        SkipReason::ConditionFalse => "condition_false",
        SkipReason::DependencyFailed => "dependency_failed",
        SkipReason::FailFast => "fail_fast",
        SkipReason::Filtered => "filtered",
        SkipReason::ShardExcluded => "shard_excluded",
        _ => "filtered",
    }
}

fn str_to_skip_reason(raw: &str) -> Option<SkipReason> {
    match raw {
        "condition_false" => Some(SkipReason::ConditionFalse),
        "dependency_failed" => Some(SkipReason::DependencyFailed),
        "fail_fast" => Some(SkipReason::FailFast),
        "filtered" => Some(SkipReason::Filtered),
        "shard_excluded" => Some(SkipReason::ShardExcluded),
        _ => None,
    }
}

fn u64_to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn i64_to_u64(value: i64) -> u64 {
    u64::try_from(value.max(0)).unwrap_or(0)
}

fn usize_to_i64(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn i64_to_usize(value: i64) -> usize {
    usize::try_from(value.max(0)).unwrap_or(0)
}

mod migrations;
use migrations::{enable_wal_mode, migrate, parse_schema_version};

#[cfg(test)]
mod tests;
