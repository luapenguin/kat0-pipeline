// SPDX-License-Identifier: AGPL-3.0-only

//! Embedded SQLite run history index (`HistoryStore`) with WAL concurrency, versioned
//! migrations, parameterized queries, duration aggregation, flaky observation extraction,
//! diffing, and retention pruning.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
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
use rusqlite::{Connection, OptionalExtension as _, params};

/// Current SQLite schema migration version for `history.db`.
pub const HISTORY_SCHEMA_VERSION: u32 = 3;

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

/// Embedded SQLite-backed run history store (WAL mode, parameterized SQL, zero external server).
#[derive(Clone, Debug)]
pub struct HistoryStore {
    path: PathBuf,
}

impl HistoryStore {
    /// Opens or initializes a SQLite history database at `path`, applying pending migrations.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, EngineError> {
        let path = path.into();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|err| {
                EngineError::new(format!(
                    "Failed to create history database directory {}: {err}",
                    parent.display()
                ))
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        let store = Self { path };
        let conn = store.connect()?;
        migrate(&conn)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(&store.path, fs::Permissions::from_mode(0o600));
        }
        Ok(store)
    }

    /// Returns the filesystem path of this SQLite database.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn connect(&self) -> Result<Connection, EngineError> {
        let conn = Connection::open(&self.path).map_err(|err| {
            EngineError::new(format!(
                "Failed to open SQLite history database {}: {err}",
                self.path.display()
            ))
        })?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|err| EngineError::new(format!("Failed to set SQLite busy_timeout: {err}")))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;",
        )
        .map_err(|err| EngineError::new(format!("Failed to configure SQLite pragmas: {err}")))?;
        Ok(conn)
    }

    /// Returns the current applied schema migration version.
    pub fn schema_version(&self) -> Result<u32, EngineError> {
        let conn = self.connect()?;
        let version: Option<i64> = conn
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
                row.get(0)
            })
            .map_err(|err| EngineError::new(format!("Failed to read schema version: {err}")))?;
        Ok(u32::try_from(version.unwrap_or(0)).unwrap_or(0))
    }

    /// Atomically persists a finished [`Snapshot`], its job/case execution rows, CAS artifacts,
    /// and name-only secret audit entries into SQLite.
    pub fn record_run(
        &self,
        meta: &RunMetadata,
        snapshot: &Snapshot,
        artifacts: &[ArtifactDescriptor],
        secret_audits: &[SecretAuditRecord],
    ) -> Result<(), EngineError> {
        let mut conn = self.connect()?;
        let tx = conn.transaction().map_err(|err| {
            EngineError::new(format!("Failed to begin history transaction: {err}"))
        })?;
        let summary = snapshot.summary();
        let def = snapshot.definition();

        tx.execute(
            "INSERT OR REPLACE INTO runs (
                run_id, started_at_ms, duration_ms, status, title, description,
                git_sha, git_branch, trigger, snapshot_path, parent_run_id,
                cases_total, cases_passed, cases_failed, cases_skipped,
                cases_cancelled, cases_flaky, retries_total, jobs_skipped
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
            params![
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
            ],
        )
        .map_err(|err| EngineError::new(format!("Failed to insert run record: {err}")))?;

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
                tx.execute(
                    "INSERT INTO job_runs (
                        run_id, job_id, title, is_test, status, started_ms, duration_ms,
                        attempt_count, flaky, failure_kind, skip_reason,
                        origin_kind, parent_job_id, payload_sha256
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                    params![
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
                    ],
                )
                .map_err(|err| EngineError::new(format!("Failed to insert job_run row: {err}")))?;

                for case in &job.cases {
                    let Some(case_state) = job_state.cases.get(&case.id) else {
                        continue;
                    };
                    let crow = &case_state.row;
                    let c_failure_kind = last_failure_kind(crow.attempts.as_slice());
                    tx.execute(
                        "INSERT INTO case_runs (
                            run_id, job_id, case_id, title, status, started_ms, duration_ms,
                            attempt_count, flaky, failure_kind, skip_reason
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                        params![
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
                        ],
                    )
                    .map_err(|err| {
                        EngineError::new(format!("Failed to insert case_run row: {err}"))
                    })?;
                }
            }
        }

        for art in artifacts {
            tx.execute(
                "INSERT OR REPLACE INTO run_artifacts (
                    run_id, job_id, name, sha256, size_bytes, original_rel_path,
                    created_at_ms, ttl_secs
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    meta.run_id,
                    art.job_id,
                    art.name,
                    art.sha256,
                    u64_to_i64(art.size_bytes),
                    art.original_rel_path,
                    u64_to_i64(art.created_at_ms),
                    art.ttl_secs.map(u64_to_i64),
                ],
            )
            .map_err(|err| EngineError::new(format!("Failed to insert run_artifact row: {err}")))?;
        }

        for audit in secret_audits {
            tx.execute(
                "INSERT INTO secret_audit (run_id, job_id, secret_name, provider, accessed_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    meta.run_id,
                    audit.job_id,
                    audit.secret_name,
                    audit.provider,
                    u64_to_i64(audit.accessed_at_ms),
                ],
            )
            .map_err(|err| EngineError::new(format!("Failed to insert secret_audit row: {err}")))?;
        }

        tx.commit()
            .map_err(|err| EngineError::new(format!("Failed to commit history transaction: {err}")))
    }

    /// Lists recorded runs ordered newest-first, filtered by [`HistoryFilter`].
    pub fn list_runs(&self, filter: &HistoryFilter) -> Result<Vec<RunRecord>, EngineError> {
        let conn = self.connect()?;
        let limit = filter.limit.unwrap_or(20).clamp(1, MAX_HISTORY_QUERY_LIMIT);
        let limit_i64 = usize_to_i64(limit);

        let mut records = Vec::new();
        if let Some(status) = filter.status {
            let mut stmt = conn
                .prepare(
                    "SELECT run_id, started_at_ms, duration_ms, status, title, description,
                            git_sha, git_branch, trigger, snapshot_path, parent_run_id,
                            cases_total, cases_passed, cases_failed, cases_skipped,
                            cases_cancelled, cases_flaky, retries_total, jobs_skipped
                     FROM runs
                     WHERE status = ?1
                     ORDER BY started_at_ms DESC, run_id DESC
                     LIMIT ?2",
                )
                .map_err(|err| {
                    EngineError::new(format!("Failed to prepare history query: {err}"))
                })?;
            let rows = stmt
                .query_map(params![status_to_str(status), limit_i64], parse_run_row)
                .map_err(|err| EngineError::new(format!("Failed to query history runs: {err}")))?;
            for row in rows {
                records.push(row.map_err(|err| {
                    EngineError::new(format!("Failed to decode history run row: {err}"))
                })?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT run_id, started_at_ms, duration_ms, status, title, description,
                            git_sha, git_branch, trigger, snapshot_path, parent_run_id,
                            cases_total, cases_passed, cases_failed, cases_skipped,
                            cases_cancelled, cases_flaky, retries_total, jobs_skipped
                     FROM runs
                     ORDER BY started_at_ms DESC, run_id DESC
                     LIMIT ?1",
                )
                .map_err(|err| {
                    EngineError::new(format!("Failed to prepare history query: {err}"))
                })?;
            let rows = stmt
                .query_map(params![limit_i64], parse_run_row)
                .map_err(|err| EngineError::new(format!("Failed to query history runs: {err}")))?;
            for row in rows {
                records.push(row.map_err(|err| {
                    EngineError::new(format!("Failed to decode history run row: {err}"))
                })?);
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
        let conn = self.connect()?;
        let run = conn
            .query_row(
                "SELECT run_id, started_at_ms, duration_ms, status, title, description,
                        git_sha, git_branch, trigger, snapshot_path, parent_run_id,
                        cases_total, cases_passed, cases_failed, cases_skipped,
                        cases_cancelled, cases_flaky, retries_total, jobs_skipped
                 FROM runs WHERE run_id = ?1",
                params![run_id],
                parse_run_row,
            )
            .optional()
            .map_err(|err| EngineError::new(format!("Failed to query run {run_id:?}: {err}")))?;

        let Some(run) = run else {
            return Ok(None);
        };

        let mut jobs = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT job_id, title, is_test, status, started_ms, duration_ms,
                            attempt_count, flaky, failure_kind, skip_reason,
                            origin_kind, parent_job_id, payload_sha256
                     FROM job_runs WHERE run_id = ?1 ORDER BY job_id ASC",
                )
                .map_err(|err| {
                    EngineError::new(format!("Failed to prepare job_runs query: {err}"))
                })?;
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
                .map_err(|err| EngineError::new(format!("Failed to query job_runs: {err}")))?;
            for r in rows {
                jobs.push(
                    r.map_err(|err| EngineError::new(format!("Decode job_run failed: {err}")))?,
                );
            }
        }

        let mut cases = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT job_id, case_id, title, status, started_ms, duration_ms,
                            attempt_count, flaky, failure_kind, skip_reason
                     FROM case_runs WHERE run_id = ?1 ORDER BY job_id ASC, case_id ASC",
                )
                .map_err(|err| {
                    EngineError::new(format!("Failed to prepare case_runs query: {err}"))
                })?;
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
                .map_err(|err| EngineError::new(format!("Failed to query case_runs: {err}")))?;
            for r in rows {
                cases.push(
                    r.map_err(|err| EngineError::new(format!("Decode case_run failed: {err}")))?,
                );
            }
        }

        let mut artifacts = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT job_id, name, sha256, size_bytes, original_rel_path,
                            created_at_ms, ttl_secs
                     FROM run_artifacts WHERE run_id = ?1 ORDER BY job_id ASC, name ASC",
                )
                .map_err(|err| {
                    EngineError::new(format!("Failed to prepare run_artifacts query: {err}"))
                })?;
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
                .map_err(|err| EngineError::new(format!("Failed to query run_artifacts: {err}")))?;
            for r in rows {
                artifacts.push(
                    r.map_err(|err| EngineError::new(format!("Decode artifact failed: {err}")))?,
                );
            }
        }

        let mut secret_audits = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT job_id, secret_name, provider, accessed_at_ms
                     FROM secret_audit WHERE run_id = ?1 ORDER BY id ASC",
                )
                .map_err(|err| {
                    EngineError::new(format!("Failed to prepare secret_audit query: {err}"))
                })?;
            let rows = stmt
                .query_map(params![run_id], |row| {
                    Ok(SecretAuditRecord {
                        job_id: row.get(0)?,
                        secret_name: row.get(1)?,
                        provider: row.get(2)?,
                        accessed_at_ms: i64_to_u64(row.get::<_, i64>(3)?),
                    })
                })
                .map_err(|err| EngineError::new(format!("Failed to query secret_audit: {err}")))?;
            for r in rows {
                secret_audits.push(r.map_err(|err| {
                    EngineError::new(format!("Decode secret_audit failed: {err}"))
                })?);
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
        let conn = self.connect()?;
        let clamped = window.clamp(1, MAX_FLAKY_WINDOW);
        let mut stmt = conn
            .prepare(
                "SELECT j.job_id, CAST(ROUND(AVG(j.duration_ms)) AS INTEGER)
                 FROM job_runs j
                 JOIN (
                     SELECT run_id FROM runs ORDER BY started_at_ms DESC, run_id DESC LIMIT ?1
                 ) r ON j.run_id = r.run_id
                 WHERE j.duration_ms IS NOT NULL AND j.status IN ('passed', 'failed')
                 GROUP BY j.job_id",
            )
            .map_err(|err| EngineError::new(format!("Failed to prepare duration query: {err}")))?;
        let rows = stmt
            .query_map(params![usize_to_i64(clamped)], |row| {
                Ok((row.get::<_, String>(0)?, i64_to_u64(row.get::<_, i64>(1)?)))
            })
            .map_err(|err| EngineError::new(format!("Failed to query job durations: {err}")))?;
        let mut durations = BTreeMap::new();
        for row in rows {
            let (job_id, avg_ms) =
                row.map_err(|err| EngineError::new(format!("Decode duration failed: {err}")))?;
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
        let conn = self.connect()?;
        let clamped = window.clamp(1, MAX_FLAKY_WINDOW);
        let mut ctx = DiagnosticHistoryContext::default();

        {
            let mut stmt = conn
                .prepare(
                    "SELECT j.run_id, j.job_id, j.status, j.flaky
                     FROM job_runs j
                     JOIN (
                         SELECT run_id, started_at_ms
                         FROM runs
                         ORDER BY started_at_ms DESC, run_id DESC
                         LIMIT ?1
                     ) r ON j.run_id = r.run_id
                     ORDER BY r.started_at_ms DESC, j.run_id DESC",
                )
                .map_err(|err| {
                    EngineError::new(format!("Failed to prepare job diagnostic query: {err}"))
                })?;
            let rows = stmt
                .query_map(params![usize_to_i64(clamped)], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        str_to_status(&row.get::<_, String>(2)?),
                        row.get::<_, i64>(3)? != 0,
                    ))
                })
                .map_err(|err| {
                    EngineError::new(format!("Failed to query job diagnostics: {err}"))
                })?;
            for row in rows {
                let (run_id, job_id, status, flaky) = row.map_err(|err| {
                    EngineError::new(format!("Decode job diagnostic row failed: {err}"))
                })?;
                let item = ctx.jobs.entry(job_id).or_default();
                item.recent_statuses.push(status);
                if flaky {
                    item.flaky_passes += 1;
                }
                if status == Status::Passed && item.last_passed_run_id.is_none() {
                    item.last_passed_run_id = Some(run_id);
                }
            }
        }

        {
            let mut stmt = conn
                .prepare(
                    "SELECT c.run_id, c.job_id, c.case_id, c.status, c.flaky
                     FROM case_runs c
                     JOIN (
                         SELECT run_id, started_at_ms
                         FROM runs
                         ORDER BY started_at_ms DESC, run_id DESC
                         LIMIT ?1
                     ) r ON c.run_id = r.run_id
                     ORDER BY r.started_at_ms DESC, c.run_id DESC",
                )
                .map_err(|err| {
                    EngineError::new(format!("Failed to prepare case diagnostic query: {err}"))
                })?;
            let rows = stmt
                .query_map(params![usize_to_i64(clamped)], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        str_to_status(&row.get::<_, String>(3)?),
                        row.get::<_, i64>(4)? != 0,
                    ))
                })
                .map_err(|err| {
                    EngineError::new(format!("Failed to query case diagnostics: {err}"))
                })?;
            for row in rows {
                let (run_id, job_id, case_id, status, flaky) = row.map_err(|err| {
                    EngineError::new(format!("Decode case diagnostic row failed: {err}"))
                })?;
                let item = ctx.cases.entry((job_id, case_id)).or_default();
                item.recent_statuses.push(status);
                if flaky {
                    item.flaky_passes += 1;
                }
                if status == Status::Passed && item.last_passed_run_id.is_none() {
                    item.last_passed_run_id = Some(run_id);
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
        let conn = self.connect()?;
        let clamped = window.clamp(1, MAX_FLAKY_WINDOW);
        let mut out: BTreeMap<(String, String), Vec<CaseRunObservation>> = BTreeMap::new();
        let mut jobs_with_cases: BTreeSet<(String, String)> = BTreeSet::new();

        {
            let mut stmt = conn
                .prepare(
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
                .map_err(|err| {
                    EngineError::new(format!("Failed to prepare flaky case query: {err}"))
                })?;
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
                .map_err(|err| EngineError::new(format!("Failed to query flaky cases: {err}")))?;
            for row in rows {
                let (job_id, case_id, obs) =
                    row.map_err(|err| EngineError::new(format!("Decode flaky row failed: {err}")))?;
                jobs_with_cases.insert((obs.run_id.clone(), job_id.clone()));
                out.entry((job_id, case_id)).or_default().push(obs);
            }
        }

        // Also include test jobs that do not declare nested sub-cases (e.g., declarative `exec` jobs).
        {
            let mut stmt = conn
                .prepare(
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
                .map_err(|err| {
                    EngineError::new(format!("Failed to prepare flaky job query: {err}"))
                })?;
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
                .map_err(|err| EngineError::new(format!("Failed to query flaky jobs: {err}")))?;
            for row in rows {
                let (job_id, obs) =
                    row.map_err(|err| EngineError::new(format!("Decode flaky job failed: {err}")))?;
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
        let mut conn = self.connect()?;
        let tx = conn
            .transaction()
            .map_err(|err| EngineError::new(format!("Failed to begin prune transaction: {err}")))?;

        let all_runs: Vec<(String, u64, Option<String>)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT run_id, started_at_ms, snapshot_path
                     FROM runs
                     ORDER BY started_at_ms DESC, run_id DESC",
                )
                .map_err(|err| EngineError::new(format!("Failed to list runs for prune: {err}")))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        i64_to_u64(row.get::<_, i64>(1)?),
                        row.get::<_, Option<String>>(2)?,
                    ))
                })
                .map_err(|err| {
                    EngineError::new(format!("Failed to query runs for prune: {err}"))
                })?;
            let mut list = Vec::new();
            for row in rows {
                list.push(
                    row.map_err(|err| EngineError::new(format!("Decode prune row failed: {err}")))?,
                );
            }
            list
        };

        let cutoff_ms = max_age_ms.map(|age| now_ms.saturating_sub(age));
        let mut report = PruneReport::default();

        for (rank, (run_id, started_at_ms, snapshot_path)) in all_runs.into_iter().enumerate() {
            let beyond_keep = keep_last.is_some_and(|keep| rank >= keep);
            let expired = cutoff_ms.is_some_and(|cutoff| started_at_ms <= cutoff);
            if beyond_keep || expired {
                tx.execute("DELETE FROM runs WHERE run_id = ?1", params![run_id])
                    .map_err(|err| {
                        EngineError::new(format!("Failed to delete pruned run {run_id:?}: {err}"))
                    })?;
                report.runs_deleted += 1;
                if let Some(path) = snapshot_path {
                    report.pruned_snapshot_paths.push(path);
                }
            }
        }

        tx.commit().map_err(|err| {
            EngineError::new(format!("Failed to commit prune transaction: {err}"))
        })?;
        Ok(report)
    }

    /// Reads the last persisted firing UNIX timestamp (in seconds) for `schedule_key`, if any.
    pub fn get_cron_last_fired(&self, schedule_key: &str) -> Result<Option<u64>, EngineError> {
        let conn = self.connect()?;
        let row: Option<i64> = conn
            .query_row(
                "SELECT last_fired_secs FROM cron_state WHERE schedule_key = ?1",
                params![schedule_key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|err| EngineError::new(format!("Failed to query cron_state: {err}")))?;
        Ok(row.map(i64_to_u64))
    }

    /// Persists the most recent scheduled firing timestamp for `schedule_key` so daemon restarts
    /// never execute duplicate cron ticks.
    pub fn record_cron_fired(
        &self,
        schedule_key: &str,
        fired_secs: u64,
        run_id: Option<&str>,
        updated_at_ms: u64,
    ) -> Result<(), EngineError> {
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO cron_state (schedule_key, last_fired_secs, last_run_id, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(schedule_key) DO UPDATE SET
                 last_fired_secs = excluded.last_fired_secs,
                 last_run_id = excluded.last_run_id,
                 updated_at_ms = excluded.updated_at_ms",
            params![
                schedule_key,
                u64_to_i64(fired_secs),
                run_id,
                u64_to_i64(updated_at_ms),
            ],
        )
        .map_err(|err| EngineError::new(format!("Failed to update cron_state: {err}")))?;
        Ok(())
    }

    /// Atomically claims a webhook delivery identifier for anti-replay protection.
    ///
    /// Returns `Ok(true)` if `delivery_key` is fresh and has been recorded until
    /// `now_secs + ttl_secs`, or `Ok(false)` if an unexpired entry already exists (replay).
    pub fn claim_webhook_delivery(
        &self,
        delivery_key: &str,
        provider: &str,
        now_secs: u64,
        ttl_secs: u64,
    ) -> Result<bool, EngineError> {
        let mut conn = self.connect()?;
        let tx = conn.transaction().map_err(|err| {
            EngineError::new(format!(
                "Failed to begin webhook delivery transaction: {err}"
            ))
        })?;
        let now_i64 = u64_to_i64(now_secs);
        let expires_i64 = u64_to_i64(now_secs.saturating_add(ttl_secs));

        tx.execute(
            "DELETE FROM webhook_deliveries WHERE expires_at_secs <= ?1",
            params![now_i64],
        )
        .map_err(|err| {
            EngineError::new(format!("Failed to expire old webhook deliveries: {err}"))
        })?;

        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO webhook_deliveries (
                     delivery_key, provider, received_at_secs, expires_at_secs
                 ) VALUES (?1, ?2, ?3, ?4)",
                params![delivery_key, provider, now_i64, expires_i64],
            )
            .map_err(|err| EngineError::new(format!("Failed to record webhook delivery: {err}")))?;

        tx.commit().map_err(|err| {
            EngineError::new(format!("Failed to commit webhook delivery claim: {err}"))
        })?;
        Ok(inserted > 0)
    }

    /// Removes expired anti-replay entries from `webhook_deliveries` and returns the deleted count.
    pub fn prune_expired_deliveries(&self, now_secs: u64) -> Result<usize, EngineError> {
        let conn = self.connect()?;
        let deleted = conn
            .execute(
                "DELETE FROM webhook_deliveries WHERE expires_at_secs <= ?1",
                params![u64_to_i64(now_secs)],
            )
            .map_err(|err| {
                EngineError::new(format!("Failed to prune expired webhook deliveries: {err}"))
            })?;
        Ok(deleted)
    }
}

fn migrate(conn: &Connection) -> Result<(), EngineError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
             version INTEGER PRIMARY KEY,
             applied_at_ms INTEGER NOT NULL
         );",
    )
    .map_err(|err| EngineError::new(format!("Failed to create schema_migrations table: {err}")))?;

    let current: Option<i64> = conn
        .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
            row.get(0)
        })
        .map_err(|err| EngineError::new(format!("Failed to inspect schema_migrations: {err}")))?;
    let current = u32::try_from(current.unwrap_or(0)).unwrap_or(0);

    if current > HISTORY_SCHEMA_VERSION {
        return Err(EngineError::new(format!(
            "History database schema version {current} is newer than supported version {HISTORY_SCHEMA_VERSION}"
        )));
    }
    if current < 1 {
        conn.execute_batch(
            "BEGIN;
             CREATE TABLE IF NOT EXISTS runs (
                 run_id TEXT PRIMARY KEY,
                 started_at_ms INTEGER NOT NULL,
                 duration_ms INTEGER NOT NULL,
                 status TEXT NOT NULL,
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
                 is_test INTEGER NOT NULL,
                 status TEXT NOT NULL,
                 started_ms INTEGER,
                 duration_ms INTEGER,
                 attempt_count INTEGER NOT NULL,
                 flaky INTEGER NOT NULL,
                 failure_kind TEXT,
                 skip_reason TEXT,
                 PRIMARY KEY (run_id, job_id),
                 FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
             );

             CREATE TABLE IF NOT EXISTS case_runs (
                 run_id TEXT NOT NULL,
                 job_id TEXT NOT NULL,
                 case_id TEXT NOT NULL,
                 title TEXT NOT NULL,
                 status TEXT NOT NULL,
                 started_ms INTEGER,
                 duration_ms INTEGER,
                 attempt_count INTEGER NOT NULL,
                 flaky INTEGER NOT NULL,
                 failure_kind TEXT,
                 skip_reason TEXT,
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
             );

             INSERT INTO schema_migrations (version, applied_at_ms) VALUES (1, 0);
             COMMIT;",
        )
        .map_err(|err| EngineError::new(format!("Failed to apply history migration v1: {err}")))?;
    }
    if current < 2 {
        conn.execute_batch(
            "BEGIN;
             CREATE TABLE IF NOT EXISTS cron_state (
                 schedule_key TEXT PRIMARY KEY,
                 last_fired_secs INTEGER NOT NULL,
                 last_run_id TEXT,
                 updated_at_ms INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS webhook_deliveries (
                 delivery_key TEXT PRIMARY KEY,
                 provider TEXT NOT NULL,
                 received_at_secs INTEGER NOT NULL,
                 expires_at_secs INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_expires
                 ON webhook_deliveries(expires_at_secs);

             INSERT INTO schema_migrations (version, applied_at_ms) VALUES (2, 0);
             COMMIT;",
        )
        .map_err(|err| EngineError::new(format!("Failed to apply history migration v2: {err}")))?;
    }
    if current < 3 {
        conn.execute_batch(
            "BEGIN;
             ALTER TABLE job_runs ADD COLUMN origin_kind TEXT NOT NULL DEFAULT 'static';
             ALTER TABLE job_runs ADD COLUMN parent_job_id TEXT;
             ALTER TABLE job_runs ADD COLUMN payload_sha256 TEXT;
             INSERT INTO schema_migrations (version, applied_at_ms) VALUES (3, 0);
             COMMIT;",
        )
        .map_err(|err| EngineError::new(format!("Failed to apply history migration v3: {err}")))?;
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use std::thread;

    use kat0_pipeline_engine::analyze_flaky_history;
    use kat0_pipeline_protocol::model::{Case, CaseState, Column, Definition, Job, JobState, Row};

    use super::*;

    fn sample_snapshot(case_status: Status, elapsed_ms: u64) -> Snapshot {
        let definition = Definition {
            title: "CI".into(),
            description: "History test".into(),
            columns: vec![Column {
                title: "Verify".into(),
                jobs: vec![Job {
                    id: "api".into(),
                    title: "API".into(),
                    is_test: true,
                    dependencies: vec![],
                    steps: vec![],
                    cases: vec![Case {
                        id: "login".into(),
                        title: "Login".into(),
                        steps: vec![],
                    }],
                    matrix_group: None,
                    matrix_values: BTreeMap::new(),
                    origin: JobOrigin::Static,
                }],
            }],
        };
        let row = Row::completed(case_status, 0, elapsed_ms);
        Snapshot::from_parts(
            definition,
            case_status,
            elapsed_ms,
            BTreeMap::from([(
                "api".into(),
                JobState {
                    row: row.clone(),
                    steps: BTreeMap::new(),
                    cases: BTreeMap::from([(
                        "login".into(),
                        CaseState {
                            row,
                            steps: BTreeMap::new(),
                        },
                    )]),
                },
            )]),
        )
        .unwrap()
    }

    #[test]
    fn records_queries_diffs_flaky_observations_and_prunes_history() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("history.db");
        let store = HistoryStore::open(&db_path).unwrap();
        assert_eq!(store.schema_version().unwrap(), HISTORY_SCHEMA_VERSION);
        // Re-opening applies migrations idempotently.
        let store = HistoryStore::open(&db_path).unwrap();
        assert_eq!(store.schema_version().unwrap(), HISTORY_SCHEMA_VERSION);

        for (idx, (status, dur)) in [
            (Status::Passed, 100u64),
            (Status::Failed, 250u64),
            (Status::Passed, 120u64),
            (Status::Failed, 300u64),
        ]
        .into_iter()
        .enumerate()
        {
            let run_id = format!("run-{}", idx + 1);
            let meta = RunMetadata {
                run_id: run_id.clone(),
                started_at_ms: (idx as u64 + 1) * 10_000,
                git_sha: Some("deadbeef".into()),
                git_branch: Some("main".into()),
                trigger: "exec".into(),
                snapshot_path: Some(format!("/tmp/{run_id}/snapshot.json")),
                parent_run_id: None,
            };
            let snap = sample_snapshot(status, dur);
            let audits = vec![SecretAuditRecord {
                job_id: "api".into(),
                secret_name: "API_TOKEN".into(),
                provider: "vault".into(),
                accessed_at_ms: meta.started_at_ms,
            }];
            store.record_run(&meta, &snap, &[], &audits).unwrap();
        }

        assert_eq!(store.list_runs(&HistoryFilter::default()).unwrap().len(), 4);
        assert_eq!(
            store
                .list_runs(&HistoryFilter {
                    limit: Some(10),
                    status: Some(Status::Failed),
                })
                .unwrap()
                .len(),
            2
        );
        assert_eq!(store.latest_run().unwrap().unwrap().run_id, "run-4");

        let detail = store.get_run("run-2").unwrap().unwrap();
        assert_eq!(detail.secret_audits.len(), 1);
        assert_eq!(detail.secret_audits[0].secret_name, "API_TOKEN");

        let diff = store.diff_runs("run-1", "run-2").unwrap();
        assert_eq!(diff.regressions.len(), 1);
        assert_eq!(diff.total_duration_delta_ms, 150);

        let durations = store.recent_job_durations(10).unwrap();
        assert_eq!(durations.get("api"), Some(&193));

        let obs = store.recent_case_observations(20).unwrap();
        let report = analyze_flaky_history(&obs, 20, 0.15, None).unwrap();
        assert_eq!(report.flaky_cases.len(), 1);
        assert!(report.flaky_cases[0].flake_score > 0.5);

        let diag_ctx = store.recent_diagnostic_context(20).unwrap();
        let api_job_hist = diag_ctx.jobs.get("api").unwrap();
        assert_eq!(api_job_hist.recent_statuses.len(), 4);
        assert_eq!(
            api_job_hist.classify_history(),
            kat0_pipeline_protocol::model::FailureOrigin::KnownFlaky
        );
        assert_eq!(api_job_hist.last_passed_run_id.as_deref(), Some("run-3"));
        assert!(diag_ctx.cases.contains_key(&("api".into(), "login".into())));

        let pruned = store.prune(Some(2), None, 50_000).unwrap();
        assert_eq!(pruned.runs_deleted, 2);
        assert_eq!(store.list_runs(&HistoryFilter::default()).unwrap().len(), 2);
    }

    #[test]
    fn supports_concurrent_wal_reads_and_writes_across_threads() {
        let dir = tempfile::tempdir().unwrap();
        let store = HistoryStore::open(dir.path().join("wal.db")).unwrap();

        let mut handles = Vec::new();
        for worker in 0..4u64 {
            let store_clone = store.clone();
            handles.push(thread::spawn(move || {
                for step in 0..5u64 {
                    let meta = RunMetadata {
                        run_id: format!("run-w{worker}-s{step}"),
                        started_at_ms: (worker * 100 + step + 1) * 1_000,
                        git_sha: None,
                        git_branch: None,
                        trigger: "exec".into(),
                        snapshot_path: None,
                        parent_run_id: None,
                    };
                    let snap = sample_snapshot(Status::Passed, 50);
                    store_clone.record_run(&meta, &snap, &[], &[]).unwrap();
                    let _ = store_clone.list_runs(&HistoryFilter::default()).unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(
            store.list_runs(&HistoryFilter::default()).unwrap().len(),
            20
        );
    }

    #[test]
    fn persists_cron_state_and_enforces_webhook_anti_replay_deduplication() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("daemon.db");
        let store = HistoryStore::open(&db_path).unwrap();
        assert_eq!(store.schema_version().unwrap(), HISTORY_SCHEMA_VERSION);

        assert_eq!(
            store.get_cron_last_fired("wf::cron::nightly").unwrap(),
            None
        );
        store
            .record_cron_fired(
                "wf::cron::nightly",
                1_700_000_100,
                Some("run-1"),
                1_700_000_100_000,
            )
            .unwrap();
        assert_eq!(
            store.get_cron_last_fired("wf::cron::nightly").unwrap(),
            Some(1_700_000_100)
        );
        // Re-opening preserves state cleanly across daemon restarts.
        let reopened = HistoryStore::open(&db_path).unwrap();
        assert_eq!(
            reopened.get_cron_last_fired("wf::cron::nightly").unwrap(),
            Some(1_700_000_100)
        );

        // Fresh webhook delivery is accepted once and rejected on replay until TTL expires.
        assert!(
            reopened
                .claim_webhook_delivery("github:deliv-42", "github", 1_000, 300)
                .unwrap()
        );
        assert!(
            !reopened
                .claim_webhook_delivery("github:deliv-42", "github", 1_100, 300)
                .unwrap()
        );
        // After expiration (1_000 + 300 == 1_300), the same key is pruned and reclaimable.
        assert_eq!(reopened.prune_expired_deliveries(1_300).unwrap(), 1);
        assert!(
            reopened
                .claim_webhook_delivery("github:deliv-42", "github", 1_301, 300)
                .unwrap()
        );
    }

    #[test]
    fn persists_dynamic_job_origin_parent_and_payload_sha256_in_sqlite() {
        let dir = tempfile::tempdir().unwrap();
        let store = HistoryStore::open(dir.path().join("dynamic.db")).unwrap();
        let digest = "a".repeat(64);
        let definition = Definition {
            title: "Dynamic History".into(),
            description: "Audit test".into(),
            columns: vec![
                Column {
                    title: "Plan".into(),
                    jobs: vec![Job {
                        id: "plan".into(),
                        title: "Plan".into(),
                        is_test: false,
                        dependencies: vec![],
                        steps: vec![],
                        cases: vec![],
                        matrix_group: None,
                        matrix_values: BTreeMap::new(),
                        origin: JobOrigin::Static,
                    }],
                },
                Column {
                    title: "Dynamic".into(),
                    jobs: vec![Job {
                        id: "test__core".into(),
                        title: "Test core".into(),
                        is_test: true,
                        dependencies: vec!["plan".into()],
                        steps: vec![],
                        cases: vec![],
                        matrix_group: Some("test".into()),
                        matrix_values: BTreeMap::from([("pkg".into(), "core".into())]),
                        origin: JobOrigin::Dynamic {
                            parent_job_id: "plan".into(),
                            payload_sha256: digest.clone(),
                        },
                    }],
                },
            ],
        };
        let snap = Snapshot::from_parts(
            definition,
            Status::Passed,
            200,
            BTreeMap::from([
                (
                    "plan".into(),
                    JobState {
                        row: Row::completed(Status::Passed, 0, 50),
                        steps: BTreeMap::new(),
                        cases: BTreeMap::new(),
                    },
                ),
                (
                    "test__core".into(),
                    JobState {
                        row: Row::completed(Status::Passed, 50, 150),
                        steps: BTreeMap::new(),
                        cases: BTreeMap::new(),
                    },
                ),
            ]),
        )
        .unwrap();
        let meta = RunMetadata {
            run_id: "run-dyn-1".into(),
            started_at_ms: 10_000,
            git_sha: None,
            git_branch: None,
            trigger: "exec".into(),
            snapshot_path: None,
            parent_run_id: None,
        };
        store.record_run(&meta, &snap, &[], &[]).unwrap();

        let detail = store.get_run("run-dyn-1").unwrap().unwrap();
        let plan_rec = detail.jobs.iter().find(|j| j.job_id == "plan").unwrap();
        assert_eq!(plan_rec.origin, JobOrigin::Static);
        let dyn_rec = detail
            .jobs
            .iter()
            .find(|j| j.job_id == "test__core")
            .unwrap();
        assert_eq!(
            dyn_rec.origin,
            JobOrigin::Dynamic {
                parent_job_id: "plan".into(),
                payload_sha256: digest,
            }
        );
    }
}
