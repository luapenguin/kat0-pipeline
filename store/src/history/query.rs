// SPDX-License-Identifier: AGPL-3.0-only

//! Read queries, run detail hydration, duration aggregates, diagnostics context, and flaky
//! observations for [`HistoryStore`].

use std::collections::BTreeMap;

use kat0_pipeline_engine::{
    ArtifactDescriptor, CaseRunObservation, CaseRunRecord, DiagnosticHistoryContext, EngineError,
    HistoryDiff, HistoryFilter, JobRunRecord, RunDetail, RunRecord, SecretAuditRecord,
    compute_history_diff,
};
use kat0_pipeline_protocol::{
    limits::{MAX_FLAKY_WINDOW, MAX_HISTORY_QUERY_LIMIT},
    model::Status,
};
use rusqlite::{OptionalExtension as _, Transaction, TransactionBehavior, params};

use super::{
    HistoryStore, i64_to_attempt_count, i64_to_u64, parse_run_row, sql_err, sql_to_job_origin,
    status_to_str, str_to_failure_kind, str_to_skip_reason, str_to_status, usize_to_i64,
};

impl HistoryStore {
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
            let status_str = status_to_str(status)?;
            let rows = stmt
                .query_map(params![status_str, limit_i64], parse_run_row)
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
        let mut conn = self.lock_conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(sql_err("Failed to begin read transaction for get_run"))?;
        let detail = get_run_in_tx(&tx, run_id)?;
        tx.commit()
            .map_err(sql_err("Failed to finish read transaction for get_run"))?;
        Ok(detail)
    }

    /// Computes a [`HistoryDiff`] comparing baseline `run_a` against `run_b`.
    pub fn diff_runs(&self, run_a: &str, run_b: &str) -> Result<HistoryDiff, EngineError> {
        let (detail_a, detail_b) = {
            let mut conn = self.lock_conn();
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Deferred)
                .map_err(sql_err("Failed to begin read transaction for diff_runs"))?;
            let detail_a = get_run_in_tx(&tx, run_a)?
                .ok_or_else(|| EngineError::new(format!("Run {run_a:?} not found in history")))?;
            let detail_b = get_run_in_tx(&tx, run_b)?
                .ok_or_else(|| EngineError::new(format!("Run {run_b:?} not found in history")))?;
            tx.commit()
                .map_err(sql_err("Failed to finish read transaction for diff_runs"))?;
            (detail_a, detail_b)
        };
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
        let mut conn = self.lock_conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(sql_err(
                "Failed to begin read transaction for recent_diagnostic_context",
            ))?;
        let clamped = window.clamp(1, MAX_FLAKY_WINDOW);
        let mut ctx = DiagnosticHistoryContext::default();

        {
            let mut stmt = tx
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
                        str_to_status(2, &row.get::<_, String>(2)?)?,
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
            let mut stmt = tx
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
                        str_to_status(3, &row.get::<_, String>(3)?)?,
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

        tx.commit().map_err(sql_err(
            "Failed to finish read transaction for recent_diagnostic_context",
        ))?;
        Ok(ctx)
    }

    /// Extracts recent per-case (and test-job fallback) observations across the last `window`
    /// runs for [`kat0_pipeline_engine::analyze_flaky_history`].
    pub fn recent_case_observations(
        &self,
        window: usize,
    ) -> Result<BTreeMap<(String, String), Vec<CaseRunObservation>>, EngineError> {
        let mut conn = self.lock_conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(sql_err(
                "Failed to begin read transaction for recent_case_observations",
            ))?;
        let clamped = window.clamp(1, MAX_FLAKY_WINDOW);
        // Nested map avoids allocating `(job_id, case_id)` `String` keys on repeated rows via
        // borrowed `&str` lookups before flattening into the canonical `(job_id, case_id)` map.
        let mut by_job: BTreeMap<String, BTreeMap<String, Vec<CaseRunObservation>>> =
            BTreeMap::new();

        {
            let mut stmt = tx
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
            let mut rows = stmt
                .query(params![usize_to_i64(clamped)])
                .map_err(sql_err("Failed to query flaky cases"))?;
            while let Some(row) = rows.next().map_err(sql_err("Decode flaky row failed"))? {
                let (job_id, case_id, obs) =
                    decode_flaky_case_row(row).map_err(sql_err("Decode flaky row failed"))?;
                if let Some(bucket) = by_job.get_mut(job_id).and_then(|m| m.get_mut(case_id)) {
                    bucket.push(obs);
                } else {
                    by_job
                        .entry(job_id.to_owned())
                        .or_default()
                        .entry(case_id.to_owned())
                        .or_default()
                        .push(obs);
                }
            }
        }

        let mut out: BTreeMap<(String, String), Vec<CaseRunObservation>> = BTreeMap::new();
        for (job_id, cases) in by_job {
            for (case_id, observations) in cases {
                out.insert((job_id.clone(), case_id), observations);
            }
        }

        // Also include test jobs that do not declare nested sub-cases (e.g., declarative `exec` jobs).
        {
            let mut stmt = tx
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
                       AND NOT EXISTS (
                           SELECT 1 FROM case_runs c
                           WHERE c.run_id = j.run_id AND c.job_id = j.job_id
                       )
                     ORDER BY r.started_at_ms ASC, j.run_id ASC",
                )
                .map_err(sql_err("Failed to prepare flaky job query"))?;
            let rows = stmt
                .query_map(params![usize_to_i64(clamped)], |row| {
                    let status_raw = row.get_ref(4)?.as_str()?;
                    let failure_kind_raw = row.get_ref(7)?.as_str_or_null()?;
                    Ok((
                        row.get::<_, String>(1)?,
                        CaseRunObservation {
                            run_id: row.get(0)?,
                            commit_sha: row.get(2)?,
                            branch: row.get(3)?,
                            status: str_to_status(4, status_raw)?,
                            attempt_count: i64_to_attempt_count(row.get::<_, i64>(5)?),
                            flaky: row.get::<_, i64>(6)? != 0,
                            failure_kind: failure_kind_raw
                                .map(|raw| str_to_failure_kind(7, raw))
                                .transpose()?,
                            duration_ms: row.get::<_, Option<i64>>(8)?.map(i64_to_u64),
                            started_at_ms: i64_to_u64(row.get::<_, i64>(9)?),
                        },
                    ))
                })
                .map_err(sql_err("Failed to query flaky jobs"))?;
            for row in rows {
                let (job_id, obs) = row.map_err(sql_err("Decode flaky job failed"))?;
                out.entry((job_id.clone(), job_id)).or_default().push(obs);
            }
        }

        tx.commit().map_err(sql_err(
            "Failed to finish read transaction for recent_case_observations",
        ))?;
        Ok(out)
    }
}

fn decode_flaky_case_row<'a>(
    row: &'a rusqlite::Row<'_>,
) -> rusqlite::Result<(&'a str, &'a str, CaseRunObservation)> {
    let job_id = row.get_ref(1)?.as_str()?;
    let case_id = row.get_ref(2)?.as_str()?;
    let status_raw = row.get_ref(5)?.as_str()?;
    let failure_kind_raw = row.get_ref(8)?.as_str_or_null()?;
    let obs = CaseRunObservation {
        run_id: row.get(0)?,
        commit_sha: row.get(3)?,
        branch: row.get(4)?,
        status: str_to_status(5, status_raw)?,
        attempt_count: i64_to_attempt_count(row.get::<_, i64>(6)?),
        flaky: row.get::<_, i64>(7)? != 0,
        failure_kind: failure_kind_raw
            .map(|raw| str_to_failure_kind(8, raw))
            .transpose()?,
        duration_ms: row.get::<_, Option<i64>>(9)?.map(i64_to_u64),
        started_at_ms: i64_to_u64(row.get::<_, i64>(10)?),
    };
    Ok((job_id, case_id, obs))
}

fn get_run_in_tx(tx: &Transaction<'_>, run_id: &str) -> Result<Option<RunDetail>, EngineError> {
    let run = {
        let mut stmt = tx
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
        let mut stmt = tx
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
                let origin = sql_to_job_origin(10, &origin_kind, parent_job_id, payload_sha256)?;
                Ok(JobRunRecord {
                    job_id: row.get(0)?,
                    title: row.get(1)?,
                    is_test: row.get::<_, i64>(2)? != 0,
                    status: str_to_status(3, &row.get::<_, String>(3)?)?,
                    started_ms: row.get::<_, Option<i64>>(4)?.map(i64_to_u64),
                    duration_ms: row.get::<_, Option<i64>>(5)?.map(i64_to_u64),
                    attempt_count: i64_to_attempt_count(row.get::<_, i64>(6)?),
                    flaky: row.get::<_, i64>(7)? != 0,
                    failure_kind: row
                        .get::<_, Option<String>>(8)?
                        .as_deref()
                        .map(|raw| str_to_failure_kind(8, raw))
                        .transpose()?,
                    skip_reason: row
                        .get::<_, Option<String>>(9)?
                        .as_deref()
                        .map(|raw| str_to_skip_reason(9, raw))
                        .transpose()?,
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
        let mut stmt = tx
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
                    status: str_to_status(3, &row.get::<_, String>(3)?)?,
                    started_ms: row.get::<_, Option<i64>>(4)?.map(i64_to_u64),
                    duration_ms: row.get::<_, Option<i64>>(5)?.map(i64_to_u64),
                    attempt_count: i64_to_attempt_count(row.get::<_, i64>(6)?),
                    flaky: row.get::<_, i64>(7)? != 0,
                    failure_kind: row
                        .get::<_, Option<String>>(8)?
                        .as_deref()
                        .map(|raw| str_to_failure_kind(8, raw))
                        .transpose()?,
                    skip_reason: row
                        .get::<_, Option<String>>(9)?
                        .as_deref()
                        .map(|raw| str_to_skip_reason(9, raw))
                        .transpose()?,
                })
            })
            .map_err(sql_err("Failed to query case_runs"))?;
        for r in rows {
            cases.push(r.map_err(sql_err("Decode case_run failed"))?);
        }
    }

    let mut artifacts = Vec::new();
    {
        let mut stmt = tx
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
        let mut stmt = tx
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
