// SPDX-License-Identifier: AGPL-3.0-only

//! Atomic run persistence (`record_run`) for [`HistoryStore`].

use kat0_pipeline_engine::{ArtifactDescriptor, EngineError, SecretAuditRecord};
use kat0_pipeline_protocol::model::Snapshot;
use rusqlite::{TransactionBehavior, params};

use super::{
    HistoryStore, RunMetadata, failure_kind_to_str, job_origin_to_sql, last_failure_kind,
    skip_reason_to_str, sql_err, status_to_str, u64_to_i64, usize_to_i64,
};

impl HistoryStore {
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
            let run_status = status_to_str(snapshot.status)?;
            stmt_run
                .execute(params![
                    meta.run_id,
                    u64_to_i64(meta.started_at_ms),
                    u64_to_i64(snapshot.elapsed_ms),
                    run_status,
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
                    let job_status = status_to_str(row.status)?;
                    let job_failure_kind = failure_kind.map(failure_kind_to_str).transpose()?;
                    let job_skip_reason = row.skip_reason.map(skip_reason_to_str).transpose()?;
                    let (origin_kind, parent_job_id, payload_sha256) =
                        job_origin_to_sql(&job.origin)?;
                    stmt_job
                        .execute(params![
                            meta.run_id,
                            job.id,
                            job.title,
                            i64::from(job.is_test),
                            job_status,
                            row.started_ms.map(u64_to_i64),
                            row.duration_ms.map(u64_to_i64),
                            i64::from(row.current_attempt()),
                            i64::from(row.is_flaky()),
                            job_failure_kind,
                            job_skip_reason,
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
                        let case_status = status_to_str(crow.status)?;
                        let case_failure_kind =
                            c_failure_kind.map(failure_kind_to_str).transpose()?;
                        let case_skip_reason =
                            crow.skip_reason.map(skip_reason_to_str).transpose()?;
                        stmt_case
                            .execute(params![
                                meta.run_id,
                                job.id,
                                case.id,
                                case.title,
                                case_status,
                                crow.started_ms.map(u64_to_i64),
                                crow.duration_ms.map(u64_to_i64),
                                i64::from(crow.current_attempt()),
                                i64::from(crow.is_flaky()),
                                case_failure_kind,
                                case_skip_reason,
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
}
