// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashSet;

use crate::{
    limits::MAX_PREFLIGHT_SUMMARY_FAILURES,
    model::{
        FailureKind, PREFLIGHT_SUMMARY_SCHEMA_VERSION, PreflightFailure, PreflightSummary, Status,
    },
};

use super::RunState;

impl RunState {
    /// Builds a compact, bounded [`PreflightSummary`] suitable for `--json` output and AI agents.
    pub fn preflight_summary(
        &self,
        rerun_command: Option<String>,
        snapshot_path: Option<String>,
        report_path: Option<String>,
    ) -> PreflightSummary {
        let summary = self.snapshot.summary();

        // Track which jobs and (job, case) pairs already have a more specific failure recorded
        // so the summary surfaces exact failing steps without redundant parent entries.
        let mut jobs_with_specific: HashSet<&str> = HashSet::new();
        let mut cases_with_step: HashSet<(&str, &str)> = HashSet::new();
        for entry in &self.failures {
            if entry.case_id.is_some() || entry.step_id.is_some() {
                jobs_with_specific.insert(entry.job_id.as_str());
            }
            if let (Some(case_id), Some(_)) = (entry.case_id.as_deref(), entry.step_id.as_deref()) {
                cases_with_step.insert((entry.job_id.as_str(), case_id));
            }
        }

        let mut seen: HashSet<(String, Option<String>, Option<String>)> = HashSet::new();
        let mut all_failures: Vec<PreflightFailure> = Vec::new();

        for entry in &self.failures {
            if entry.case_id.is_none()
                && entry.step_id.is_none()
                && jobs_with_specific.contains(entry.job_id.as_str())
            {
                continue;
            }
            if let Some(case_id) = entry.case_id.as_deref()
                && entry.step_id.is_none()
                && cases_with_step.contains(&(entry.job_id.as_str(), case_id))
            {
                continue;
            }
            let key = (
                entry.job_id.clone(),
                entry.case_id.clone(),
                entry.step_id.clone(),
            );
            if !seen.insert(key) {
                continue;
            }
            all_failures.push(self.build_preflight_failure(
                &entry.job_id,
                entry.case_id.as_deref(),
                entry.step_id.as_deref(),
                entry.kind,
            ));
        }

        // Fallback: include any failed job present in the snapshot that had no recorded failure.
        for job in self.snapshot.definition().jobs() {
            if self.snapshot.job_status(&job.id) == Some(Status::Failed)
                && !all_failures.iter().any(|f| f.job_id == job.id)
            {
                all_failures.push(self.build_preflight_failure(
                    &job.id,
                    None,
                    None,
                    FailureKind::Execution,
                ));
            }
        }

        let total_failures = all_failures.len();
        let failures_truncated = total_failures.saturating_sub(MAX_PREFLIGHT_SUMMARY_FAILURES);
        all_failures.truncate(MAX_PREFLIGHT_SUMMARY_FAILURES);

        let mut jobs_total = 0usize;
        let mut jobs_passed = 0usize;
        let mut jobs_failed = 0usize;
        let mut jobs_skipped = 0usize;
        let mut jobs_cancelled = 0usize;
        for job in self.snapshot.definition().jobs() {
            jobs_total += 1;
            match self.snapshot.job_status(&job.id) {
                Some(Status::Passed) => jobs_passed += 1,
                Some(Status::Failed) => jobs_failed += 1,
                Some(Status::Skipped) => jobs_skipped += 1,
                Some(Status::Cancelled) => jobs_cancelled += 1,
                _ => {}
            }
        }

        PreflightSummary {
            schema_version: PREFLIGHT_SUMMARY_SCHEMA_VERSION,
            title: self.snapshot.definition().title.clone(),
            status: self.snapshot.status,
            elapsed_ms: self.snapshot.elapsed_ms,
            jobs_total,
            jobs_passed,
            jobs_failed,
            jobs_skipped,
            jobs_cancelled,
            cases_total: summary.cases_total,
            cases_passed: summary.cases_passed,
            cases_failed: summary.cases_failed,
            cases_skipped: summary.cases_skipped,
            cases_flaky: summary.cases_flaky,
            failures: all_failures,
            failures_truncated,
            diagnostics: self.snapshot.diagnostics().to_vec(),
            rerun_command,
            snapshot_path,
            report_path,
        }
    }

    fn build_preflight_failure(
        &self,
        job_id: &str,
        case_id: Option<&str>,
        step_id: Option<&str>,
        kind: FailureKind,
    ) -> PreflightFailure {
        let job_def = self
            .snapshot
            .definition()
            .jobs()
            .find(|job| job.id == job_id);
        let job_title = job_def
            .map(|job| job.title.clone())
            .unwrap_or_else(|| job_id.to_owned());
        let case_def = case_id
            .and_then(|cid| job_def.and_then(|job| job.cases.iter().find(|case| case.id == cid)));
        let case_title = case_id.map(|cid| {
            case_def
                .map(|case| case.title.clone())
                .unwrap_or_else(|| cid.to_owned())
        });
        let step_title = step_id.map(|sid| {
            let found = match case_def {
                Some(case) => case.steps.iter().find(|step| step.id == sid),
                None => job_def.and_then(|job| job.steps.iter().find(|step| step.id == sid)),
            };
            found
                .map(|step| step.title.clone())
                .unwrap_or_else(|| sid.to_owned())
        });
        let duration_ms = match (case_id, step_id) {
            (Some(cid), sid) => self
                .snapshot
                .case_row(job_id, cid, sid)
                .and_then(|row| row.duration_ms),
            (None, sid) => self
                .snapshot
                .row(job_id, sid)
                .and_then(|row| row.duration_ms),
        };
        PreflightFailure {
            job_id: job_id.to_owned(),
            job_title,
            case_id: case_id.map(str::to_owned),
            case_title,
            step_id: step_id.map(str::to_owned),
            step_title,
            kind,
            duration_ms,
        }
    }
}
