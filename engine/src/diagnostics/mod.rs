// SPDX-License-Identifier: AGPL-3.0-only

//! Deterministic Layer 1 diagnostic engine correlating typed pipeline/test failures with bounded
//! historical context, sandbox/portability metadata, and mandatory secret redaction.
//!
//! Pure domain logic: zero I/O, zero async, zero CVE scanning (strictly scoped to pipeline and
//! test failures).

use std::collections::{BTreeMap, BTreeSet};

use kat0_pipeline_protocol::{
    limits::{
        MAX_DIAGNOSTIC_CAUSE_BYTES, MAX_DIAGNOSTIC_FIX_BYTES, MAX_DIAGNOSTIC_RERUN_BYTES,
        MAX_DIAGNOSTIC_SUMMARY_BYTES, MAX_DIAGNOSTICS_PER_RUN, MAX_SUGGESTED_FIXES,
    },
    model::{DiagnosticHint, FailureKind, FailureOrigin, Snapshot, Status},
    v3::RecordedFailure,
};

use crate::{PortabilityIssue, SandboxBackend, SecretRedactor};

mod location;
mod rules;

#[cfg(test)]
mod tests;

pub use location::extract_source_location;
pub(crate) use location::normalize_safe_source_file;

use location::{normalize_git_sha, sanitize_bounded};
use rules::{ClassifyRuleInput, classify_rule};

/// Bounded historical execution summary for a single job or test case (most-recent-first).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiagnosticHistoryItem {
    /// Recent terminal statuses ordered most-recent-first (`Status::Passed` / `Status::Failed` / etc.).
    pub recent_statuses: Vec<Status>,
    /// Number of recent runs where this item passed only after retrying a failure.
    pub flaky_passes: usize,
    /// Run ID of the most recent passing execution, when known.
    pub last_passed_run_id: Option<String>,
    /// Git commit SHA of the most recent passing execution, when known.
    pub last_passed_git_sha: Option<String>,
}

impl DiagnosticHistoryItem {
    /// Classifies historical provenance for a non-environment failure.
    ///
    /// - [`FailureOrigin::KnownFlaky`] when recent runs recorded flaky retry passes or oscillating
    ///   pass/fail transitions.
    /// - [`FailureOrigin::NewRegression`] when the immediately preceding run passed (without
    ///   chronic oscillation).
    /// - [`FailureOrigin::PersistentFailure`] when the item failed consecutively in prior runs or
    ///   has no prior passing history.
    pub fn classify_history(&self) -> FailureOrigin {
        if self.flaky_passes > 0 {
            return FailureOrigin::KnownFlaky;
        }
        let mut transitions = 0usize;
        let mut prev_pass: Option<bool> = None;
        let mut passed = 0usize;
        let mut failed = 0usize;
        for status in &self.recent_statuses {
            let is_pass = match status {
                Status::Passed => {
                    passed += 1;
                    true
                }
                Status::Failed => {
                    failed += 1;
                    false
                }
                _ => continue,
            };
            if let Some(prev) = prev_pass
                && prev != is_pass
            {
                transitions += 1;
            }
            prev_pass = Some(is_pass);
        }
        if passed > 0 && failed > 0 && transitions >= 2 {
            return FailureOrigin::KnownFlaky;
        }
        if self.recent_statuses.first() == Some(&Status::Passed) {
            return FailureOrigin::NewRegression;
        }
        FailureOrigin::PersistentFailure
    }

    /// Counts consecutive leading failures in [`Self::recent_statuses`].
    pub fn consecutive_prior_failures(&self) -> usize {
        self.recent_statuses
            .iter()
            .take_while(|status| **status == Status::Failed)
            .count()
    }
}

/// Bounded historical context loaded from `HistoryStore` (or constructed in tests).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiagnosticHistoryContext {
    /// Recent execution history keyed by `job_id`.
    pub jobs: BTreeMap<String, DiagnosticHistoryItem>,
    /// Recent execution history keyed by `(job_id, case_id)`.
    pub cases: BTreeMap<(String, String), DiagnosticHistoryItem>,
}

/// Optional execution metadata for a failing job or step supplying additional diagnostic signals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StepFailureMetadata {
    /// Optional short command/adapter label (never containing raw secret values).
    pub command_label: Option<String>,
    /// Optional bounded stderr/error excerpt captured from the failed step.
    pub error_excerpt: Option<String>,
    /// Effective sandbox backend used to run this job (`Native` when unsandboxed).
    pub sandbox_backend: Option<SandboxBackend>,
    /// Configured step timeout in milliseconds, when set.
    pub timeout_ms: Option<u64>,
    /// Portability lint finding attached to this step, if any.
    pub portability_issue: Option<PortabilityIssue>,
    /// Optional explicit `(relative_source_file, 1_based_line)` location (e.g. from ingested reports).
    pub source_location: Option<(String, u32)>,
}

/// Complete pure context passed into [`diagnose_failures`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiagnosticContext {
    /// Bounded recent history for regression/flaky correlation.
    pub history: DiagnosticHistoryContext,
    /// Per-target metadata keyed by `(job_id, step_id)`.
    pub step_meta: BTreeMap<(String, Option<String>), StepFailureMetadata>,
    /// Optional per-case metadata keyed by `(job_id, case_id)` (e.g. from ingested test reports).
    pub case_meta: BTreeMap<(String, String), StepFailureMetadata>,
    /// Default exact command to re-run failed jobs (e.g. `kat0-pipeline exec --rerun-failed ...`).
    pub rerun_command: Option<String>,
    /// Optional active Git commit SHA for the current run (used in regression correlation notes).
    pub current_git_sha: Option<String>,
}

/// Generates bounded, deterministic, actionable [`DiagnosticHint`] entries for every failed item
/// in `snapshot` / `failures`.
///
/// Output text is sanitized (control characters normalized and byte ceilings enforced), but callers
/// MUST pass the resulting hints through [`redact_diagnostics`] whenever secrets may exist.
pub fn diagnose_failures(
    snapshot: &Snapshot,
    failures: &[RecordedFailure],
    ctx: &DiagnosticContext,
) -> Vec<DiagnosticHint> {
    let mut jobs_with_specific: BTreeSet<&str> = BTreeSet::new();
    let mut cases_with_step: BTreeSet<(&str, &str)> = BTreeSet::new();
    for entry in failures {
        if entry.case_id.is_some() || entry.step_id.is_some() {
            jobs_with_specific.insert(entry.job_id.as_str());
        }
        if let Some(case_id) = entry.case_id.as_deref()
            && entry.step_id.is_some()
        {
            cases_with_step.insert((entry.job_id.as_str(), case_id));
        }
    }

    let mut targets: Vec<(String, Option<String>, Option<String>, FailureKind)> = Vec::new();
    let mut seen: BTreeSet<(String, Option<String>, Option<String>)> = BTreeSet::new();
    for entry in failures {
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
        if !snapshot.jobs().contains_key(&entry.job_id) {
            continue;
        }
        let key = (
            entry.job_id.clone(),
            entry.case_id.clone(),
            entry.step_id.clone(),
        );
        if seen.insert(key) {
            targets.push((
                entry.job_id.clone(),
                entry.case_id.clone(),
                entry.step_id.clone(),
                entry.kind,
            ));
        }
    }

    // Fallback: include failed jobs in the snapshot that had no explicit TypedFailure entry.
    for job in snapshot.definition().jobs() {
        if snapshot.job_status(&job.id) == Some(Status::Failed)
            && !targets.iter().any(|(jid, _, _, _)| jid == &job.id)
        {
            let kind = snapshot
                .row(&job.id, None)
                .and_then(|row| row.attempts.last().and_then(|a| a.kind))
                .unwrap_or(FailureKind::Execution);
            targets.push((job.id.clone(), None, None, kind));
        }
    }

    let mut hints = Vec::new();
    for (job_id, case_id, step_id, kind) in targets.into_iter().take(MAX_DIAGNOSTICS_PER_RUN) {
        let hint = build_hint(
            snapshot,
            &job_id,
            case_id.as_deref(),
            step_id.as_deref(),
            kind,
            ctx,
        );
        hints.push(hint);
    }
    hints
}

/// Scrubs every textual field of `hint` using `redactor` and re-enforces protocol byte limits.
pub(crate) fn redact_diagnostic_hint(
    hint: &DiagnosticHint,
    redactor: &SecretRedactor,
) -> DiagnosticHint {
    let summary = sanitize_bounded(
        &redactor.redact(&hint.summary),
        MAX_DIAGNOSTIC_SUMMARY_BYTES,
        "Pipeline failure",
    );
    let probable_cause = sanitize_bounded(
        &redactor.redact(&hint.probable_cause),
        MAX_DIAGNOSTIC_CAUSE_BYTES,
        "Execution failed; inspect step output for details.",
    );
    let suggested_fixes = hint
        .suggested_fixes
        .iter()
        .take(MAX_SUGGESTED_FIXES)
        .map(|fix| {
            sanitize_bounded(
                &redactor.redact(fix),
                MAX_DIAGNOSTIC_FIX_BYTES,
                "Re-run the failing step locally.",
            )
        })
        .collect();
    let rerun_command = hint.rerun_command.as_deref().map(|cmd| {
        sanitize_bounded(
            &redactor.redact(cmd),
            MAX_DIAGNOSTIC_RERUN_BYTES,
            "kat0-pipeline exec kat0-pipeline.toml",
        )
    });
    let last_passed_git_sha = hint
        .last_passed_git_sha
        .as_deref()
        .map(|sha| redactor.redact(sha))
        .and_then(|sha| normalize_git_sha(&sha));
    let source_file = hint
        .source_file
        .as_deref()
        .map(|path| redactor.redact(path))
        .and_then(|path| normalize_safe_source_file(&path));
    let source_line = source_file
        .as_ref()
        .and_then(|_| hint.source_line.filter(|&line| line >= 1));

    DiagnosticHint {
        job_id: hint.job_id.clone(),
        case_id: hint.case_id.clone(),
        step_id: hint.step_id.clone(),
        code: hint.code.clone(),
        origin: hint.origin,
        summary,
        probable_cause,
        suggested_fixes,
        rerun_command,
        last_passed_git_sha,
        source_file,
        source_line,
    }
}

/// Scrubs every [`DiagnosticHint`] in `hints` through `redactor` (bounded to
/// `MAX_DIAGNOSTICS_PER_RUN`).
pub fn redact_diagnostics(
    hints: &[DiagnosticHint],
    redactor: &SecretRedactor,
) -> Vec<DiagnosticHint> {
    hints
        .iter()
        .take(MAX_DIAGNOSTICS_PER_RUN)
        .map(|hint| redact_diagnostic_hint(hint, redactor))
        .collect()
}

fn build_hint(
    snapshot: &Snapshot,
    job_id: &str,
    case_id: Option<&str>,
    step_id: Option<&str>,
    kind: FailureKind,
    ctx: &DiagnosticContext,
) -> DiagnosticHint {
    let label = describe_target(snapshot, job_id, case_id, step_id);
    let meta = ctx
        .step_meta
        .get(&(job_id.to_owned(), step_id.map(str::to_owned)))
        .or_else(|| case_id.and_then(|cid| ctx.case_meta.get(&(job_id.to_owned(), cid.to_owned()))))
        .or_else(|| ctx.step_meta.get(&(job_id.to_owned(), None)));
    let history_item = case_id
        .and_then(|cid| ctx.history.cases.get(&(job_id.to_owned(), cid.to_owned())))
        .or_else(|| ctx.history.jobs.get(job_id));

    let excerpt_lower = meta
        .and_then(|m| m.error_excerpt.as_deref())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    let (code, origin, summary, probable_cause, fixes) = classify_rule(&ClassifyRuleInput {
        label: &label,
        kind,
        meta,
        history: history_item,
        excerpt_lower: &excerpt_lower,
        snapshot,
        job_id,
        current_git_sha: ctx.current_git_sha.as_deref(),
    });

    let suggested_fixes = fixes
        .into_iter()
        .take(MAX_SUGGESTED_FIXES)
        .map(|fix| {
            sanitize_bounded(
                &fix,
                MAX_DIAGNOSTIC_FIX_BYTES,
                "Re-run the failing step locally.",
            )
        })
        .collect();

    let rerun_command = ctx.rerun_command.as_deref().map(|cmd| {
        sanitize_bounded(
            cmd,
            MAX_DIAGNOSTIC_RERUN_BYTES,
            "kat0-pipeline exec kat0-pipeline.toml",
        )
    });

    let last_passed_git_sha = history_item
        .and_then(|h| h.last_passed_git_sha.as_deref())
        .and_then(normalize_git_sha);

    let extracted_loc = meta.and_then(|m| {
        m.source_location
            .as_ref()
            .and_then(|(file, line)| {
                (*line >= 1)
                    .then(|| normalize_safe_source_file(file).map(|safe| (safe, *line)))
                    .flatten()
            })
            .or_else(|| m.error_excerpt.as_deref().and_then(extract_source_location))
    });
    let (source_file, source_line) = match extracted_loc {
        Some((file, line)) => (Some(file), Some(line)),
        None => (None, None),
    };

    DiagnosticHint {
        job_id: job_id.to_owned(),
        case_id: case_id.map(str::to_owned),
        step_id: step_id.map(str::to_owned),
        code: code.to_owned(),
        origin,
        summary: sanitize_bounded(&summary, MAX_DIAGNOSTIC_SUMMARY_BYTES, "Pipeline failure"),
        probable_cause: sanitize_bounded(
            &probable_cause,
            MAX_DIAGNOSTIC_CAUSE_BYTES,
            "Execution failed; inspect step output for details.",
        ),
        suggested_fixes,
        rerun_command,
        last_passed_git_sha,
        source_file,
        source_line,
    }
}

fn describe_target(
    snapshot: &Snapshot,
    job_id: &str,
    case_id: Option<&str>,
    step_id: Option<&str>,
) -> String {
    let Some(job) = snapshot.definition().jobs().find(|j| j.id == job_id) else {
        return format!("Job `{job_id}`");
    };
    match (case_id, step_id) {
        (Some(cid), Some(sid)) => {
            let case = job.cases.iter().find(|c| c.id == cid);
            let case_title = case.map_or(cid, |c| c.title.as_str());
            let step_title = case
                .and_then(|c| c.steps.iter().find(|s| s.id == sid))
                .map_or(sid, |s| s.title.as_str());
            format!("{} › {} › {}", job.title, case_title, step_title)
        }
        (Some(cid), None) => {
            let case_title = job
                .cases
                .iter()
                .find(|c| c.id == cid)
                .map_or(cid, |c| c.title.as_str());
            format!("{} › {}", job.title, case_title)
        }
        (None, Some(sid)) => {
            let step_title = job
                .steps
                .iter()
                .find(|s| s.id == sid)
                .map_or(sid, |s| s.title.as_str());
            format!("{} › {}", job.title, step_title)
        }
        (None, None) => job.title.clone(),
    }
}
