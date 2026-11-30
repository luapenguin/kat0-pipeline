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

/// Bounded historical execution summary for a single job or test case (most-recent-first).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiagnosticHistoryItem {
    /// Recent terminal statuses ordered most-recent-first (`Status::Passed` / `Status::Failed` / etc.).
    pub recent_statuses: Vec<Status>,
    /// Number of recent runs where this item passed only after retrying a failure.
    pub flaky_passes: usize,
    /// Run ID of the most recent passing execution, when known.
    pub last_passed_run_id: Option<String>,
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
}

/// Complete pure context passed into [`diagnose_failures`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiagnosticContext {
    /// Bounded recent history for regression/flaky correlation.
    pub history: DiagnosticHistoryContext,
    /// Per-target metadata keyed by `(job_id, step_id)`.
    pub step_meta: BTreeMap<(String, Option<String>), StepFailureMetadata>,
    /// Default exact command to re-run failed jobs (e.g. `kat0-pipeline exec --rerun-failed ...`).
    pub rerun_command: Option<String>,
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
pub fn redact_diagnostic_hint(hint: &DiagnosticHint, redactor: &SecretRedactor) -> DiagnosticHint {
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
    }
}

/// Scrubs a slice of [`DiagnosticHint`]s using [`redact_diagnostic_hint`].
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
        .or_else(|| ctx.step_meta.get(&(job_id.to_owned(), None)));
    let history_item = case_id
        .and_then(|cid| ctx.history.cases.get(&(job_id.to_owned(), cid.to_owned())))
        .or_else(|| ctx.history.jobs.get(job_id));

    let excerpt_lower = meta
        .and_then(|m| m.error_excerpt.as_deref())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    let (code, origin, summary, probable_cause, fixes) = classify_rule(
        &label,
        kind,
        meta,
        history_item,
        &excerpt_lower,
        snapshot,
        job_id,
    );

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
    }
}

fn classify_rule(
    label: &str,
    kind: FailureKind,
    meta: Option<&StepFailureMetadata>,
    history: Option<&DiagnosticHistoryItem>,
    excerpt_lower: &str,
    snapshot: &Snapshot,
    job_id: &str,
) -> (&'static str, FailureOrigin, String, String, Vec<String>) {
    // 1. Port / address already in use.
    if contains_any(
        excerpt_lower,
        &[
            "address already in use",
            "eaddrinuse",
            "port is already allocated",
            "only one usage of each socket address",
        ],
    ) {
        return (
            "port_in_use",
            FailureOrigin::EnvironmentIssue,
            format!("{label} failed because a network port is already bound"),
            "Another process or leftover test server is already listening on the target port."
                .to_owned(),
            vec![
                "Bind test servers to an ephemeral loopback port (127.0.0.1:0) instead of a fixed port."
                    .to_owned(),
                "Stop lingering background processes occupying the port before re-running."
                    .to_owned(),
                "Run the job inside an isolated `[sandbox]` profile with its own network namespace."
                    .to_owned(),
            ],
        );
    }

    // 2. SHA-256 / lockfile / digest verification mismatch.
    if contains_any(
        excerpt_lower,
        &[
            "sha256",
            "sha-256",
            "lockfile",
            "image_digest",
            "--strict-digests",
            "digest mismatch",
            "workflows.lock",
        ],
    ) {
        return (
            "digest_mismatch",
            FailureOrigin::EnvironmentIssue,
            format!("{label} failed SHA-256 or lockfile integrity verification"),
            "A pinned workflow, external adapter binary, CAS artifact, or sandbox image digest did not match its expected SHA-256."
                .to_owned(),
            vec![
                "Verify the referenced file or OCI image was not modified unexpectedly."
                    .to_owned(),
                "Update the pinned SHA-256 in `.kat0/workflows.lock` or `kat0-pipeline.toml` after reviewing the diff."
                    .to_owned(),
                "Run `kat0-pipeline check --strict-digests` locally before pushing to CI."
                    .to_owned(),
            ],
        );
    }

    // 3. Sandbox runtime / container / microVM failure.
    let non_native_sandbox = meta
        .and_then(|m| m.sandbox_backend)
        .is_some_and(|b| b != SandboxBackend::Native);
    if (non_native_sandbox && kind == FailureKind::Startup)
        || contains_any(
            excerpt_lower,
            &[
                "cannot connect to the docker daemon",
                "oci runtime",
                "crun-krun",
                "libkrun",
                "microsandbox",
                "apptainer",
                "sandbox invocation",
                "/dev/kvm",
                "podman:",
                "docker:",
            ],
        )
    {
        return (
            "sandbox_runtime_error",
            FailureOrigin::EnvironmentIssue,
            format!("{label} failed inside the configured sandbox runtime"),
            "The sandbox backend (Podman/Docker/MicroSandbox/Apptainer) failed to launch, pull the pinned image, or mount the ephemeral workspace."
                .to_owned(),
            vec![
                "Verify the configured sandbox runtime CLI is installed and reachable on this host."
                    .to_owned(),
                "Confirm the OCI image digest or `.sif` path exists locally (or pre-pull before running offline)."
                    .to_owned(),
                "If `/dev/kvm` is unavailable on this runner, use standard rootless Podman/Docker or `oci_runtime = \"runsc\"`."
                    .to_owned(),
            ],
        );
    }

    // 4. Non-portable native shell construct (cross-referencing Etapa 9 portability linter).
    if let Some(issue) = meta.and_then(|m| m.portability_issue.as_ref()) {
        return (
            "non_portable_shell",
            FailureOrigin::EnvironmentIssue,
            format!("{label} failed with a non-portable native shell step ({})", issue.code),
            issue.message.clone(),
            vec![
                issue.suggestion.clone(),
                "Run `kat0-pipeline check --strict-portable` locally to catch OS-specific shell syntax before CI."
                    .to_owned(),
            ],
        );
    }
    if contains_any(
        excerpt_lower,
        &[
            "is not recognized as an internal or external command",
            "syntax error near unexpected token",
            "was unexpected at this time",
        ],
    ) {
        return (
            "non_portable_shell",
            FailureOrigin::EnvironmentIssue,
            format!("{label} failed due to OS-specific shell syntax"),
            "The native `run` command uses shell syntax incompatible with this host OS (`sh` vs `cmd.exe`)."
                .to_owned(),
            vec![
                "Replace shell syntax with `command = [...]` or `kat0-pipeline output set <KEY> <VALUE>`."
                    .to_owned(),
                "Declare a pinned `[sandbox]` profile so desktop and CI share the exact same Linux shell."
                    .to_owned(),
                "Run `kat0-pipeline check --strict-portable` locally before pushing.".to_owned(),
            ],
        );
    }

    // 5. Missing binary / command not found.
    if contains_any(
        excerpt_lower,
        &[
            "command not found",
            "no such file or directory",
            "program not found",
            "failed to spawn",
            "enoent",
            "cannot find the file specified",
        ],
    ) {
        let cmd_hint = meta
            .and_then(|m| m.command_label.as_deref())
            .map(|cmd| format!(" (`{cmd}`)"))
            .unwrap_or_default();
        return (
            "missing_binary",
            FailureOrigin::EnvironmentIssue,
            format!("{label} failed because a required executable or file was not found{cmd_hint}"),
            "The step attempted to launch a tool or access a file missing from PATH or the workspace."
                .to_owned(),
            vec![
                "Verify the required tool is installed and available on PATH on both desktop and CI."
                    .to_owned(),
                "Pin the toolchain inside a `[sandbox]` OCI image so tool availability never drifts."
                    .to_owned(),
            ],
        );
    }

    // 6. Timeout exceeded.
    if kind == FailureKind::Timeout {
        let limit_note = meta
            .and_then(|m| m.timeout_ms)
            .map(|ms| format!(" ({ms} ms limit)"))
            .unwrap_or_default();
        return (
            "step_timeout",
            FailureOrigin::EnvironmentIssue,
            format!("{label} exceeded its execution timeout{limit_note}"),
            "The command or test hung waiting on I/O, a lock, a browser selector, or a slow dependency until the deadline fired."
                .to_owned(),
            vec![
                "Re-run locally with `--verbose` to identify the exact step or wait that stalled."
                    .to_owned(),
                "Check for missing mock/stub responses, deadlocks, or unclosed child servers."
                    .to_owned(),
                "If the workload legitimately needs longer, raise `timeout_ms` on the step or workflow."
                    .to_owned(),
            ],
        );
    }

    // 7. Generic startup / environment setup failure.
    if kind == FailureKind::Startup {
        return (
            "startup_failure",
            FailureOrigin::EnvironmentIssue,
            format!("{label} failed during environment or process startup"),
            "The process, adapter, browser driver, or service failed to initialize before executing test logic."
                .to_owned(),
            vec![
                "Check required binaries, environment variables, and declared `secrets` for this job."
                    .to_owned(),
                "Run `kat0-pipeline check --strict-digests` to validate workflow and adapter configuration."
                    .to_owned(),
            ],
        );
    }

    // Historical provenance for assertion / execution failures.
    let origin = history
        .map(DiagnosticHistoryItem::classify_history)
        .unwrap_or(FailureOrigin::PersistentFailure);
    let history_note = format_history_note(origin, history, snapshot, job_id);

    // 8. Assertion failure.
    if kind == FailureKind::Assertion {
        let mut fixes = match origin {
            FailureOrigin::KnownFlaky => vec![
                "Inspect timing dependencies, shared mutable state, or retry behavior (`kat0-pipeline stats --flaky`)."
                    .to_owned(),
                "Add deterministic waits or isolate test fixtures; consider temporary retries while stabilizing."
                    .to_owned(),
            ],
            FailureOrigin::NewRegression => vec![
                "Inspect the recent commit diff affecting this test or its transitive dependencies."
                    .to_owned(),
                "Re-run only the failing scope locally via the suggested rerun command below."
                    .to_owned(),
            ],
            _ => vec![
                "Inspect the failing assertion output and expected vs. actual values.".to_owned(),
                "Re-run locally with `--verbose` and fix the regression before pushing.".to_owned(),
            ],
        };
        if snapshot
            .row(job_id, None)
            .is_some_and(|r| r.retry_count() > 0)
        {
            fixes.push(
                "The item still failed after retries, indicating a non-transient defect."
                    .to_owned(),
            );
        }
        return (
            "assertion_failed",
            origin,
            format!("{label} failed a test assertion"),
            format!("Test expectation was not satisfied. {history_note}"),
            fixes,
        );
    }

    // 9. General execution failure.
    let fixes = match origin {
        FailureOrigin::KnownFlaky => vec![
            "Check `kat0-pipeline stats --flaky` to review recent oscillation rate and failure kinds."
                .to_owned(),
            "Stabilize external waits or isolate test state before re-running.".to_owned(),
        ],
        FailureOrigin::NewRegression => vec![
            "Review recent changes in the workspace (`git diff`) that affect this job.".to_owned(),
            "Re-run only failed jobs locally with `--rerun-failed` to iterate quickly.".to_owned(),
        ],
        _ => vec![
            "Inspect the step's exit status and stderr output locally with `--verbose`.".to_owned(),
            "Run `kat0-pipeline check --strict-portable` to verify workflow configuration and portability."
                .to_owned(),
        ],
    };
    (
        "execution_failed",
        origin,
        format!("{label} exited with a non-zero execution status"),
        format!("The command terminated with an execution error. {history_note}"),
        fixes,
    )
}

fn format_history_note(
    origin: FailureOrigin,
    history: Option<&DiagnosticHistoryItem>,
    snapshot: &Snapshot,
    job_id: &str,
) -> String {
    let origin_note = match origin {
        FailureOrigin::NewRegression => {
            if let Some(run_id) = history.and_then(|h| h.last_passed_run_id.as_deref()) {
                format!("Previously passed in run `{run_id}`; likely introduced by recent changes.")
            } else {
                "Previously passed in the last recorded run; likely introduced by recent changes."
                    .to_owned()
            }
        }
        FailureOrigin::KnownFlaky => {
            let flaky_passes = history.map_or(0, |h| h.flaky_passes);
            if flaky_passes > 0 {
                format!(
                    "Recent history shows {flaky_passes} flaky pass(es) after retries; failure may be intermittent."
                )
            } else {
                "Recent history shows pass/fail oscillations across runs; failure may be intermittent."
                    .to_owned()
            }
        }
        FailureOrigin::PersistentFailure => {
            let streak = history.map_or(0, DiagnosticHistoryItem::consecutive_prior_failures);
            if streak > 0 {
                format!(
                    "Failed in {streak} consecutive prior run(s) in HistoryStore (persistent failure)."
                )
            } else {
                "No prior passing baseline recorded in HistoryStore for this item.".to_owned()
            }
        }
        FailureOrigin::EnvironmentIssue | _ => {
            "Likely caused by runner environment or configuration.".to_owned()
        }
    };
    if let Some(job) = snapshot.definition().jobs().find(|j| j.id == job_id)
        && let kat0_pipeline_protocol::model::JobOrigin::Dynamic { parent_job_id, .. } = &job.origin
    {
        return format!(
            "{origin_note} (Dynamically expanded from static parent `{parent_job_id}`.)"
        );
    }
    origin_note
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

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn sanitize_bounded(raw: &str, max_bytes: usize, fallback: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(max_bytes));
    let mut prev_space = true;
    for ch in raw.chars() {
        let mapped = if ch.is_control() || ch.is_whitespace() {
            ' '
        } else {
            ch
        };
        if mapped == ' ' {
            if prev_space {
                continue;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
        if cleaned.len() + mapped.len_utf8() > max_bytes {
            break;
        }
        cleaned.push(mapped);
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use kat0_pipeline_protocol::{
        model::{Column, Definition, Job, JobOrigin, Step},
        v3::{Event, RunState, SCHEMA_VERSION, TerminalStatus},
    };

    use super::*;

    fn failed_run_state(kind: FailureKind) -> RunState {
        let def = Definition {
            title: "Diag Suite".into(),
            description: "Unit test".into(),
            columns: vec![Column {
                title: "Verify".into(),
                jobs: vec![Job {
                    id: "api".into(),
                    title: "API Tests".into(),
                    is_test: true,
                    dependencies: vec![],
                    steps: vec![Step {
                        id: "run".into(),
                        title: "Run API".into(),
                    }],
                    cases: vec![],
                    matrix_group: None,
                    matrix_values: BTreeMap::new(),
                    origin: JobOrigin::Static,
                }],
            }],
        };
        let mut state = RunState::start(Event::RunStarted {
            schema_version: SCHEMA_VERSION,
            definition: def,
            workers: Some(1),
        })
        .unwrap();
        state
            .apply(Event::JobStarted {
                job_id: "api".into(),
                at_ms: 0,
                attempt: None,
            })
            .unwrap();
        state
            .apply(Event::StepStarted {
                job_id: "api".into(),
                case_id: None,
                step_id: "run".into(),
                title: None,
                at_ms: 1,
                attempt: None,
            })
            .unwrap();
        state
            .apply(Event::StepFinished {
                job_id: "api".into(),
                case_id: None,
                step_id: "run".into(),
                status: TerminalStatus::Failed,
                at_ms: 50,
                kind: Some(kind),
                reason: None,
            })
            .unwrap();
        state
            .apply(Event::JobFinished {
                job_id: "api".into(),
                status: TerminalStatus::Failed,
                at_ms: 55,
                kind: Some(kind),
                reason: None,
            })
            .unwrap();
        state
    }

    #[test]
    fn classifies_all_failure_origins_and_deterministic_rules() {
        let state = failed_run_state(FailureKind::Assertion);

        // 1. NewRegression when previous run passed.
        let mut reg_ctx = DiagnosticContext {
            rerun_command: Some("kat0-pipeline exec --rerun-failed latest ci.toml".into()),
            ..DiagnosticContext::default()
        };
        reg_ctx.history.jobs.insert(
            "api".into(),
            DiagnosticHistoryItem {
                recent_statuses: vec![Status::Passed, Status::Passed],
                flaky_passes: 0,
                last_passed_run_id: Some("run-41".into()),
            },
        );
        let reg_hints = diagnose_failures(state.snapshot(), state.failures(), &reg_ctx);
        assert_eq!(reg_hints.len(), 1);
        assert_eq!(reg_hints[0].origin, FailureOrigin::NewRegression);
        assert_eq!(reg_hints[0].code, "assertion_failed");
        assert!(reg_hints[0].probable_cause.contains("run-41"));
        reg_hints[0].validate().unwrap();

        // 2. KnownFlaky when history shows oscillations or flaky retry passes.
        let mut flaky_ctx = DiagnosticContext::default();
        flaky_ctx.history.jobs.insert(
            "api".into(),
            DiagnosticHistoryItem {
                recent_statuses: vec![Status::Passed, Status::Failed, Status::Passed],
                flaky_passes: 1,
                last_passed_run_id: Some("run-40".into()),
            },
        );
        let flaky_hints = diagnose_failures(state.snapshot(), state.failures(), &flaky_ctx);
        assert_eq!(flaky_hints[0].origin, FailureOrigin::KnownFlaky);

        // 3. PersistentFailure when failing consecutively.
        let mut persist_ctx = DiagnosticContext::default();
        persist_ctx.history.jobs.insert(
            "api".into(),
            DiagnosticHistoryItem {
                recent_statuses: vec![Status::Failed, Status::Failed],
                flaky_passes: 0,
                last_passed_run_id: None,
            },
        );
        let persist_hints = diagnose_failures(state.snapshot(), state.failures(), &persist_ctx);
        assert_eq!(persist_hints[0].origin, FailureOrigin::PersistentFailure);
        assert!(persist_hints[0].probable_cause.contains("2 consecutive"));

        // 4. EnvironmentIssue rules: timeout, port_in_use, missing_binary, digest_mismatch,
        //    sandbox_runtime_error, and non_portable_shell.
        let timeout_state = failed_run_state(FailureKind::Timeout);
        let mut timeout_ctx = DiagnosticContext::default();
        timeout_ctx.step_meta.insert(
            ("api".into(), Some("run".into())),
            StepFailureMetadata {
                timeout_ms: Some(5_000),
                ..StepFailureMetadata::default()
            },
        );
        let timeout_hints = diagnose_failures(
            timeout_state.snapshot(),
            timeout_state.failures(),
            &timeout_ctx,
        );
        assert_eq!(timeout_hints[0].origin, FailureOrigin::EnvironmentIssue);
        assert_eq!(timeout_hints[0].code, "step_timeout");
        assert!(timeout_hints[0].summary.contains("5000 ms"));

        for (excerpt, expected_code) in [
            (
                "Error: listen EADDRINUSE: address already in use 127.0.0.1:8080",
                "port_in_use",
            ),
            (
                "SHA256 digest mismatch for workflows.lock entry",
                "digest_mismatch",
            ),
            (
                "Cannot connect to the Docker daemon at unix:///var/run/docker.sock",
                "sandbox_runtime_error",
            ),
            ("sh: 1: pytest: command not found", "missing_binary"),
            (
                "'printf' is not recognized as an internal or external command",
                "non_portable_shell",
            ),
        ] {
            let exec_state = failed_run_state(FailureKind::Execution);
            let mut env_ctx = DiagnosticContext::default();
            env_ctx.step_meta.insert(
                ("api".into(), Some("run".into())),
                StepFailureMetadata {
                    error_excerpt: Some(excerpt.into()),
                    ..StepFailureMetadata::default()
                },
            );
            let hints = diagnose_failures(exec_state.snapshot(), exec_state.failures(), &env_ctx);
            assert_eq!(hints[0].origin, FailureOrigin::EnvironmentIssue);
            assert_eq!(hints[0].code, expected_code, "excerpt={excerpt}");
            hints[0].validate().unwrap();
        }
    }

    #[test]
    fn redact_diagnostics_scrubs_every_field_and_never_leaks_secrets() {
        let mut redactor = SecretRedactor::new();
        redactor.register(&crate::SecretString::new("super-secret-token-999"));

        let raw = DiagnosticHint {
            job_id: "api".into(),
            case_id: None,
            step_id: Some("run".into()),
            code: "execution_failed".into(),
            origin: FailureOrigin::EnvironmentIssue,
            summary: "Failed calling endpoint with super-secret-token-999".into(),
            probable_cause: "Header Bearer super-secret-token-999 was rejected".into(),
            suggested_fixes: vec!["Rotate super-secret-token-999 in vault".into()],
            rerun_command: Some("TOKEN=super-secret-token-999 kat0-pipeline exec ci.toml".into()),
        };

        let scrubbed = redact_diagnostics(&[raw], &redactor);
        assert_eq!(scrubbed.len(), 1);
        let json = serde_json::to_string(&scrubbed).unwrap();
        assert!(!json.contains("super-secret-token-999"));
        assert!(json.contains("[REDACTED]"));
        scrubbed[0].validate().unwrap();
    }

    #[test]
    fn adversarial_fuzz_corpus_never_panics_breaks_bounds_or_leaks_secrets() {
        use crate::{
            Condition, DynamicMatrixPayload, IngestFormat, IngestOptions, SandboxSpec, WorkflowDoc,
            ingest_report, validate_output_entry,
        };
        use kat0_pipeline_protocol::{model::PreflightSummary, v2, v3::decode_line};

        let secret = "FUZZ_CORPUS_SECRET_987654321";
        let mut redactor = SecretRedactor::new();
        redactor.register(&crate::SecretString::new(secret));

        let long_utf8 = "🔥".repeat(400);
        let deep_expr = format!("{}true{}", "(".repeat(64), ")".repeat(64));
        let corpus: &[&str] = &[
            "",
            "\0\r\n\t",
            &long_utf8,
            &deep_expr,
            "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><testsuite/>",
            r#"{"include":[{"pkg":"a"}],"run":"rm -rf /"}"#,
            r#"{"schema_version":2,"extra":1}"#,
            r#"{"type":"graph_expanded","parent_job_id":"../etc","payload_sha256":"bad","added_columns":[],"added_jobs":[]}"#,
            "backend = \"podman\"\nimage = \"--privileged\"\n",
            "schema_version = 1\ntitle = \"X\"\n[jobs.a]\ntitle = \"A\"\nsteps = [{ id = \"s\", title = \"S\", run = 'printf \"x=1\" >> \"$KAT0_PIPELINE_OUTPUT\"' }]\n",
            "bad\nline=injected",
            "key=val\0nul",
        ];

        for sample in corpus {
            let bytes = sample.as_bytes();
            let _ = v2::decode(bytes);
            let _ = decode_line(sample);
            let _ = PreflightSummary::decode_json(bytes);
            let _ = Condition::parse(sample);
            let _ = DynamicMatrixPayload::parse_json(sample);
            let _ = toml::from_str::<SandboxSpec>(sample);
            let _ = validate_output_entry(sample, sample);
            for fmt in [
                IngestFormat::JunitXml,
                IngestFormat::NextestJson,
                IngestFormat::PytestJson,
                IngestFormat::VitestJson,
            ] {
                let _ = ingest_report(fmt, bytes, &IngestOptions::default());
            }
            if let Ok(doc) = WorkflowDoc::parse_toml(sample)
                && let Ok(compiled) = doc.compile()
            {
                let _ = compiled.check_portability();
            }

            // Oversized + multi-byte + control-char + secret-bearing diagnostic hint must always
            // sanitize cleanly to valid protocol bounds with zero leaked secret.
            let raw_hint = DiagnosticHint {
                job_id: "api".into(),
                case_id: None,
                step_id: Some("run".into()),
                code: "execution_failed".into(),
                origin: FailureOrigin::EnvironmentIssue,
                summary: format!("{sample}\n{secret}\t{long_utf8}"),
                probable_cause: format!("{long_utf8} {secret} \r\n {sample}"),
                suggested_fixes: vec![format!("Fix {secret} {long_utf8}")],
                rerun_command: Some(format!("TOKEN={secret} {long_utf8}")),
            };
            let scrubbed = redact_diagnostic_hint(&raw_hint, &redactor);
            scrubbed.validate().unwrap();
            let encoded = serde_json::to_string(&scrubbed).unwrap();
            assert!(!encoded.contains(secret));
        }
    }
}
