// SPDX-License-Identifier: AGPL-3.0-only

//! Diagnostic context construction, secret-redacted step error notes, and `--json` preflight
//! summary rendering for `kat0-pipeline exec`.

use std::{
    borrow::Cow,
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use kat0_pipeline_engine::{
    CompiledWorkflow, DiagnosticContext, PortabilityIssue, SecretRedactor, StepCommand,
    StepFailureMetadata, redact_diagnostics,
};
use kat0_pipeline_protocol::{
    limits::MAX_STEP_STDERR_EXCERPT_BYTES,
    model::{PreflightSummary, Status},
    v3::RunState,
};
use kat0_pipeline_store::HistoryStore;

pub(crate) type StepErrorNotes = BTreeMap<(String, Option<String>), String>;

/// Acquires a [`Mutex`] guard fail-closed, recovering the inner state if another task panicked
/// while holding the lock so security-sensitive components (such as [`SecretRedactor`]) never
/// degrade to fail-open behavior.
pub(crate) fn lock_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn scrub_with_redactor(redactor: &Mutex<SecretRedactor>, text: &str) -> String {
    lock_recover(redactor).redact(text)
}

pub(super) fn scrub_with_redactor_cow<'a>(
    redactor: &Mutex<SecretRedactor>,
    text: &'a str,
) -> Cow<'a, str> {
    lock_recover(redactor).redact_cow(text)
}

pub(crate) fn record_step_error_note(
    notes: &Mutex<StepErrorNotes>,
    redactor: &Mutex<SecretRedactor>,
    job_id: &str,
    step_id: Option<&str>,
    raw: &str,
) {
    let scrubbed = scrub_with_redactor_cow(redactor, raw);
    let bounded = truncate_tail_utf8(&scrubbed, MAX_STEP_STDERR_EXCERPT_BYTES);
    if bounded.trim().is_empty() {
        return;
    }
    let mut guard = lock_recover(notes);
    guard.insert((job_id.to_owned(), step_id.map(str::to_owned)), bounded);
}

pub(super) fn truncate_tail_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut start = text.len().saturating_sub(max_bytes);
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_owned()
}

pub(super) async fn build_exec_diagnostic_context(
    workflow: &CompiledWorkflow,
    history_store: Option<&HistoryStore>,
    history_db_path: Option<&Path>,
    workflow_path: &Path,
    step_error_notes: &Mutex<StepErrorNotes>,
    current_git_sha: Option<String>,
) -> DiagnosticContext {
    let history = match history_store {
        Some(store) => {
            crate::runner::run_history_blocking(store, |s| s.recent_diagnostic_context(20))
                .await
                .unwrap_or_default()
        }
        None => Default::default(),
    };
    let portability_by_step: BTreeMap<(String, String), PortabilityIssue> = workflow
        .check_portability()
        .into_iter()
        .map(|issue| ((issue.job_id.clone(), issue.step_id.clone()), issue))
        .collect();
    let captured_notes = lock_recover(step_error_notes).clone();

    let mut step_meta = BTreeMap::new();
    for job in workflow.jobs.values() {
        step_meta.insert(
            (job.id.clone(), None),
            StepFailureMetadata {
                command_label: None,
                error_excerpt: captured_notes.get(&(job.id.clone(), None)).cloned(),
                sandbox_backend: Some(job.sandbox.backend),
                timeout_ms: None,
                portability_issue: None,
                source_location: None,
            },
        );
        for step in &job.steps {
            let command_label = match &step.command {
                StepCommand::Argv { program, .. } => Some(program.clone()),
                StepCommand::Adapter { name, .. } => Some(format!("adapter:{name}")),
                StepCommand::Shell(_) => None,
            };
            step_meta.insert(
                (job.id.clone(), Some(step.id.clone())),
                StepFailureMetadata {
                    command_label,
                    error_excerpt: captured_notes
                        .get(&(job.id.clone(), Some(step.id.clone())))
                        .cloned(),
                    sandbox_backend: Some(job.sandbox.backend),
                    timeout_ms: step.timeout_ms,
                    portability_issue: portability_by_step
                        .get(&(job.id.clone(), step.id.clone()))
                        .cloned(),
                    source_location: None,
                },
            );
        }
    }

    let rerun_command = Some(match history_db_path {
        Some(db_path) => format!(
            "kat0-pipeline exec --history-db {} --rerun-failed latest {}",
            db_path.display(),
            workflow_path.display()
        ),
        None => format!("kat0-pipeline exec --verbose {}", workflow_path.display()),
    });

    DiagnosticContext {
        history,
        step_meta,
        case_meta: BTreeMap::new(),
        rerun_command,
        current_git_sha,
    }
}

pub(super) fn build_redacted_preflight_json(
    state: &RunState,
    workflow_path: &Path,
    history_db: Option<&Path>,
    snapshot_path: &Path,
    published_html: Option<&Path>,
    redactor: &Arc<Mutex<SecretRedactor>>,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let rerun_command = if state.snapshot().status != Status::Passed {
        let workflow_display = workflow_path.display();
        Some(match history_db {
            Some(db_path) => format!(
                "kat0-pipeline exec --history-db {} --rerun-failed latest {workflow_display}",
                db_path.display()
            ),
            None => format!(
                "kat0-pipeline exec --rerun-failed {} {workflow_display}",
                snapshot_path.display()
            ),
        })
    } else {
        None
    };

    let mut summary = state.preflight_summary(
        rerun_command,
        Some(snapshot_path.display().to_string()),
        published_html.map(|path| path.display().to_string()),
    );
    redact_preflight_summary(&mut summary, redactor);
    let encoded = summary.encode_json()?;
    Ok(encoded)
}

fn redact_preflight_summary(summary: &mut PreflightSummary, redactor: &Arc<Mutex<SecretRedactor>>) {
    summary.title = scrub_with_redactor(redactor, &summary.title);
    if let Some(cmd) = summary.rerun_command.as_mut() {
        *cmd = scrub_with_redactor(redactor, cmd);
    }
    if let Some(path) = summary.snapshot_path.as_mut() {
        *path = scrub_with_redactor(redactor, path);
    }
    if let Some(path) = summary.report_path.as_mut() {
        *path = scrub_with_redactor(redactor, path);
    }
    for failure in &mut summary.failures {
        failure.job_title = scrub_with_redactor(redactor, &failure.job_title);
        if let Some(title) = failure.case_title.as_mut() {
            *title = scrub_with_redactor(redactor, title);
        }
        if let Some(title) = failure.step_title.as_mut() {
            *title = scrub_with_redactor(redactor, title);
        }
    }
    if !summary.diagnostics.is_empty() {
        let guard = lock_recover(redactor);
        summary.diagnostics = redact_diagnostics(&summary.diagnostics, &guard);
    }
}
