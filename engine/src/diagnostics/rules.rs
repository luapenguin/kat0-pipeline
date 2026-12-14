// SPDX-License-Identifier: AGPL-3.0-only

//! Deterministic failure classification rules and history provenance notes for [`super`].

use kat0_pipeline_protocol::model::{FailureKind, FailureOrigin, Snapshot};

use crate::SandboxBackend;

use super::{
    DiagnosticHistoryItem, StepFailureMetadata,
    location::{normalize_git_sha, short_sha},
};

pub(super) struct ClassifyRuleInput<'a> {
    pub(super) label: &'a str,
    pub(super) kind: FailureKind,
    pub(super) meta: Option<&'a StepFailureMetadata>,
    pub(super) history: Option<&'a DiagnosticHistoryItem>,
    pub(super) excerpt_lower: &'a str,
    pub(super) snapshot: &'a Snapshot,
    pub(super) job_id: &'a str,
    pub(super) current_git_sha: Option<&'a str>,
}

type ClassifiedRule = (&'static str, FailureOrigin, String, String, Vec<String>);

pub(super) fn classify_rule(input: &ClassifyRuleInput<'_>) -> ClassifiedRule {
    if let Some(env_rule) = classify_environment_rule(input) {
        return env_rule;
    }
    if let Some(lifecycle_rule) = classify_timeout_or_startup(input) {
        return lifecycle_rule;
    }
    classify_history_backed_failure(input)
}

fn classify_environment_rule(input: &ClassifyRuleInput<'_>) -> Option<ClassifiedRule> {
    let ClassifyRuleInput {
        label,
        kind,
        meta,
        excerpt_lower,
        ..
    } = *input;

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
        return Some((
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
        ));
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
        return Some((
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
        ));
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
                "nerdctl:",
                "finch:",
                "sandbox driver",
            ],
        )
    {
        return Some((
            "sandbox_runtime_error",
            FailureOrigin::EnvironmentIssue,
            format!("{label} failed inside the configured sandbox runtime"),
            "The sandbox backend (OCI engine / MicroSandbox / Apptainer / external driver) failed to launch, verify, pull the pinned image, or mount the ephemeral workspace."
                .to_owned(),
            vec![
                "Verify the configured sandbox runtime CLI is installed and reachable on this host."
                    .to_owned(),
                "Confirm the OCI image digest or `.sif` path exists locally (or pre-pull before running offline)."
                    .to_owned(),
                "If `/dev/kvm` is unavailable on this runner, use standard rootless Podman/Docker or `oci_runtime = \"runsc\"`."
                    .to_owned(),
            ],
        ));
    }

    // 4. Non-portable native shell construct (cross-referencing portability linter).
    if let Some(issue) = meta.and_then(|m| m.portability_issue.as_ref()) {
        return Some((
            "non_portable_shell",
            FailureOrigin::EnvironmentIssue,
            format!(
                "{label} failed with a non-portable native shell step ({})",
                issue.code
            ),
            issue.message.clone(),
            vec![
                issue.suggestion.clone(),
                "Run `kat0-pipeline check --strict-portable` locally to catch OS-specific shell syntax before CI."
                    .to_owned(),
            ],
        ));
    }
    if contains_any(
        excerpt_lower,
        &[
            "is not recognized as an internal or external command",
            "syntax error near unexpected token",
            "was unexpected at this time",
        ],
    ) {
        return Some((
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
        ));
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
        return Some((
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
        ));
    }

    None
}

fn classify_timeout_or_startup(input: &ClassifyRuleInput<'_>) -> Option<ClassifiedRule> {
    let ClassifyRuleInput {
        label, kind, meta, ..
    } = *input;

    // 6. Timeout exceeded.
    if kind == FailureKind::Timeout {
        let limit_note = meta
            .and_then(|m| m.timeout_ms)
            .map(|ms| format!(" ({ms} ms limit)"))
            .unwrap_or_default();
        return Some((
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
        ));
    }

    // 7. Generic startup / environment setup failure.
    if kind == FailureKind::Startup {
        return Some((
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
        ));
    }

    None
}

fn classify_history_backed_failure(input: &ClassifyRuleInput<'_>) -> ClassifiedRule {
    let ClassifyRuleInput {
        label,
        kind,
        history,
        snapshot,
        job_id,
        current_git_sha,
        ..
    } = *input;

    let origin = history
        .map(DiagnosticHistoryItem::classify_history)
        .unwrap_or(FailureOrigin::PersistentFailure);
    let history_note = format_history_note(origin, history, snapshot, job_id, current_git_sha);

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
    current_git_sha: Option<&str>,
) -> String {
    let origin_note = match origin {
        FailureOrigin::NewRegression => {
            let run_id = history.and_then(|h| h.last_passed_run_id.as_deref());
            let prev_sha = history
                .and_then(|h| h.last_passed_git_sha.as_deref())
                .and_then(normalize_git_sha);
            let curr_sha = current_git_sha.and_then(normalize_git_sha);
            match (prev_sha.as_deref(), curr_sha.as_deref(), run_id) {
                (Some(prev), Some(curr), Some(rid)) if prev != curr => format!(
                    "Previously passed at commit `{}` (run `{rid}`), failed at `{}`; likely introduced by recent changes.",
                    short_sha(prev),
                    short_sha(curr)
                ),
                (Some(prev), Some(curr), None) if prev != curr => format!(
                    "Previously passed at commit `{}`, failed at `{}`; likely introduced by recent changes.",
                    short_sha(prev),
                    short_sha(curr)
                ),
                (Some(prev), _, Some(rid)) => format!(
                    "Previously passed at commit `{}` (run `{rid}`); likely introduced by recent changes.",
                    short_sha(prev)
                ),
                (Some(prev), _, None) => format!(
                    "Previously passed at commit `{}`; likely introduced by recent changes.",
                    short_sha(prev)
                ),
                (None, _, Some(rid)) => {
                    format!("Previously passed in run `{rid}`; likely introduced by recent changes.")
                }
                (None, _, None) => {
                    "Previously passed in the last recorded run; likely introduced by recent changes."
                        .to_owned()
                }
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

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}
