// SPDX-License-Identifier: AGPL-3.0-only

//! Atomic publication of `snapshot.json`, SQLite run history, JUnit XML, offline HTML reports,
//! `--json` preflight output, and graceful live browser shutdown for `kat0-pipeline exec`.

use std::{
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};

use kat0_pipeline_engine::{ArtifactDescriptor, SecretAuditRecord, SecretRedactor};
use kat0_pipeline_protocol::v3::RunState;
use kat0_pipeline_store::{HistoryStore, RunMetadata};

use crate::{
    RunResult,
    bundle::Bundle,
    junit,
    prepare::{OutputTarget, prepare_output},
    runner::{collect_failures, write_snapshot_atomic},
    ui::{browser::BrowserSession, terminal::TerminalPresenter},
    validate::{self, Failure, FailureKind, FailureSite},
};

use super::diagnostics::{build_redacted_preflight_json, scrub_with_redactor};

pub(super) struct PublishContext<'a> {
    pub(super) state: RunState,
    pub(super) terminal: Option<TerminalPresenter>,
    pub(super) browser: Option<BrowserSession>,
    pub(super) bundle: Option<Arc<Bundle>>,
    pub(super) output: &'a OutputTarget,
    pub(super) write_html: bool,
    pub(super) json_output: bool,
    pub(super) junit_path: Option<&'a Path>,
    pub(super) workflow_path: &'a Path,
    pub(super) history_db: Option<&'a Path>,
    pub(super) history_store: Option<&'a HistoryStore>,
    pub(super) run_id: String,
    pub(super) run_started_unix_ms: u64,
    pub(super) git_sha: Option<String>,
    pub(super) git_branch: Option<String>,
    pub(super) trigger_name: String,
    pub(super) parent_run_id: Option<String>,
    pub(super) recorded_artifacts: &'a Mutex<Vec<ArtifactDescriptor>>,
    pub(super) secret_audits: &'a Mutex<Vec<SecretAuditRecord>>,
    pub(super) redactor: &'a Arc<Mutex<SecretRedactor>>,
    pub(super) browser_grace: Duration,
    pub(super) interrupted: bool,
    pub(super) expansion_error: Option<String>,
}

pub(super) async fn publish_run_outputs(ctx: PublishContext<'_>) -> RunResult {
    let PublishContext {
        state,
        mut terminal,
        browser,
        mut bundle,
        output,
        write_html,
        json_output,
        junit_path,
        workflow_path,
        history_db,
        history_store,
        run_id,
        run_started_unix_ms,
        git_sha,
        git_branch,
        trigger_name,
        parent_run_id,
        recorded_artifacts,
        secret_audits,
        redactor,
        browser_grace,
        interrupted,
        expansion_error,
    } = ctx;

    let mut failures = collect_failures(&state, None, interrupted);
    let html_target = match prepare_output(output).await {
        Ok(path) => path,
        Err(error) => {
            if let Some(term) = &mut terminal {
                term.on_finish(&state, None);
            }
            if let Some(browser) = browser {
                let _ = browser.close(Duration::ZERO).await;
            }
            return Err(error.into());
        }
    };
    let snapshot_path = html_target
        .parent()
        .ok_or("Reserved report path is missing a parent directory")?
        .join("snapshot.json");

    if let Err(error) = write_snapshot_atomic(&snapshot_path, state.snapshot()).await {
        failures.push(Failure {
            kind: FailureKind::ReportWrite,
            site: FailureSite::Report(snapshot_path.clone()),
            cause: error,
        });
    } else if let Some(store) = history_store {
        let artifacts_snapshot = recorded_artifacts
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        let audits_snapshot = secret_audits
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        let meta = RunMetadata {
            run_id,
            started_at_ms: run_started_unix_ms,
            git_sha,
            git_branch,
            trigger: trigger_name,
            snapshot_path: Some(snapshot_path.display().to_string()),
            parent_run_id,
        };
        let store_owned = store.clone();
        let snapshot_owned = state.snapshot().clone();
        match tokio::task::spawn_blocking(move || {
            store_owned.record_run(
                &meta,
                &snapshot_owned,
                &artifacts_snapshot,
                &audits_snapshot,
            )
        })
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                eprintln!("[kat0-pipeline] Failed to record run into history DB: {err}");
            }
            Err(err) => {
                eprintln!("[kat0-pipeline] History DB recording task failed: {err}");
            }
        }
    }

    if let Some(junit_file) = junit_path {
        let raw_xml = junit::render(state.snapshot(), state.failures());
        let xml = scrub_with_redactor(redactor, &raw_xml);
        if let Err(error) = junit::write_atomic(junit_file, &xml).await {
            failures.push(Failure {
                kind: FailureKind::ReportWrite,
                site: FailureSite::Report(junit_file.to_path_buf()),
                cause: error,
            });
        }
    }

    let mut published_html: Option<PathBuf> = None;
    let report_validation = if write_html {
        let saved = async {
            let bundle = match bundle.take() {
                Some(existing) => existing,
                None => Arc::new(Bundle::embedded()?),
            };
            bundle.save(state.snapshot(), &html_target).await
        }
        .await;
        let validation = validate::run(failures, &html_target, saved).await;
        if let Some(path) = validation.report_path {
            published_html = Some(path.to_owned());
        }
        validation
            .result
            .map_err(Box::<dyn std::error::Error + Send + Sync>::from)
    } else if failures.is_empty() {
        Ok(())
    } else {
        let combined = failures
            .drain(..)
            .map(|failure| failure.to_string())
            .collect::<Vec<_>>()
            .join("\nAlso: ");
        Err(combined.into())
    };

    if json_output {
        let json_line = build_redacted_preflight_json(
            &state,
            workflow_path,
            history_db,
            &snapshot_path,
            published_html.as_deref(),
            redactor,
        )?;
        println!("{json_line}");
    } else if let Some(term) = &mut terminal {
        term.on_finish(&state, published_html.as_deref());
    } else if let Some(path) = &published_html {
        println!("Report: {}", path.display());
    }

    if let Some(browser) = browser {
        let _ = browser.close(browser_grace).await;
    }

    report_validation?;
    if let Some(err) = expansion_error {
        return Err(err.into());
    }
    Ok(())
}

pub(super) async fn detect_git_metadata(workspace_root: &Path, args: &[&str]) -> Option<String> {
    let mut cmd = tokio::process::Command::new("git");
    cmd.arg("-C")
        .arg(workspace_root)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    crate::signal::scrub_child_env(&mut cmd);
    let output = cmd.output().await.ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    Some(trimmed.to_owned())
}
