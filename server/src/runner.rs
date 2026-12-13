// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    ffi::OsString,
    io::{self, Write as _},
    path::{Path, PathBuf},
    pin::Pin,
    process::{ExitStatus, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use kat0_pipeline_engine::{
    DiagnosticContext, SecretRedactor, ShardSpec, compute_rerun_plan, diagnose_failures,
    redact_diagnostics,
};
use kat0_pipeline_protocol::{
    model::{FailureKind as ProtocolFailureKind, Snapshot, Status},
    v2,
    v3::{RecordedFailure, RunState},
};
use kat0_pipeline_store::{HistoryStore, RunMetadata};
use tokio::{process::Command, sync::mpsc, time::Sleep};

use crate::{
    RunResult,
    bundle::Bundle,
    junit,
    prepare::{OutputTarget, prepare_output, validate_flat_output_dir},
    signal::{self, DEFAULT_SHUTDOWN_GRACE},
    transport::ipc::{EVENTS_SOCK_ENV, EventSocket, IncomingMessage},
    ui::{
        UiMode,
        browser::{BrowserSession, DEFAULT_GRACE_PERIOD},
        terminal::TerminalPresenter,
    },
    validate::{self, Failure, FailureKind, FailureSite},
    wire,
};

/// Environment variable set when `kat0-pipeline run --fail-fast` is passed.
pub(crate) const FAIL_FAST_ENV: &str = "KAT0_PIPELINE_FAIL_FAST";
/// Environment variable set when `kat0-pipeline run --shard <K/N>` is passed.
pub(crate) const SHARD_ENV: &str = "KAT0_PIPELINE_SHARD";
/// Environment variable set when `kat0-pipeline run --rerun-failed <SNAPSHOT>` is passed.
pub(crate) const SELECTION_FILE_ENV: &str = "KAT0_PIPELINE_SELECTION_FILE";

static RUN_ID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generates a collision-free run identifier using only `std` (`run-<ms>-<pid>-<seq>`).
pub(crate) fn next_run_id(started_unix_ms: u64) -> String {
    let seq = RUN_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("run-{started_unix_ms}-{}-{seq}", std::process::id())
}

pub(crate) struct RunOptions {
    pub(crate) command: OsString,
    pub(crate) args: Vec<OsString>,
    pub(crate) ui: UiMode,
    pub(crate) write_html: bool,
    pub(crate) fail_fast: bool,
    pub(crate) shard: Option<ShardSpec>,
    pub(crate) rerun_failed: Option<PathBuf>,
    pub(crate) history_db: Option<PathBuf>,
    pub(crate) verbose: bool,
    pub(crate) output: OutputTarget,
    pub(crate) junit_path: Option<PathBuf>,
    pub(crate) open_browser: bool,
    pub(crate) browser_grace: Duration,
    pub(crate) shutdown_grace: Duration,
    pub(crate) bundle: Option<Arc<Bundle>>,
}

impl RunOptions {
    pub(crate) fn with_output(
        command: OsString,
        args: Vec<OsString>,
        output: OutputTarget,
    ) -> Self {
        let open_browser = std::env::var_os("PIPELINE_NO_OPEN").as_deref() != Some("1".as_ref());
        Self {
            command,
            args,
            ui: UiMode::Terminal,
            write_html: true,
            fail_fast: false,
            shard: None,
            rerun_failed: None,
            history_db: None,
            verbose: false,
            output,
            junit_path: None,
            open_browser,
            browser_grace: DEFAULT_GRACE_PERIOD,
            shutdown_grace: DEFAULT_SHUTDOWN_GRACE,
            bundle: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn new(command: OsString, args: Vec<OsString>, report_root: PathBuf) -> Self {
        Self::with_output(command, args, OutputTarget::ReportRoot(report_root))
    }
}

/// Orchestrates an external test command connected over a private local IPC endpoint,
/// streaming NDJSON v3 events into the selected UI presenter(s) and publishing final artifacts.
pub(crate) async fn execute(options: RunOptions) -> RunResult {
    if let OutputTarget::FlatDir(dir) = &options.output {
        validate_flat_output_dir(dir).await?;
    }
    if let Some(junit_path) = &options.junit_path {
        junit::validate_target(junit_path).await?;
    }
    let mut bundle = match options.bundle {
        Some(prebuilt) => Some(prebuilt),
        None if options.ui.uses_browser() => Some(Arc::new(Bundle::embedded()?)),
        None => None,
    };

    let history_store = match &options.history_db {
        Some(path) => Some(HistoryStore::open(path)?),
        None => None,
    };

    // Validate --rerun-failed upfront (supports `<SNAPSHOT>` or `latest` with --history-db)
    // and stage a private selection JSON file for the child.
    let (parent_run_id, selection_guard) = match &options.rerun_failed {
        Some(target) => {
            let (parent_id, snapshot_path) = if target.as_os_str() == "latest" {
                let store = history_store.as_ref().ok_or(
                    "--rerun-failed latest requires --history-db <PATH> to resolve the latest run",
                )?;
                let latest = store.latest_run()?.ok_or(
                    "No previous runs recorded in history database for --rerun-failed latest",
                )?;
                let snap_str = latest.snapshot_path.ok_or_else(|| {
                    format!(
                        "Latest run {:?} has no persisted snapshot_path for --rerun-failed latest",
                        latest.run_id
                    )
                })?;
                (Some(latest.run_id), PathBuf::from(snap_str))
            } else {
                (None, target.clone())
            };
            let previous = wire::read(&snapshot_path).await?;
            let selection = compute_rerun_plan(&previous, previous.definition())?;
            let bytes = selection.encode_json()?;
            let dir = tempfile::Builder::new()
                .prefix("kat0-selection-")
                .tempdir()?;
            let file_path = dir.path().join("selection.json");
            tokio::fs::write(&file_path, bytes).await?;
            (parent_id, Some((dir, file_path)))
        }
        None => (None, None),
    };
    let run_started_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);

    let (socket, mut rx) = EventSocket::bind()?;
    let started_at = Instant::now();

    let mut command = Command::new(&options.command);
    command
        .args(&options.args)
        .env(EVENTS_SOCK_ENV, socket.path())
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    if options.fail_fast {
        command.env(FAIL_FAST_ENV, "1");
    }
    if let Some(shard) = options.shard {
        command.env(SHARD_ENV, shard.to_string());
    }
    if let Some((_, selection_path)) = &selection_guard {
        command.env(SELECTION_FILE_ENV, selection_path);
    }
    signal::configure_child_command(&mut command);

    let mut child = command.spawn().map_err(|error| {
        format!(
            "Failed to start {}: {error}",
            Path::new(&options.command).display()
        )
    })?;

    let mut session = RunSession {
        state: None,
        terminal: options
            .ui
            .uses_terminal()
            .then(|| TerminalPresenter::stdout_with_options(options.verbose)),
        browser: None,
        bundle: bundle.as_ref().map(Arc::clone),
        uses_browser: options.ui.uses_browser(),
        open_browser: options.open_browser,
    };
    let mut interrupted = false;
    let mut shutdown_deadline: Option<Pin<Box<Sleep>>> = None;

    let child_status: Option<ExitStatus> = loop {
        tokio::select! {
            biased;
            () = signal::next_shutdown_signal() => {
                if !interrupted {
                    interrupted = true;
                    if !options.shutdown_grace.is_zero() && signal::send_graceful_terminate(&child) {
                        eprintln!(
                            "[kat0-pipeline] Cancellation requested; waiting up to {}ms for child cleanup (send signal again to force kill).",
                            options.shutdown_grace.as_millis()
                        );
                        shutdown_deadline = Some(Box::pin(tokio::time::sleep(options.shutdown_grace)));
                        continue;
                    }
                }
                signal::force_kill_tree(&mut child).await;
                let status = child.wait().await.ok();
                break status;
            }
            () = async {
                if let Some(deadline) = shutdown_deadline.as_mut() {
                    deadline.await;
                }
            }, if shutdown_deadline.is_some() => {
                eprintln!(
                    "[kat0-pipeline] Child did not finish cleanup within {}ms; terminating process tree.",
                    options.shutdown_grace.as_millis()
                );
                signal::force_kill_tree(&mut child).await;
                let status = child.wait().await.ok();
                break status;
            }
            message = rx.recv() => {
                if let Some(message) = message {
                    session.handle(message);
                }
            }
            waited = child.wait() => {
                break waited.ok();
            }
        }
    };

    // Stop accepting new IPC clients, drain in-flight writers, and process remaining buffered events.
    socket.close().await;
    session.drain(&mut rx);

    let RunSession {
        state,
        mut terminal,
        browser,
        ..
    } = session;

    let Some(mut state) = state else {
        if let Some(browser) = browser {
            let _ = browser.close(Duration::ZERO).await;
        }
        let detail =
            child_status.map_or_else(|| "no exit status".to_owned(), |status| status.to_string());
        return Err(format!(
            "Producer exited ({detail}) without emitting run_started on {EVENTS_SOCK_ENV}"
        )
        .into());
    };

    let elapsed_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
    if !state.is_finished() {
        if interrupted {
            let _ = state.finalize_cancelled(elapsed_ms);
        } else {
            let _ = state.finalize_aborted(elapsed_ms);
        }
    }
    if state.snapshot().status != Status::Passed && state.snapshot().diagnostics().is_empty() {
        let history = history_store
            .as_ref()
            .and_then(|store| store.recent_diagnostic_context(20).ok())
            .unwrap_or_default();
        let diag_ctx = DiagnosticContext {
            history,
            ..DiagnosticContext::default()
        };
        let raw_hints = diagnose_failures(state.snapshot(), state.failures(), &diag_ctx);
        let redacted_hints = redact_diagnostics(&raw_hints, &SecretRedactor::new());
        let _ = state.attach_diagnostics(redacted_hints);
    }
    if let Some(browser) = &browser {
        browser.publish(Arc::new(state.snapshot().clone()));
    }

    let mut failures = collect_failures(&state, child_status, interrupted);

    let html_target = match prepare_output(&options.output).await {
        Ok(path) => path,
        Err(error) => {
            if let Some(terminal) = &mut terminal {
                terminal.on_finish(&state, None);
            }
            if let Some(browser) = browser {
                let _ = browser.close(Duration::ZERO).await;
            }
            return Err(error.into());
        }
    };
    let snapshot_path = match html_target.parent() {
        Some(parent) => parent.join("snapshot.json"),
        None => {
            if let Some(terminal) = &mut terminal {
                terminal.on_finish(&state, None);
            }
            if let Some(browser) = browser {
                let _ = browser.close(Duration::ZERO).await;
            }
            return Err("Reserved report path is missing a parent directory".into());
        }
    };
    if let Err(error) = write_snapshot_atomic(&snapshot_path, state.snapshot()).await {
        failures.push(Failure {
            kind: FailureKind::ReportWrite,
            site: FailureSite::Report(snapshot_path.clone()),
            cause: error,
        });
    } else if let Some(store) = &history_store {
        let store_owned = store.clone();
        let meta = RunMetadata {
            run_id: next_run_id(run_started_unix_ms),
            started_at_ms: run_started_unix_ms,
            git_sha: None,
            git_branch: None,
            trigger: "run".to_owned(),
            snapshot_path: Some(snapshot_path.display().to_string()),
            parent_run_id,
        };
        let snapshot_owned = state.snapshot().clone();
        match tokio::task::spawn_blocking(move || {
            store_owned.record_run(&meta, &snapshot_owned, &[], &[])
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
    if let Some(junit_path) = &options.junit_path {
        let xml = junit::render(state.snapshot(), state.failures());
        if let Err(error) = junit::write_atomic(junit_path, &xml).await {
            failures.push(Failure {
                kind: FailureKind::ReportWrite,
                site: FailureSite::Report(junit_path.clone()),
                cause: error,
            });
        }
    }

    let mut published_html: Option<PathBuf> = None;

    let report_validation = if options.write_html {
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

    if let Some(terminal) = &mut terminal {
        terminal.on_finish(&state, published_html.as_deref());
    } else if let Some(path) = &published_html {
        println!("Report: {}", path.display());
    }

    if let Some(browser) = browser {
        let _ = browser.close(options.browser_grace).await;
    }

    report_validation?;
    Ok(())
}

struct RunSession {
    state: Option<RunState>,
    terminal: Option<TerminalPresenter>,
    browser: Option<BrowserSession>,
    bundle: Option<Arc<Bundle>>,
    uses_browser: bool,
    open_browser: bool,
}

impl RunSession {
    fn drain(&mut self, rx: &mut mpsc::Receiver<IncomingMessage>) {
        while let Ok(message) = rx.try_recv() {
            self.handle(message);
        }
    }

    fn handle(&mut self, message: IncomingMessage) {
        match message {
            IncomingMessage::ProtocolError(error) => {
                eprintln!("[kat0-pipeline] Ignored event: {error}");
            }
            IncomingMessage::Event(event) => {
                if self.state.is_none() {
                    match RunState::start(event) {
                        Ok(run) => {
                            if let Some(terminal) = self.terminal.as_mut() {
                                terminal.on_start(&run);
                            }
                            if self.uses_browser
                                && let Some(bundle) = self.bundle.as_ref()
                            {
                                let initial = Arc::new(run.snapshot().clone());
                                match BrowserSession::start(
                                    initial,
                                    Arc::clone(bundle),
                                    self.open_browser,
                                ) {
                                    Ok(session) => self.browser = Some(session),
                                    Err(error) => {
                                        eprintln!(
                                            "[kat0-pipeline] Live browser viewer unavailable: {error}"
                                        );
                                    }
                                }
                            }
                            self.state = Some(run);
                        }
                        Err(error) => {
                            eprintln!("[kat0-pipeline] Invalid initial event: {error}");
                        }
                    }
                    return;
                }
                if let Some(run) = self.state.as_mut() {
                    match run.apply(event.clone()) {
                        Ok(updated) => {
                            if let Some(browser) = self.browser.as_ref() {
                                browser.publish(Arc::new(updated.clone()));
                            }
                            if let Some(terminal) = self.terminal.as_mut() {
                                terminal.on_event(&event, run);
                            }
                        }
                        Err(error) => {
                            eprintln!("[kat0-pipeline] Ignored invalid transition: {error}");
                        }
                    }
                }
            }
        }
    }
}

pub(crate) fn collect_failures(
    state: &RunState,
    child_status: Option<ExitStatus>,
    interrupted: bool,
) -> Vec<Failure> {
    let mut failures: Vec<Failure> = state.failures().iter().map(map_recorded_failure).collect();

    if interrupted || state.snapshot().status == Status::Cancelled {
        failures.push(Failure {
            kind: FailureKind::Execution,
            site: FailureSite::Run,
            cause: "Execution cancelled".into(),
        });
    } else if state.snapshot().status == Status::Failed && failures.is_empty() {
        failures.push(Failure {
            kind: FailureKind::Execution,
            site: FailureSite::Run,
            cause: "Execution finished with failures".into(),
        });
    }

    if let Some(status) = child_status
        && !status.success()
        && failures.is_empty()
    {
        failures.push(Failure {
            kind: FailureKind::Execution,
            site: FailureSite::Run,
            cause: format!("Producer exited with non-zero status ({status})").into(),
        });
    }
    failures
}

fn map_recorded_failure(entry: &RecordedFailure) -> Failure {
    let kind = match entry.kind {
        ProtocolFailureKind::Startup => FailureKind::Startup,
        ProtocolFailureKind::Assertion => FailureKind::Assertion,
        ProtocolFailureKind::Timeout => FailureKind::Timeout,
        ProtocolFailureKind::Execution | _ => FailureKind::Execution,
    };
    let step = match (&entry.case_id, &entry.step_id) {
        (Some(case_id), Some(step_id)) => Some(format!("{case_id}/{step_id}")),
        (Some(case_id), None) => Some(case_id.clone()),
        (None, Some(step_id)) => Some(step_id.clone()),
        (None, None) => None,
    };
    Failure {
        kind,
        site: FailureSite::Task {
            job: entry.job_id.clone(),
            step,
        },
        cause: "Producer recorded this failure".into(),
    }
}

pub(crate) async fn write_snapshot_atomic(path: &Path, snapshot: &Snapshot) -> RunResult {
    let bytes = v2::encode(snapshot)?;
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || -> io::Result<()> {
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("Snapshot path requires a parent directory"))?;
        std::fs::create_dir_all(parent)?;
        let mut staged = tempfile::Builder::new()
            .prefix(".snapshot-")
            .tempfile_in(parent)?;
        staged.write_all(&bytes)?;
        staged.as_file().sync_all()?;
        staged
            .persist_noclobber(&path)
            .map_err(|error| error.error)?;
        Ok(())
    })
    .await??;
    Ok(())
}

#[cfg(test)]
#[path = "runner_tests.rs"]
mod tests;
