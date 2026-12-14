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
    validate::{self, Failure, FailureSite, ValidationFailureKind},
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
pub(crate) async fn execute(mut options: RunOptions) -> RunResult {
    validate_run_targets(&options).await?;
    let mut bundle = match options.bundle.take() {
        Some(prebuilt) => Some(prebuilt),
        None if options.ui.uses_browser() => Some(Arc::new(Bundle::embedded()?)),
        None => None,
    };
    let history_store = match options.history_db.clone() {
        Some(path) => Some(open_history_store_async(path).await?),
        None => None,
    };

    let (parent_run_id, selection_guard) =
        stage_rerun_selection(options.rerun_failed.as_deref(), history_store.as_ref()).await?;
    let run_started_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);

    let (socket, mut rx) = EventSocket::bind()?;
    let started_at = Instant::now();
    let selection_path = selection_guard.as_ref().map(|(_, path)| path.as_path());
    let mut child = spawn_producer_child(&options, socket.path(), selection_path)?;

    let mut session = RunSession {
        state: None,
        terminal: options
            .ui
            .uses_terminal()
            .then(|| TerminalPresenter::stdout_with_options(options.verbose)),
        browser: None,
        browser_dirty: false,
        bundle: bundle.as_ref().map(Arc::clone),
        uses_browser: options.ui.uses_browser(),
        open_browser: options.open_browser,
    };
    let (child_status, interrupted) =
        drive_producer_loop(&mut child, &mut rx, &mut session, options.shutdown_grace).await;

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

    finalize_run_state(
        &mut state,
        started_at,
        interrupted,
        history_store.as_ref(),
        browser.as_ref(),
    )
    .await;
    let failures = collect_failures(&state, child_status, interrupted);

    let (html_target, snapshot_path) = match reserve_run_paths(&options.output).await {
        Ok(paths) => paths,
        Err(error) => {
            if let Some(terminal) = &mut terminal {
                terminal.on_finish(&state, None);
            }
            if let Some(browser) = browser {
                let _ = browser.close(Duration::ZERO).await;
            }
            return Err(error);
        }
    };

    publish_run_artifacts(RunnerPublishContext {
        options: &options,
        state: &state,
        failures,
        bundle: &mut bundle,
        terminal: &mut terminal,
        browser,
        html_target,
        snapshot_path,
        history_store: history_store.as_ref(),
        run_started_unix_ms,
        parent_run_id,
    })
    .await
}

async fn validate_run_targets(options: &RunOptions) -> RunResult {
    if let OutputTarget::FlatDir(dir) = &options.output {
        validate_flat_output_dir(dir).await?;
    }
    if let Some(junit_path) = &options.junit_path {
        junit::validate_target(junit_path).await?;
    }
    Ok(())
}

type RerunSelectionStage = (Option<String>, Option<(tempfile::TempDir, PathBuf)>);

async fn stage_rerun_selection(
    rerun_failed: Option<&Path>,
    history_store: Option<&HistoryStore>,
) -> Result<RerunSelectionStage, Box<dyn std::error::Error + Send + Sync>> {
    let Some(target) = rerun_failed else {
        return Ok((None, None));
    };
    let (parent_id, snapshot_path) = if target.as_os_str() == "latest" {
        let store = history_store.ok_or(
            "--rerun-failed latest requires --history-db <PATH> to resolve the latest run",
        )?;
        let latest = run_history_blocking(store, |s| s.latest_run())
            .await?
            .ok_or("No previous runs recorded in history database for --rerun-failed latest")?;
        let snap_str = latest.snapshot_path.ok_or_else(|| {
            format!(
                "Latest run {:?} has no persisted snapshot_path for --rerun-failed latest",
                latest.run_id
            )
        })?;
        (Some(latest.run_id), PathBuf::from(snap_str))
    } else {
        (None, target.to_path_buf())
    };
    let previous = wire::read(&snapshot_path).await?;
    let selection = compute_rerun_plan(&previous, previous.definition())?;
    let bytes = selection.encode_json()?;
    let dir = tempfile::Builder::new()
        .prefix("kat0-selection-")
        .tempdir()?;
    let file_path = dir.path().join("selection.json");
    tokio::fs::write(&file_path, bytes).await?;
    Ok((parent_id, Some((dir, file_path))))
}

fn spawn_producer_child(
    options: &RunOptions,
    socket_path: &Path,
    selection_path: Option<&Path>,
) -> Result<tokio::process::Child, Box<dyn std::error::Error + Send + Sync>> {
    let mut command = Command::new(&options.command);
    command
        .args(&options.args)
        .env(EVENTS_SOCK_ENV, socket_path)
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
    if let Some(path) = selection_path {
        command.env(SELECTION_FILE_ENV, path);
    }
    signal::configure_child_command(&mut command);

    command.spawn().map_err(|error| {
        format!(
            "Failed to start {}: {error}",
            Path::new(&options.command).display()
        )
        .into()
    })
}

async fn drive_producer_loop(
    child: &mut tokio::process::Child,
    rx: &mut mpsc::Receiver<IncomingMessage>,
    session: &mut RunSession,
    shutdown_grace: Duration,
) -> (Option<ExitStatus>, bool) {
    let mut interrupted = false;
    let mut shutdown_deadline: Option<Pin<Box<Sleep>>> = None;
    let mut browser_flush = tokio::time::interval(crate::ui::browser::LIVE_COALESCE_INTERVAL);
    browser_flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let status = loop {
        tokio::select! {
            biased;
            () = signal::next_shutdown_signal() => {
                if !interrupted {
                    interrupted = true;
                    if !shutdown_grace.is_zero() && signal::send_graceful_terminate(child) {
                        eprintln!(
                            "[kat0-pipeline] Cancellation requested; waiting up to {}ms for child cleanup (send signal again to force kill).",
                            shutdown_grace.as_millis()
                        );
                        shutdown_deadline = Some(Box::pin(tokio::time::sleep(shutdown_grace)));
                        continue;
                    }
                }
                signal::force_kill_tree(child).await;
                break child.wait().await.ok();
            }
            () = async {
                if let Some(deadline) = shutdown_deadline.as_mut() {
                    deadline.await;
                }
            }, if shutdown_deadline.is_some() => {
                eprintln!(
                    "[kat0-pipeline] Child did not finish cleanup within {}ms; terminating process tree.",
                    shutdown_grace.as_millis()
                );
                signal::force_kill_tree(child).await;
                break child.wait().await.ok();
            }
            message = rx.recv() => {
                if let Some(message) = message {
                    session.handle(message);
                }
            }
            _ = browser_flush.tick(), if session.has_pending_browser_update() => {
                session.flush_browser();
            }
            waited = child.wait() => {
                break waited.ok();
            }
        }
    };
    (status, interrupted)
}

async fn finalize_run_state(
    state: &mut RunState,
    started_at: Instant,
    interrupted: bool,
    history_store: Option<&HistoryStore>,
    browser: Option<&BrowserSession>,
) {
    let elapsed_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
    if !state.is_finished() {
        if interrupted {
            let _ = state.finalize_cancelled(elapsed_ms);
        } else {
            let _ = state.finalize_aborted(elapsed_ms);
        }
    }
    if state.snapshot().status != Status::Passed && state.snapshot().diagnostics().is_empty() {
        let history = load_recent_diagnostic_history(history_store, 20).await;
        let diag_ctx = DiagnosticContext {
            history,
            ..DiagnosticContext::default()
        };
        let raw_hints = diagnose_failures(state.snapshot(), state.failures(), &diag_ctx);
        let redacted_hints = redact_diagnostics(&raw_hints, &SecretRedactor::new());
        let _ = state.attach_diagnostics(redacted_hints);
    }
    if let Some(browser) = browser {
        browser.publish(Arc::new(state.snapshot().clone()));
    }
}

/// Opens a [`HistoryStore`] on Tokio's blocking pool so SQLite connection setup, WAL retry
/// sleeps, and schema migrations never stall the `current_thread` reactor.
pub(crate) async fn open_history_store_async(
    path: PathBuf,
) -> Result<HistoryStore, Box<dyn std::error::Error + Send + Sync>> {
    tokio::task::spawn_blocking(move || HistoryStore::open(path))
        .await
        .map_err(|err| format!("History store open task failed: {err}"))?
        .map_err(Into::into)
}

/// Runs a synchronous [`HistoryStore`] operation on Tokio's blocking pool.
pub(crate) async fn run_history_blocking<T, F>(
    store: &HistoryStore,
    op: F,
) -> Result<T, Box<dyn std::error::Error + Send + Sync>>
where
    T: Send + 'static,
    F: FnOnce(&HistoryStore) -> Result<T, kat0_pipeline_engine::EngineError> + Send + 'static,
{
    let owned = store.clone();
    tokio::task::spawn_blocking(move || op(&owned))
        .await
        .map_err(|err| format!("History store blocking task failed: {err}"))?
        .map_err(Into::into)
}

const MAX_DIAGNOSTIC_WARNING_BYTES: usize = 256;

/// Loads recent failure-diagnostic history on Tokio's blocking pool, emitting a bounded single-line
/// warning on `stderr` and falling back to an empty context if reading SQLite fails.
pub(crate) async fn load_recent_diagnostic_history(
    history_store: Option<&HistoryStore>,
    window: usize,
) -> kat0_pipeline_engine::DiagnosticHistoryContext {
    load_recent_diagnostic_history_with_sink(history_store, window, |warning| {
        eprintln!("[kat0-pipeline] warning: failed to load diagnostic history: {warning}");
    })
    .await
}

async fn load_recent_diagnostic_history_with_sink(
    history_store: Option<&HistoryStore>,
    window: usize,
    mut on_warning: impl FnMut(&str),
) -> kat0_pipeline_engine::DiagnosticHistoryContext {
    let Some(store) = history_store else {
        return kat0_pipeline_engine::DiagnosticHistoryContext::default();
    };
    match run_history_blocking(store, move |s| s.recent_diagnostic_context(window)).await {
        Ok(ctx) => ctx,
        Err(err) => {
            let summary = format_bounded_warning(&err.to_string(), MAX_DIAGNOSTIC_WARNING_BYTES);
            on_warning(&summary);
            kat0_pipeline_engine::DiagnosticHistoryContext::default()
        }
    }
}

fn format_bounded_warning(raw: &str, max_bytes: usize) -> String {
    let single_line: String = raw
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let trimmed = single_line.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_owned();
    }
    let mut end = max_bytes.saturating_sub(3);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = trimmed.get(..end).unwrap_or_default().to_owned();
    out.push_str("...");
    out
}

async fn reserve_run_paths(
    output: &OutputTarget,
) -> Result<(PathBuf, PathBuf), Box<dyn std::error::Error + Send + Sync>> {
    let html_target = prepare_output(output).await?;
    let Some(parent) = html_target.parent() else {
        return Err("Reserved report path is missing a parent directory".into());
    };
    let snapshot_path = parent.join("snapshot.json");
    Ok((html_target, snapshot_path))
}

struct RunnerPublishContext<'a> {
    options: &'a RunOptions,
    state: &'a RunState,
    failures: Vec<Failure>,
    bundle: &'a mut Option<Arc<Bundle>>,
    terminal: &'a mut Option<TerminalPresenter>,
    browser: Option<BrowserSession>,
    html_target: PathBuf,
    snapshot_path: PathBuf,
    history_store: Option<&'a HistoryStore>,
    run_started_unix_ms: u64,
    parent_run_id: Option<String>,
}

async fn publish_run_artifacts(mut ctx: RunnerPublishContext<'_>) -> RunResult {
    if let Err(error) = write_snapshot_atomic(&ctx.snapshot_path, ctx.state.snapshot()).await {
        ctx.failures.push(Failure {
            kind: ValidationFailureKind::ReportWrite,
            site: FailureSite::Report(ctx.snapshot_path.clone()),
            cause: error,
        });
    } else if let Some(store) = ctx.history_store {
        record_run_history(
            store,
            ctx.state.snapshot(),
            &ctx.snapshot_path,
            ctx.run_started_unix_ms,
            ctx.parent_run_id,
        )
        .await;
    }
    if let Some(junit_path) = &ctx.options.junit_path {
        let xml = junit::render(ctx.state.snapshot(), ctx.state.failures());
        if let Err(error) = junit::write_atomic(junit_path, &xml).await {
            ctx.failures.push(Failure {
                kind: ValidationFailureKind::ReportWrite,
                site: FailureSite::Report(junit_path.clone()),
                cause: error,
            });
        }
    }

    let mut published_html: Option<PathBuf> = None;
    let report_validation = if ctx.options.write_html {
        let saved = async {
            let bundle = match ctx.bundle.take() {
                Some(existing) => existing,
                None => Arc::new(Bundle::embedded()?),
            };
            bundle.save(ctx.state.snapshot(), &ctx.html_target).await
        }
        .await;
        let validation = validate::run(ctx.failures, &ctx.html_target, saved).await;
        if let Some(path) = validation.report_path {
            published_html = Some(path.to_owned());
        }
        validation
            .result
            .map_err(Box::<dyn std::error::Error + Send + Sync>::from)
    } else if ctx.failures.is_empty() {
        Ok(())
    } else {
        let combined = ctx
            .failures
            .drain(..)
            .map(|failure| failure.to_string())
            .collect::<Vec<_>>()
            .join("\nAlso: ");
        Err(combined.into())
    };

    if let Some(terminal) = ctx.terminal.as_mut() {
        terminal.on_finish(ctx.state, published_html.as_deref());
    } else if let Some(path) = &published_html {
        println!("Report: {}", path.display());
    }

    if let Some(browser) = ctx.browser {
        let _ = browser.close(ctx.options.browser_grace).await;
    }

    report_validation?;
    Ok(())
}

async fn record_run_history(
    store: &HistoryStore,
    snapshot: &Snapshot,
    snapshot_path: &Path,
    run_started_unix_ms: u64,
    parent_run_id: Option<String>,
) {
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
    let snapshot_owned = snapshot.clone();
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

struct RunSession {
    state: Option<RunState>,
    terminal: Option<TerminalPresenter>,
    browser: Option<BrowserSession>,
    browser_dirty: bool,
    bundle: Option<Arc<Bundle>>,
    uses_browser: bool,
    open_browser: bool,
}

impl RunSession {
    fn has_pending_browser_update(&self) -> bool {
        self.browser_dirty && self.browser.is_some()
    }

    fn flush_browser(&mut self) {
        if self.browser_dirty {
            self.browser_dirty = false;
            if let (Some(browser), Some(run)) = (self.browser.as_ref(), self.state.as_ref()) {
                browser.publish(Arc::new(run.snapshot().clone()));
            }
        }
    }

    fn drain(&mut self, rx: &mut mpsc::Receiver<IncomingMessage>) {
        while let Ok(message) = rx.try_recv() {
            self.handle(message);
        }
        self.flush_browser();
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
                            self.browser_dirty = false;
                            self.state = Some(run);
                        }
                        Err(error) => {
                            eprintln!("[kat0-pipeline] Invalid initial event: {error}");
                        }
                    }
                    return;
                }
                if let Some(run) = self.state.as_mut() {
                    let flush_now = matches!(
                        event,
                        kat0_pipeline_protocol::v3::Event::RunStarted { .. }
                            | kat0_pipeline_protocol::v3::Event::GraphExpanded { .. }
                            | kat0_pipeline_protocol::v3::Event::RunFinished { .. }
                    );
                    let for_terminal = self.terminal.is_some().then(|| event.clone());
                    match run.apply(event) {
                        Ok(updated) => {
                            if self.browser.is_some() {
                                if flush_now || updated.status.is_terminal() {
                                    self.browser_dirty = false;
                                    if let Some(browser) = self.browser.as_ref() {
                                        browser.publish(Arc::new(updated.clone()));
                                    }
                                } else {
                                    self.browser_dirty = true;
                                }
                            }
                            if let (Some(terminal), Some(ev)) =
                                (self.terminal.as_mut(), for_terminal.as_ref())
                            {
                                terminal.on_event(ev, run);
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
            kind: ValidationFailureKind::Execution,
            site: FailureSite::Run,
            cause: "Execution cancelled".into(),
        });
    } else if state.snapshot().status == Status::Failed && failures.is_empty() {
        failures.push(Failure {
            kind: ValidationFailureKind::Execution,
            site: FailureSite::Run,
            cause: "Execution finished with failures".into(),
        });
    }

    if let Some(status) = child_status
        && !status.success()
        && failures.is_empty()
    {
        failures.push(Failure {
            kind: ValidationFailureKind::Execution,
            site: FailureSite::Run,
            cause: format!("Producer exited with non-zero status ({status})").into(),
        });
    }
    failures
}

fn map_recorded_failure(entry: &RecordedFailure) -> Failure {
    let kind = match entry.kind {
        ProtocolFailureKind::Startup => ValidationFailureKind::Startup,
        ProtocolFailureKind::Assertion => ValidationFailureKind::Assertion,
        ProtocolFailureKind::Timeout => ValidationFailureKind::Timeout,
        ProtocolFailureKind::Execution | _ => ValidationFailureKind::Execution,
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
