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
mod tests {
    use kat0_pipeline_protocol::v2::decode;
    use tokio::fs;

    use super::*;

    const FIXTURE_V3: &str = include_str!("../fixtures/web_regression_v3.ndjson");

    #[cfg(windows)]
    const PYTHON_BIN: &str = "python";
    #[cfg(not(windows))]
    const PYTHON_BIN: &str = "python3";

    fn python_sender_script(lines: &[&str], exit_code: i32, emit_stdout_noise: bool) -> String {
        let payload = serde_json::to_string(lines).unwrap();
        let noise = if emit_stdout_noise {
            "print('arbitrary stdout noise from cargo/tests', flush=True)\n\
             print('stderr diagnostic line', file=sys.stderr, flush=True)\n"
        } else {
            ""
        };
        format!(
            "import json, os, socket, sys, time\n\
             {noise}\
             endpoint = os.environ['{EVENTS_SOCK_ENV}']\n\
             lines = json.loads({payload:?})\n\
             if os.name == 'nt':\n    \
                 deadline = time.monotonic() + 5.0\n    \
                 while True:\n        \
                     try:\n            \
                         pipe = open(endpoint, 'wb', buffering=0)\n            \
                         break\n        \
                     except OSError:\n            \
                         if time.monotonic() >= deadline:\n                \
                             raise\n            \
                         time.sleep(0.01)\n    \
                 with pipe:\n        \
                     for line in lines:\n            \
                         pipe.write((line + '\\n').encode('utf-8'))\n\
             else:\n    \
                 sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n    \
                 sock.connect(endpoint)\n    \
                 for line in lines:\n        \
                     sock.sendall((line + '\\n').encode('utf-8'))\n    \
                 sock.close()\n\
             sys.exit({exit_code})\n"
        )
    }

    #[tokio::test]
    async fn terminal_mode_runs_with_no_html_and_ignores_child_stdout_noise() {
        let root = tempfile::tempdir().unwrap();
        let lines = [
            r#"{"type":"run_started","schema_version":3,"workers":1,"definition":{"title":"Pass","description":"Happy path","columns":[{"title":"Verify","jobs":[{"id":"job-1","title":"Check","is_test":true,"dependencies":[],"steps":[]}]}]}}"#,
            r#"{"type":"job_started","job_id":"job-1","at_ms":0}"#,
            r#"{"type":"step_started","job_id":"job-1","step_id":"s1","title":"Run check","at_ms":10}"#,
            r#"{"type":"step_finished","job_id":"job-1","step_id":"s1","status":"passed","at_ms":60}"#,
            r#"{"type":"job_finished","job_id":"job-1","status":"passed","at_ms":70}"#,
            r#"{"type":"run_finished","status":"passed","elapsed_ms":80}"#,
        ];
        let script = python_sender_script(&lines, 0, true);
        let mut options = RunOptions::new(
            PYTHON_BIN.into(),
            vec!["-c".into(), script.into()],
            root.path().to_owned(),
        );
        options.ui = UiMode::Terminal;
        options.write_html = false;
        options.open_browser = false;

        execute(options).await.unwrap();
        let mut entries = fs::read_dir(root.path()).await.unwrap();
        let run_dir = entries.next_entry().await.unwrap().unwrap().path();
        assert!(!run_dir.join("index.html").exists());
        let snapshot = decode(&fs::read(run_dir.join("snapshot.json")).await.unwrap()).unwrap();
        assert_eq!(snapshot.status, Status::Passed);
        assert_eq!(snapshot.elapsed_ms, 80);
    }

    #[tokio::test]
    async fn browser_mode_publishes_html_and_preserves_typed_failure_on_failed_run() {
        let root = tempfile::tempdir().unwrap();
        let mut lines: Vec<&str> = FIXTURE_V3
            .lines()
            .filter(|line| !line.trim().is_empty())
            .collect();
        // Inject a malformed line mid-stream to verify protocol error resilience.
        lines.insert(3, "{not-valid-json");
        let script = python_sender_script(&lines, 1, true);
        let mut options = RunOptions::new(
            PYTHON_BIN.into(),
            vec!["-c".into(), script.into()],
            root.path().to_owned(),
        );
        options.ui = UiMode::Browser;
        options.write_html = true;
        options.open_browser = false;
        options.browser_grace = Duration::from_millis(20);
        options.bundle = Some(Arc::new(Bundle::for_test()));

        let error = execute(options)
            .await
            .expect_err("failed fixture must return error");
        let display = error.to_string();
        assert!(display.contains("Assertion failed"));
        assert!(display.contains("errors-recovery"));
        assert!(display.contains("dns-races/retry-write"));

        // Even on failure, both snapshot.json and standalone index.html must be published.
        let mut entries = fs::read_dir(root.path()).await.unwrap();
        let run_dir = entries.next_entry().await.unwrap().unwrap().path();
        assert!(run_dir.join("index.html").is_file());
        let snapshot = decode(&fs::read(run_dir.join("snapshot.json")).await.unwrap()).unwrap();
        assert_eq!(snapshot.status, Status::Failed);
    }

    #[tokio::test]
    async fn abrupt_child_exit_finalizes_aborted_snapshot_and_saves_html() {
        let root = tempfile::tempdir().unwrap();
        let lines = [
            r#"{"type":"run_started","schema_version":3,"definition":{"title":"Crash","description":"Abrupt exit","columns":[{"title":"Verify","jobs":[{"id":"job-1","title":"Check","is_test":true,"dependencies":[],"steps":[{"id":"s1","title":"Step 1"},{"id":"s2","title":"Step 2"}]}]}]}}"#,
            r#"{"type":"job_started","job_id":"job-1","at_ms":0}"#,
            r#"{"type":"step_started","job_id":"job-1","step_id":"s1","at_ms":5}"#,
        ];
        let script = python_sender_script(&lines, 2, false);
        let mut options = RunOptions::new(
            PYTHON_BIN.into(),
            vec!["-c".into(), script.into()],
            root.path().to_owned(),
        );
        options.ui = UiMode::Terminal;
        options.write_html = true;
        options.open_browser = false;
        options.bundle = Some(Arc::new(Bundle::for_test()));

        assert!(execute(options).await.is_err());

        let mut entries = fs::read_dir(root.path()).await.unwrap();
        let run_dir = entries.next_entry().await.unwrap().unwrap().path();
        assert!(run_dir.join("index.html").is_file());
        let snapshot = decode(&fs::read(run_dir.join("snapshot.json")).await.unwrap()).unwrap();
        assert_eq!(snapshot.status, Status::Failed);
        assert_eq!(
            snapshot.row("job-1", Some("s1")).map(|row| row.status),
            Some(Status::Failed)
        );
        assert_eq!(
            snapshot.row("job-1", Some("s2")).map(|row| row.status),
            Some(Status::Skipped)
        );
    }

    #[tokio::test]
    async fn closes_browser_cleanly_when_report_root_cannot_be_reserved() {
        let scratch = tempfile::tempdir().unwrap();
        let blocked_root = scratch.path().join("not-a-dir");
        fs::write(&blocked_root, b"existing file").await.unwrap();
        let lines = [
            r#"{"type":"run_started","schema_version":3,"workers":1,"definition":{"title":"Pass","description":"Blocked report root","columns":[{"title":"Verify","jobs":[{"id":"job-1","title":"Check","is_test":true,"dependencies":[],"steps":[]}]}]}}"#,
            r#"{"type":"job_started","job_id":"job-1","at_ms":0}"#,
            r#"{"type":"job_finished","job_id":"job-1","status":"passed","at_ms":10}"#,
            r#"{"type":"run_finished","status":"passed","elapsed_ms":10}"#,
        ];
        let script = python_sender_script(&lines, 0, false);
        let mut options = RunOptions::new(
            PYTHON_BIN.into(),
            vec!["-c".into(), script.into()],
            blocked_root.clone(),
        );
        options.ui = UiMode::Browser;
        options.write_html = true;
        options.open_browser = false;
        options.browser_grace = Duration::from_secs(5);
        options.bundle = Some(Arc::new(Bundle::for_test()));

        // Should fail promptly (closing browser with Duration::ZERO instead of waiting 5s grace).
        let result = tokio::time::timeout(Duration::from_secs(3), execute(options))
            .await
            .expect("must close browser promptly on reserve failure");
        assert!(result.is_err());
        assert_eq!(fs::read(&blocked_root).await.unwrap(), b"existing file");
    }

    #[tokio::test]
    async fn flat_output_dir_writes_directly_without_nesting_and_refuses_non_empty_dir() {
        let scratch = tempfile::tempdir().unwrap();
        let flat = scratch.path().join("flat-report");
        let lines = [
            r#"{"type":"run_started","schema_version":3,"workers":1,"definition":{"title":"Flat","description":"Direct output","columns":[{"title":"Verify","jobs":[{"id":"job-1","title":"Check","is_test":true,"dependencies":[],"steps":[]}]}]}}"#,
            r#"{"type":"job_started","job_id":"job-1","at_ms":0}"#,
            r#"{"type":"job_finished","job_id":"job-1","status":"passed","at_ms":15}"#,
            r#"{"type":"run_finished","status":"passed","elapsed_ms":15}"#,
        ];
        let script = python_sender_script(&lines, 0, false);
        let mut options = RunOptions::with_output(
            PYTHON_BIN.into(),
            vec!["-c".into(), script.clone().into()],
            OutputTarget::FlatDir(flat.clone()),
        );
        options.ui = UiMode::Terminal;
        options.write_html = true;
        options.open_browser = false;
        options.bundle = Some(Arc::new(Bundle::for_test()));

        execute(options).await.unwrap();
        assert!(flat.join("index.html").is_file());
        assert!(flat.join("snapshot.json").is_file());
        let snap = decode(&fs::read(flat.join("snapshot.json")).await.unwrap()).unwrap();
        assert_eq!(snap.status, Status::Passed);

        // Re-running into the now non-empty flat directory must fail before overwriting.
        let mut rerun = RunOptions::with_output(
            PYTHON_BIN.into(),
            vec!["-c".into(), script.into()],
            OutputTarget::FlatDir(flat.clone()),
        );
        rerun.bundle = Some(Arc::new(Bundle::for_test()));
        assert!(execute(rerun).await.is_err());
    }

    #[tokio::test]
    async fn existing_junit_file_fails_fast_before_spawning_child() {
        let scratch = tempfile::tempdir().unwrap();
        let junit_path = scratch.path().join("existing.xml");
        fs::write(&junit_path, b"<existing/>").await.unwrap();
        let marker = scratch.path().join("child-ran");
        let script = format!(
            "with open({marker:?}, 'w') as fh:\n    fh.write('ran')\n",
            marker = marker.to_str().unwrap()
        );
        let mut options = RunOptions::new(
            PYTHON_BIN.into(),
            vec!["-c".into(), script.into()],
            scratch.path().join("reports"),
        );
        options.write_html = false;
        options.junit_path = Some(junit_path.clone());

        assert!(execute(options).await.is_err());
        assert!(
            !marker.exists(),
            "child command must not run when --junit target already exists"
        );
        assert_eq!(fs::read(&junit_path).await.unwrap(), b"<existing/>");
    }

    #[tokio::test]
    async fn fail_fast_sets_env_var_for_child_process() {
        let scratch = tempfile::tempdir().unwrap();
        let lines = [
            r#"{"type":"run_started","schema_version":3,"workers":1,"definition":{"title":"FF","description":"Fail fast","columns":[{"title":"Verify","jobs":[{"id":"j1","title":"J1","is_test":true,"dependencies":[],"steps":[]}]}]}}"#,
            r#"{"type":"job_started","job_id":"j1","at_ms":0}"#,
            r#"{"type":"job_finished","job_id":"j1","status":"passed","at_ms":5}"#,
            r#"{"type":"run_finished","status":"passed","elapsed_ms":5}"#,
        ];
        let script = format!(
            "import os\nassert os.environ.get('{FAIL_FAST_ENV}') == '1', 'missing fail-fast env'\n{}",
            python_sender_script(&lines, 0, false)
        );
        let mut options = RunOptions::new(
            PYTHON_BIN.into(),
            vec!["-c".into(), script.into()],
            scratch.path().to_owned(),
        );
        options.write_html = false;
        options.fail_fast = true;
        execute(options).await.unwrap();
    }

    #[tokio::test]
    async fn shard_and_rerun_failed_propagate_env_vars_to_child() {
        use kat0_pipeline_protocol::{
            builder::PipelineBuilder,
            model::{JobState, Row},
        };

        let scratch = tempfile::tempdir().unwrap();
        let prev_def = PipelineBuilder::new("Prev", "Failed snapshot")
            .stage("Verify", |s| {
                s.test_job("j1", "J1", |_| {});
                s.test_job("j2", "J2", |_| {});
            })
            .build()
            .unwrap();
        let prev_snap = Snapshot::from_parts(
            prev_def,
            Status::Failed,
            10,
            std::collections::BTreeMap::from([
                (
                    "j1".into(),
                    JobState {
                        row: Row::completed(Status::Passed, 0, 5),
                        steps: Default::default(),
                        cases: Default::default(),
                    },
                ),
                (
                    "j2".into(),
                    JobState {
                        row: Row::completed(Status::Failed, 5, 5),
                        steps: Default::default(),
                        cases: Default::default(),
                    },
                ),
            ]),
        )
        .unwrap();
        let prev_path = scratch.path().join("prev.json");
        fs::write(&prev_path, v2::encode(&prev_snap).unwrap())
            .await
            .unwrap();

        let lines = [
            r#"{"type":"run_started","schema_version":3,"workers":1,"definition":{"title":"Env","description":"Shard+Rerun","columns":[{"title":"Verify","jobs":[{"id":"j1","title":"J1","is_test":true,"dependencies":[],"steps":[]},{"id":"j2","title":"J2","is_test":true,"dependencies":[],"steps":[]}]}]}}"#,
            r#"{"type":"job_finished","job_id":"j1","status":"skipped","at_ms":0,"reason":"filtered"}"#,
            r#"{"type":"job_started","job_id":"j2","at_ms":0}"#,
            r#"{"type":"job_finished","job_id":"j2","status":"passed","at_ms":5}"#,
            r#"{"type":"run_finished","status":"passed","elapsed_ms":5}"#,
        ];
        let script = format!(
            "import json, os\nassert os.environ.get('{SHARD_ENV}') == '2/4', 'missing shard env'\nsel_path = os.environ.get('{SELECTION_FILE_ENV}')\nassert sel_path and os.path.isfile(sel_path), 'missing selection file'\nwith open(sel_path) as fh:\n    sel = json.load(fh)\nassert sel['selected_jobs'] == ['j2'], f'unexpected selection: {{sel}}'\n{}",
            python_sender_script(&lines, 0, false)
        );
        let mut options = RunOptions::new(
            PYTHON_BIN.into(),
            vec!["-c".into(), script.into()],
            scratch.path().join("reports"),
        );
        options.write_html = false;
        options.shard = Some(ShardSpec::new(2, 4).unwrap());
        options.rerun_failed = Some(prev_path);
        execute(options).await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn graceful_terminate_delivers_sigterm_and_allows_child_cleanup() {
        let scratch = tempfile::tempdir().unwrap();
        let ready = scratch.path().join("ready");
        let cleaned = scratch.path().join("cleaned");
        let script = format!(
            "import signal, sys, time\n\
             done = False\n\
             def on_term(_signum, _frame):\n    \
                 global done\n    \
                 with open({cleaned:?}, 'w') as fh:\n        \
                     fh.write('cleanup-ran')\n    \
                 done = True\n\
             signal.signal(signal.SIGTERM, on_term)\n\
             with open({ready:?}, 'w') as fh:\n    \
                 fh.write('ready')\n\
             while not done:\n    \
                 time.sleep(0.02)\n\
             sys.exit(0)\n",
            cleaned = cleaned.to_str().unwrap(),
            ready = ready.to_str().unwrap(),
        );
        let mut command = Command::new(PYTHON_BIN);
        command.args(["-c", &script]);
        signal::configure_child_command(&mut command);
        let mut child = command.spawn().unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        while !ready.exists() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(ready.exists(), "child never became ready");
        assert!(signal::send_graceful_terminate(&child));
        let status = tokio::time::timeout(Duration::from_secs(3), child.wait())
            .await
            .expect("child must exit cleanly after SIGTERM")
            .unwrap();
        assert!(status.success());
        assert_eq!(fs::read_to_string(&cleaned).await.unwrap(), "cleanup-ran");
    }

    #[tokio::test]
    async fn redacted_secrets_never_leak_into_errors_snapshot_html_or_junit() {
        use kat0_pipeline_protocol::builder::PipelineBuilder;
        use kat0_pipeline_reporter::{Reporter, TypedFailure, redact_common_credentials};

        let raw_secret = "s3cr3t-api-key-98765";
        let raw_db_creds = "admin:p@ssword";
        let raw_bearer = "eyJheader.payload.sig999";

        let definition = PipelineBuilder::new(
            format!("Suite using {raw_secret}"),
            format!("Connects via postgres://{raw_db_creds}@db.internal:5432/app"),
        )
        .stage("Tests", |stage| {
            stage.test_job("auth", format!("Auth ({raw_secret})"), |_| {});
        })
        .build()
        .unwrap();

        let (socket, mut rx) = EventSocket::bind().unwrap();
        let reporter = Reporter::builder(definition, 1)
            .socket_path(Some(socket.path()))
            .redact_secret(raw_secret)
            .with_redactor(redact_common_credentials)
            .start()
            .await
            .unwrap();

        let failure = reporter
            .with_job("auth", async |job| {
                job.with_case(
                    "login",
                    Some(format!("Login with Bearer {raw_bearer}").as_str()),
                    async |case| {
                        case.attach(
                            &format!("Token {raw_secret} / Bearer {raw_bearer}"),
                            "image/png",
                            "evidence/login.png",
                        )
                        .await?;
                        case.step(
                            "verify",
                            Some(format!("Verify {raw_secret}").as_str()),
                            async {
                                Err::<(), _>(TypedFailure::assertion(format!(
                                    "failed with {raw_secret} at postgres://{raw_db_creds}@db:5432 Bearer {raw_bearer}"
                                )))
                            },
                        )
                        .await
                    },
                )
                .await
            })
            .await
            .expect_err("step must fail");
        let _ = reporter.finish(false).await.unwrap();

        socket.close().await;
        let mut session = RunSession {
            state: None,
            terminal: None,
            browser: None,
            bundle: None,
            uses_browser: false,
            open_browser: false,
        };
        session.drain(&mut rx);
        let state = session.state.expect("run_started received over IPC");

        let scratch = tempfile::tempdir().unwrap();
        let snapshot_path = scratch.path().join("snapshot.json");
        let html_path = scratch.path().join("index.html");
        let junit_path = scratch.path().join("results.xml");

        write_snapshot_atomic(&snapshot_path, state.snapshot())
            .await
            .unwrap();
        Bundle::embedded()
            .unwrap()
            .save(state.snapshot(), &html_path)
            .await
            .unwrap();
        let junit_xml = junit::render(state.snapshot(), state.failures());
        junit::write_atomic(&junit_path, &junit_xml).await.unwrap();

        let outputs = [
            ("error", failure.to_string()),
            (
                "snapshot.json",
                fs::read_to_string(&snapshot_path).await.unwrap(),
            ),
            ("index.html", fs::read_to_string(&html_path).await.unwrap()),
            (
                "results.xml",
                fs::read_to_string(&junit_path).await.unwrap(),
            ),
        ];
        for (name, content) in &outputs {
            for secret in [raw_secret, raw_db_creds, raw_bearer] {
                assert!(
                    !content.contains(secret),
                    "secret {secret:?} leaked into {name}"
                );
            }
            assert!(
                content.contains("[REDACTED]"),
                "expected [REDACTED] marker in {name}"
            );
        }
    }

    #[test]
    fn next_run_id_is_unique_within_same_millisecond() {
        let a = next_run_id(1_700_000_000_000);
        let b = next_run_id(1_700_000_000_000);
        assert_ne!(a, b);
        let pid_segment = format!("-{}-", std::process::id());
        assert!(a.contains(&pid_segment), "missing pid in {a}");
        assert!(b.contains(&pid_segment), "missing pid in {b}");
    }
}
