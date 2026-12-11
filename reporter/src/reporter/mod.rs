// SPDX-License-Identifier: AGPL-3.0-only

//! Thread-safe, clonable NDJSON v3 event emitter over private local IPC endpoints.
//!
//! Connects over Unix domain sockets on Unix platforms and local-only Named Pipes on Windows,
//! decoupling socket I/O from the in-memory reducer lock via a dedicated background writer task.

use std::{
    env,
    future::Future,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use kat0_pipeline_engine::RetryPolicy;
use kat0_pipeline_protocol::{
    model::{Definition, FailureKind, SkipReason, Snapshot},
    v3::{Event, RunOutcome, RunState, SCHEMA_VERSION, TerminalStatus, encode_line},
};
use tokio::{
    io::AsyncWriteExt as _,
    sync::{
        mpsc::{self, error::TrySendError},
        watch,
    },
    task::JoinHandle,
    time::{self, MissedTickBehavior, timeout},
};

use crate::{
    error::{BoxError, RunResult, classify_error, wrap_failure},
    redact::{Redactor, RedactorFn},
};

/// Environment variable set by the pipeline orchestrator pointing to the NDJSON v3 IPC endpoint.
pub const EVENTS_SOCK_ENV: &str = "KAT0_PIPELINE_EVENTS_SOCK";
/// Environment variable set by `kat0-pipeline run --fail-fast` to request stopping on first failure.
pub const FAIL_FAST_ENV: &str = "KAT0_PIPELINE_FAIL_FAST";
/// Environment variable set by `kat0-pipeline run --shard <K/N>` to partition test items deterministically.
pub const SHARD_ENV: &str = "KAT0_PIPELINE_SHARD";
/// Environment variable set by `kat0-pipeline run --rerun-failed <SNAPSHOT>` pointing to a JSON [`kat0_pipeline_engine::RerunSelection`] file.
pub const SELECTION_FILE_ENV: &str = "KAT0_PIPELINE_SELECTION_FILE";
const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(2);
const WRITER_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const WIRE_CHANNEL_CAPACITY: usize = 1_024;

struct ReporterInner {
    started: Instant,
    state: RunState,
    wire_tx: Option<mpsc::Sender<String>>,
    writer_task: Option<JoinHandle<()>>,
    warned_ipc: bool,
}

impl ReporterInner {
    fn now_ms(&self) -> u64 {
        let elapsed = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        elapsed.max(self.state.snapshot().elapsed_ms)
    }

    fn emit(&mut self, event: Event) -> RunResult {
        self.state.apply(event.clone())?;
        self.enqueue_wire(&event, false);
        Ok(())
    }

    fn emit_tick(&mut self, elapsed_ms: u64) -> RunResult {
        let event = Event::Tick { elapsed_ms };
        self.state.apply(event.clone())?;
        self.enqueue_wire(&event, true);
        Ok(())
    }

    fn enqueue_wire(&mut self, event: &Event, droppable: bool) {
        let Some(tx) = self.wire_tx.as_ref() else {
            return;
        };
        let mut line = match encode_line(event) {
            Ok(encoded) => encoded,
            Err(error) => {
                self.close_wire(&error.to_string());
                return;
            }
        };
        line.push('\n');
        match tx.try_send(line) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) if droppable => {}
            Err(TrySendError::Full(_)) => {
                self.close_wire("IPC event queue saturated");
            }
            Err(TrySendError::Closed(_)) => {
                self.close_wire("IPC writer channel closed");
            }
        }
    }

    fn close_wire(&mut self, reason: &str) {
        self.wire_tx = None;
        if !self.warned_ipc {
            eprintln!(
                "[pipeline-reporter] Event channel closed ({reason}); tests and cleanup will continue."
            );
            self.warned_ipc = true;
        }
    }
}

struct ReporterShared {
    orchestrated: bool,
    fail_fast: bool,
    has_failed: AtomicBool,
    redactor: Redactor,
    inner: Mutex<ReporterInner>,
}

/// Fluent builder for configuring a [`Reporter`] with secret redaction, fail-fast policy,
/// and optional explicit IPC endpoint.
pub struct ReporterBuilder {
    definition: Definition,
    workers: u16,
    socket_path: Option<PathBuf>,
    use_env_socket: bool,
    secrets: Vec<String>,
    transforms: Vec<RedactorFn>,
    fail_fast: Option<bool>,
}

impl std::fmt::Debug for ReporterBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReporterBuilder")
            .field("workers", &self.workers)
            .field("use_env_socket", &self.use_env_socket)
            .field("secrets_count", &self.secrets.len())
            .field("transforms_count", &self.transforms.len())
            .field("fail_fast", &self.fail_fast)
            .finish_non_exhaustive()
    }
}

impl ReporterBuilder {
    /// Overrides the IPC socket path instead of reading [`EVENTS_SOCK_ENV`].
    pub fn socket_path(mut self, path: Option<&Path>) -> Self {
        self.socket_path = path.map(Path::to_path_buf);
        self.use_env_socket = false;
        self
    }

    /// Registers a literal secret string to be masked as `[REDACTED]` before errors or titles
    /// leave the reporter.
    pub fn redact_secret(mut self, secret: impl Into<String>) -> Self {
        let secret = secret.into();
        if !secret.is_empty() {
            self.secrets.push(secret);
        }
        self
    }

    /// Registers a zeroizing [`kat0_pipeline_engine::SecretString`] to be masked as `[REDACTED]`.
    pub fn redact_secret_string(self, secret: &kat0_pipeline_engine::SecretString) -> Self {
        self.redact_secret(secret.expose_secret())
    }

    /// Registers multiple literal secrets to be masked as `[REDACTED]`.
    pub fn redact_secrets<I, S>(mut self, secrets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for secret in secrets {
            self = self.redact_secret(secret);
        }
        self
    }

    /// Registers a custom redaction transformation applied to error messages and dynamic titles.
    pub fn with_redactor(
        mut self,
        redactor: impl Fn(&str) -> String + Send + Sync + 'static,
    ) -> Self {
        self.transforms.push(Arc::new(redactor));
        self
    }

    /// Explicitly sets whether [`Reporter::fail_fast`] is enabled (overrides [`FAIL_FAST_ENV`]).
    pub fn fail_fast(mut self, enabled: bool) -> Self {
        self.fail_fast = Some(enabled);
        self
    }

    /// Starts the configured [`Reporter`].
    pub async fn start(self) -> RunResult<Reporter> {
        let redactor = Redactor::new(self.secrets, self.transforms);
        let mut definition = self.definition;
        sanitize_definition(&mut definition, &redactor);

        let socket_path = if self.use_env_socket {
            env::var_os(EVENTS_SOCK_ENV).map(PathBuf::from)
        } else {
            self.socket_path
        };
        let fail_fast = self.fail_fast.unwrap_or_else(env_fail_fast);
        Reporter::start_configured(
            definition,
            self.workers,
            socket_path.as_deref(),
            redactor,
            fail_fast,
        )
        .await
    }
}

fn env_fail_fast() -> bool {
    env::var(FAIL_FAST_ENV)
        .ok()
        .is_some_and(|value| matches!(value.trim(), "1" | "true" | "TRUE" | "yes" | "YES"))
}

fn sanitize_definition(definition: &mut Definition, redactor: &Redactor) {
    if redactor.is_empty() {
        return;
    }
    definition.title = redactor.sanitize(&definition.title);
    definition.description = redactor.sanitize(&definition.description);
    for column in &mut definition.columns {
        column.title = redactor.sanitize(&column.title);
        for job in &mut column.jobs {
            job.title = redactor.sanitize(&job.title);
            for step in &mut job.steps {
                step.title = redactor.sanitize(&step.title);
            }
            for case in &mut job.cases {
                case.title = redactor.sanitize(&case.title);
                for step in &mut case.steps {
                    step.title = redactor.sanitize(&step.title);
                }
            }
        }
    }
}

/// Clonable, thread-safe NDJSON v3 event emitter backed by [`RunState`].
///
/// Streams events over [`EVENTS_SOCK_ENV`] when orchestrated by the pipeline CLI, and always
/// maintains a validated local [`Snapshot`] for standalone `snapshot.json` persistence.
///
/// Cloning a [`Reporter`] shares the underlying IPC connection and reducer state, making it safe
/// to pass across concurrent worker tasks (`tokio::spawn` / `JoinSet`). Socket writes run on a
/// dedicated background task so slow consumers never block concurrent workers.
#[derive(Clone)]
pub struct Reporter {
    shared: Arc<ReporterShared>,
}

impl std::fmt::Debug for Reporter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reporter")
            .field("orchestrated", &self.shared.orchestrated)
            .field("fail_fast", &self.shared.fail_fast)
            .field(
                "has_failed",
                &self.shared.has_failed.load(Ordering::Relaxed),
            )
            .field("redactor", &self.shared.redactor)
            .finish_non_exhaustive()
    }
}

/// RAII guard for a background [`Event::Tick`] task started via [`Reporter::start_ticking`].
///
/// Dropping the guard stops the background ticker cleanly.
#[derive(Debug)]
pub struct TickGuard {
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl TickGuard {
    /// Stops the background ticker and waits for its task to exit.
    pub async fn stop(mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for TickGuard {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

enum ActiveScope<'a> {
    Job {
        job_id: &'a str,
    },
    Case {
        job_id: &'a str,
        case_id: &'a str,
    },
    Step {
        job_id: &'a str,
        case_id: Option<&'a str>,
        step_id: &'a str,
    },
}

/// Cancellation-safe RAII guard ensuring an active job, case, or step emits a terminal
/// `Failed` transition if its future is cancelled (dropped) before completion.
struct ScopeGuard<'a> {
    reporter: &'a Reporter,
    scope: Option<ActiveScope<'a>>,
}

impl<'a> ScopeGuard<'a> {
    fn new(reporter: &'a Reporter, scope: ActiveScope<'a>) -> Self {
        Self {
            reporter,
            scope: Some(scope),
        }
    }

    fn disarm(&mut self) {
        self.scope = None;
    }
}

impl Drop for ScopeGuard<'_> {
    fn drop(&mut self) {
        let Some(scope) = self.scope.take() else {
            return;
        };
        self.reporter.mark_failed();
        let mut inner = self.reporter.lock_inner();
        if inner.state.is_finished() {
            return;
        }
        let at_ms = inner.now_ms();
        let event = match scope {
            ActiveScope::Job { job_id } => Event::JobFinished {
                job_id: job_id.to_owned(),
                status: TerminalStatus::Failed,
                at_ms,
                kind: Some(FailureKind::Execution),
                reason: None,
            },
            ActiveScope::Case { job_id, case_id } => Event::CaseFinished {
                job_id: job_id.to_owned(),
                case_id: case_id.to_owned(),
                status: TerminalStatus::Failed,
                at_ms,
                kind: Some(FailureKind::Execution),
                reason: None,
            },
            ActiveScope::Step {
                job_id,
                case_id,
                step_id,
            } => Event::StepFinished {
                job_id: job_id.to_owned(),
                case_id: case_id.map(str::to_owned),
                step_id: step_id.to_owned(),
                status: TerminalStatus::Failed,
                at_ms,
                kind: Some(FailureKind::Execution),
                reason: None,
            },
        };
        let _ = inner.emit(event);
    }
}

impl Reporter {
    /// Creates a [`ReporterBuilder`] to configure secret redaction, fail-fast, or socket path.
    pub fn builder(definition: Definition, workers: u16) -> ReporterBuilder {
        ReporterBuilder {
            definition,
            workers,
            socket_path: None,
            use_env_socket: true,
            secrets: Vec::new(),
            transforms: Vec::new(),
            fail_fast: None,
        }
    }

    /// Starts a new run and connects to [`EVENTS_SOCK_ENV`] when set.
    pub async fn start(definition: Definition, workers: u16) -> RunResult<Self> {
        Self::builder(definition, workers).start().await
    }

    /// Starts a new run using an explicit optional local IPC endpoint path.
    pub async fn start_with_socket(
        definition: Definition,
        workers: u16,
        socket_path: Option<&Path>,
    ) -> RunResult<Self> {
        Self::builder(definition, workers)
            .socket_path(socket_path)
            .start()
            .await
    }

    async fn start_configured(
        definition: Definition,
        workers: u16,
        socket_path: Option<&Path>,
        redactor: Redactor,
        fail_fast: bool,
    ) -> RunResult<Self> {
        let start_event = Event::RunStarted {
            schema_version: SCHEMA_VERSION,
            definition,
            workers: Some(workers.max(1)),
        };
        let state = RunState::start(start_event.clone())?;

        let mut warned_ipc = false;
        let (wire_tx, writer_task) = match socket_path {
            Some(path) => match transport::connect(path).await {
                Ok(stream) => {
                    let (tx, rx) = mpsc::channel(WIRE_CHANNEL_CAPACITY);
                    let task = tokio::spawn(run_wire_writer(stream, rx));
                    (Some(tx), Some(task))
                }
                Err(error) => {
                    eprintln!(
                        "[pipeline-reporter] Failed to connect to {}: {}; continuing standalone.",
                        path.display(),
                        redactor.sanitize(&error.to_string())
                    );
                    warned_ipc = true;
                    (None, None)
                }
            },
            None => (None, None),
        };

        let orchestrated = wire_tx.is_some();
        let mut inner = ReporterInner {
            started: Instant::now(),
            state,
            wire_tx,
            writer_task,
            warned_ipc,
        };
        inner.enqueue_wire(&start_event, false);
        Ok(Self {
            shared: Arc::new(ReporterShared {
                orchestrated,
                fail_fast,
                has_failed: AtomicBool::new(false),
                redactor,
                inner: Mutex::new(inner),
            }),
        })
    }

    fn lock_inner(&self) -> MutexGuard<'_, ReporterInner> {
        self.shared
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn mark_failed(&self) {
        self.shared.has_failed.store(true, Ordering::Release);
    }

    /// Returns `true` when this reporter connected to a parent pipeline IPC endpoint.
    pub fn is_orchestrated(&self) -> bool {
        self.shared.orchestrated
    }

    /// Returns `true` when fail-fast mode is enabled (via [`ReporterBuilder::fail_fast`] or [`FAIL_FAST_ENV`]).
    pub fn fail_fast(&self) -> bool {
        self.shared.fail_fast
    }

    /// Returns `true` once any job, case, or step has failed during this run.
    pub fn has_failed(&self) -> bool {
        self.shared.has_failed.load(Ordering::Acquire)
    }

    /// Returns `true` when fail-fast mode is enabled and a failure has already been recorded.
    pub fn should_stop(&self) -> bool {
        self.fail_fast() && self.has_failed()
    }

    /// Applies the configured secret redactor to `text`.
    pub fn redact(&self, text: &str) -> String {
        self.shared.redactor.sanitize(text)
    }

    /// Returns a cloned point-in-time [`Snapshot`] of the current run state.
    pub async fn snapshot(&self) -> Snapshot {
        self.lock_inner().state.snapshot().clone()
    }

    /// Emits a single [`Event::Tick`] to advance the live clock if the run is still active.
    pub async fn tick(&self) -> RunResult {
        let mut inner = self.lock_inner();
        if inner.state.is_finished() {
            return Ok(());
        }
        let elapsed_ms = inner.now_ms();
        inner.emit_tick(elapsed_ms)
    }

    /// Spawns a lightweight background ticker emitting [`Event::Tick`] every `interval` until
    /// dropped or until the run reaches a terminal state.
    pub fn start_ticking(&self, interval: Duration) -> TickGuard {
        let reporter = self.clone();
        let (stop, mut stop_rx) = watch::channel(false);
        let period = interval.max(Duration::from_millis(50));
        let task = tokio::spawn(async move {
            let mut ticker = time::interval(period);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
            // Skip the immediate first tick so elapsed time advances after the first interval.
            ticker.tick().await;
            loop {
                tokio::select! {
                    biased;
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let mut inner = reporter.lock_inner();
                        if inner.state.is_finished() {
                            break;
                        }
                        let elapsed_ms = inner.now_ms();
                        let _ = inner.emit_tick(elapsed_ms);
                    }
                }
            }
        });
        TickGuard {
            stop,
            task: Some(task),
        }
    }

    /// Executes `action` within a cancellation-safe `job_started` / `job_finished` envelope.
    pub async fn job<T, E: Into<BoxError>>(
        &self,
        job_id: &str,
        action: impl Future<Output = Result<T, E>>,
    ) -> RunResult<T> {
        self.job_attempt_inner(job_id, 1, true, action).await
    }

    /// Executes a single explicit 1-based attempt of `job_id` (`attempt = 1` initial, `>= 2` retry).
    ///
    /// When `mark_failed_on_err` is `false`, a failed attempt still emits `job_finished(failed)`
    /// without tripping [`Self::has_failed`], allowing a subsequent retry to pass cleanly.
    pub async fn job_attempt<T, E: Into<BoxError>>(
        &self,
        job_id: &str,
        attempt: u16,
        mark_failed_on_err: bool,
        action: impl Future<Output = Result<T, E>>,
    ) -> RunResult<T> {
        self.job_attempt_inner(job_id, attempt, mark_failed_on_err, action)
            .await
    }

    /// Executes `work` inside `job_id`, automatically retrying failed attempts according to `policy`.
    pub async fn job_with_retry<T, E, F, Fut>(
        &self,
        job_id: &str,
        policy: &RetryPolicy,
        mut work: F,
    ) -> RunResult<T>
    where
        E: Into<BoxError>,
        F: FnMut(u16) -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        policy.validate()?;
        let mut attempt = 1u16;
        loop {
            match self
                .job_attempt_inner(job_id, attempt, false, work(attempt))
                .await
            {
                Ok(value) => return Ok(value),
                Err(error) => {
                    let kind = classify_error(error.as_ref());
                    if !policy.should_retry(attempt, kind) {
                        self.mark_failed();
                        return Err(error);
                    }
                    let delay = policy.delay_ms(attempt);
                    if delay > 0 {
                        time::sleep(Duration::from_millis(delay)).await;
                    }
                    attempt = attempt.saturating_add(1);
                }
            }
        }
    }

    async fn job_attempt_inner<T, E: Into<BoxError>>(
        &self,
        job_id: &str,
        attempt: u16,
        mark_failed_on_err: bool,
        action: impl Future<Output = Result<T, E>>,
    ) -> RunResult<T> {
        {
            let mut inner = self.lock_inner();
            let at_ms = inner.now_ms();
            inner.emit(Event::JobStarted {
                job_id: job_id.to_owned(),
                at_ms,
                attempt: (attempt > 1).then_some(attempt),
            })?;
        }
        let mut guard = ScopeGuard::new(self, ActiveScope::Job { job_id });
        let outcome = action.await.map_err(Into::into);
        guard.disarm();
        let (status, kind) = match &outcome {
            Ok(_) => (TerminalStatus::Passed, None),
            Err(error) => {
                if mark_failed_on_err {
                    self.mark_failed();
                }
                (TerminalStatus::Failed, Some(classify_error(error.as_ref())))
            }
        };
        {
            let mut inner = self.lock_inner();
            let at_ms = inner.now_ms();
            inner.emit(Event::JobFinished {
                job_id: job_id.to_owned(),
                status,
                at_ms,
                kind,
                reason: None,
            })?;
        }
        outcome.map_err(|source| wrap_failure(job_id, None, None, source, &self.shared.redactor))
    }

    /// Executes `action` within a cancellation-safe `case_started` / `case_finished` envelope.
    pub async fn case<T, E: Into<BoxError>>(
        &self,
        job_id: &str,
        case_id: &str,
        title: Option<&str>,
        action: impl Future<Output = Result<T, E>>,
    ) -> RunResult<T> {
        self.case_attempt_inner(job_id, case_id, title, 1, true, action)
            .await
    }

    /// Executes `work` inside `case_id`, automatically retrying failed attempts according to `policy`.
    pub async fn case_with_retry<T, E, F, Fut>(
        &self,
        job_id: &str,
        case_id: &str,
        title: Option<&str>,
        policy: &RetryPolicy,
        mut work: F,
    ) -> RunResult<T>
    where
        E: Into<BoxError>,
        F: FnMut(u16) -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        policy.validate()?;
        let mut attempt = 1u16;
        loop {
            match self
                .case_attempt_inner(job_id, case_id, title, attempt, false, work(attempt))
                .await
            {
                Ok(value) => return Ok(value),
                Err(error) => {
                    let kind = classify_error(error.as_ref());
                    if !policy.should_retry(attempt, kind) {
                        self.mark_failed();
                        return Err(error);
                    }
                    let delay = policy.delay_ms(attempt);
                    if delay > 0 {
                        time::sleep(Duration::from_millis(delay)).await;
                    }
                    attempt = attempt.saturating_add(1);
                }
            }
        }
    }

    async fn case_attempt_inner<T, E: Into<BoxError>>(
        &self,
        job_id: &str,
        case_id: &str,
        title: Option<&str>,
        attempt: u16,
        mark_failed_on_err: bool,
        action: impl Future<Output = Result<T, E>>,
    ) -> RunResult<T> {
        let sanitized_title = title.map(|raw| self.redact(raw));
        {
            let mut inner = self.lock_inner();
            let at_ms = inner.now_ms();
            inner.emit(Event::CaseStarted {
                job_id: job_id.to_owned(),
                case_id: case_id.to_owned(),
                title: sanitized_title,
                at_ms,
                attempt: (attempt > 1).then_some(attempt),
            })?;
        }
        let mut guard = ScopeGuard::new(self, ActiveScope::Case { job_id, case_id });
        let outcome = action.await.map_err(Into::into);
        guard.disarm();
        let (status, kind) = match &outcome {
            Ok(_) => (TerminalStatus::Passed, None),
            Err(error) => {
                if mark_failed_on_err {
                    self.mark_failed();
                }
                (TerminalStatus::Failed, Some(classify_error(error.as_ref())))
            }
        };
        {
            let mut inner = self.lock_inner();
            let at_ms = inner.now_ms();
            inner.emit(Event::CaseFinished {
                job_id: job_id.to_owned(),
                case_id: case_id.to_owned(),
                status,
                at_ms,
                kind,
                reason: None,
            })?;
        }
        outcome.map_err(|source| {
            wrap_failure(job_id, Some(case_id), None, source, &self.shared.redactor)
        })
    }

    /// Executes `action` within a cancellation-safe `step_started` / `step_finished` envelope.
    pub async fn step<T, E: Into<BoxError>>(
        &self,
        job_id: &str,
        case_id: Option<&str>,
        step_id: &str,
        title: Option<&str>,
        action: impl Future<Output = Result<T, E>>,
    ) -> RunResult<T> {
        self.step_attempt_inner(job_id, case_id, step_id, title, 1, true, action)
            .await
    }

    /// Executes `work` inside `step_id`, automatically retrying failed attempts according to `policy`.
    pub async fn step_with_retry<T, E, F, Fut>(
        &self,
        job_id: &str,
        case_id: Option<&str>,
        step_id: &str,
        title: Option<&str>,
        policy: &RetryPolicy,
        mut work: F,
    ) -> RunResult<T>
    where
        E: Into<BoxError>,
        F: FnMut(u16) -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        policy.validate()?;
        let mut attempt = 1u16;
        loop {
            match self
                .step_attempt_inner(
                    job_id,
                    case_id,
                    step_id,
                    title,
                    attempt,
                    false,
                    work(attempt),
                )
                .await
            {
                Ok(value) => return Ok(value),
                Err(error) => {
                    let kind = classify_error(error.as_ref());
                    if !policy.should_retry(attempt, kind) {
                        self.mark_failed();
                        return Err(error);
                    }
                    let delay = policy.delay_ms(attempt);
                    if delay > 0 {
                        time::sleep(Duration::from_millis(delay)).await;
                    }
                    attempt = attempt.saturating_add(1);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn step_attempt_inner<T, E: Into<BoxError>>(
        &self,
        job_id: &str,
        case_id: Option<&str>,
        step_id: &str,
        title: Option<&str>,
        attempt: u16,
        mark_failed_on_err: bool,
        action: impl Future<Output = Result<T, E>>,
    ) -> RunResult<T> {
        let sanitized_title = title.map(|raw| self.redact(raw));
        {
            let mut inner = self.lock_inner();
            let at_ms = inner.now_ms();
            inner.emit(Event::StepStarted {
                job_id: job_id.to_owned(),
                case_id: case_id.map(str::to_owned),
                step_id: step_id.to_owned(),
                title: sanitized_title,
                at_ms,
                attempt: (attempt > 1).then_some(attempt),
            })?;
        }
        let mut guard = ScopeGuard::new(
            self,
            ActiveScope::Step {
                job_id,
                case_id,
                step_id,
            },
        );
        let outcome = action.await.map_err(Into::into);
        guard.disarm();
        let (status, kind) = match &outcome {
            Ok(_) => (TerminalStatus::Passed, None),
            Err(error) => {
                if mark_failed_on_err {
                    self.mark_failed();
                }
                (TerminalStatus::Failed, Some(classify_error(error.as_ref())))
            }
        };
        {
            let mut inner = self.lock_inner();
            let at_ms = inner.now_ms();
            inner.emit(Event::StepFinished {
                job_id: job_id.to_owned(),
                case_id: case_id.map(str::to_owned),
                step_id: step_id.to_owned(),
                status,
                at_ms,
                kind,
                reason: None,
            })?;
        }
        outcome.map_err(|source| {
            wrap_failure(
                job_id,
                case_id,
                Some(step_id),
                source,
                &self.shared.redactor,
            )
        })
    }

    /// Marks `job_id` as skipped.
    pub async fn skip_job(&self, job_id: &str) -> RunResult {
        self.skip_job_inner(job_id, None).await
    }

    /// Marks `job_id` as skipped with a structured [`SkipReason`].
    pub async fn skip_job_with_reason(&self, job_id: &str, reason: SkipReason) -> RunResult {
        self.skip_job_inner(job_id, Some(reason)).await
    }

    async fn skip_job_inner(&self, job_id: &str, reason: Option<SkipReason>) -> RunResult {
        let mut inner = self.lock_inner();
        let at_ms = inner.now_ms();
        inner.emit(Event::JobFinished {
            job_id: job_id.to_owned(),
            status: TerminalStatus::Skipped,
            at_ms,
            kind: None,
            reason,
        })
    }

    /// Marks `case_id` inside `job_id` as skipped.
    pub async fn skip_case(&self, job_id: &str, case_id: &str) -> RunResult {
        self.skip_case_inner(job_id, case_id, None).await
    }

    /// Marks `case_id` inside `job_id` as skipped with a structured [`SkipReason`].
    pub async fn skip_case_with_reason(
        &self,
        job_id: &str,
        case_id: &str,
        reason: SkipReason,
    ) -> RunResult {
        self.skip_case_inner(job_id, case_id, Some(reason)).await
    }

    async fn skip_case_inner(
        &self,
        job_id: &str,
        case_id: &str,
        reason: Option<SkipReason>,
    ) -> RunResult {
        let mut inner = self.lock_inner();
        let at_ms = inner.now_ms();
        inner.emit(Event::CaseFinished {
            job_id: job_id.to_owned(),
            case_id: case_id.to_owned(),
            status: TerminalStatus::Skipped,
            at_ms,
            kind: None,
            reason,
        })
    }

    /// Marks `step_id` as skipped with an optional structured [`SkipReason`].
    pub async fn skip_step_with_reason(
        &self,
        job_id: &str,
        case_id: Option<&str>,
        step_id: &str,
        reason: SkipReason,
    ) -> RunResult {
        let mut inner = self.lock_inner();
        let at_ms = inner.now_ms();
        inner.emit(Event::StepFinished {
            job_id: job_id.to_owned(),
            case_id: case_id.map(str::to_owned),
            step_id: step_id.to_owned(),
            status: TerminalStatus::Skipped,
            at_ms,
            kind: None,
            reason: Some(reason),
        })
    }

    /// Attaches validated relative evidence metadata (such as a screenshot or diff) to a job,
    /// case, or step, redacting the label with the configured [`Redactor`].
    pub async fn attach(
        &self,
        job_id: &str,
        case_id: Option<&str>,
        step_id: Option<&str>,
        label: &str,
        mime_type: &str,
        path: &str,
    ) -> RunResult {
        let sanitized_label = self.redact(label);
        let mut inner = self.lock_inner();
        let at_ms = inner.now_ms();
        inner.emit(Event::AttachmentAdded {
            job_id: job_id.to_owned(),
            case_id: case_id.map(str::to_owned),
            step_id: step_id.map(str::to_owned),
            label: sanitized_label,
            mime_type: mime_type.to_owned(),
            path: path.to_owned(),
            at_ms,
        })
    }

    /// Finalizes the run, flushes and closes the IPC writer task, and returns the terminal [`Snapshot`].
    pub async fn finish(&self, passed: bool) -> RunResult<Snapshot> {
        let outcome = if passed {
            RunOutcome::Passed
        } else {
            RunOutcome::Failed
        };
        self.finish_with_outcome(outcome).await
    }

    /// Finalizes the run as [`RunOutcome::Cancelled`], flushes IPC, and returns the terminal [`Snapshot`].
    pub async fn finish_cancelled(&self) -> RunResult<Snapshot> {
        self.finish_with_outcome(RunOutcome::Cancelled).await
    }

    async fn finish_with_outcome(&self, status: RunOutcome) -> RunResult<Snapshot> {
        let (wire_tx, writer_task, snapshot) = {
            let mut inner = self.lock_inner();
            if !inner.state.is_finished() {
                let elapsed_ms = inner.now_ms();
                inner.emit(Event::RunFinished { status, elapsed_ms })?;
            }
            (
                inner.wire_tx.take(),
                inner.writer_task.take(),
                inner.state.snapshot().clone(),
            )
        };
        drop(wire_tx);
        if let Some(task) = writer_task {
            let _ = timeout(WRITER_DRAIN_TIMEOUT, task).await;
        }
        Ok(snapshot)
    }
}

async fn run_wire_writer(mut stream: transport::Stream, mut rx: mpsc::Receiver<String>) {
    while let Some(line) = rx.recv().await {
        match timeout(SOCKET_IO_TIMEOUT, stream.write_all(line.as_bytes())).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                eprintln!(
                    "[pipeline-reporter] Event channel closed ({error}); tests and cleanup will continue."
                );
                return;
            }
            Err(_) => {
                eprintln!(
                    "[pipeline-reporter] Event channel closed (timed out writing to pipeline IPC endpoint); tests and cleanup will continue."
                );
                return;
            }
        }
    }
    let _ = timeout(SOCKET_IO_TIMEOUT, stream.flush()).await;
    let _ = timeout(SOCKET_IO_TIMEOUT, stream.shutdown()).await;
}

#[cfg(unix)]
mod transport {
    use std::path::Path;

    use tokio::{net::UnixStream, time::timeout};

    use super::SOCKET_IO_TIMEOUT;
    use crate::error::BoxError;

    pub(super) type Stream = UnixStream;

    pub(super) async fn connect(path: &Path) -> Result<Stream, BoxError> {
        timeout(SOCKET_IO_TIMEOUT, UnixStream::connect(path))
            .await
            .map_err(|_| "timed out connecting to pipeline IPC socket")?
            .map_err(Into::into)
    }
}

#[cfg(windows)]
mod transport {
    use std::{
        path::Path,
        time::{Duration, Instant},
    };

    use tokio::{
        net::windows::named_pipe::{ClientOptions, NamedPipeClient},
        time,
    };

    use super::SOCKET_IO_TIMEOUT;
    use crate::error::BoxError;

    const ERROR_PIPE_BUSY: i32 = 231;

    pub(super) type Stream = NamedPipeClient;

    pub(super) async fn connect(path: &Path) -> Result<Stream, BoxError> {
        let deadline = Instant::now() + SOCKET_IO_TIMEOUT;
        loop {
            match ClientOptions::new().open(path) {
                Ok(client) => return Ok(client),
                Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                    if Instant::now() >= deadline {
                        return Err("timed out connecting to pipeline IPC named pipe".into());
                    }
                    time::sleep(Duration::from_millis(10)).await;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod transport {
    use std::{io, path::Path};

    use crate::error::BoxError;

    pub(super) type Stream = tokio::io::Sink;

    pub(super) async fn connect(_path: &Path) -> Result<Stream, BoxError> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "IPC event transport is only supported on Unix and Windows platforms",
        )
        .into())
    }
}

#[cfg(test)]
mod tests;
