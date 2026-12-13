// SPDX-License-Identifier: AGPL-3.0-only

//! Thread-safe, clonable NDJSON v3 event emitter over private local IPC endpoints.
//!
//! Connects over Unix domain sockets on Unix platforms and local-only Named Pipes on Windows,
//! decoupling socket I/O from the in-memory reducer lock via a dedicated background writer task.

use std::{
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use kat0_pipeline_protocol::{
    model::{Definition, Snapshot},
    v3::{Event, RunState, SCHEMA_VERSION, encode_line},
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

use crate::{error::RunResult, redact::Redactor};

mod builder;
mod events;

#[cfg(test)]
mod tests;

pub use builder::ReporterBuilder;

/// Environment variable set by the pipeline orchestrator pointing to the NDJSON v3 IPC endpoint.
pub const EVENTS_SOCK_ENV: &str = "KAT0_PIPELINE_EVENTS_SOCK";
/// Environment variable set by `kat0-pipeline run --fail-fast` to request stopping on first failure.
pub const FAIL_FAST_ENV: &str = "KAT0_PIPELINE_FAIL_FAST";
/// Environment variable set by `kat0-pipeline run --shard <K/N>` to partition test items deterministically.
pub const SHARD_ENV: &str = "KAT0_PIPELINE_SHARD";
/// Environment variable set by `kat0-pipeline run --rerun-failed <SNAPSHOT>` pointing to a JSON [`kat0_pipeline_engine::RerunSelection`] file.
pub const SELECTION_FILE_ENV: &str = "KAT0_PIPELINE_SELECTION_FILE";
const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(2);
pub(super) const WRITER_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const WIRE_CHANNEL_CAPACITY: usize = 1_024;

pub(super) struct ReporterInner {
    started: Instant,
    pub(super) state: RunState,
    pub(super) wire_tx: Option<mpsc::Sender<String>>,
    pub(super) writer_task: Option<JoinHandle<()>>,
    warned_ipc: bool,
}

impl ReporterInner {
    pub(super) fn now_ms(&self) -> u64 {
        let elapsed = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        elapsed.max(self.state.snapshot().elapsed_ms)
    }

    pub(super) fn emit(&mut self, event: Event) -> RunResult {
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

pub(super) struct ReporterShared {
    orchestrated: bool,
    fail_fast: bool,
    has_failed: AtomicBool,
    pub(super) redactor: Redactor,
    inner: Mutex<ReporterInner>,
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
    pub(super) shared: Arc<ReporterShared>,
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

    pub(super) async fn start_configured(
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

    pub(super) fn lock_inner(&self) -> MutexGuard<'_, ReporterInner> {
        self.shared
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn mark_failed(&self) {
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
