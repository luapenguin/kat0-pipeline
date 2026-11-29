// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded workflow execution queue (`MAX_QUEUED_RUNS`), overlap enforcement (`forbid`, `allow`,
//! `cancel_previous`), subprocess dispatcher with process-group isolation, and graceful drain.

use std::{
    collections::BTreeMap,
    future::Future,
    io::Write as _,
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use kat0_pipeline_engine::OverlapPolicy;
use tempfile::NamedTempFile;
use tokio::{
    process::Command,
    sync::{Semaphore, mpsc, watch},
    task::JoinSet,
};

use crate::error::DaemonError;

/// Request submitted to [`RunQueue`] by a cron tick or verified webhook trigger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunRequest {
    /// Logical key used to enforce [`OverlapPolicy`] (e.g., cron schedule key or workflow key).
    pub run_key: String,
    /// Path to the workflow file to execute.
    pub workflow_path: PathBuf,
    /// Trigger label recorded in `history.db` (`"cron"`, `"webhook:github"`, etc.).
    pub trigger: String,
    /// Bounded `event.*` context fields forwarded via a private `--event-file`.
    pub event_fields: BTreeMap<String, String>,
    /// Concurrency policy for overlapping runs sharing [`Self::run_key`].
    pub overlap: OverlapPolicy,
}

/// Result of attempting to enqueue a [`RunRequest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnqueueOutcome {
    /// Request accepted into the bounded execution queue.
    Queued,
    /// Request skipped because an active run with the same key is in progress and
    /// `overlap == OverlapPolicy::Forbid`.
    SkippedOverlap,
}

/// Pluggable executor backend invoked by [`RunQueue`] workers.
pub trait RunDispatcher: Send + Sync + 'static {
    /// Executes a single triggered workflow run until completion or cancellation via `cancel`.
    fn dispatch(
        &self,
        request: RunRequest,
        cancel: watch::Receiver<bool>,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>>;
}

/// Default production dispatcher invoking `kat0-pipeline exec` in an isolated process group.
#[derive(Clone, Debug)]
pub struct CliRunDispatcher {
    /// Path to the `kat0-pipeline` binary.
    pub cli_bin: PathBuf,
    /// SQLite history database passed via `--history-db`.
    pub history_db: PathBuf,
    /// Optional encrypted vault path passed via `--vault`.
    pub vault_path: Option<PathBuf>,
    /// Optional report root passed via `--report-dir`.
    pub report_root: Option<PathBuf>,
    /// Graceful termination wait before sending `SIGKILL`.
    pub shutdown_grace: Duration,
}

impl RunDispatcher for CliRunDispatcher {
    fn dispatch(
        &self,
        request: RunRequest,
        cancel: watch::Receiver<bool>,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>> {
        Box::pin(async move {
            let mut event_file = write_private_event_file(&request.event_fields)?;
            let mut cmd = Command::new(&self.cli_bin);
            cmd.arg("exec")
                .arg("--ui")
                .arg("terminal")
                .arg("--no-html")
                .arg("--history-db")
                .arg(&self.history_db)
                .arg("--trigger")
                .arg(&request.trigger)
                .arg("--event-file")
                .arg(event_file.path());
            if let Some(vault) = &self.vault_path {
                cmd.arg("--vault").arg(vault);
            }
            if let Some(root) = &self.report_root {
                cmd.arg("--report-dir").arg(root);
            }
            cmd.arg(&request.workflow_path);
            cmd.kill_on_drop(true);
            #[cfg(unix)]
            cmd.process_group(0);

            let mut child = cmd.spawn().map_err(|err| {
                format!(
                    "Failed to spawn {} for {}: {err}",
                    self.cli_bin.display(),
                    request.workflow_path.display()
                )
            })?;
            let child_pid = child.id();

            let mut cancel_rx = cancel;
            let status = tokio::select! {
                res = child.wait() => {
                    res.map_err(|err| format!("Failed waiting for child workflow: {err}"))?
                }
                _ = wait_cancelled(&mut cancel_rx) => {
                    terminate_child(&mut child, child_pid, self.shutdown_grace).await
                }
            };

            // Explicitly keep temp file alive until child exits.
            let _ = event_file.flush();
            drop(event_file);

            if status.success() {
                Ok(())
            } else {
                Err(format!(
                    "Workflow {} exited with status {status}",
                    request.workflow_path.display()
                ))
            }
        })
    }
}

fn write_private_event_file(fields: &BTreeMap<String, String>) -> Result<NamedTempFile, String> {
    let mut file = NamedTempFile::new()
        .map_err(|err| format!("Failed to create temporary event file: {err}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(0o600));
    }
    let payload = serde_json::to_vec(fields)
        .map_err(|err| format!("Failed to serialize event fields: {err}"))?;
    file.write_all(&payload)
        .map_err(|err| format!("Failed to write event file: {err}"))?;
    file.flush()
        .map_err(|err| format!("Failed to flush event file: {err}"))?;
    Ok(file)
}

async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

async fn terminate_child(
    child: &mut tokio::process::Child,
    child_pid: Option<u32>,
    grace: Duration,
) -> std::process::ExitStatus {
    #[cfg(unix)]
    if let Some(pid) = child_pid
        && let Ok(raw) = i32::try_from(pid)
        && let Some(pgid) = rustix::process::Pid::from_raw(raw)
    {
        let _ = rustix::process::kill_process_group(pgid, rustix::process::Signal::TERM);
    }
    #[cfg(not(unix))]
    {
        let _ = child_pid;
    }

    match tokio::time::timeout(grace, child.wait()).await {
        Ok(Ok(status)) => status,
        _ => {
            #[cfg(unix)]
            if let Some(pid) = child_pid
                && let Ok(raw) = i32::try_from(pid)
                && let Some(pgid) = rustix::process::Pid::from_raw(raw)
            {
                let _ = rustix::process::kill_process_group(pgid, rustix::process::Signal::KILL);
            }
            let _ = child.kill().await;
            child.wait().await.unwrap_or_default()
        }
    }
}

struct ActiveRunEntry {
    id: u64,
    cancel_tx: watch::Sender<bool>,
}

struct QueuedItem {
    id: u64,
    request: RunRequest,
    cancel_rx: watch::Receiver<bool>,
}

/// Bounded run queue with backpressure, concurrency control, overlap policies, and graceful
/// shutdown draining.
pub struct RunQueue {
    tx: Mutex<Option<mpsc::Sender<QueuedItem>>>,
    queued_count: Arc<AtomicUsize>,
    next_id: AtomicU64,
    active_by_key: Arc<Mutex<BTreeMap<String, Vec<ActiveRunEntry>>>>,
    worker_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl RunQueue {
    /// Spawns a bounded execution queue backed by `dispatcher`.
    pub fn start(
        max_queued: usize,
        max_concurrent: usize,
        dispatcher: Arc<dyn RunDispatcher>,
    ) -> Self {
        let (tx, mut rx) = mpsc::channel::<QueuedItem>(max_queued.max(1));
        let queued_count = Arc::new(AtomicUsize::new(0));
        let active_by_key: Arc<Mutex<BTreeMap<String, Vec<ActiveRunEntry>>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let semaphore = Arc::new(Semaphore::new(max_concurrent.max(1)));

        let queued_clone = Arc::clone(&queued_count);
        let active_clone = Arc::clone(&active_by_key);

        let worker_handle = tokio::spawn(async move {
            let mut tasks: JoinSet<()> = JoinSet::new();
            while let Some(item) = rx.recv().await {
                queued_clone.fetch_sub(1, Ordering::Relaxed);
                let Ok(permit) = Arc::clone(&semaphore).acquire_owned().await else {
                    break;
                };
                let dispatcher = Arc::clone(&dispatcher);
                let active_map = Arc::clone(&active_clone);
                let run_key = item.request.run_key.clone();
                let run_id = item.id;
                let cancel_rx = item.cancel_rx;

                tasks.spawn(async move {
                    let _permit = permit;
                    if !*cancel_rx.borrow() {
                        let res = dispatcher.dispatch(item.request, cancel_rx).await;
                        if let Err(err) = res {
                            tracing::warn!(run_id, run_key = %run_key, error = %err, "dispatched workflow run failed");
                        }
                    }
                    remove_active_entry(&active_map, &run_key, run_id);
                });
            }
            while tasks.join_next().await.is_some() {}
        });

        Self {
            tx: Mutex::new(Some(tx)),
            queued_count,
            next_id: AtomicU64::new(1),
            active_by_key,
            worker_handle: Mutex::new(Some(worker_handle)),
        }
    }

    /// Returns the number of requests currently waiting in the queue.
    pub fn queued_len(&self) -> usize {
        self.queued_count.load(Ordering::Relaxed)
    }

    /// Returns the number of currently active (queued or running) entries across all keys.
    pub fn active_count(&self) -> usize {
        self.active_by_key
            .lock()
            .map(|map| map.values().map(Vec::len).sum())
            .unwrap_or(0)
    }

    /// Attempts to enqueue `request` while enforcing [`OverlapPolicy`] and bounded backpressure.
    pub fn try_enqueue(&self, request: RunRequest) -> Result<EnqueueOutcome, DaemonError> {
        let sender = {
            let guard = self
                .tx
                .lock()
                .map_err(|_| DaemonError::Internal("RunQueue sender lock poisoned".to_owned()))?;
            let Some(tx) = guard.as_ref() else {
                return Err(DaemonError::QueueFull(
                    "Daemon is shutting down and no longer accepting runs".to_owned(),
                ));
            };
            tx.clone()
        };

        let run_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (cancel_tx, cancel_rx) = watch::channel(false);

        {
            let mut active = self.active_by_key.lock().map_err(|_| {
                DaemonError::Internal("RunQueue active tracking lock poisoned".to_owned())
            })?;
            let entries = active.entry(request.run_key.clone()).or_default();
            match request.overlap {
                OverlapPolicy::Forbid => {
                    if !entries.is_empty() {
                        return Ok(EnqueueOutcome::SkippedOverlap);
                    }
                }
                OverlapPolicy::CancelPrevious => {
                    for existing in entries.iter() {
                        let _ = existing.cancel_tx.send(true);
                    }
                }
                OverlapPolicy::Allow => {}
            }
            entries.push(ActiveRunEntry {
                id: run_id,
                cancel_tx,
            });
        }

        let run_key = request.run_key.clone();
        match sender.try_send(QueuedItem {
            id: run_id,
            request,
            cancel_rx,
        }) {
            Ok(()) => {
                self.queued_count.fetch_add(1, Ordering::Relaxed);
                Ok(EnqueueOutcome::Queued)
            }
            Err(_) => {
                remove_active_entry(&self.active_by_key, &run_key, run_id);
                Err(DaemonError::QueueFull(
                    "Execution queue is full; retry later".to_owned(),
                ))
            }
        }
    }

    /// Closes the queue to new work and waits up to `grace` for active runs to finish. If runs
    /// remain after `grace`, cancels them and waits briefly for cleanup.
    pub async fn drain(&self, grace: Duration) {
        if let Ok(mut guard) = self.tx.lock() {
            let _ = guard.take();
        }
        let handle = self
            .worker_handle
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());

        let Some(mut handle) = handle else {
            return;
        };

        if tokio::time::timeout(grace, &mut handle).await.is_err() {
            // Grace period expired: cancel all active runs and wait briefly for exit.
            if let Ok(active) = self.active_by_key.lock() {
                for entries in active.values() {
                    for entry in entries {
                        let _ = entry.cancel_tx.send(true);
                    }
                }
            }
            let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
        }
    }
}

fn remove_active_entry(
    active_by_key: &Mutex<BTreeMap<String, Vec<ActiveRunEntry>>>,
    run_key: &str,
    run_id: u64,
) {
    if let Ok(mut map) = active_by_key.lock() {
        let should_remove = if let Some(entries) = map.get_mut(run_key) {
            entries.retain(|entry| entry.id != run_id);
            entries.is_empty()
        } else {
            false
        };
        if should_remove {
            map.remove(run_key);
        }
    }
}
