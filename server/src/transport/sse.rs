// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    convert::Infallible,
    path::Path,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};

use axum::{
    http::{StatusCode, header},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
};
use futures_util::stream;
use kat0_pipeline_protocol::model::Snapshot;
use tokio::{
    sync::watch,
    time::{self, MissedTickBehavior},
};

use crate::{transport::http::ShutdownSignal, wire};

pub(crate) const MAX_CLIENTS: usize = 8;
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(15);
const FILE_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Lazily serialized snapshot payload shared across live HTTP and SSE consumers so each
/// snapshot transition is encoded to JSON at most once—only when a client actually reads it.
#[derive(Clone, Debug)]
pub(crate) struct PublishedSnapshot {
    snapshot: Arc<Snapshot>,
    json: Arc<OnceLock<Option<Arc<str>>>>,
}

impl PublishedSnapshot {
    pub(crate) fn new(snapshot: Arc<Snapshot>) -> Self {
        Self {
            snapshot,
            json: Arc::new(OnceLock::new()),
        }
    }

    pub(crate) fn json(&self) -> Option<&str> {
        self.json
            .get_or_init(|| match serde_json::to_string(self.snapshot.as_ref()) {
                Ok(encoded) => Some(Arc::from(encoded)),
                Err(err) => {
                    eprintln!("[kat0-pipeline] warning: failed to serialize live snapshot: {err}");
                    None
                }
            })
            .as_deref()
    }

    pub(crate) fn is_terminal(&self) -> bool {
        self.snapshot.status.is_terminal()
    }
}

/// Returns `true` when `candidate` shares `initial`'s definition or is a monotonic dynamic
/// expansion of it (e.g. `GraphExpanded` adding `origin: dynamic` jobs).
pub(crate) fn is_compatible_snapshot(initial: &Snapshot, candidate: &Snapshot) -> bool {
    initial
        .definition()
        .is_monotonic_extension(candidate.definition())
}

#[derive(Clone, Default)]
pub(crate) struct ClientPool(Arc<AtomicUsize>);

impl ClientPool {
    pub(crate) fn try_acquire(&self) -> Option<ClientGuard> {
        let mut current = self.0.load(Ordering::Acquire);
        loop {
            if current >= MAX_CLIENTS {
                return None;
            }
            match self.0.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(ClientGuard {
                        active: Arc::clone(&self.0),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

pub(crate) struct ClientGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for ClientGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn event_for(published: &PublishedSnapshot) -> Option<Event> {
    published.json().map(|json| Event::default().data(json))
}

fn no_store_sse<S>(stream: S) -> Response
where
    S: futures_util::Stream<Item = Result<Event, Infallible>> + Send + 'static,
{
    let sse = Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(KEEP_ALIVE_INTERVAL)
            .text("keep-alive"),
    );
    ([(header::CACHE_CONTROL, "no-store")], sse).into_response()
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    ino: u64,
}

async fn file_change_stamp(path: &Path) -> Option<FileStamp> {
    let meta = tokio::fs::metadata(path).await.ok()?;
    #[cfg(unix)]
    let ino = {
        use std::os::unix::fs::MetadataExt as _;
        meta.ino()
    };
    Some(FileStamp {
        len: meta.len(),
        modified: meta.modified().ok(),
        #[cfg(unix)]
        ino,
    })
}

/// Spawns a single shared file-polling task backing all SSE subscribers of `serve <file>`.
///
/// Pre-filters unchanged files via metadata (`len`, `modified`, and `ino` on Unix) so idle ticks
/// avoid reading or decoding disk, stores `last` as `Arc<Snapshot>` without deep clones, and exits
/// cleanly when `shutdown` triggers.
pub(crate) fn spawn_file_poller(
    path: Arc<Path>,
    initial: Arc<Snapshot>,
    mut shutdown: ShutdownSignal,
) -> watch::Receiver<PublishedSnapshot> {
    let (tx, rx) = watch::channel(PublishedSnapshot::new(Arc::clone(&initial)));
    tokio::spawn(async move {
        let mut last = Arc::clone(&initial);
        let mut last_stamp: Option<FileStamp> = None;
        let mut ticker = time::interval(FILE_POLL_INTERVAL);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                () = shutdown.triggered() => break,
                _ = ticker.tick() => {
                    let current_stamp = file_change_stamp(&path).await;
                    if current_stamp.is_some() && current_stamp == last_stamp {
                        continue;
                    }
                    if let Ok(next) = wire::read(&path).await {
                        last_stamp = current_stamp;
                        if is_compatible_snapshot(&initial, &next) && *last != next {
                            let next = Arc::new(next);
                            last = Arc::clone(&next);
                            if tx.send(PublishedSnapshot::new(next)).is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });
    rx
}

/// Streams pre-serialized snapshots from a shared `watch` channel.
///
/// - Returns `204 No Content` if shutdown has already started (stops EventSource reconnects).
/// - Returns `503 Service Unavailable` if `MAX_CLIENTS` are already connected.
/// - Emits the current snapshot immediately; closes right after delivering a terminal snapshot
///   or when `shutdown` triggers.
pub(crate) fn watch_events(
    mut updates: watch::Receiver<PublishedSnapshot>,
    shutdown: ShutdownSignal,
    clients: &ClientPool,
) -> Response {
    if shutdown.is_triggered() {
        return (
            [(header::CACHE_CONTROL, "no-store")],
            StatusCode::NO_CONTENT,
        )
            .into_response();
    }
    let Some(guard) = clients.try_acquire() else {
        return (
            [(header::CACHE_CONTROL, "no-store")],
            StatusCode::SERVICE_UNAVAILABLE,
        )
            .into_response();
    };

    // Mark current value seen and emit it as the first frame.
    let initial = updates.borrow_and_update().clone();
    let stream = stream::unfold(
        (Some(initial), updates, shutdown, guard, false),
        |(mut pending, mut updates, mut shutdown, guard, mut done)| async move {
            loop {
                if done {
                    return None;
                }
                if let Some(published) = pending.take() {
                    let terminal = published.is_terminal();
                    if let Some(event) = event_for(&published) {
                        return Some((Ok(event), (None, updates, shutdown, guard, terminal)));
                    }
                    done = terminal;
                    continue;
                }
                tokio::select! {
                    biased;
                    () = shutdown.triggered() => return None,
                    changed = updates.changed() => {
                        if changed.is_err() {
                            return None;
                        }
                        let published = updates.borrow_and_update().clone();
                        let terminal = published.is_terminal();
                        if let Some(event) = event_for(&published) {
                            return Some((Ok(event), (None, updates, shutdown, guard, terminal)));
                        }
                        done = terminal;
                    }
                }
            }
        },
    );
    no_store_sse(stream)
}

#[cfg(test)]
mod tests {
    use kat0_pipeline_protocol::model::{Column, Definition, Job, JobOrigin};

    use super::*;

    #[test]
    fn published_snapshot_serializes_lazily_and_shares_cached_json_across_clones() {
        let snap = Snapshot::new(Definition {
            title: "Lazy SSE".into(),
            description: String::new(),
            columns: vec![Column {
                title: "Verify".into(),
                jobs: vec![Job {
                    id: "build".into(),
                    title: "Build".into(),
                    is_test: false,
                    dependencies: vec![],
                    steps: vec![],
                    cases: vec![],
                    matrix_group: None,
                    matrix_values: Default::default(),
                    origin: JobOrigin::Static,
                }],
            }],
        })
        .unwrap();

        let published = PublishedSnapshot::new(Arc::new(snap));
        assert!(
            published.json.get().is_none(),
            "PublishedSnapshot::new must defer serde_json::to_string until first reader"
        );
        let cloned = published.clone();
        let first = published.json().expect("valid snapshot must serialize");
        assert!(first.contains("\"Lazy SSE\""));
        assert!(
            cloned.json.get().is_some(),
            "clones must share the same initialized OnceLock JSON payload"
        );
        assert_eq!(cloned.json(), Some(first));
    }

    #[tokio::test]
    async fn file_poller_skips_unchanged_metadata_and_publishes_on_atomic_update() {
        let dir = tempfile::tempdir().unwrap();
        let snap_path = dir.path().join("snapshot.json");
        let make_snap = |elapsed_ms: u64| {
            let mut snap = Snapshot::new(Definition {
                title: "Poller Test".into(),
                description: String::new(),
                columns: vec![Column {
                    title: "Stage".into(),
                    jobs: vec![Job {
                        id: "build".into(),
                        title: "Build".into(),
                        is_test: false,
                        dependencies: vec![],
                        steps: vec![],
                        cases: vec![],
                        matrix_group: None,
                        matrix_values: Default::default(),
                        origin: JobOrigin::Static,
                    }],
                }],
            })
            .unwrap();
            snap.elapsed_ms = elapsed_ms;
            snap
        };

        let initial = Arc::new(make_snap(10));
        let encoded_initial = kat0_pipeline_protocol::v2::encode(&initial).unwrap();
        std::fs::write(&snap_path, &encoded_initial).unwrap();

        let (stop_tx, stop_rx) = watch::channel(false);
        let shutdown = ShutdownSignal::from_receiver(stop_rx);
        let mut rx = spawn_file_poller(
            Arc::from(snap_path.as_path()),
            Arc::clone(&initial),
            shutdown,
        );

        // Wait >2 poll ticks with no file change: metadata stamp matches and no spurious updates fire.
        tokio::time::sleep(Duration::from_millis(260)).await;
        assert!(
            !rx.has_changed().unwrap(),
            "unchanged snapshot file must not publish spurious updates"
        );

        // Atomically replace snapshot file (new inode + new content): poller detects and publishes.
        let updated = make_snap(42);
        let encoded_updated = kat0_pipeline_protocol::v2::encode(&updated).unwrap();
        let tmp_path = dir.path().join("snapshot.tmp");
        std::fs::write(&tmp_path, &encoded_updated).unwrap();
        std::fs::rename(&tmp_path, &snap_path).unwrap();

        tokio::time::timeout(Duration::from_secs(2), rx.changed())
            .await
            .expect("poller must publish after atomic file replacement")
            .unwrap();
        let observed = rx.borrow().json().unwrap().to_owned();
        assert!(observed.contains("\"elapsed_ms\":42"), "got: {observed}");

        let _ = stop_tx.send(true);
    }
}
