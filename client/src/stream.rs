// SPDX-License-Identifier: AGPL-3.0-only

use std::{cell::Cell, rc::Rc};

use gloo_net::http::Request;
use kat0_pipeline_protocol::model::Snapshot;
use leptos::{prelude::*, task::spawn_local};
use wasm_bindgen::{JsCast, closure::Closure};
use web_sys::{Event, EventSource, MessageEvent};

/// RAII handle owning the browser `EventSource` and its JS callbacks.
/// Dropping the handle detaches handlers and closes the stream without leaking closures.
pub(crate) struct LiveStream {
    source: EventSource,
    _on_message: Closure<dyn FnMut(MessageEvent)>,
    _on_error: Closure<dyn FnMut(Event)>,
}

impl Drop for LiveStream {
    fn drop(&mut self) {
        self.source.set_onmessage(None);
        self.source.set_onerror(None);
        self.source.close();
    }
}

/// RAII guard ensuring the single-flight `/snapshot` resync flag is always cleared when the
/// async fetch completes, fails, or is dropped.
struct ResyncInFlightGuard {
    in_flight: Rc<Cell<bool>>,
}

impl Drop for ResyncInFlightGuard {
    fn drop(&mut self) {
        self.in_flight.set(false);
    }
}

/// Attempts to claim the single-flight `/snapshot` resync slot.
///
/// Returns `None` if a resync request is already in flight so bursts of `EventSource.onerror`
/// collapse into at most one concurrent `/snapshot` fetch.
fn try_acquire_resync(in_flight: &Rc<Cell<bool>>) -> Option<ResyncInFlightGuard> {
    if in_flight.replace(true) {
        None
    } else {
        Some(ResyncInFlightGuard {
            in_flight: Rc::clone(in_flight),
        })
    }
}

/// Pure acceptance rule deciding whether a fetched `/snapshot` response (`next`) may replace
/// `current` without regressing live state or overwriting a terminal snapshot.
///
/// Rejects `next` when:
/// - `generation` advanced while the `/snapshot` request was in flight,
/// - `current` is already in a terminal status (`Passed`, `Failed`, `Cancelled`), or
/// - `next.elapsed_ms < current.elapsed_ms` without transitioning into a terminal status.
fn should_apply_resync(
    request_generation: u64,
    current_generation: u64,
    current: &Snapshot,
    next: &Snapshot,
) -> bool {
    if current_generation != request_generation {
        return false;
    }
    if current.status.is_terminal() {
        return false;
    }
    if next.elapsed_ms < current.elapsed_ms && !next.status.is_terminal() {
        return false;
    }
    true
}

fn bump_generation(generation: &Cell<u64>) {
    generation.set(generation.get().wrapping_add(1));
}

pub(crate) fn connect(
    snapshot: RwSignal<Snapshot>,
    disconnected: RwSignal<bool>,
) -> Option<LiveStream> {
    let generation = Rc::new(Cell::new(0u64));
    let resync_in_flight = Rc::new(Cell::new(false));

    let Ok(source) = EventSource::new("/events") else {
        disconnected.set(true);
        if let Some(guard) = try_acquire_resync(&resync_in_flight) {
            let request_generation = generation.get();
            spawn_local(resync_snapshot(
                snapshot,
                disconnected,
                None,
                generation,
                request_generation,
                guard,
            ));
        }
        return None;
    };

    let source_for_message = source.clone();
    let generation_for_message = Rc::clone(&generation);
    let on_message = Closure::wrap(Box::new(move |event: MessageEvent| {
        if snapshot.with_untracked(|run| run.status.is_terminal()) {
            source_for_message.close();
            return;
        }
        let Some(text) = event.data().as_string() else {
            return;
        };
        let Ok(next) = serde_json::from_str::<Snapshot>(&text) else {
            return;
        };
        let finished = next.status.is_terminal();
        bump_generation(&generation_for_message);
        snapshot.set(next);
        disconnected.set(false);
        if finished {
            source_for_message.close();
        }
    }) as Box<dyn FnMut(MessageEvent)>);

    let source_for_error = source.clone();
    let generation_for_error = Rc::clone(&generation);
    let in_flight_for_error = Rc::clone(&resync_in_flight);
    let on_error = Closure::wrap(Box::new(move |_event: Event| {
        if snapshot.with_untracked(|run| run.status.is_terminal()) {
            source_for_error.close();
            return;
        }
        // Distinguish permanent close (e.g. HTTP 204 during shutdown) from transient reconnects,
        // and attempt at most one in-flight /snapshot resync to avoid missing a terminal state.
        let closed = source_for_error.ready_state() == EventSource::CLOSED;
        if !closed {
            disconnected.set(true);
        }
        let Some(guard) = try_acquire_resync(&in_flight_for_error) else {
            return;
        };
        let request_generation = generation_for_error.get();
        spawn_local(resync_snapshot(
            snapshot,
            disconnected,
            Some(source_for_error.clone()),
            Rc::clone(&generation_for_error),
            request_generation,
            guard,
        ));
    }) as Box<dyn FnMut(Event)>);

    source.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
    source.set_onerror(Some(on_error.as_ref().unchecked_ref()));

    Some(LiveStream {
        source,
        _on_message: on_message,
        _on_error: on_error,
    })
}

async fn resync_snapshot(
    snapshot: RwSignal<Snapshot>,
    disconnected: RwSignal<bool>,
    source: Option<EventSource>,
    generation: Rc<Cell<u64>>,
    request_generation: u64,
    _guard: ResyncInFlightGuard,
) {
    let recovered = async {
        let response = Request::get("/snapshot").send().await.ok()?;
        if !response.ok() {
            return None;
        }
        response.json::<Snapshot>().await.ok()
    }
    .await;

    if let Some(next) = recovered {
        let accept = snapshot.with_untracked(|current| {
            should_apply_resync(request_generation, generation.get(), current, &next)
        });
        if !accept {
            return;
        }
        let finished = next.status.is_terminal();
        bump_generation(&generation);
        snapshot.set(next);
        if finished {
            disconnected.set(false);
            if let Some(source) = source {
                source.close();
            }
        } else if source
            .as_ref()
            .is_some_and(|source| source.ready_state() == EventSource::CLOSED)
        {
            disconnected.set(true);
        }
    } else if generation.get() == request_generation
        && !snapshot.with_untracked(|current| current.status.is_terminal())
    {
        disconnected.set(true);
    }
}

#[cfg(test)]
mod tests {
    use kat0_pipeline_protocol::model::{Column, Definition, Job, JobOrigin, Status};

    use super::*;

    fn sample_snapshot(status: Status, elapsed_ms: u64) -> Snapshot {
        let mut snap = Snapshot::new(Definition {
            title: "Resync test".into(),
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
        snap.status = status;
        snap.elapsed_ms = elapsed_ms;
        snap
    }

    #[test]
    fn resync_rejects_stale_generation_terminal_state_and_non_terminal_clock_regression() {
        let running_500 = sample_snapshot(Status::Running, 500);
        let running_400 = sample_snapshot(Status::Running, 400);
        let running_600 = sample_snapshot(Status::Running, 600);
        let passed_450 = sample_snapshot(Status::Passed, 450);
        let passed_600 = sample_snapshot(Status::Passed, 600);
        let failed_700 = sample_snapshot(Status::Failed, 700);
        let cancelled_700 = sample_snapshot(Status::Cancelled, 700);

        // 1. Newer SSE event advanced generation during fetch -> always discard.
        assert!(!should_apply_resync(1, 2, &running_500, &running_600));
        assert!(!should_apply_resync(1, 2, &running_500, &passed_600));

        // 2. Terminal snapshots are never overwritten by a delayed resync response.
        assert!(!should_apply_resync(3, 3, &passed_600, &running_600));
        assert!(!should_apply_resync(3, 3, &failed_700, &passed_600));
        assert!(!should_apply_resync(3, 3, &cancelled_700, &running_600));

        // 3. Lower elapsed_ms without terminal transition is rejected.
        assert!(!should_apply_resync(3, 3, &running_500, &running_400));

        // 4. Terminal transition is accepted even if server elapsed_ms slightly trails a client tick.
        assert!(should_apply_resync(3, 3, &running_500, &passed_450));

        // 5. Same generation with monotonic progress (or equal elapsed_ms) is accepted.
        assert!(should_apply_resync(3, 3, &running_500, &running_500));
        assert!(should_apply_resync(3, 3, &running_500, &running_600));
        assert!(should_apply_resync(3, 3, &running_500, &passed_600));
    }

    #[test]
    fn in_flight_guard_coalesces_concurrent_resyncs_and_releases_on_drop() {
        let in_flight = Rc::new(Cell::new(false));

        let first = try_acquire_resync(&in_flight);
        assert!(first.is_some(), "first resync claim must succeed");
        assert!(in_flight.get());

        // Consecutive onerror while a fetch is still active produces zero additional requests.
        assert!(
            try_acquire_resync(&in_flight).is_none(),
            "second resync claim while in flight must be coalesced"
        );
        assert!(in_flight.get());

        // Dropping the RAII guard resets the flag so a future error can resync again.
        drop(first);
        assert!(!in_flight.get());
        assert!(
            try_acquire_resync(&in_flight).is_some(),
            "resync must be re-acquirable after previous guard drops"
        );
    }
}
