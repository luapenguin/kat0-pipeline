// SPDX-License-Identifier: AGPL-3.0-only

//! Axum route tables and handlers for live in-memory runs and file-backed `serve` mode.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use axum::{
    Json, Router,
    extract::{Path as AxumPath, State},
    http::{StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use kat0_pipeline_protocol::model::Snapshot;
use tokio::sync::watch;

use crate::{
    bundle::Bundle,
    transport::sse::{
        ClientPool, PublishedSnapshot, is_compatible_snapshot, spawn_file_poller, watch_events,
    },
    wire,
};

use super::{
    ShutdownSignal,
    artifacts::{RunArtifactStore, download_run_artifact},
};

/// Serves an in-memory live run backed by a `watch` channel of pre-serialized snapshots with
/// SSE (`/events`), fallback `/snapshot`, `'self'` panel assets (`/assets/panel.{js,wasm}`),
/// and optional run-scoped CAS artifact downloads (`/artifacts/{sha256}/{filename}`).
pub(crate) fn live_routes_with_artifacts(
    updates: watch::Receiver<PublishedSnapshot>,
    bundle: Arc<Bundle>,
    shutdown: ShutdownSignal,
    artifact_store: Option<RunArtifactStore>,
) -> Router {
    Router::new()
        .route("/", get(live_panel_page))
        .route("/snapshot", get(live_snapshot))
        .route("/events", get(live_sse))
        .route("/assets/panel.js", get(live_panel_js))
        .route("/assets/panel.wasm", get(live_panel_wasm))
        .route(
            "/artifacts/{sha256}/{filename}",
            get(live_artifact_download),
        )
        .with_state(LiveState {
            updates,
            bundle,
            shutdown,
            clients: ClientPool::default(),
            artifact_store,
        })
}

/// Serves an in-memory live run without an attached artifact store.
#[cfg(test)]
pub(crate) fn live_routes(
    updates: watch::Receiver<PublishedSnapshot>,
    bundle: Arc<Bundle>,
    shutdown: ShutdownSignal,
) -> Router {
    live_routes_with_artifacts(updates, bundle, shutdown, None)
}

#[derive(Clone)]
struct LiveState {
    updates: watch::Receiver<PublishedSnapshot>,
    bundle: Arc<Bundle>,
    shutdown: ShutdownSignal,
    clients: ClientPool,
    artifact_store: Option<RunArtifactStore>,
}

async fn live_panel_page(State(state): State<LiveState>) -> Response {
    let published = state.updates.borrow().clone();
    let Some(json) = published.json() else {
        return (
            [(header::CACHE_CONTROL, "no-store")],
            StatusCode::INTERNAL_SERVER_ERROR,
        )
            .into_response();
    };
    let html = state
        .bundle
        .render_live_json(json, !published.is_terminal());
    ([(header::CACHE_CONTROL, "no-store")], Html(html)).into_response()
}

async fn live_panel_js(State(state): State<LiveState>) -> impl IntoResponse {
    panel_js_response(&state.bundle)
}

async fn live_panel_wasm(State(state): State<LiveState>) -> impl IntoResponse {
    panel_wasm_response(&state.bundle)
}

async fn live_snapshot(State(state): State<LiveState>) -> Response {
    let published = state.updates.borrow().clone();
    let Some(json) = published.json() else {
        return (
            [(header::CACHE_CONTROL, "no-store")],
            StatusCode::INTERNAL_SERVER_ERROR,
        )
            .into_response();
    };
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_TYPE, "application/json"),
        ],
        json.to_owned(),
    )
        .into_response()
}

async fn live_sse(State(state): State<LiveState>) -> Response {
    watch_events(state.updates, state.shutdown, &state.clients)
}

async fn live_artifact_download(
    State(state): State<LiveState>,
    AxumPath((sha256, filename)): AxumPath<(String, String)>,
) -> Response {
    download_run_artifact(state.artifact_store.as_ref(), sha256, filename).await
}

/// Serves a file-backed snapshot; a live publisher may update rows/clock or monotonically expand
/// the graph definition (e.g. dynamic matrix jobs). Incompatible rewrites return `503`.
pub(crate) fn file_routes(
    path: PathBuf,
    initial: Snapshot,
    bundle: Arc<Bundle>,
    shutdown: ShutdownSignal,
) -> Router {
    let path: Arc<Path> = path.into();
    let initial = Arc::new(initial);
    let updates = spawn_file_poller(Arc::clone(&path), Arc::clone(&initial), shutdown.clone());
    Router::new()
        .route("/", get(file_panel_page))
        .route("/snapshot", get(file_snapshot))
        .route("/events", get(file_sse))
        .route("/assets/panel.js", get(file_panel_js))
        .route("/assets/panel.wasm", get(file_panel_wasm))
        .with_state(FileState {
            path,
            initial,
            updates,
            bundle,
            shutdown,
            clients: ClientPool::default(),
        })
}

#[derive(Clone)]
struct FileState {
    path: Arc<Path>,
    initial: Arc<Snapshot>,
    updates: watch::Receiver<PublishedSnapshot>,
    bundle: Arc<Bundle>,
    shutdown: ShutdownSignal,
    clients: ClientPool,
}

async fn read_matching(state: &FileState) -> Option<Snapshot> {
    match wire::read(&state.path).await {
        Ok(snapshot) if is_compatible_snapshot(&state.initial, &snapshot) => Some(snapshot),
        _ => None,
    }
}

async fn file_panel_page(State(state): State<FileState>) -> impl IntoResponse {
    let current = read_matching(&state).await;
    let snapshot = current.as_ref().unwrap_or(state.initial.as_ref());
    render_panel(&state.bundle, snapshot)
}

async fn file_snapshot(State(state): State<FileState>) -> impl IntoResponse {
    let current = match read_matching(&state).await {
        Some(snapshot) => Ok(Json(snapshot)),
        None => Err(StatusCode::SERVICE_UNAVAILABLE),
    };
    ([(header::CACHE_CONTROL, "no-store")], current)
}

async fn file_sse(State(state): State<FileState>) -> Response {
    watch_events(state.updates, state.shutdown, &state.clients)
}

async fn file_panel_js(State(state): State<FileState>) -> impl IntoResponse {
    panel_js_response(&state.bundle)
}

async fn file_panel_wasm(State(state): State<FileState>) -> impl IntoResponse {
    panel_wasm_response(&state.bundle)
}

fn panel_js_response(bundle: &Bundle) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bundle.panel_js(),
    )
        .into_response()
}

fn panel_wasm_response(bundle: &Bundle) -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/wasm"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bundle.panel_wasm(),
    )
        .into_response()
}

fn render_panel(bundle: &Bundle, snapshot: &Snapshot) -> Response {
    let live = !snapshot.status.is_terminal();
    let response = match bundle.render_live(snapshot, live) {
        Ok(html) => Ok(Html(html)),
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    };
    ([(header::CACHE_CONTROL, "no-store")], response).into_response()
}
