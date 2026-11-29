// SPDX-License-Identifier: AGPL-3.0-only

//! Top-level daemon lifecycle orchestration combining the Axum HTTP server, background cron
//! scheduler loop, and graceful shutdown draining active runs.

use std::{future::Future, sync::Arc};

use tokio::{net::TcpListener, sync::watch};

use crate::{
    error::DaemonError,
    http::{DaemonState, build_router},
    scheduler::run_cron_loop,
};

/// Serves the webhook HTTP router and background cron scheduler on `listener` until `shutdown`
/// resolves, then drains in-flight workflow runs up to `state.config.shutdown_grace`.
pub async fn serve(
    listener: TcpListener,
    state: Arc<DaemonState>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), DaemonError> {
    let (cron_shutdown_tx, cron_shutdown_rx) = watch::channel(false);

    let cron_handle = tokio::spawn(run_cron_loop(
        Arc::clone(&state.workflows),
        state.history.clone(),
        Arc::clone(&state.queue),
        state.config.cron_poll_interval,
        cron_shutdown_rx,
    ));

    let router = build_router(Arc::clone(&state));
    let shutdown_tx_for_http = cron_shutdown_tx.clone();
    let server_res = axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            shutdown.await;
            let _ = shutdown_tx_for_http.send(true);
        })
        .await;

    let _ = cron_shutdown_tx.send(true);
    let _ = cron_handle.await;
    state.queue.drain(state.config.shutdown_grace).await;

    server_res.map_err(|err| DaemonError::Internal(format!("HTTP server exited with error: {err}")))
}
