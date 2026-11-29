// SPDX-License-Identifier: AGPL-3.0-only

//! Hub server lifecycle combining the HTTP or TLS/mTLS listener, background lease expiration
//! reaper, and graceful shutdown.

use std::{future::Future, sync::Arc};

use hyper::server::conn::http1;
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use tokio::{net::TcpListener, sync::watch, task::JoinSet};
use tokio_rustls::TlsAcceptor;

use crate::{
    error::HubError,
    http::{HubState, build_router, current_unix_ms},
};

/// Runs the background lease reaper loop until `shutdown` resolves.
pub async fn run_lease_reaper(state: Arc<HubState>, mut shutdown: watch::Receiver<bool>) {
    let mut ticker = tokio::time::interval(state.config.reaper_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                let now_ms = current_unix_ms();
                let reaped = {
                    let Ok(mut coord) = state.coordinator.lock() else {
                        continue;
                    };
                    coord.reap_expired_leases(now_ms)
                };
                match reaped {
                    Ok(result) => {
                        for (run_id, ev) in result.events {
                            state.broadcast_events(&run_id, &[ev]);
                        }
                        for expired in result.expired {
                            tracing::warn!(
                                lease_id = %expired.lease_id,
                                run_id = %expired.run_id,
                                job_id = %expired.job_id,
                                requeued = expired.requeued,
                                "reaped expired agent lease"
                            );
                            if let Some(done) = expired.completed_run {
                                state.persist_completed_run(&done);
                            }
                        }
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "lease reaper tick failed");
                    }
                }
            }
        }
    }
}

/// Serves `kat0-pipeline-hub` on `listener` (over TLS/mTLS when `tls` is `Some`, or plain HTTP
/// when `None`) alongside the background lease reaper until `shutdown` resolves.
pub async fn serve(
    listener: TcpListener,
    state: Arc<HubState>,
    tls: Option<TlsAcceptor>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), HubError> {
    let (reaper_tx, reaper_rx) = watch::channel(false);
    let reaper_handle = tokio::spawn(run_lease_reaper(Arc::clone(&state), reaper_rx));

    let router = build_router(Arc::clone(&state));
    let shutdown_tx = reaper_tx.clone();

    let result = match tls {
        None => axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                shutdown.await;
                let _ = shutdown_tx.send(true);
            })
            .await
            .map_err(|err| HubError::Internal(format!("Hub HTTP server exited: {err}"))),
        Some(acceptor) => serve_tls(listener, router, acceptor, shutdown, shutdown_tx).await,
    };

    let _ = reaper_tx.send(true);
    let _ = reaper_handle.await;
    result
}

async fn serve_tls(
    listener: TcpListener,
    router: axum::Router,
    acceptor: TlsAcceptor,
    shutdown: impl Future<Output = ()> + Send + 'static,
    shutdown_tx: watch::Sender<bool>,
) -> Result<(), HubError> {
    let mut connections: JoinSet<()> = JoinSet::new();
    let mut shutdown_fut = Box::pin(shutdown);

    loop {
        tokio::select! {
            biased;
            () = &mut shutdown_fut => {
                let _ = shutdown_tx.send(true);
                break;
            }
            accepted = listener.accept() => {
                let (tcp_stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!(error = %err, "hub failed to accept TCP connection");
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let service = TowerToHyperService::new(router.clone());
                connections.spawn(async move {
                    let tls_stream = match acceptor.accept(tcp_stream).await {
                        Ok(stream) => stream,
                        Err(err) => {
                            tracing::debug!(%peer_addr, error = %err, "TLS/mTLS handshake rejected");
                            return;
                        }
                    };
                    let io = TokioIo::new(tls_stream);
                    if let Err(err) = http1::Builder::new().serve_connection(io, service).await {
                        tracing::debug!(%peer_addr, error = %err, "TLS HTTP connection closed with error");
                    }
                });
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }

    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}
