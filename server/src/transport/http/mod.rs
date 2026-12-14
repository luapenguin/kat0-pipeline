// SPDX-License-Identifier: AGPL-3.0-only

//! Loopback-only HTTP/SSE transport server (`127.0.0.1`), security headers, DNS rebinding and
//! Fetch Metadata guards, live/file routes, and run-scoped CAS artifact downloads.

use std::{
    io,
    net::{Ipv4Addr, TcpListener as StdTcpListener},
    sync::Arc,
    time::Duration,
};

use axum::{Router, middleware};
use tokio::{net::TcpListener, runtime::Handle, sync::watch, task::JoinHandle, time::timeout};

mod artifacts;
mod guards;
mod routes;

#[cfg(test)]
mod tests;

pub(crate) use artifacts::RunArtifactStore;
#[cfg(test)]
pub(crate) use routes::live_routes;
pub(crate) use routes::{file_routes, live_routes_with_artifacts};

use guards::{SecurityState, build_csp_header, security_guard};

/// Cloneable signal triggered before Axum waits for open connections to drain.
#[derive(Clone, Debug)]
pub(crate) struct ShutdownSignal(watch::Receiver<bool>);

impl ShutdownSignal {
    #[cfg(test)]
    pub(crate) fn from_receiver(rx: watch::Receiver<bool>) -> Self {
        Self(rx)
    }

    pub(crate) fn is_triggered(&self) -> bool {
        *self.0.borrow()
    }

    pub(crate) async fn triggered(&mut self) {
        if *self.0.borrow_and_update() {
            return;
        }
        while self.0.changed().await.is_ok() {
            if *self.0.borrow() {
                return;
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct LocalServer {
    origin: String,
    // Notifying or dropping the owner triggers ShutdownSignal and lets Axum drain.
    shutdown: watch::Sender<bool>,
    task: JoinHandle<io::Result<()>>,
}

impl LocalServer {
    pub(crate) fn start(
        script_hash: Option<&str>,
        build_router: impl FnOnce(ShutdownSignal) -> Router,
    ) -> io::Result<Self> {
        let csp = build_csp_header(script_hash)?;
        let runtime = Handle::try_current().map_err(io::Error::other)?;
        let listener = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let bound_host = listener.local_addr()?.to_string();
        let origin = format!("http://{bound_host}");
        let listener = TcpListener::from_std(listener)?;
        let (shutdown, receiver) = watch::channel(false);
        let security = SecurityState {
            expected_host: Arc::from(bound_host),
            csp,
        };
        let app = build_router(ShutdownSignal(receiver.clone()))
            .layer(middleware::from_fn_with_state(security, security_guard));
        let mut stopped = ShutdownSignal(receiver);
        let task = runtime.spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    stopped.triggered().await;
                })
                .await
        });
        Ok(Self {
            origin,
            shutdown,
            task,
        })
    }

    pub(crate) fn origin(&self) -> &str {
        &self.origin
    }

    pub(crate) async fn close(self) -> io::Result<()> {
        let _ = self.shutdown.send(true);
        drop(self.shutdown);
        let mut task = self.task;
        match timeout(Duration::from_secs(5), &mut task).await {
            Ok(result) => result.map_err(io::Error::other)?,
            Err(_) => {
                task.abort();
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Local server did not shut down in time",
                ))
            }
        }
    }
}
