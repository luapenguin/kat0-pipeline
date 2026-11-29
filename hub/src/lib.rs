// SPDX-License-Identifier: AGPL-3.0-only

//! Opt-in distributed control plane (`kat0-pipeline-hub`) providing DAG job dispatch by runner
//! labels, agent heartbeats/leases/re-dispatch, TLS/mTLS authentication, least-privilege artifact
//! and secret brokering, and real-time NDJSON v3 SSE aggregation.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod config;
pub mod error;
pub mod http;
pub mod service;
pub mod tls;

pub use config::{
    DEFAULT_HUB_BIND_ADDR, DEFAULT_HUB_SHUTDOWN_GRACE_SECS, DEFAULT_REAPER_INTERVAL_MS, HubConfig,
};
pub use error::HubError;
pub use http::{HubState, build_router, current_unix_ms};
pub use service::{run_lease_reaper, serve};
pub use tls::HubTlsConfig;
