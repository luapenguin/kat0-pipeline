// SPDX-License-Identifier: AGPL-3.0-only

//! Opt-in outbound-only distributed worker agent (`kat0-pipeline-agent`) connecting to
//! `kat0-pipeline-hub` over HTTP/TLS/mTLS (`rustls`), executing leased jobs inside isolated
//! ephemeral workspaces with process-group isolation and real-time NDJSON v3 event streaming.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod client;
pub mod executor;
pub mod tls;
pub mod worker;

pub use client::HubClient;
pub use executor::execute_assignment;
pub use tls::AgentTlsConfig;
pub use worker::{AgentConfig, run_agent};
