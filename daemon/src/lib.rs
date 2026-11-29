// SPDX-License-Identifier: AGPL-3.0-only

//! Opt-in cron scheduler and cryptographically verified webhook ingestion daemon for
//! `kat0-pipeline`.
//!
//! This crate is a standalone Layer 3 adapter depending strictly on `kat0-pipeline-protocol`,
//! `kat0-pipeline-engine`, and `kat0-pipeline-store` so the core `kat0-pipeline` CLI remains
//! strictly loopback-only (`127.0.0.1`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod config;
pub mod dispatcher;
pub mod error;
pub mod http;
pub mod rate_limit;
pub mod scheduler;
pub mod service;

pub use config::{DaemonConfig, LoadedSchedule, RegisteredWorkflow};
pub use dispatcher::{CliRunDispatcher, EnqueueOutcome, RunDispatcher, RunQueue, RunRequest};
pub use error::DaemonError;
pub use http::{ClockFn, DaemonState, build_router};
pub use rate_limit::RateLimiter;
pub use scheduler::{CronTickReport, current_unix_secs, evaluate_cron_tick, run_cron_loop};
pub use service::serve;
