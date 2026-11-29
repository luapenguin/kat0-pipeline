// SPDX-License-Identifier: AGPL-3.0-only

//! Async NDJSON v3 event reporter, atomic snapshot persistence, and execution combinators.
//!
//! This crate connects test runners (such as `playwright-rs` suites) to a parent pipeline
//! orchestrator over a private local IPC endpoint (Unix domain socket on Unix, local-only
//! Named Pipe on Windows) while preserving full standalone operation when run directly.
//!
//! # Quick Example
//!
//! ```no_run
//! use std::{path::Path, time::Duration};
//!
//! use kat0_pipeline_reporter::{
//!     Reporter, SnapshotFile, redact_common_credentials,
//!     protocol::builder::PipelineBuilder,
//! };
//!
//! # async fn example() -> kat0_pipeline_reporter::RunResult {
//! let definition = PipelineBuilder::new("Web regression", "Smoke checks")
//!     .stage("Verify", |stage| {
//!         stage.test_job("smoke", "Smoke", |job| {
//!             job.case("login", "Sign in", |case| {
//!                 case.step("open", "Open home page");
//!             });
//!         });
//!     })
//!     .build()?;
//!
//! let reporter = Reporter::builder(definition, 1)
//!     .redact_secret("temporary-admin-password")
//!     .with_redactor(redact_common_credentials)
//!     .start()
//!     .await?;
//! let sink = SnapshotFile::for_reporter(Path::new("target/pipeline"), &reporter)?;
//!
//! let outcome = reporter
//!     .with_job("smoke", async |job| {
//!         job.with_case("login", None, async |case| {
//!             case.step_within("open", None, Duration::from_secs(10), async {
//!                 Ok::<_, std::io::Error>(())
//!             })
//!             .await
//!         })
//!         .await
//!     })
//!     .await;
//! let snapshot = reporter.finish(outcome.is_ok()).await?;
//! sink.write(snapshot).await?;
//! outcome
//! # }
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod error;
pub mod execute;
pub mod fixtures;
pub mod harness;
pub mod redact;
pub mod reporter;
pub mod scoped;
pub mod snapshot;

pub use kat0_pipeline_engine as engine;
pub use kat0_pipeline_protocol as protocol;

pub use engine::{
    BackoffStrategy, Condition, EvalContext, ExpandedMatrixEntry, MatrixSpec, RerunSelection,
    RetryBudget, RetryPolicy, ShardItem, ShardSpec, ShardStrategy,
};
pub use error::{BoxError, CombinedError, RunResult, TaskFailure, TypedFailure};
pub use fixtures::{
    Fixture, FixtureContext, FixtureMeta, FixturePlan, FixtureRegistry, FixtureScope,
    FixtureScopeGuard,
};
pub use harness::{
    BoxFuture, CaseDescriptor, HarnessArgs, HarnessJobBuilder, HarnessOutcome, PipelineHarness,
    box_case, box_case_with, box_value, box_value_with,
};
pub use protocol::model::SkipReason;
pub use redact::{REDACTED, Redactor, redact_common_credentials};
pub use reporter::{
    EVENTS_SOCK_ENV, FAIL_FAST_ENV, Reporter, ReporterBuilder, SELECTION_FILE_ENV, SHARD_ENV,
    TickGuard,
};
pub use scoped::{CaseReporter, JobReporter};
pub use snapshot::{SnapshotFile, SnapshotSink};
