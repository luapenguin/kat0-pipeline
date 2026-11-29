// SPDX-License-Identifier: AGPL-3.0-only

//! I/O-free orchestration domain engine for `kat0-pipeline`.
//!
//! `kat0-pipeline-engine` provides deterministic, runtime-agnostic planning and state machines:
//!
//! - [`dag`]: Arbitrary acyclic job dependency planning ([`DagPlan`]), automatic topological stage
//!   layout into [`kat0_pipeline_protocol::model::Definition`], and the [`DagScheduler`] execution
//!   state machine.
//! - [`expr`]: Safe, bounded conditional expression parser and total evaluator (`if` / `when`).
//! - [`retry`]: Bounded [`RetryPolicy`], [`BackoffStrategy`], and run-wide [`RetryBudget`].
//! - [`workflow`]: Versioned TOML (primary) and JSON (secondary) declarative workflow compiler.
//!
//! This crate is strictly Layer 1 (Domain): zero I/O, zero async runtime, and zero browser/UI
//! dependencies.
//!
//! # Quick Example
//!
//! ```
//! use kat0_pipeline_engine::{
//!     Condition, DagJobSpec, DagPlan, JobOutcome, ScheduleAction, SchedulerOptions,
//! };
//!
//! let build = DagJobSpec::new("build", "Build");
//! let mut test = DagJobSpec::new("test", "Unit tests");
//! test.needs = vec!["build".into()];
//! test.condition = Some(Condition::parse("success()").unwrap());
//!
//! let plan = DagPlan::compile("CI", "Verify build", vec![build, test]).unwrap();
//! let mut scheduler = plan.scheduler(SchedulerOptions::default());
//!
//! assert_eq!(
//!     scheduler.poll(),
//!     vec![ScheduleAction::Start { job_id: "build".into(), attempt: 1 }]
//! );
//! scheduler.record_outcome("build", JobOutcome::passed()).unwrap();
//! assert_eq!(
//!     scheduler.poll(),
//!     vec![ScheduleAction::Start { job_id: "test".into(), attempt: 1 }]
//! );
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod dag;
pub mod error;
pub mod expr;
pub mod matrix;
pub mod merge;
pub mod rerun;
pub mod retry;
pub mod sha256;
pub mod shard;
pub mod workflow;

pub use dag::{DagJobSpec, DagPlan, DagScheduler, JobOutcome, ScheduleAction, SchedulerOptions};
pub use error::EngineError;
pub use expr::{Condition, EvalContext};
pub use kat0_pipeline_protocol as protocol;
pub use matrix::{ExpandedMatrixEntry, MatrixSpec, interpolate_matrix};
pub use merge::merge_snapshots;
pub use rerun::{
    RERUN_SELECTION_SCHEMA_VERSION, RerunSelection, compute_rerun_plan, compute_rerun_plan_for_dag,
};
pub use retry::{BackoffStrategy, MAX_BACKOFF_MS, RetryBudget, RetryDecision, RetryPolicy};
pub use shard::{ShardItem, ShardSpec, ShardStrategy, assign_shard, durations_from_snapshot};
pub use workflow::{
    CompiledJob, CompiledStep, CompiledWorkflow, StepCommand, WORKFLOW_SCHEMA_VERSION, WorkflowDoc,
    WorkflowFormat, WorkflowJob, WorkflowRetry, WorkflowStep,
};
