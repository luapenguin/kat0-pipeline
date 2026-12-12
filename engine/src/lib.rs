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
#![deny(clippy::indexing_slicing)]

pub mod adapter;
pub mod artifact;
pub mod ci_export;
pub mod dag;
pub mod diagnostics;
pub mod error;
pub mod expr;
pub mod flaky;
pub mod history;
pub mod impact;
pub mod ingest;
pub mod matrix;
pub mod merge;
pub mod rerun;
pub mod retry;
pub mod reusable;
pub mod sandbox;
pub mod secret;
pub mod sha256;
pub mod shard;
pub mod workflow;

pub use adapter::{
    ADAPTER_MANIFEST_SCHEMA_VERSION, ADAPTER_PROTOCOL_SCHEMA_VERSION, AdapterCapability,
    AdapterInputSchema, AdapterInputType, AdapterManifest, AdapterRequest, AdapterResponse,
    ExternalAdapterConfig, MAX_ADAPTER_MESSAGE_BYTES, StepAdapter, builtin_adapter_manifest,
    builtin_exec_manifest, builtin_http_manifest, builtin_ndjson_manifest,
    release_publisher_adapter_manifest, validate_release_adapter_capabilities,
};
pub use artifact::{
    ArtifactDescriptor, ArtifactDownloadSpec, ArtifactPutRequest, ArtifactQuota, ArtifactStore,
    ArtifactUploadSpec, JobArtifactsSpec, validate_artifact_name, validate_safe_rel_path,
    validate_sha256_hex,
};
pub use ci_export::{
    CiExportOptions, CiProvider, CiTargetOs, DEFAULT_GITHUB_CONCURRENCY_GROUP,
    DEFAULT_RELEASE_REPO, GENERATED_CI_HEADER, GENERATED_RELEASE_CI_HEADER,
    GITHUB_PULL_REQUEST_ACTIVITY_TYPES, GithubCiConfig, GithubConcurrencyConfig,
    GithubPullRequestTrigger, GithubPushTrigger, GithubTriggersConfig, InitTemplate,
    ReleaseArchiveFormat, ReleaseCiConfig, ReleaseCratesAuth, ReleaseExportOptions,
    ReleaseKat0Source, ReleaseKat0Verify, ReleaseSupplyChainConfig, ReleaseTargetSpec,
    ReleaseWorkflowsConfig, WorkflowCiConfig, actions_pins, export_ci_yaml, export_release_yaml,
    render_init_template, validate_debian_package_name, validate_target_triple,
    workflow_has_pinned_digests,
};
pub use dag::{
    DagJobSpec, DagPlan, DagScheduler, DynamicExpansionOutcome, JobOutcome, ScheduleAction,
    SchedulerOptions,
};
pub use diagnostics::{
    DiagnosticContext, DiagnosticHistoryContext, DiagnosticHistoryItem, StepFailureMetadata,
    diagnose_failures, extract_source_location, redact_diagnostic_hint, redact_diagnostics,
};
pub use error::EngineError;
pub use expr::{Condition, EvalContext};
pub use flaky::{
    CaseRunObservation, DEFAULT_FLAKY_THRESHOLD, DEFAULT_FLAKY_WINDOW, FlakyCaseStats, FlakyReport,
    QUARANTINE_SCHEMA_VERSION, QuarantineEntry, QuarantinePolicy, analyze_flaky_history,
};
pub use history::{
    CaseRunRecord, CaseStatusChange, DurationDelta, HistoryDiff, HistoryFilter, JobRunRecord,
    RunDetail, RunRecord, compute_history_diff,
};
pub use impact::{
    ImpactSelection, compute_impact_selection, expand_transitive_needs, glob_matches,
    validate_changed_paths, validate_job_path_filters,
};
pub use ingest::{
    IngestFormat, IngestOptions, IngestedRun, ingest_report, ingest_report_ndjson,
    ingest_report_with_diagnostics,
};
pub use kat0_pipeline_protocol as protocol;
pub use matrix::{
    DynamicMatrixPayload, ExpandedMatrixEntry, MatrixSpec, interpolate_matrix,
    parse_from_output_ref,
};
pub use merge::merge_snapshots;
pub use rerun::{
    RERUN_SELECTION_SCHEMA_VERSION, RerunSelection, compute_rerun_plan, compute_rerun_plan_for_dag,
};
pub use retry::{BackoffStrategy, MAX_BACKOFF_MS, RetryBudget, RetryDecision, RetryPolicy};
pub use reusable::{
    MemoryWorkflowSource, WORKFLOW_LOCKFILE_SCHEMA_VERSION, WorkflowInputSpec, WorkflowLockEntry,
    WorkflowLockfile, WorkflowOutputSpec, WorkflowSource, interpolate_inputs,
    normalize_workflow_ref, resolve_workflow,
};
pub use sandbox::{
    ApptainerDriver, CONTAINER_ARTIFACTS_DIR, CONTAINER_OUTPUT_DIR, CONTAINER_OUTPUT_FILE,
    CONTAINER_WORKSPACE_DIR, DEFAULT_SERVICE_ENGINE_CLI, ExternalSandboxDriverConfig,
    KNOWN_OCI_ENGINE_CLIS, MicrosandboxDriver, OciDriver, OciRuntimeName, PlannedService,
    SANDBOX_DRIVER_MANIFEST_SCHEMA_VERSION, SANDBOX_DRIVER_PROTOCOL_SCHEMA_VERSION, SandboxBackend,
    SandboxDriver, SandboxDriverAction, SandboxDriverManifest, SandboxDriverRequest,
    SandboxDriverResponse, SandboxInvocationPlan, SandboxMountRequest, SandboxNetwork, SandboxSpec,
    ServiceCommandPlan, ServiceContainerSpec, ServiceLifecyclePlan, ServiceReadyCheck,
    builtin_sandbox_driver, service_env_prefix, validate_job_services, validate_sandbox_cli,
    validate_sandbox_digest, validate_service_name,
};
pub use secret::{
    MemorySecretProvider, REDACTED_MARKER, SecretAuditRecord, SecretProvider, SecretRedactor,
    SecretString, resolve_job_secrets, validate_secret_name, validate_secret_value,
};
pub use shard::{ShardItem, ShardSpec, ShardStrategy, assign_shard, durations_from_snapshot};
pub use workflow::{
    CompiledJob, CompiledStep, CompiledWorkflow, DynamicJobTemplate, ExpandedDynamicBatch,
    PortabilityIssue, StepCommand, WORKFLOW_SCHEMA_VERSION, WorkflowDoc, WorkflowFormat,
    WorkflowJob, WorkflowRetry, WorkflowStep, check_portability, validate_output_entry,
};
