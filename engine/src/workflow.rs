// SPDX-License-Identifier: AGPL-3.0-only

//! Versioned declarative workflow parser (`kat0-pipeline.toml` and JSON) compiling into [`DagPlan`].

use std::collections::{BTreeMap, BTreeSet};

use kat0_pipeline_protocol::{
    limits::MAX_WORKFLOW_BYTES,
    model::{FailureKind, JobOrigin, Step},
};
use serde::{Deserialize, Serialize};

use crate::{
    EngineError,
    adapter::{ExternalAdapterConfig, builtin_adapter_manifest},
    artifact::JobArtifactsSpec,
    dag::{DagJobSpec, DagPlan},
    expr::Condition,
    matrix::{DynamicMatrixPayload, MatrixSpec, interpolate_matrix, parse_from_output_ref},
    retry::{BackoffStrategy, RetryBudget, RetryPolicy},
    reusable::{WorkflowInputSpec, WorkflowOutputSpec},
    sandbox::{
        ExternalSandboxDriverConfig, SandboxBackend, SandboxSpec, ServiceContainerSpec,
        validate_job_services,
    },
    sha256,
};

/// Current declarative workflow schema version.
pub const WORKFLOW_SCHEMA_VERSION: u32 = 1;

/// Supported input formats for declarative workflow documents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkflowFormat {
    /// Primary human-authored TOML format (`*.toml`).
    Toml,
    /// Secondary programmatic JSON format (`*.json`).
    Json,
}

/// Declarative retry configuration accepted in TOML/JSON workflow files.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowRetry {
    /// Maximum number of retries after the initial attempt.
    #[serde(default)]
    pub max: u16,
    /// Base or fixed delay between retries in milliseconds.
    #[serde(default)]
    pub backoff_ms: u64,
    /// When `true`, uses exponential backoff (`backoff_ms * 2^(attempt-1)`).
    #[serde(default)]
    pub exponential: bool,
    /// Maximum delay ceiling in milliseconds when `exponential = true`.
    #[serde(default)]
    pub max_backoff_ms: Option<u64>,
    /// Optional list of [`FailureKind`] values eligible for retry (empty retries all kinds).
    #[serde(default)]
    pub retry_on: Vec<FailureKind>,
}

impl WorkflowRetry {
    /// Converts this declarative retry block into a validated [`RetryPolicy`].
    pub fn into_policy(self) -> Result<RetryPolicy, EngineError> {
        let backoff = if self.exponential {
            BackoffStrategy::Exponential {
                base_ms: self.backoff_ms,
                max_ms: self.max_backoff_ms.unwrap_or(self.backoff_ms),
            }
        } else {
            if self.max_backoff_ms.is_some() {
                return Err(EngineError::new(
                    "max_backoff_ms requires exponential = true in retries",
                ));
            }
            BackoffStrategy::Fixed {
                delay_ms: self.backoff_ms,
            }
        };
        let policy = RetryPolicy {
            max_retries: self.max,
            backoff,
            retry_on: self.retry_on.into_iter().collect::<BTreeSet<_>>(),
        };
        policy.validate()?;
        Ok(policy)
    }
}

/// Declarative step definition inside a [`WorkflowJob`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowStep {
    /// Unique ASCII step identifier within its parent job.
    pub id: String,
    /// Display title for the step.
    pub title: String,
    /// Shell command string executed via `sh -c` (Unix) / `cmd /C` (Windows).
    /// Mutually exclusive with [`Self::command`] and [`Self::adapter`].
    #[serde(default)]
    pub run: Option<String>,
    /// Direct argv vector executed without a shell (`[program, arg1, ...]`).
    /// Mutually exclusive with [`Self::run`] and [`Self::adapter`].
    #[serde(default)]
    pub command: Option<Vec<String>>,
    /// Built-in (`exec`, `ndjson`, `http`) or declared external adapter name.
    /// Mutually exclusive with [`Self::run`] and [`Self::command`].
    #[serde(default)]
    pub adapter: Option<String>,
    /// Key/value inputs supplied when [`Self::adapter`] is set.
    #[serde(default)]
    pub with: BTreeMap<String, String>,
    /// Optional conditional expression controlling whether this step runs.
    #[serde(rename = "if", default)]
    pub if_expr: Option<String>,
    /// Optional retry policy for this step.
    #[serde(default)]
    pub retries: Option<WorkflowRetry>,
    /// Optional per-step timeout in milliseconds.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Additional environment variables scoped to this step.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

/// Declarative job definition inside a [`WorkflowDoc`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowJob {
    /// Display title rendered on the job card (required for concrete jobs; optional for `uses`).
    #[serde(default)]
    pub title: String,
    /// Optional stage column heading hint.
    #[serde(default)]
    pub stage: Option<String>,
    /// Whether this job appears in Jobs/Failed/Tests views (defaults to `true`).
    #[serde(default = "default_true")]
    pub is_test: bool,
    /// Upstream job IDs that must finish before this job runs.
    #[serde(default)]
    pub needs: Vec<String>,
    /// Optional conditional expression (defaults to `success()`).
    #[serde(rename = "if", default)]
    pub if_expr: Option<String>,
    /// Optional job-level retry policy.
    #[serde(default)]
    pub retries: Option<WorkflowRetry>,
    /// Optional default step timeout in milliseconds for steps inside this job.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Optional relative working directory (validated against traversal).
    #[serde(default)]
    pub working_dir: Option<String>,
    /// Additional environment variables scoped to this job.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Optional matrix specification expanding this job into multiple concrete jobs.
    #[serde(default)]
    pub matrix: Option<MatrixSpec>,
    /// Optional repository-relative path to a reusable workflow (`uses = "./workflows/build.toml"`).
    /// Mutually exclusive with [`Self::steps`].
    #[serde(default)]
    pub uses: Option<String>,
    /// Typed key/value inputs passed when [`Self::uses`] is set.
    #[serde(default)]
    pub with: BTreeMap<String, String>,
    /// Explicit secret names declared for or passed to this job (no implicit inheritance).
    #[serde(default)]
    pub secrets: Vec<String>,
    /// Optional repository-relative POSIX path globs activating this job under `--changed-since`.
    #[serde(default)]
    pub paths: Vec<String>,
    /// Optional repository-relative POSIX path globs ignored when evaluating `--changed-since`.
    #[serde(default)]
    pub paths_ignore: Vec<String>,
    /// Optional per-job ephemeral sandbox profile overriding workflow-level `[sandbox]`.
    #[serde(default)]
    pub sandbox: Option<SandboxSpec>,
    /// Declarative ephemeral service containers started before this job's steps and torn down
    /// automatically upon completion, failure, or cancellation.
    #[serde(default)]
    pub services: BTreeMap<String, ServiceContainerSpec>,
    /// Declarative artifact upload/download handoffs scoped to this job.
    #[serde(default)]
    pub artifacts: JobArtifactsSpec,
    /// Ordered steps executed by this job (required unless [`Self::uses`] is set).
    #[serde(default)]
    pub steps: Vec<WorkflowStep>,
}

fn default_true() -> bool {
    true
}

/// Root declarative workflow document (`kat0-pipeline.toml` or `.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowDoc {
    /// Workflow schema version; must equal [`WORKFLOW_SCHEMA_VERSION`] (`1`).
    pub schema_version: u32,
    /// Pipeline title shown in terminal and browser UI.
    pub title: String,
    /// Optional short description shown below the title.
    #[serde(default)]
    pub description: String,
    /// Optional maximum parallel jobs (`>= 1`).
    #[serde(default)]
    pub workers: Option<u16>,
    /// Whether to stop dispatching non-`always()` jobs after the first failure.
    #[serde(default)]
    pub fail_fast: bool,
    /// Optional default step timeout in milliseconds across all jobs.
    #[serde(default)]
    pub default_timeout_ms: Option<u64>,
    /// Optional run-wide retry cap across all jobs and steps.
    #[serde(default)]
    pub retry_budget: Option<usize>,
    /// Typed inputs declared when this document is invoked as a reusable workflow (`uses`).
    #[serde(default)]
    pub inputs: BTreeMap<String, WorkflowInputSpec>,
    /// Declared outputs exported by this reusable workflow.
    #[serde(default)]
    pub outputs: BTreeMap<String, WorkflowOutputSpec>,
    /// Explicit secret names required when invoking this reusable workflow.
    #[serde(default)]
    pub secrets: Vec<String>,
    /// Workflow variables exposed via `vars.<KEY>` in conditional expressions.
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
    /// Workflow-wide environment variables exposed to steps and `env.<KEY>` expressions.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Pinned external process adapters declared for steps using `adapter = "<name>"`.
    #[serde(default)]
    pub adapters: BTreeMap<String, ExternalAdapterConfig>,
    /// Pinned external sandbox drivers declared for jobs using `backend = "external"`.
    #[serde(default)]
    pub sandbox_drivers: BTreeMap<String, ExternalSandboxDriverConfig>,
    /// Optional default ephemeral sandbox profile applied to jobs unless overridden per job.
    #[serde(default)]
    pub sandbox: Option<SandboxSpec>,
    /// Jobs keyed by unique ASCII job ID.
    pub jobs: BTreeMap<String, WorkflowJob>,
}

/// Validated step command ready for execution by a runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepCommand {
    /// Shell script string executed via platform shell.
    Shell(String),
    /// Direct executable and arguments executed without a shell.
    Argv {
        /// Executable path or name.
        program: String,
        /// Positional arguments passed to `program`.
        args: Vec<String>,
    },
    /// Built-in (`exec`, `ndjson`, `http`) or pinned external step adapter invocation.
    Adapter {
        /// Adapter identifier.
        name: String,
        /// Resolved and validated key/value inputs.
        inputs: BTreeMap<String, String>,
    },
}

/// Validated, compiled step execution specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledStep {
    /// Step identifier.
    pub id: String,
    /// Step title.
    pub title: String,
    /// Validated command invocation.
    pub command: StepCommand,
    /// Optional parsed step condition.
    pub condition: Option<Condition>,
    /// Validated step retry policy.
    pub retry: RetryPolicy,
    /// Effective timeout in milliseconds (step -> job -> workflow default).
    pub timeout_ms: Option<u64>,
    /// Merged environment variables (workflow -> job -> step).
    pub env: BTreeMap<String, String>,
}

/// Validated, compiled job execution specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledJob {
    /// Job identifier.
    pub id: String,
    /// Optional validated relative working directory.
    pub working_dir: Option<String>,
    /// Explicit secret names allowed for this job.
    pub allowed_secrets: BTreeSet<String>,
    /// Validated repository-relative POSIX path globs activating this job under `--changed-since`.
    pub paths: Vec<String>,
    /// Validated repository-relative POSIX path globs ignored under `--changed-since`.
    pub paths_ignore: Vec<String>,
    /// Effective validated sandbox profile for this job (`native` by default).
    pub sandbox: SandboxSpec,
    /// Validated ephemeral service containers attached to this job.
    pub services: BTreeMap<String, ServiceContainerSpec>,
    /// Validated artifact upload/download specifications for this job.
    pub artifacts: JobArtifactsSpec,
    /// Ordered compiled steps.
    pub steps: Vec<CompiledStep>,
}

/// Validated dynamic matrix job template compiled from `matrix.from_output`.
///
/// Generator outputs supply only flat validated parameter maps (`String -> String`); step
/// commands, adapters, sandboxes, and secrets remain statically declared in `kat0-pipeline.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicJobTemplate {
    /// Template job ID (used as `matrix_group` and ID prefix for expanded jobs).
    pub template_id: String,
    /// Static parent job ID referenced by `matrix.from_output = "needs.<parent>.outputs.<key>"`.
    pub source_job_id: String,
    /// Output key read from `source_job_id` when it completes successfully.
    pub output_key: String,
    /// Statically validated template job specification.
    pub job: WorkflowJob,
    /// Resolved upstream dependencies (including `source_job_id`).
    pub resolved_needs: Vec<String>,
    /// Workflow-level environment variables inherited by expanded steps.
    pub workflow_env: BTreeMap<String, String>,
    /// Workflow-level default step timeout in milliseconds.
    pub default_timeout_ms: Option<u64>,
    /// Pinned external adapters declared on the parent workflow.
    pub adapters: BTreeMap<String, ExternalAdapterConfig>,
    /// Pinned external sandbox drivers declared on the parent workflow.
    pub sandbox_drivers: BTreeMap<String, ExternalSandboxDriverConfig>,
    /// Workflow-level default sandbox profile inherited when the template omits `sandbox`.
    pub default_sandbox: Option<SandboxSpec>,
}

/// Concrete dynamic jobs produced by [`DynamicJobTemplate::expand_payload`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpandedDynamicBatch {
    /// Lowercase 64-hex SHA-256 digest of the canonical raw JSON payload.
    pub payload_sha256: String,
    /// Stage column heading for the appended dynamic column.
    pub column_title: String,
    /// Validated DAG job specifications ready for `DagPlan::append_dynamic_column`.
    pub dag_specs: Vec<DagJobSpec>,
    /// Compiled execution details keyed by expanded job ID.
    pub compiled_jobs: BTreeMap<String, CompiledJob>,
}

impl DynamicJobTemplate {
    /// Validates `raw_json` (`deny_unknown_fields`, flat `String -> String` parameter maps),
    /// computes `payload_sha256`, and compiles concrete dynamic jobs from this declared template.
    pub fn expand_payload(&self, raw_json: &str) -> Result<ExpandedDynamicBatch, EngineError> {
        let payload = DynamicMatrixPayload::parse_json(raw_json)?;
        let payload_sha256 = sha256::hex_prefix(raw_json.as_bytes(), 32);

        let template_matrix = self.job.matrix.as_ref().ok_or_else(|| {
            EngineError::new(format!(
                "Dynamic template {:?} is missing its matrix specification",
                self.template_id
            ))
        })?;
        let concrete_matrix = payload.into_matrix_spec(template_matrix);
        let entries = concrete_matrix.expand(&self.template_id, &self.job.title)?;

        let origin = JobOrigin::Dynamic {
            parent_job_id: self.source_job_id.clone(),
            payload_sha256: payload_sha256.clone(),
        };
        let mut dag_specs = Vec::with_capacity(entries.len());
        let mut compiled_jobs = BTreeMap::new();

        for entry in entries {
            let (dag_spec, compiled_job) = compile_concrete_job(
                &entry.job_id,
                entry.title,
                &self.job,
                &self.resolved_needs,
                Some(entry.matrix_group),
                entry.values,
                template_matrix.max_parallel,
                template_matrix.fail_fast,
                origin.clone(),
                &self.workflow_env,
                self.default_timeout_ms,
                &self.adapters,
                &self.sandbox_drivers,
                self.default_sandbox.as_ref(),
            )?;
            dag_specs.push(dag_spec);
            compiled_jobs.insert(compiled_job.id.clone(), compiled_job);
        }

        let column_title = self
            .job
            .stage
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("Dynamic: {}", self.job.title));

        Ok(ExpandedDynamicBatch {
            payload_sha256,
            column_title,
            dag_specs,
            compiled_jobs,
        })
    }
}

/// Static cross-platform portability warning detected on a native (non-sandboxed) workflow step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortabilityIssue {
    /// Job or dynamic template ID containing the non-portable step.
    pub job_id: String,
    /// Step ID within `job_id`.
    pub step_id: String,
    /// Stable machine-readable lint code.
    pub code: String,
    /// Human-readable explanation of why the step may diverge between desktop and CI OSes.
    pub message: String,
    /// Actionable suggestion to restore desktop-to-CI parity.
    pub suggestion: String,
}

/// Validates a job output `(key, value)` pair before writing to `KAT0_PIPELINE_OUTPUT`.
///
/// Rejects invalid keys, oversized values (`> MAX_OUTPUT_VALUE_BYTES`), and newlines/NUL bytes
/// that could forge additional `KEY=VALUE` lines.
pub fn validate_output_entry(key: &str, value: &str) -> Result<(), EngineError> {
    if key.is_empty()
        || key.len() > 64
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(EngineError::new(format!(
            "Invalid output key {key:?}: must be 1..=64 ASCII [A-Za-z0-9_-] characters"
        )));
    }
    if value.len() > kat0_pipeline_protocol::limits::MAX_OUTPUT_VALUE_BYTES {
        return Err(EngineError::new(format!(
            "Output {key:?} exceeds maximum of {} bytes",
            kat0_pipeline_protocol::limits::MAX_OUTPUT_VALUE_BYTES
        )));
    }
    if value.bytes().any(|b| matches!(b, b'\n' | b'\r' | b'\0')) {
        return Err(EngineError::new(format!(
            "Output {key:?} value must be a single line without CR, LF, or NUL bytes"
        )));
    }
    Ok(())
}

/// Compiled declarative workflow pairing a validated [`DagPlan`] with per-job step commands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledWorkflow {
    /// Validated DAG plan and protocol [`kat0_pipeline_protocol::model::Definition`].
    pub plan: DagPlan,
    /// Default concurrency hint (`>= 1`).
    pub workers: u16,
    /// Workflow-level fail-fast default.
    pub fail_fast: bool,
    /// Run-wide retry budget.
    pub retry_budget: RetryBudget,
    /// Workflow variables for `vars.<KEY>`.
    pub vars: BTreeMap<String, String>,
    /// Workflow environment values for `env.<KEY>`.
    pub env: BTreeMap<String, String>,
    /// Validated pinned external process adapters referenced by steps.
    pub adapters: BTreeMap<String, ExternalAdapterConfig>,
    /// Validated pinned external sandbox drivers referenced by `backend = "external"` jobs.
    pub sandbox_drivers: BTreeMap<String, ExternalSandboxDriverConfig>,
    /// Compiled execution details keyed by job ID.
    pub jobs: BTreeMap<String, CompiledJob>,
    /// Validated dynamic matrix templates (`matrix.from_output`) keyed by template ID.
    pub dynamic_templates: BTreeMap<String, DynamicJobTemplate>,
}

impl CompiledWorkflow {
    /// Validates `--strict-digests` requirements across every static job, dynamic template, and
    /// declared ephemeral service container.
    pub fn validate_strict_digests(&self) -> Result<(), EngineError> {
        for job in self.jobs.values() {
            job.sandbox.validate(true)?;
            validate_job_services(&job.id, &job.services, &job.sandbox, true)?;
        }
        for tpl in self.dynamic_templates.values() {
            let effective_sb = tpl
                .job
                .sandbox
                .as_ref()
                .or(tpl.default_sandbox.as_ref())
                .cloned()
                .unwrap_or_default();
            if !effective_sb.backend.is_native() {
                effective_sb.validate(true)?;
            }
            validate_job_services(&tpl.template_id, &tpl.job.services, &effective_sb, true)?;
        }
        Ok(())
    }

    /// Audits all native (non-sandboxed) jobs and dynamic templates for OS-specific shell syntax
    /// that can diverge between desktop and CI runners.
    ///
    /// Jobs configured with a non-native `[sandbox]` profile (Podman, Docker, MicroSandbox,
    /// Apptainer) are considered hermetic and skipped.
    pub fn check_portability(&self) -> Vec<PortabilityIssue> {
        let mut issues = Vec::new();
        for job in self.jobs.values() {
            if job.sandbox.backend != crate::SandboxBackend::Native {
                continue;
            }
            for step in &job.steps {
                lint_step_command(&job.id, &step.id, &step.command, &mut issues);
            }
        }
        for tpl in self.dynamic_templates.values() {
            let effective_backend = tpl
                .job
                .sandbox
                .as_ref()
                .or(tpl.default_sandbox.as_ref())
                .map_or(crate::SandboxBackend::Native, |sb| sb.backend);
            if effective_backend != crate::SandboxBackend::Native {
                continue;
            }
            for step in &tpl.job.steps {
                if let Some(script) = &step.run {
                    lint_shell_script(&tpl.template_id, &step.id, script, &mut issues);
                } else if let Some(argv) = &step.command
                    && let Some(program) = argv.first()
                {
                    lint_exec_program(&tpl.template_id, &step.id, program, &mut issues);
                }
            }
        }
        issues
    }
}

/// Runs [`CompiledWorkflow::check_portability`] as a free function for ergonomic Layer 1 imports.
pub fn check_portability(workflow: &CompiledWorkflow) -> Vec<PortabilityIssue> {
    workflow.check_portability()
}

fn lint_step_command(
    job_id: &str,
    step_id: &str,
    command: &StepCommand,
    issues: &mut Vec<PortabilityIssue>,
) {
    match command {
        StepCommand::Shell(script) => lint_shell_script(job_id, step_id, script, issues),
        StepCommand::Argv { program, .. } => {
            lint_exec_program(job_id, step_id, program, issues);
        }
        StepCommand::Adapter { .. } => {}
    }
}

fn lint_shell_script(
    job_id: &str,
    step_id: &str,
    script: &str,
    issues: &mut Vec<PortabilityIssue>,
) {
    if script.contains("$KAT0_PIPELINE_OUTPUT")
        || script.contains("${KAT0_PIPELINE_OUTPUT}")
        || script.contains("%KAT0_PIPELINE_OUTPUT%")
    {
        issues.push(PortabilityIssue {
            job_id: job_id.to_owned(),
            step_id: step_id.to_owned(),
            code: "output_shell_redirection".to_owned(),
            message: "Step writes to KAT0_PIPELINE_OUTPUT using OS-specific shell redirection"
                .to_owned(),
            suggestion:
                "Use `command = [\"kat0-pipeline\", \"output\", \"set\", \"<KEY>\", \"<VALUE>\"]` or declare a pinned `[sandbox]` profile."
                    .to_owned(),
        });
        return;
    }

    const POSIX_PATTERNS: &[&str] = &[
        "if [",
        "[[ ",
        "export ",
        "$(",
        "printf ",
        "set -e",
        "set -u",
        "touch ",
        "rm -rf",
        "chmod ",
        "mktemp",
        "sh -c",
        "bash -c",
        "/bin/sh",
        "/bin/bash",
        ">> \"$",
        "> \"$",
    ];
    if let Some(hit) = POSIX_PATTERNS.iter().find(|pat| script.contains(*pat)) {
        issues.push(PortabilityIssue {
            job_id: job_id.to_owned(),
            step_id: step_id.to_owned(),
            code: "posix_shell_construct".to_owned(),
            message: format!(
                "Native `run` step contains POSIX-specific shell syntax ({hit:?}) that fails under Windows cmd.exe"
            ),
            suggestion:
                "Prefer `command = [...]` (direct exec without a shell) or declare a pinned `[sandbox]` profile for desktop-to-CI parity."
                    .to_owned(),
        });
    }

    let lower = script.to_ascii_lowercase();
    const WINDOWS_PATTERNS: &[&str] = &[
        "cmd /c",
        "cmd.exe",
        "powershell",
        "pwsh",
        "if exist ",
        "type nul",
        "set /p",
        "%errorlevel%",
        ">>\"%",
        ">> \"%",
        ">\"%",
        "> \"%",
    ];
    if let Some(hit) = WINDOWS_PATTERNS.iter().find(|pat| lower.contains(*pat)) {
        issues.push(PortabilityIssue {
            job_id: job_id.to_owned(),
            step_id: step_id.to_owned(),
            code: "windows_shell_construct".to_owned(),
            message: format!(
                "Native `run` step contains Windows-specific shell syntax ({hit:?}) that fails under POSIX sh"
            ),
            suggestion:
                "Prefer `command = [...]` (direct exec without a shell) or declare a pinned `[sandbox]` profile for desktop-to-CI parity."
                    .to_owned(),
        });
    }
}

fn lint_exec_program(
    job_id: &str,
    step_id: &str,
    program: &str,
    issues: &mut Vec<PortabilityIssue>,
) {
    let basename = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    const SHELL_BINARIES: &[&str] = &[
        "sh",
        "bash",
        "zsh",
        "dash",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
    ];
    if SHELL_BINARIES.contains(&basename.as_str()) {
        issues.push(PortabilityIssue {
            job_id: job_id.to_owned(),
            step_id: step_id.to_owned(),
            code: "shell_binary_invocation".to_owned(),
            message: format!(
                "Native `command` step invokes OS-specific shell binary {program:?} without a `[sandbox]`"
            ),
            suggestion:
                "Invoke the target tool directly via `command = [...]` or declare a pinned `[sandbox]` profile."
                    .to_owned(),
        });
    }
}

impl WorkflowDoc {
    /// Parses a TOML workflow document while enforcing [`MAX_WORKFLOW_BYTES`].
    pub fn parse_toml(input: &str) -> Result<Self, EngineError> {
        check_workflow_size(input)?;
        toml::from_str(input)
            .map_err(|error| EngineError::new(format!("Invalid TOML workflow: {error}")))
    }

    /// Parses a JSON workflow document while enforcing [`MAX_WORKFLOW_BYTES`].
    pub fn parse_json(input: &str) -> Result<Self, EngineError> {
        check_workflow_size(input)?;
        serde_json::from_str(input)
            .map_err(|error| EngineError::new(format!("Invalid JSON workflow: {error}")))
    }

    /// Parses a workflow document using the selected [`WorkflowFormat`].
    pub fn parse(format: WorkflowFormat, input: &str) -> Result<Self, EngineError> {
        match format {
            WorkflowFormat::Toml => Self::parse_toml(input),
            WorkflowFormat::Json => Self::parse_json(input),
        }
    }

    /// Detects [`WorkflowFormat`] from a file extension (`toml` or `json`).
    pub fn format_from_extension(ext: Option<&str>) -> Result<WorkflowFormat, EngineError> {
        match ext.map(str::to_ascii_lowercase).as_deref() {
            Some("toml") => Ok(WorkflowFormat::Toml),
            Some("json") => Ok(WorkflowFormat::Json),
            Some(other) => Err(EngineError::new(format!(
                "Unsupported workflow file extension {other:?}; expected .toml or .json"
            ))),
            None => Err(EngineError::new(
                "Workflow file must have a .toml or .json extension",
            )),
        }
    }

    /// Validates all workflow fields, expressions, retry policies, working directories, and DAG
    /// acyclicity, producing a [`CompiledWorkflow`].
    pub fn compile(&self) -> Result<CompiledWorkflow, EngineError> {
        if self.schema_version != WORKFLOW_SCHEMA_VERSION {
            return Err(EngineError::new(format!(
                "Unsupported workflow schema_version {}; expected {WORKFLOW_SCHEMA_VERSION}",
                self.schema_version
            )));
        }
        let workers = match self.workers {
            None => 1,
            Some(0) => {
                return Err(EngineError::new("Workflow workers must be at least 1"));
            }
            Some(count) => count,
        };
        if self.jobs.is_empty() {
            return Err(EngineError::new("Workflow must define at least one job"));
        }
        for (driver_name, driver_cfg) in &self.sandbox_drivers {
            driver_cfg.validate(driver_name)?;
        }
        if let Some(default_sandbox) = &self.sandbox {
            default_sandbox.validate(false)?;
            validate_external_sandbox_driver_ref(
                "workflow",
                default_sandbox,
                &self.sandbox_drivers,
            )?;
        }
        for (adapter_name, adapter_cfg) in &self.adapters {
            if builtin_adapter_manifest(adapter_name).is_some() {
                return Err(EngineError::new(format!(
                    "External adapter {adapter_name:?} cannot shadow built-in adapter name"
                )));
            }
            adapter_cfg.validate(adapter_name)?;
        }

        // Phase 1: Expand matrix jobs so downstream `needs` referencing a matrix base job ID
        // automatically fan-in across all expanded concrete jobs.
        struct ConcreteJobSpec<'a> {
            id: String,
            title: String,
            source: &'a WorkflowJob,
            matrix_group: Option<String>,
            matrix_values: BTreeMap<String, String>,
            matrix_max_parallel: Option<u16>,
            matrix_fail_fast: Option<bool>,
        }

        let mut expanded_by_base: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut dynamic_raw: BTreeMap<String, (&WorkflowJob, String, String)> = BTreeMap::new();
        let mut concrete_jobs: Vec<ConcreteJobSpec<'_>> = Vec::with_capacity(self.jobs.len());

        for (job_id, job) in &self.jobs {
            if job.uses.is_some() {
                return Err(EngineError::new(format!(
                    "Workflow job {job_id:?} uses a reusable workflow and must be resolved via resolve_workflow() before compile()"
                )));
            }
            if job.title.trim().is_empty() {
                return Err(EngineError::new(format!(
                    "Workflow job {job_id:?} must specify a non-empty `title`"
                )));
            }
            if let Some(matrix) = &job.matrix {
                if let Some(from_output) = &matrix.from_output {
                    if !matrix.axes.is_empty() || !matrix.include.is_empty() {
                        return Err(EngineError::new(format!(
                            "Job {job_id:?} cannot combine `matrix.from_output` with static `axes` or `include`"
                        )));
                    }
                    if let Some(0) = matrix.max_parallel {
                        return Err(EngineError::new(format!(
                            "Matrix on job {job_id:?} requires max_parallel >= 1"
                        )));
                    }
                    let (source_job_id, output_key) = parse_from_output_ref(from_output)?;
                    if source_job_id == *job_id {
                        return Err(EngineError::new(format!(
                            "Dynamic job {job_id:?} cannot reference its own outputs in `matrix.from_output`"
                        )));
                    }
                    if !job.needs.iter().any(|dep| dep == &source_job_id) {
                        return Err(EngineError::new(format!(
                            "Dynamic job {job_id:?} uses `matrix.from_output` from {source_job_id:?}, which must be listed in `needs`"
                        )));
                    }
                    dynamic_raw.insert(job_id.clone(), (job, source_job_id, output_key));
                    continue;
                }
                let entries = matrix.expand(job_id, &job.title)?;
                let expanded_ids: Vec<String> = entries.iter().map(|e| e.job_id.clone()).collect();
                expanded_by_base.insert(job_id.clone(), expanded_ids);
                for entry in entries {
                    concrete_jobs.push(ConcreteJobSpec {
                        id: entry.job_id,
                        title: entry.title,
                        source: job,
                        matrix_group: Some(entry.matrix_group),
                        matrix_values: entry.values,
                        matrix_max_parallel: matrix.max_parallel,
                        matrix_fail_fast: matrix.fail_fast,
                    });
                }
            } else {
                concrete_jobs.push(ConcreteJobSpec {
                    id: job_id.clone(),
                    title: job.title.clone(),
                    source: job,
                    matrix_group: None,
                    matrix_values: BTreeMap::new(),
                    matrix_max_parallel: None,
                    matrix_fail_fast: None,
                });
            }
        }

        if concrete_jobs.is_empty() {
            return Err(EngineError::new(
                "Workflow must define at least one static job before dynamic `matrix.from_output` templates",
            ));
        }

        let static_job_ids: BTreeSet<String> = concrete_jobs.iter().map(|c| c.id.clone()).collect();
        let mut dag_specs = Vec::with_capacity(concrete_jobs.len());
        let mut compiled_jobs = BTreeMap::new();

        for concrete in concrete_jobs {
            let job = concrete.source;
            let mut resolved_needs = Vec::with_capacity(job.needs.len());
            for dep in &job.needs {
                if dynamic_raw.contains_key(dep) {
                    return Err(EngineError::new(format!(
                        "Static job {:?} cannot depend on dynamic template job {dep:?} (graph expansion is strictly append-only)",
                        concrete.id
                    )));
                }
                if let Some(members) = expanded_by_base.get(dep) {
                    resolved_needs.extend(members.iter().cloned());
                } else {
                    resolved_needs.push(dep.clone());
                }
            }

            let (dag_spec, compiled_job) = compile_concrete_job(
                &concrete.id,
                concrete.title,
                job,
                &resolved_needs,
                concrete.matrix_group,
                concrete.matrix_values,
                concrete.matrix_max_parallel,
                concrete.matrix_fail_fast,
                JobOrigin::Static,
                &self.env,
                self.default_timeout_ms,
                &self.adapters,
                &self.sandbox_drivers,
                self.sandbox.as_ref(),
            )?;
            dag_specs.push(dag_spec);
            compiled_jobs.insert(compiled_job.id.clone(), compiled_job);
        }

        let mut dynamic_templates = BTreeMap::new();
        for (template_id, (job, source_job_id, output_key)) in dynamic_raw {
            if !static_job_ids.contains(source_job_id.as_str()) {
                return Err(EngineError::new(format!(
                    "Dynamic template {template_id:?} references parent {source_job_id:?}, which must be a static concrete job (maximum expansion depth is 1)"
                )));
            }
            if job.steps.is_empty() {
                return Err(EngineError::new(format!(
                    "Dynamic template job {template_id:?} must define at least one step"
                )));
            }
            let mut resolved_needs = Vec::with_capacity(job.needs.len());
            for dep in &job.needs {
                if !static_job_ids.contains(dep.as_str()) && !expanded_by_base.contains_key(dep) {
                    return Err(EngineError::new(format!(
                        "Dynamic template job {template_id:?} depends on unknown or non-static job {dep:?}"
                    )));
                }
                if let Some(members) = expanded_by_base.get(dep) {
                    resolved_needs.extend(members.iter().cloned());
                } else {
                    resolved_needs.push(dep.clone());
                }
            }
            // Statically validate step command forms, retries, and declared adapters before runtime.
            if let Some(retry) = &job.retries {
                retry.clone().into_policy()?;
            }
            for step in &job.steps {
                compile_step_command(&template_id, step, &self.adapters)?;
                if let Some(retry) = &step.retries {
                    retry.clone().into_policy()?;
                }
            }
            dynamic_templates.insert(
                template_id.clone(),
                DynamicJobTemplate {
                    template_id,
                    source_job_id,
                    output_key,
                    job: job.clone(),
                    resolved_needs,
                    workflow_env: self.env.clone(),
                    default_timeout_ms: self.default_timeout_ms,
                    adapters: self.adapters.clone(),
                    sandbox_drivers: self.sandbox_drivers.clone(),
                    default_sandbox: self.sandbox.clone(),
                },
            );
        }

        let plan = DagPlan::compile(self.title.clone(), self.description.clone(), dag_specs)?;
        let retry_budget = match self.retry_budget {
            Some(limit) => RetryBudget::bounded(limit),
            None => RetryBudget::unlimited(),
        };

        Ok(CompiledWorkflow {
            plan,
            workers,
            fail_fast: self.fail_fast,
            retry_budget,
            vars: self.vars.clone(),
            env: self.env.clone(),
            adapters: self.adapters.clone(),
            sandbox_drivers: self.sandbox_drivers.clone(),
            jobs: compiled_jobs,
            dynamic_templates,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn compile_concrete_job(
    job_id: &str,
    title: String,
    job: &WorkflowJob,
    resolved_needs: &[String],
    matrix_group: Option<String>,
    matrix_values: BTreeMap<String, String>,
    matrix_max_parallel: Option<u16>,
    matrix_fail_fast: Option<bool>,
    origin: JobOrigin,
    workflow_env: &BTreeMap<String, String>,
    default_timeout_ms: Option<u64>,
    adapters: &BTreeMap<String, ExternalAdapterConfig>,
    sandbox_drivers: &BTreeMap<String, ExternalSandboxDriverConfig>,
    default_sandbox: Option<&SandboxSpec>,
) -> Result<(DagJobSpec, CompiledJob), EngineError> {
    if job.steps.is_empty() {
        return Err(EngineError::new(format!(
            "Workflow job {job_id:?} must define at least one step"
        )));
    }
    let matrix_vals = &matrix_values;
    let working_dir = match &job.working_dir {
        Some(dir) => {
            let resolved = interpolate_matrix(dir, matrix_vals);
            validate_relative_working_dir(job_id, &resolved)?;
            Some(resolved)
        }
        None => None,
    };
    let job_condition = match &job.if_expr {
        Some(raw) => Some(Condition::parse(&interpolate_matrix(raw, matrix_vals))?),
        None => None,
    };
    let job_retry = match &job.retries {
        Some(retry) => retry.clone().into_policy()?,
        None => RetryPolicy::none(),
    };
    let needs_set: BTreeSet<&str> = resolved_needs.iter().map(String::as_str).collect();

    let artifacts = JobArtifactsSpec {
        upload: job
            .artifacts
            .upload
            .iter()
            .map(|up| crate::artifact::ArtifactUploadSpec {
                name: interpolate_matrix(&up.name, matrix_vals),
                path: interpolate_matrix(&up.path, matrix_vals),
                retention_days: up.retention_days,
            })
            .collect(),
        download: job
            .artifacts
            .download
            .iter()
            .map(|dl| crate::artifact::ArtifactDownloadSpec {
                from_job: interpolate_matrix(&dl.from_job, matrix_vals),
                name: interpolate_matrix(&dl.name, matrix_vals),
                into: interpolate_matrix(&dl.into, matrix_vals),
            })
            .collect(),
    };
    artifacts.validate(job_id)?;
    let resolved_paths: Vec<String> = job
        .paths
        .iter()
        .map(|pattern| interpolate_matrix(pattern, matrix_vals))
        .collect();
    crate::impact::validate_job_path_filters(job_id, "paths", &resolved_paths)?;
    let resolved_paths_ignore: Vec<String> = job
        .paths_ignore
        .iter()
        .map(|pattern| interpolate_matrix(pattern, matrix_vals))
        .collect();
    crate::impact::validate_job_path_filters(job_id, "paths_ignore", &resolved_paths_ignore)?;
    let mut resolved_sandbox = job
        .sandbox
        .clone()
        .or_else(|| default_sandbox.cloned())
        .unwrap_or_default();
    if let Some(image) = resolved_sandbox.image.as_mut() {
        *image = interpolate_matrix(image, matrix_vals);
    }
    if let Some(digest) = resolved_sandbox.image_digest.as_mut() {
        *digest = interpolate_matrix(digest, matrix_vals);
    }
    resolved_sandbox.validate(false)?;
    validate_external_sandbox_driver_ref(job_id, &resolved_sandbox, sandbox_drivers)?;
    let mut resolved_services = BTreeMap::new();
    for (svc_name, svc_spec) in &job.services {
        let mut interpolated = svc_spec.clone();
        interpolated.image = interpolate_matrix(&interpolated.image, matrix_vals);
        if let Some(digest) = interpolated.image_digest.as_mut() {
            *digest = interpolate_matrix(digest, matrix_vals);
        }
        for val in interpolated.env.values_mut() {
            *val = interpolate_matrix(val, matrix_vals);
        }
        if let Some(cmd) = interpolated.command.as_mut() {
            for arg in cmd.iter_mut() {
                *arg = interpolate_matrix(arg, matrix_vals);
            }
        }
        resolved_services.insert(svc_name.clone(), interpolated);
    }
    validate_job_services(job_id, &resolved_services, &resolved_sandbox, false)?;
    for dl in &artifacts.download {
        if !needs_set.contains(dl.from_job.as_str()) {
            return Err(EngineError::new(format!(
                "Artifact download {:?} on job {job_id:?} references {:?}, which is not listed in `needs`",
                dl.name, dl.from_job
            )));
        }
    }

    let mut protocol_steps = Vec::with_capacity(job.steps.len());
    let mut compiled_steps = Vec::with_capacity(job.steps.len());
    for step in &job.steps {
        let interpolated_step = WorkflowStep {
            id: step.id.clone(),
            title: interpolate_matrix(&step.title, matrix_vals),
            run: step
                .run
                .as_ref()
                .map(|script| interpolate_matrix(script, matrix_vals)),
            command: step.command.as_ref().map(|argv| {
                argv.iter()
                    .map(|arg| interpolate_matrix(arg, matrix_vals))
                    .collect()
            }),
            adapter: step.adapter.clone(),
            with: step
                .with
                .iter()
                .map(|(k, v)| (k.clone(), interpolate_matrix(v, matrix_vals)))
                .collect(),
            if_expr: step
                .if_expr
                .as_ref()
                .map(|raw| interpolate_matrix(raw, matrix_vals)),
            retries: step.retries.clone(),
            timeout_ms: step.timeout_ms,
            env: step
                .env
                .iter()
                .map(|(k, v)| (k.clone(), interpolate_matrix(v, matrix_vals)))
                .collect(),
        };
        let command = compile_step_command(job_id, &interpolated_step, adapters)?;
        let step_condition = match &interpolated_step.if_expr {
            Some(raw) => Some(Condition::parse(raw)?),
            None => None,
        };
        let step_retry = match &interpolated_step.retries {
            Some(retry) => retry.clone().into_policy()?,
            None => RetryPolicy::none(),
        };
        let mut merged_env = workflow_env.clone();
        for (k, v) in &job.env {
            merged_env.insert(k.clone(), interpolate_matrix(v, matrix_vals));
        }
        merged_env.extend(interpolated_step.env);

        protocol_steps.push(Step {
            id: interpolated_step.id.clone(),
            title: interpolated_step.title.clone(),
        });
        compiled_steps.push(CompiledStep {
            id: interpolated_step.id,
            title: interpolated_step.title,
            command,
            condition: step_condition,
            retry: step_retry,
            timeout_ms: interpolated_step
                .timeout_ms
                .or(job.timeout_ms)
                .or(default_timeout_ms),
            env: merged_env,
        });
    }

    let dag_spec = DagJobSpec {
        id: job_id.to_owned(),
        title,
        stage: job.stage.clone(),
        is_test: job.is_test,
        needs: resolved_needs.to_vec(),
        condition: job_condition,
        retry: job_retry,
        steps: protocol_steps,
        cases: Vec::new(),
        matrix_group,
        matrix_values,
        matrix_max_parallel,
        matrix_fail_fast,
        origin,
    };
    let compiled_job = CompiledJob {
        id: job_id.to_owned(),
        working_dir,
        allowed_secrets: job.secrets.iter().cloned().collect(),
        paths: resolved_paths,
        paths_ignore: resolved_paths_ignore,
        sandbox: resolved_sandbox,
        services: resolved_services,
        artifacts,
        steps: compiled_steps,
    };
    Ok((dag_spec, compiled_job))
}

fn validate_external_sandbox_driver_ref(
    scope: &str,
    sandbox: &SandboxSpec,
    sandbox_drivers: &BTreeMap<String, ExternalSandboxDriverConfig>,
) -> Result<(), EngineError> {
    if sandbox.backend != SandboxBackend::External {
        return Ok(());
    }
    let Some(driver) = sandbox.driver.as_deref() else {
        return Err(EngineError::new(format!(
            "Sandbox on {scope:?} uses `backend = \"external\"` without declaring `driver`"
        )));
    };
    if !sandbox_drivers.contains_key(driver) {
        return Err(EngineError::new(format!(
            "Sandbox on {scope:?} references undeclared external sandbox driver {driver:?}; declare `[sandbox_drivers.{driver}]` with a pinned SHA-256"
        )));
    }
    Ok(())
}

fn check_workflow_size(input: &str) -> Result<(), EngineError> {
    if input.len() > MAX_WORKFLOW_BYTES {
        return Err(EngineError::new(format!(
            "Workflow document exceeds maximum of {} KiB",
            MAX_WORKFLOW_BYTES / 1024
        )));
    }
    Ok(())
}

fn compile_step_command(
    job_id: &str,
    step: &WorkflowStep,
    external_adapters: &BTreeMap<String, ExternalAdapterConfig>,
) -> Result<StepCommand, EngineError> {
    match (&step.run, &step.command, &step.adapter) {
        (Some(script), None, None) => {
            if !step.with.is_empty() {
                return Err(EngineError::new(format!(
                    "Step {:?} in job {job_id:?} specifies `with` inputs without `adapter`",
                    step.id
                )));
            }
            if script.trim().is_empty() {
                return Err(EngineError::new(format!(
                    "Step {:?} in job {job_id:?} has an empty `run` command",
                    step.id
                )));
            }
            Ok(StepCommand::Shell(script.clone()))
        }
        (None, Some(argv), None) => {
            if !step.with.is_empty() {
                return Err(EngineError::new(format!(
                    "Step {:?} in job {job_id:?} specifies `with` inputs without `adapter`",
                    step.id
                )));
            }
            let Some((program, args)) = argv.split_first() else {
                return Err(EngineError::new(format!(
                    "Step {:?} in job {job_id:?} has an empty `command` array",
                    step.id
                )));
            };
            if program.trim().is_empty() {
                return Err(EngineError::new(format!(
                    "Step {:?} in job {job_id:?} has an empty executable name",
                    step.id
                )));
            }
            Ok(StepCommand::Argv {
                program: program.clone(),
                args: args.to_vec(),
            })
        }
        (None, None, Some(adapter_name)) => {
            if let Some(manifest) = builtin_adapter_manifest(adapter_name) {
                let inputs = manifest.resolve_inputs(&step.with)?;
                return Ok(StepCommand::Adapter {
                    name: adapter_name.clone(),
                    inputs,
                });
            }
            if external_adapters.contains_key(adapter_name) {
                return Ok(StepCommand::Adapter {
                    name: adapter_name.clone(),
                    inputs: step.with.clone(),
                });
            }
            Err(EngineError::new(format!(
                "Step {:?} in job {job_id:?} references unknown adapter {adapter_name:?}",
                step.id
            )))
        }
        (None, None, None) => Err(EngineError::new(format!(
            "Step {:?} in job {job_id:?} must specify one of `run`, `command`, or `adapter`",
            step.id
        ))),
        _ => Err(EngineError::new(format!(
            "Step {:?} in job {job_id:?} cannot combine `run`, `command`, and `adapter`",
            step.id
        ))),
    }
}

fn validate_relative_working_dir(job_id: &str, dir: &str) -> Result<(), EngineError> {
    if dir.is_empty()
        || dir.starts_with('/')
        || dir.contains('\\')
        || dir.contains(':')
        || dir.chars().any(char::is_control)
    {
        return Err(EngineError::new(format!(
            "working_dir {dir:?} on job {job_id:?} must be a safe relative POSIX path"
        )));
    }
    for segment in dir.split('/') {
        if segment.is_empty() || segment == ".." {
            return Err(EngineError::new(format!(
                "working_dir {dir:?} on job {job_id:?} must not traverse outside the workspace"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_TOML: &str = r#"
schema_version = 1
title = "CI Pipeline"
description = "Build, test, and cleanup"
workers = 2
fail_fast = true
retry_budget = 4

[vars]
mode = "ci"

[jobs.build]
title = "Build"
stage = "Build"
is_test = false
steps = [
  { id = "compile", title = "Compile workspace", command = ["cargo", "check", "--locked"] },
]

[jobs.test]
title = "Unit tests"
stage = "Verify"
needs = ["build"]
if = "success() && vars.mode == 'ci'"
retries = { max = 2, backoff_ms = 250, exponential = true, max_backoff_ms = 1000, retry_on = ["timeout"] }
steps = [
  { id = "unit", title = "Run tests", run = "cargo test --locked", timeout_ms = 30000 },
]

[jobs.cleanup]
title = "Cleanup"
stage = "Cleanup"
is_test = false
needs = ["test"]
if = "always()"
steps = [
  { id = "clean", title = "Clean temp files", run = "echo clean" },
]
"#;

    #[test]
    fn parses_and_compiles_valid_toml_and_json_workflows() {
        let doc = WorkflowDoc::parse_toml(SAMPLE_TOML).unwrap();
        let compiled = doc.compile().unwrap();
        assert_eq!(compiled.workers, 2);
        assert!(compiled.fail_fast);
        assert_eq!(compiled.plan.definition().columns.len(), 3);
        assert_eq!(
            compiled.plan.topological_order(),
            &["build", "test", "cleanup"]
        );

        let json_str = serde_json::to_string(&doc).unwrap();
        let from_json = WorkflowDoc::parse_json(&json_str).unwrap();
        assert_eq!(from_json.compile().unwrap(), compiled);
    }

    #[test]
    fn rejects_unknown_fields_bad_schema_traversal_and_ambiguous_commands() {
        assert!(WorkflowDoc::parse_toml("schema_version = 1\ntitle = 'A'\nextra = 1\n").is_err());

        let bad_version = SAMPLE_TOML.replace("schema_version = 1", "schema_version = 2");
        assert!(
            WorkflowDoc::parse_toml(&bad_version)
                .unwrap()
                .compile()
                .is_err()
        );

        let traversal = r#"
schema_version = 1
title = "Unsafe"
[jobs.a]
title = "A"
working_dir = "../etc"
steps = [{ id = "s1", title = "S1", run = "echo hi" }]
"#;
        assert!(
            WorkflowDoc::parse_toml(traversal)
                .unwrap()
                .compile()
                .is_err()
        );

        let both_cmds = r#"
schema_version = 1
title = "Ambiguous"
[jobs.a]
title = "A"
steps = [{ id = "s1", title = "S1", run = "echo hi", command = ["echo", "hi"] }]
"#;
        assert!(
            WorkflowDoc::parse_toml(both_cmds)
                .unwrap()
                .compile()
                .is_err()
        );

        assert!(WorkflowDoc::parse_toml(&" ".repeat(MAX_WORKFLOW_BYTES + 1)).is_err());
        assert_eq!(
            WorkflowDoc::format_from_extension(Some("toml")).unwrap(),
            WorkflowFormat::Toml
        );
        assert_eq!(
            WorkflowDoc::format_from_extension(Some("JSON")).unwrap(),
            WorkflowFormat::Json
        );
        assert!(WorkflowDoc::format_from_extension(Some("yaml")).is_err());
    }

    #[test]
    fn expands_matrix_jobs_interpolates_commands_and_rewrites_downstream_needs() {
        let toml_input = r#"
schema_version = 1
title = "Matrix CI"
description = "Cross-target tests"
workers = 4

[jobs.build]
title = "Build"
stage = "Build"
is_test = false
steps = [{ id = "b", title = "Build", run = "echo build" }]

[jobs.test]
title = "Test ${{ matrix.os }} / ${{ matrix.rust }}"
stage = "Verify"
needs = ["build"]
if = "success() && matrix.os != 'skipme'"
steps = [
  { id = "run", title = "Run on ${{ matrix.os }}", run = "echo ${{ matrix.os }}-${{ matrix.rust }}", env = { TARGET = "${{ matrix.os }}" } },
]

[jobs.test.matrix]
max_parallel = 2
fail_fast = true

[jobs.test.matrix.axes]
os = ["linux", "macos"]
rust = ["1.88", "stable"]

[[jobs.test.matrix.exclude]]
os = "macos"
rust = "1.88"

[jobs.summary]
title = "Summary"
stage = "Finalize"
is_test = false
needs = ["test"]
if = "always()"
steps = [{ id = "done", title = "Done", run = "echo done" }]
"#;
        let doc = WorkflowDoc::parse_toml(toml_input).unwrap();
        let compiled = doc.compile().unwrap();
        // 1 build + 3 matrix test jobs + 1 summary = 5 jobs.
        assert_eq!(compiled.plan.topological_order().len(), 5);
        let summary_spec = compiled.plan.job("summary").unwrap();
        assert_eq!(
            summary_spec.needs,
            vec![
                "test__linux_1-88",
                "test__linux_stable",
                "test__macos_stable"
            ]
        );
        let linux_step = &compiled.jobs.get("test__linux_1-88").unwrap().steps[0];
        assert_eq!(
            linux_step.command,
            StepCommand::Shell("echo linux-1.88".into())
        );
        assert_eq!(
            linux_step.env.get("TARGET").map(String::as_str),
            Some("linux")
        );
        let linux_dag = compiled.plan.job("test__linux_1-88").unwrap();
        assert_eq!(linux_dag.matrix_group.as_deref(), Some("test"));
        assert_eq!(linux_dag.matrix_max_parallel, Some(2));
        assert_eq!(linux_dag.matrix_fail_fast, Some(true));
    }

    #[test]
    fn compiles_builtin_and_external_adapters_and_validates_artifacts() {
        let toml_input = r#"
schema_version = 1
title = "Adapters and Artifacts"
description = "Test adapters and CAS handoff"

[adapters.custom]
path = "tools/kat0-adapter-custom"
sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
capabilities = ["exec_process"]

[jobs.build]
title = "Build"
stage = "Build"
is_test = false
steps = [
  { id = "probe", title = "Health", adapter = "http", with = { url = "http://127.0.0.1:8080/health" } },
  { id = "ext", title = "Custom", adapter = "custom", with = { mode = "fast" } },
]
[jobs.build.artifacts]
upload = [{ name = "dist-bundle", path = "dist/app.tar.gz", retention_days = 7 }]

[jobs.verify]
title = "Verify"
stage = "Verify"
needs = ["build"]
steps = [{ id = "v", title = "Check", run = "echo ok" }]
[jobs.verify.artifacts]
download = [{ from_job = "build", name = "dist-bundle", into = "in/app.tar.gz" }]
"#;
        let doc = WorkflowDoc::parse_toml(toml_input).unwrap();
        let compiled = doc.compile().unwrap();
        let build_job = compiled.jobs.get("build").unwrap();
        match &build_job.steps[0].command {
            StepCommand::Adapter { name, inputs } => {
                assert_eq!(name, "http");
                assert_eq!(inputs.get("method").map(String::as_str), Some("GET"));
                assert_eq!(inputs.get("expect_status").map(String::as_str), Some("200"));
            }
            other => panic!("expected http adapter command, got {other:?}"),
        }
        assert_eq!(build_job.artifacts.upload.len(), 1);
        assert_eq!(
            compiled
                .jobs
                .get("verify")
                .unwrap()
                .artifacts
                .download
                .len(),
            1
        );

        // External adapter shadowing a built-in name must be rejected.
        let shadow_toml = r#"
schema_version = 1
title = "Shadow"
description = "Bad"
[adapters.http]
path = "tools/fake-http"
sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
[jobs.a]
title = "A"
stage = "S"
steps = [{ id = "s", title = "S", run = "echo a" }]
"#;
        assert!(
            WorkflowDoc::parse_toml(shadow_toml)
                .unwrap()
                .compile()
                .is_err()
        );

        // Artifact download from a job not in `needs` must be rejected.
        let bad_download = r#"
schema_version = 1
title = "Bad Download"
description = "Missing needs"
[jobs.build]
title = "Build"
stage = "Build"
steps = [{ id = "b", title = "B", run = "echo b" }]
[jobs.verify]
title = "Verify"
stage = "Verify"
steps = [{ id = "v", title = "V", run = "echo v" }]
[jobs.verify.artifacts]
download = [{ from_job = "build", name = "bundle", into = "in/bundle" }]
"#;
        assert!(
            WorkflowDoc::parse_toml(bad_download)
                .unwrap()
                .compile()
                .is_err()
        );
    }

    #[test]
    fn compiles_and_expands_dynamic_matrix_from_output_and_rejects_hostile_payloads() {
        use crate::{DagScheduler, JobOutcome, ScheduleAction, SchedulerOptions};
        use kat0_pipeline_protocol::model::{JobOrigin, Status};
        use kat0_pipeline_protocol::v3::{Event, RunState, SCHEMA_VERSION, TerminalStatus};

        let toml_input = r#"
schema_version = 1
title = "Hybrid Monorepo"
description = "Static plan -> dynamic test fan-out"

[jobs.plan]
title = "Detect Changed Crates"
stage = "Plan"
is_test = false
steps = [{ id = "scan", title = "Scan workspace", run = "echo scan" }]

[jobs.test_pkg]
title = "Test ${{ matrix.pkg }}"
stage = "Dynamic Test"
needs = ["plan"]
steps = [{ id = "run", title = "Cargo test ${{ matrix.pkg }}", run = "cargo test -p ${{ matrix.pkg }}" }]
[jobs.test_pkg.matrix]
from_output = "needs.plan.outputs.matrix"
max_parallel = 2
"#;
        let doc = WorkflowDoc::parse_toml(toml_input).unwrap();
        let compiled = doc.compile().unwrap();
        assert_eq!(compiled.jobs.len(), 1);
        assert!(compiled.jobs.contains_key("plan"));
        assert_eq!(compiled.dynamic_templates.len(), 1);

        let mut scheduler = DagScheduler::new(
            compiled.plan.clone(),
            SchedulerOptions {
                max_workers: 4,
                ..SchedulerOptions::default()
            },
        );
        let mut state = RunState::start(Event::RunStarted {
            schema_version: SCHEMA_VERSION,
            definition: compiled.plan.definition().clone(),
            workers: Some(4),
        })
        .unwrap();

        let actions = scheduler.poll();
        assert_eq!(
            actions,
            vec![ScheduleAction::Start {
                job_id: "plan".into(),
                attempt: 1,
            }]
        );
        let mut outputs = BTreeMap::new();
        let raw_payload = r#"{"include":[{"pkg":"protocol"},{"pkg":"engine"}]}"#;
        outputs.insert("matrix".into(), raw_payload.into());
        scheduler
            .record_outcome(
                "plan",
                JobOutcome {
                    status: Status::Passed,
                    failure_kind: None,
                    outputs,
                },
            )
            .unwrap();
        state
            .apply(Event::JobStarted {
                at_ms: 1,
                job_id: "plan".into(),
                attempt: Some(1),
            })
            .unwrap();
        state
            .apply(Event::JobFinished {
                at_ms: 5,
                job_id: "plan".into(),
                status: TerminalStatus::Passed,
                kind: None,
                reason: None,
            })
            .unwrap();

        let tpl = compiled.dynamic_templates.get("test_pkg").unwrap();
        let outcome = scheduler
            .expand_from_output("plan", tpl, raw_payload)
            .unwrap();
        assert_eq!(outcome.compiled_jobs.len(), 2);
        let expected_sha = crate::sha256::hex_prefix(raw_payload.as_bytes(), 32);
        assert_eq!(outcome.payload_sha256, expected_sha);

        // Apply GraphExpanded into RunState and verify monotonic append + JobOrigin metadata.
        state.apply(outcome.event.clone()).unwrap();
        let snap = state.snapshot();
        assert_eq!(snap.definition().columns.len(), 2);
        assert_eq!(snap.definition().jobs().count(), 3);
        for job in &snap.definition().columns[1].jobs {
            assert_eq!(
                job.origin,
                JobOrigin::Dynamic {
                    parent_job_id: "plan".into(),
                    payload_sha256: expected_sha.clone(),
                }
            );
        }

        // Scheduler immediately dispatches the dynamically added jobs.
        let dyn_actions = scheduler.poll();
        assert_eq!(dyn_actions.len(), 2);
        for act in &dyn_actions {
            if let ScheduleAction::Start { job_id, .. } = act {
                assert!(outcome.compiled_jobs.contains_key(job_id));
                scheduler
                    .record_outcome(
                        job_id,
                        JobOutcome {
                            status: Status::Passed,
                            failure_kind: None,
                            outputs: BTreeMap::new(),
                        },
                    )
                    .unwrap();
            } else {
                panic!("expected Start, got {act:?}");
            }
        }
        assert!(scheduler.is_complete());

        // Negative: unknown/injected command field in generator JSON must be rejected.
        let injected = r#"{"include":[{"pkg":"a"}],"run":"rm -rf /"}"#;
        assert!(scheduler.expand_from_output("plan", tpl, injected).is_err());

        // Negative: non-string row value (e.g. nested object/array) must be rejected.
        let bad_val = r#"[{"pkg":["evil"]}]"#;
        assert!(scheduler.expand_from_output("plan", tpl, bad_val).is_err());

        // Negative: static job depending on dynamic template must fail compilation.
        let bad_dep = format!(
            "{toml_input}\n[jobs.after]\ntitle = \"After\"\nstage = \"Deploy\"\nneeds = [\"test_pkg\"]\nsteps = [{{ id = \"s\", title = \"S\", run = \"echo x\" }}]\n"
        );
        assert!(
            WorkflowDoc::parse_toml(&bad_dep)
                .unwrap()
                .compile()
                .is_err()
        );

        // Negative: dynamic depth > 1 (dynamic template referencing another dynamic template).
        let depth_gt_1 = format!(
            "{toml_input}\n[jobs.second_dyn]\ntitle = \"Second\"\nstage = \"D2\"\nneeds = [\"test_pkg\"]\nsteps = [{{ id = \"s\", title = \"S\", run = \"echo x\" }}]\n[jobs.second_dyn.matrix]\nfrom_output = \"needs.test_pkg.outputs.more\"\n"
        );
        assert!(
            WorkflowDoc::parse_toml(&depth_gt_1)
                .unwrap()
                .compile()
                .is_err()
        );

        // Negative: exceeding MAX_DYNAMIC_EXPANSIONS_PER_RUN is rejected.
        let mut sched2 = DagScheduler::new(compiled.plan.clone(), SchedulerOptions::default());
        let _ = sched2.poll();
        sched2
            .record_outcome(
                "plan",
                JobOutcome {
                    status: Status::Passed,
                    failure_kind: None,
                    outputs: BTreeMap::new(),
                },
            )
            .unwrap();
        for i in 0..kat0_pipeline_protocol::limits::MAX_DYNAMIC_EXPANSIONS_PER_RUN {
            let p = format!(r#"[{{"pkg":"p{i}"}}]"#);
            assert!(sched2.expand_from_output("plan", tpl, &p).is_ok());
        }
        let overflow = r#"[{"pkg":"overflow"}]"#;
        assert!(sched2.expand_from_output("plan", tpl, overflow).is_err());
    }

    #[test]
    fn check_portability_flags_native_os_shell_constructs_and_allows_sandboxed_or_argv_steps() {
        let toml_input = r#"
schema_version = 1
title = "Portability Audit"

[jobs.portable]
title = "Portable"
stage = "Build"
steps = [
  { id = "s1", title = "Direct argv", command = ["cargo", "test", "--locked"] },
  { id = "s2", title = "Portable output", command = ["kat0-pipeline", "output", "set", "target", "staging"] },
]

[jobs.non_portable]
title = "Non-portable"
stage = "Build"
steps = [
  { id = "out", title = "Shell output", run = 'echo target=staging >> "$KAT0_PIPELINE_OUTPUT"' },
  { id = "posix", title = "POSIX if", run = "if [ -f a ]; then touch b; fi" },
  { id = "win", title = "Windows if", run = "if exist a (type nul > b)" },
  { id = "sh_bin", title = "Shell binary", command = ["sh", "-c", "echo hi"] },
]

[jobs.hermetic]
title = "Sandboxed Linux"
stage = "Verify"
[jobs.hermetic.sandbox]
backend = "podman"
image = "docker.io/library/alpine:3.21"
steps = [
  { id = "ok", title = "POSIX inside container", run = 'printf "a=1\n" >> "$KAT0_PIPELINE_OUTPUT"' },
]
"#;
        // Move `steps` before `[jobs.hermetic.sandbox]` for valid TOML table nesting.
        let fixed_toml = toml_input.replace(
            "[jobs.hermetic.sandbox]\nbackend = \"podman\"\nimage = \"docker.io/library/alpine:3.21\"\nsteps = [\n  { id = \"ok\", title = \"POSIX inside container\", run = 'printf \"a=1\\n\" >> \"$KAT0_PIPELINE_OUTPUT\"' },\n]",
            "steps = [\n  { id = \"ok\", title = \"POSIX inside container\", run = 'printf \"a=1\\n\" >> \"$KAT0_PIPELINE_OUTPUT\"' },\n]\n[jobs.hermetic.sandbox]\nbackend = \"podman\"\nimage = \"docker.io/library/alpine:3.21\"",
        );
        let compiled = WorkflowDoc::parse_toml(&fixed_toml)
            .unwrap()
            .compile()
            .unwrap();
        let issues = compiled.check_portability();
        assert_eq!(issues.len(), 4);
        assert!(issues.iter().all(|i| i.job_id == "non_portable"));
        assert!(
            issues
                .iter()
                .any(|i| i.step_id == "out" && i.code == "output_shell_redirection")
        );
        assert!(
            issues
                .iter()
                .any(|i| i.step_id == "posix" && i.code == "posix_shell_construct")
        );
        assert!(
            issues
                .iter()
                .any(|i| i.step_id == "win" && i.code == "windows_shell_construct")
        );
        assert!(
            issues
                .iter()
                .any(|i| i.step_id == "sh_bin" && i.code == "shell_binary_invocation")
        );

        // validate_output_entry rejects injection newlines/NUL and invalid keys.
        assert!(validate_output_entry("matrix", r#"{"include":[{"pkg":"a"}]}"#).is_ok());
        assert!(validate_output_entry("", "v").is_err());
        assert!(validate_output_entry("bad key", "v").is_err());
        assert!(validate_output_entry("k", "line1\nforged=1").is_err());
        assert!(validate_output_entry("k", "line1\r\nforged=1").is_err());
        assert!(validate_output_entry("k", "nul\0byte").is_err());
    }
}
