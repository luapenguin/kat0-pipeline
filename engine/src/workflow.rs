// SPDX-License-Identifier: AGPL-3.0-only

//! Versioned declarative workflow parser (`kat0-pipeline.toml` and JSON) compiling into [`DagPlan`].

use std::collections::{BTreeMap, BTreeSet};

use kat0_pipeline_protocol::{
    limits::MAX_WORKFLOW_BYTES,
    model::{FailureKind, Step},
};
use serde::{Deserialize, Serialize};

use crate::{
    EngineError,
    dag::{DagJobSpec, DagPlan},
    expr::Condition,
    retry::{BackoffStrategy, RetryBudget, RetryPolicy},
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
    /// Mutually exclusive with [`Self::command`].
    #[serde(default)]
    pub run: Option<String>,
    /// Direct argv vector executed without a shell (`[program, arg1, ...]`).
    /// Mutually exclusive with [`Self::run`].
    #[serde(default)]
    pub command: Option<Vec<String>>,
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
    /// Display title rendered on the job card.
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
    /// Ordered steps executed by this job.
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
    /// Workflow variables exposed via `vars.<KEY>` in conditional expressions.
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
    /// Workflow-wide environment variables exposed to steps and `env.<KEY>` expressions.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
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
    /// Ordered compiled steps.
    pub steps: Vec<CompiledStep>,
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
    /// Compiled execution details keyed by job ID.
    pub jobs: BTreeMap<String, CompiledJob>,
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

        let mut dag_specs = Vec::with_capacity(self.jobs.len());
        let mut compiled_jobs = BTreeMap::new();

        for (job_id, job) in &self.jobs {
            if job.steps.is_empty() {
                return Err(EngineError::new(format!(
                    "Workflow job {job_id:?} must define at least one step"
                )));
            }
            if let Some(dir) = &job.working_dir {
                validate_relative_working_dir(job_id, dir)?;
            }
            let job_condition = match &job.if_expr {
                Some(raw) => Some(Condition::parse(raw)?),
                None => None,
            };
            let job_retry = match &job.retries {
                Some(retry) => retry.clone().into_policy()?,
                None => RetryPolicy::none(),
            };

            let mut protocol_steps = Vec::with_capacity(job.steps.len());
            let mut compiled_steps = Vec::with_capacity(job.steps.len());
            for step in &job.steps {
                let command = compile_step_command(job_id, step)?;
                let step_condition = match &step.if_expr {
                    Some(raw) => Some(Condition::parse(raw)?),
                    None => None,
                };
                let step_retry = match &step.retries {
                    Some(retry) => retry.clone().into_policy()?,
                    None => RetryPolicy::none(),
                };
                let mut merged_env = self.env.clone();
                merged_env.extend(job.env.clone());
                merged_env.extend(step.env.clone());

                protocol_steps.push(Step {
                    id: step.id.clone(),
                    title: step.title.clone(),
                });
                compiled_steps.push(CompiledStep {
                    id: step.id.clone(),
                    title: step.title.clone(),
                    command,
                    condition: step_condition,
                    retry: step_retry,
                    timeout_ms: step
                        .timeout_ms
                        .or(job.timeout_ms)
                        .or(self.default_timeout_ms),
                    env: merged_env,
                });
            }

            dag_specs.push(DagJobSpec {
                id: job_id.clone(),
                title: job.title.clone(),
                stage: job.stage.clone(),
                is_test: job.is_test,
                needs: job.needs.clone(),
                condition: job_condition,
                retry: job_retry,
                steps: protocol_steps,
                cases: Vec::new(),
            });
            compiled_jobs.insert(
                job_id.clone(),
                CompiledJob {
                    id: job_id.clone(),
                    working_dir: job.working_dir.clone(),
                    steps: compiled_steps,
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
            jobs: compiled_jobs,
        })
    }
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

fn compile_step_command(job_id: &str, step: &WorkflowStep) -> Result<StepCommand, EngineError> {
    match (&step.run, &step.command) {
        (Some(script), None) => {
            if script.trim().is_empty() {
                return Err(EngineError::new(format!(
                    "Step {:?} in job {job_id:?} has an empty `run` command",
                    step.id
                )));
            }
            Ok(StepCommand::Shell(script.clone()))
        }
        (None, Some(argv)) => {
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
        (Some(_), Some(_)) => Err(EngineError::new(format!(
            "Step {:?} in job {job_id:?} cannot specify both `run` and `command`",
            step.id
        ))),
        (None, None) => Err(EngineError::new(format!(
            "Step {:?} in job {job_id:?} must specify either `run` or `command`",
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
}
