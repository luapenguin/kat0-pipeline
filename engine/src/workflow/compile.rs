// SPDX-License-Identifier: AGPL-3.0-only

//! Concrete job and step compilation helpers for [`super::WorkflowDoc`].

use std::collections::{BTreeMap, BTreeSet};

use kat0_pipeline_protocol::{
    limits::MAX_WORKFLOW_BYTES,
    model::{JobOrigin, Step},
};

use crate::{
    Condition, DagJobSpec, EngineError, ExternalAdapterConfig, ExternalSandboxDriverConfig,
    JobArtifactsSpec, RetryPolicy, SandboxBackend, SandboxSpec, builtin_adapter_manifest,
    matrix::interpolate_matrix, validate_job_services,
};

use super::{CompiledJob, CompiledStep, StepCommand, WorkflowJob, WorkflowStep};

pub(super) struct ConcreteJobInput<'a> {
    pub(super) job_id: &'a str,
    pub(super) title: String,
    pub(super) job: &'a WorkflowJob,
    pub(super) resolved_needs: &'a [String],
    pub(super) matrix_group: Option<String>,
    pub(super) matrix_values: BTreeMap<String, String>,
    pub(super) matrix_max_parallel: Option<u16>,
    pub(super) matrix_fail_fast: Option<bool>,
    pub(super) origin: JobOrigin,
}

pub(super) struct WorkflowCompileEnv<'a> {
    pub(super) workflow_env: &'a BTreeMap<String, String>,
    pub(super) default_timeout_ms: Option<u64>,
    pub(super) adapters: &'a BTreeMap<String, ExternalAdapterConfig>,
    pub(super) sandbox_drivers: &'a BTreeMap<String, ExternalSandboxDriverConfig>,
    pub(super) default_sandbox: Option<&'a SandboxSpec>,
}

pub(super) fn compile_concrete_job(
    input: ConcreteJobInput<'_>,
    env: &WorkflowCompileEnv<'_>,
) -> Result<(DagJobSpec, CompiledJob), EngineError> {
    let ConcreteJobInput {
        job_id,
        title,
        job,
        resolved_needs,
        matrix_group,
        matrix_values,
        matrix_max_parallel,
        matrix_fail_fast,
        origin,
    } = input;
    let WorkflowCompileEnv {
        workflow_env,
        default_timeout_ms,
        adapters,
        sandbox_drivers,
        default_sandbox,
    } = *env;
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

pub(super) fn validate_external_sandbox_driver_ref(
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

pub(super) fn check_workflow_size(input: &str) -> Result<(), EngineError> {
    if input.len() > MAX_WORKFLOW_BYTES {
        return Err(EngineError::new(format!(
            "Workflow document exceeds maximum of {} KiB",
            MAX_WORKFLOW_BYTES / 1024
        )));
    }
    Ok(())
}

pub(super) fn compile_step_command(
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
