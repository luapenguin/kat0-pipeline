// SPDX-License-Identifier: AGPL-3.0-only

//! Per-job execution runner: secret resolution, artifact download/upload, step retries,
//! and output collection for `kat0-pipeline exec`.

use std::{
    collections::BTreeMap,
    fs as std_fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use kat0_pipeline_engine::{
    ArtifactDescriptor, CompiledJob, EvalContext, ExternalAdapterConfig,
    ExternalSandboxDriverConfig, JobOutcome, SecretAuditRecord, SecretRedactor, SecretString,
    validate_safe_rel_path,
};
use kat0_pipeline_protocol::{
    model::{FailureKind as ProtocolFailureKind, SkipReason},
    v3::{Event, TerminalStatus},
};
use kat0_pipeline_store::{ChainedSecretProvider, LocalCasStore};
use tokio::{
    sync::{mpsc, watch},
    task::JoinSet,
    time::sleep,
};

use crate::sandbox::{
    JobServicesRequest, SandboxRunner, ServiceStartError, prepare_sandbox_exchange_dir,
    restrict_dir_permissions, start_job_services,
};

use super::{
    WorkerMsg,
    artifacts::{download_job_artifacts, upload_job_artifacts},
    current_unix_ms,
    diagnostics::{StepErrorNotes, lock_recover, record_step_error_note, scrub_with_redactor},
    elapsed_since,
    output_file::read_job_outputs,
    step::{
        NativeStepContext, SandboxedStepContext, StepRunOutcome, run_sandboxed_step,
        run_single_step,
    },
};

pub(super) struct JobRuntimeContext {
    pub(super) run_id: String,
    pub(super) workspace_root: PathBuf,
    pub(super) canonical_workspace_root: PathBuf,
    pub(super) started_at: Instant,
    pub(super) shutdown_grace: Duration,
    pub(super) strict_digests: bool,
    pub(super) json_output: bool,
    pub(super) sandbox_runner: Arc<dyn SandboxRunner>,
    pub(super) external_adapters: Arc<BTreeMap<String, ExternalAdapterConfig>>,
    pub(super) external_sandbox_drivers: Arc<BTreeMap<String, ExternalSandboxDriverConfig>>,
    pub(super) artifact_store: Option<Arc<LocalCasStore>>,
    pub(super) secret_provider: Arc<ChainedSecretProvider>,
    pub(super) redactor: Arc<Mutex<SecretRedactor>>,
    pub(super) secret_audits: Arc<Mutex<Vec<SecretAuditRecord>>>,
    pub(super) recorded_artifacts: Arc<Mutex<Vec<ArtifactDescriptor>>>,
    pub(super) step_error_notes: Arc<Mutex<StepErrorNotes>>,
}

pub(super) fn spawn_job_attempt(
    set: &mut JoinSet<()>,
    job: CompiledJob,
    eval_ctx: EvalContext,
    runtime: Arc<JobRuntimeContext>,
    tx: mpsc::Sender<WorkerMsg>,
    cancel_rx: watch::Receiver<bool>,
) {
    set.spawn(async move {
        let outcome = run_compiled_job(&job, &eval_ctx, &runtime, &tx, cancel_rx).await;
        let _ = tx
            .send(WorkerMsg::JobDone {
                job_id: job.id,
                outcome,
            })
            .await;
    });
}

struct PreparedJobWorkspace {
    _staging_dir: tempfile::TempDir,
    output_dir_path: PathBuf,
    artifacts_dir_path: Option<PathBuf>,
    output_path: PathBuf,
    cwd: PathBuf,
}

impl PreparedJobWorkspace {
    fn prepare(
        job: &CompiledJob,
        runtime: &JobRuntimeContext,
    ) -> Result<Self, ProtocolFailureKind> {
        let staging_dir = tempfile::Builder::new()
            .prefix("kat0-job-")
            .tempdir()
            .map_err(|_| ProtocolFailureKind::Startup)?;
        if restrict_dir_permissions(staging_dir.path()).is_err() {
            return Err(ProtocolFailureKind::Startup);
        }
        let (output_dir_path, artifacts_dir_path) = if !job.sandbox.backend.is_native() {
            let out_dir = prepare_sandbox_exchange_dir(staging_dir.path(), "out")
                .map_err(|_| ProtocolFailureKind::Startup)?;
            let art_dir = prepare_sandbox_exchange_dir(staging_dir.path(), "art")
                .map_err(|_| ProtocolFailureKind::Startup)?;
            (out_dir, Some(art_dir))
        } else {
            (staging_dir.path().to_path_buf(), None)
        };
        let output_path = output_dir_path.join("output.env");
        let cwd = match &job.working_dir {
            Some(rel) => resolve_job_working_dir(&runtime.workspace_root, rel).map_err(|err| {
                let msg = scrub_with_redactor(&runtime.redactor, &err);
                eprintln!(
                    "[kat0-pipeline] Invalid working_dir for job {:?}: {msg}",
                    job.id
                );
                record_step_error_note(
                    &runtime.step_error_notes,
                    &runtime.redactor,
                    &job.id,
                    None,
                    &msg,
                );
                ProtocolFailureKind::Startup
            })?,
            None => runtime.workspace_root.clone(),
        };
        Ok(Self {
            _staging_dir: staging_dir,
            output_dir_path,
            artifacts_dir_path,
            output_path,
            cwd,
        })
    }
}

fn resolve_job_secrets(
    job: &CompiledJob,
    runtime: &JobRuntimeContext,
) -> Result<BTreeMap<String, SecretString>, ProtocolFailureKind> {
    if job.allowed_secrets.is_empty() {
        return Ok(BTreeMap::new());
    }
    let now_ms = current_unix_ms();
    match runtime
        .secret_provider
        .resolve_for_job(&job.id, &job.allowed_secrets, now_ms)
    {
        Ok((resolved, audits)) => {
            {
                let mut guard = lock_recover(&runtime.redactor);
                for secret in resolved.values() {
                    guard.register(secret);
                }
            }
            lock_recover(&runtime.secret_audits).extend(audits);
            Ok(resolved)
        }
        Err(err) => {
            let msg = scrub_with_redactor(&runtime.redactor, &err.to_string());
            eprintln!(
                "[kat0-pipeline] Failed to resolve declared secrets for job {:?}: {msg}",
                job.id
            );
            record_step_error_note(
                &runtime.step_error_notes,
                &runtime.redactor,
                &job.id,
                None,
                &msg,
            );
            Err(ProtocolFailureKind::Startup)
        }
    }
}

async fn start_services_for_job(
    job: &CompiledJob,
    runtime: &JobRuntimeContext,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<Option<crate::sandbox::ActiveJobServices>, JobOutcome> {
    if job.services.is_empty() {
        return Ok(None);
    }
    match start_job_services(
        &JobServicesRequest {
            run_id: &runtime.run_id,
            job_id: &job.id,
            services: &job.services,
            job_sandbox: &job.sandbox,
            strict_digests: runtime.strict_digests,
            redactor: &runtime.redactor,
        },
        cancel_rx,
    )
    .await
    {
        Ok(active) => Ok(Some(active)),
        Err(ServiceStartError::Cancelled) => Err(JobOutcome::cancelled()),
        Err(ServiceStartError::Failed { kind, message }) => {
            eprintln!("[kat0-pipeline] {message}");
            record_step_error_note(
                &runtime.step_error_notes,
                &runtime.redactor,
                &job.id,
                None,
                &message,
            );
            Err(JobOutcome::failed(kind))
        }
    }
}

struct StepExecutionEnv<'a> {
    workspace: &'a PreparedJobWorkspace,
    job_secret_env: &'a BTreeMap<String, SecretString>,
    service_env: &'a BTreeMap<String, String>,
    service_network: Option<&'a str>,
}

async fn run_step_with_retries(
    job: &CompiledJob,
    step: &kat0_pipeline_engine::CompiledStep,
    env: &StepExecutionEnv<'_>,
    runtime: &JobRuntimeContext,
    tx: &mpsc::Sender<WorkerMsg>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Option<JobOutcome> {
    let mut attempt = 1u16;
    loop {
        let start_ms = elapsed_since(runtime.started_at);
        let _ = tx
            .send(WorkerMsg::Event(Event::StepStarted {
                job_id: job.id.clone(),
                case_id: None,
                step_id: step.id.clone(),
                title: None,
                at_ms: start_ms,
                attempt: (attempt > 1).then_some(attempt),
            }))
            .await;

        let step_outcome = if !job.sandbox.backend.is_native() {
            run_sandboxed_step(
                &SandboxedStepContext {
                    job_id: &job.id,
                    sandbox: &job.sandbox,
                    working_subdir: job.working_dir.as_deref(),
                    step,
                    attempt,
                    output_host_dir: &env.workspace.output_dir_path,
                    artifacts_host_dir: env
                        .workspace
                        .artifacts_dir_path
                        .as_deref()
                        .unwrap_or(&env.workspace.output_dir_path),
                    job_secret_env: env.job_secret_env,
                    service_env: env.service_env,
                    service_network: env.service_network,
                },
                runtime,
                cancel_rx,
            )
            .await
        } else {
            run_single_step(
                &NativeStepContext {
                    job_id: &job.id,
                    step,
                    cwd: &env.workspace.cwd,
                    output_path: &env.workspace.output_path,
                    job_secret_env: env.job_secret_env,
                    service_env: env.service_env,
                },
                runtime,
                cancel_rx,
            )
            .await
        };
        let finish_ms = elapsed_since(runtime.started_at);

        match step_outcome {
            StepRunOutcome::Passed => {
                emit_step_finished(
                    tx,
                    &job.id,
                    &step.id,
                    TerminalStatus::Passed,
                    finish_ms,
                    None,
                )
                .await;
                return None;
            }
            StepRunOutcome::Cancelled => {
                emit_step_finished(
                    tx,
                    &job.id,
                    &step.id,
                    TerminalStatus::Cancelled,
                    finish_ms,
                    None,
                )
                .await;
                return Some(JobOutcome::cancelled());
            }
            StepRunOutcome::Failed(kind) => {
                emit_step_finished(
                    tx,
                    &job.id,
                    &step.id,
                    TerminalStatus::Failed,
                    finish_ms,
                    Some(kind),
                )
                .await;
                if !*cancel_rx.borrow() && step.retry.should_retry(attempt, kind) {
                    let delay_ms = step.retry.delay_ms(attempt);
                    if delay_ms > 0 {
                        tokio::select! {
                            () = sleep(Duration::from_millis(delay_ms)) => {}
                            _ = cancel_rx.changed() => {
                                return Some(JobOutcome::cancelled());
                            }
                        }
                    }
                    attempt = attempt.saturating_add(1);
                    continue;
                }
                return Some(JobOutcome::failed(kind));
            }
        }
    }
}

async fn emit_step_finished(
    tx: &mpsc::Sender<WorkerMsg>,
    job_id: &str,
    step_id: &str,
    status: TerminalStatus,
    at_ms: u64,
    kind: Option<ProtocolFailureKind>,
) {
    let _ = tx
        .send(WorkerMsg::Event(Event::StepFinished {
            job_id: job_id.to_owned(),
            case_id: None,
            step_id: step_id.to_owned(),
            status,
            at_ms,
            kind,
            reason: None,
        }))
        .await;
}

async fn run_compiled_job(
    job: &CompiledJob,
    eval_ctx: &EvalContext,
    runtime: &Arc<JobRuntimeContext>,
    tx: &mpsc::Sender<WorkerMsg>,
    mut cancel_rx: watch::Receiver<bool>,
) -> JobOutcome {
    let workspace = match PreparedJobWorkspace::prepare(job, runtime) {
        Ok(ws) => ws,
        Err(kind) => return JobOutcome::failed(kind),
    };
    if let Err(kind) = download_job_artifacts(job, runtime).await {
        return JobOutcome::failed(kind);
    }
    let job_secret_env = match resolve_job_secrets(job, runtime) {
        Ok(env) => env,
        Err(kind) => return JobOutcome::failed(kind),
    };
    let active_services = match start_services_for_job(job, runtime, &mut cancel_rx).await {
        Ok(active) => active,
        Err(outcome) => return outcome,
    };

    let empty_service_env = BTreeMap::new();
    let step_env = StepExecutionEnv {
        workspace: &workspace,
        job_secret_env: &job_secret_env,
        service_env: active_services
            .as_ref()
            .map_or(&empty_service_env, |svc| svc.injected_env()),
        service_network: active_services
            .as_ref()
            .filter(|_| job.sandbox.backend.is_oci())
            .map(|svc| svc.network_name()),
    };

    let mut step_failure: Option<JobOutcome> = None;
    for step in &job.steps {
        if *cancel_rx.borrow() {
            step_failure = Some(JobOutcome::cancelled());
            break;
        }
        if let Some(condition) = &step.condition
            && !condition.evaluate(eval_ctx)
        {
            let at_ms = elapsed_since(runtime.started_at);
            let _ = tx
                .send(WorkerMsg::Event(Event::StepFinished {
                    job_id: job.id.clone(),
                    case_id: None,
                    step_id: step.id.clone(),
                    status: TerminalStatus::Skipped,
                    at_ms,
                    kind: None,
                    reason: Some(SkipReason::ConditionFalse),
                }))
                .await;
            continue;
        }
        step_failure =
            run_step_with_retries(job, step, &step_env, runtime, tx, &mut cancel_rx).await;
        if step_failure.is_some() {
            break;
        }
    }

    if let Some(active) = active_services {
        active.shutdown().await;
    }
    if let Some(outcome) = step_failure {
        return outcome;
    }
    if let Err(kind) =
        upload_job_artifacts(job, workspace.artifacts_dir_path.as_deref(), runtime).await
    {
        return JobOutcome::failed(kind);
    }

    let raw_outputs = read_job_outputs(&workspace.output_path)
        .await
        .unwrap_or_default();
    let outputs: BTreeMap<String, String> = raw_outputs
        .into_iter()
        .map(|(k, v)| (k, scrub_with_redactor(&runtime.redactor, &v)))
        .collect();
    JobOutcome::passed().with_outputs(outputs)
}

/// Resolves a job's relative POSIX `working_dir` inside `workspace_root`, rejecting any symlink
/// segment, non-directory target, or canonical escape outside `workspace_root`.
pub(super) fn resolve_job_working_dir(workspace_root: &Path, rel: &str) -> Result<PathBuf, String> {
    validate_safe_rel_path(rel, "working_dir").map_err(|err| err.to_string())?;
    let canonical_root = std_fs::canonicalize(workspace_root).map_err(|err| {
        format!(
            "Failed to canonicalize workspace root {}: {err}",
            workspace_root.display()
        )
    })?;
    let mut current = workspace_root.to_path_buf();
    for segment in rel.split('/') {
        current.push(segment);
        let meta = std_fs::symlink_metadata(&current).map_err(|err| {
            format!("Job working_dir {rel:?} is not accessible at {segment:?}: {err}")
        })?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Job working_dir {rel:?} must not traverse or point to a symlink"
            ));
        }
        if !meta.file_type().is_dir() {
            return Err(format!("Job working_dir {rel:?} must be a directory"));
        }
    }
    let canonical_cwd = std_fs::canonicalize(&current)
        .map_err(|err| format!("Failed to canonicalize working_dir {rel:?}: {err}"))?;
    if !canonical_cwd.starts_with(&canonical_root) {
        return Err(format!("Job working_dir {rel:?} escapes workspace root"));
    }
    Ok(current)
}
