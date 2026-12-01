// SPDX-License-Identifier: AGPL-3.0-only

//! Per-job execution runner: secret resolution, artifact download/upload, step retries,
//! and output collection for `kat0-pipeline exec`.

use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use kat0_pipeline_engine::{
    ArtifactDescriptor, CompiledJob, EvalContext, ExternalAdapterConfig,
    ExternalSandboxDriverConfig, JobOutcome, SecretAuditRecord, SecretRedactor,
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
    SandboxRunner, ServiceStartError, prepare_sandbox_exchange_dir, restrict_dir_permissions,
    start_job_services,
};

use super::{
    WorkerMsg,
    artifacts::{download_job_artifacts, upload_job_artifacts},
    current_unix_ms,
    diagnostics::{StepErrorNotes, record_step_error_note, scrub_with_redactor},
    elapsed_since,
    step::{StepRunOutcome, read_job_outputs, run_sandboxed_step, run_single_step},
};

pub(super) struct JobRuntimeContext {
    pub(super) run_id: String,
    pub(super) workspace_root: PathBuf,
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

async fn run_compiled_job(
    job: &CompiledJob,
    eval_ctx: &EvalContext,
    runtime: &JobRuntimeContext,
    tx: &mpsc::Sender<WorkerMsg>,
    mut cancel_rx: watch::Receiver<bool>,
) -> JobOutcome {
    let staging_dir = match tempfile::Builder::new().prefix("kat0-job-").tempdir() {
        Ok(dir) => dir,
        Err(_) => return JobOutcome::failed(ProtocolFailureKind::Startup),
    };
    if restrict_dir_permissions(staging_dir.path()).is_err() {
        return JobOutcome::failed(ProtocolFailureKind::Startup);
    }
    let (output_dir_path, artifacts_dir_path) = if !job.sandbox.backend.is_native() {
        let Ok(out_dir) = prepare_sandbox_exchange_dir(staging_dir.path(), "out") else {
            return JobOutcome::failed(ProtocolFailureKind::Startup);
        };
        let Ok(art_dir) = prepare_sandbox_exchange_dir(staging_dir.path(), "art") else {
            return JobOutcome::failed(ProtocolFailureKind::Startup);
        };
        (out_dir, Some(art_dir))
    } else {
        (staging_dir.path().to_path_buf(), None)
    };
    let output_path = output_dir_path.join("output.env");

    let cwd = match &job.working_dir {
        Some(rel) => runtime.workspace_root.join(rel),
        None => runtime.workspace_root.clone(),
    };

    if let Err(kind) = download_job_artifacts(job, &cwd, runtime) {
        return JobOutcome::failed(kind);
    }

    let mut job_secret_env = BTreeMap::new();
    if !job.allowed_secrets.is_empty() {
        let now_ms = current_unix_ms();
        match runtime
            .secret_provider
            .resolve_for_job(&job.id, &job.allowed_secrets, now_ms)
        {
            Ok((resolved, audits)) => {
                if let Ok(mut guard) = runtime.redactor.lock() {
                    for secret in resolved.values() {
                        guard.register(secret);
                    }
                }
                if let Ok(mut audit_guard) = runtime.secret_audits.lock() {
                    audit_guard.extend(audits);
                }
                for (name, secret) in resolved {
                    job_secret_env.insert(name, secret.expose_secret().to_owned());
                }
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
                return JobOutcome::failed(ProtocolFailureKind::Startup);
            }
        }
    }

    let active_services = if !job.services.is_empty() {
        match start_job_services(
            &runtime.run_id,
            &job.id,
            &job.services,
            &job.sandbox,
            runtime.strict_digests,
            &runtime.redactor,
            &mut cancel_rx,
        )
        .await
        {
            Ok(active) => Some(active),
            Err(ServiceStartError::Cancelled) => return JobOutcome::cancelled(),
            Err(ServiceStartError::Failed { kind, message }) => {
                eprintln!("[kat0-pipeline] {message}");
                record_step_error_note(
                    &runtime.step_error_notes,
                    &runtime.redactor,
                    &job.id,
                    None,
                    &message,
                );
                return JobOutcome::failed(kind);
            }
        }
    } else {
        None
    };

    let empty_service_env = BTreeMap::new();
    let service_env = active_services
        .as_ref()
        .map_or(&empty_service_env, |svc| svc.injected_env());
    let service_network = active_services
        .as_ref()
        .filter(|_| job.sandbox.backend.is_oci())
        .map(|svc| svc.network_name());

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
                    &job.id,
                    &job.sandbox,
                    job.working_dir.as_deref(),
                    step,
                    attempt,
                    &output_dir_path,
                    artifacts_dir_path.as_deref().unwrap_or(&output_dir_path),
                    &job_secret_env,
                    service_env,
                    service_network,
                    runtime,
                    &mut cancel_rx,
                )
                .await
            } else {
                run_single_step(
                    &job.id,
                    step,
                    &cwd,
                    &output_path,
                    &job_secret_env,
                    service_env,
                    runtime,
                    &mut cancel_rx,
                )
                .await
            };
            let finish_ms = elapsed_since(runtime.started_at);

            match step_outcome {
                StepRunOutcome::Passed => {
                    let _ = tx
                        .send(WorkerMsg::Event(Event::StepFinished {
                            job_id: job.id.clone(),
                            case_id: None,
                            step_id: step.id.clone(),
                            status: TerminalStatus::Passed,
                            at_ms: finish_ms,
                            kind: None,
                            reason: None,
                        }))
                        .await;
                    break;
                }
                StepRunOutcome::Cancelled => {
                    let _ = tx
                        .send(WorkerMsg::Event(Event::StepFinished {
                            job_id: job.id.clone(),
                            case_id: None,
                            step_id: step.id.clone(),
                            status: TerminalStatus::Cancelled,
                            at_ms: finish_ms,
                            kind: None,
                            reason: None,
                        }))
                        .await;
                    step_failure = Some(JobOutcome::cancelled());
                    break;
                }
                StepRunOutcome::Failed(kind) => {
                    let _ = tx
                        .send(WorkerMsg::Event(Event::StepFinished {
                            job_id: job.id.clone(),
                            case_id: None,
                            step_id: step.id.clone(),
                            status: TerminalStatus::Failed,
                            at_ms: finish_ms,
                            kind: Some(kind),
                            reason: None,
                        }))
                        .await;
                    if !*cancel_rx.borrow() && step.retry.should_retry(attempt, kind) {
                        let delay_ms = step.retry.delay_ms(attempt);
                        if delay_ms > 0 {
                            tokio::select! {
                                () = sleep(Duration::from_millis(delay_ms)) => {}
                                _ = cancel_rx.changed() => {
                                    step_failure = Some(JobOutcome::cancelled());
                                    break;
                                }
                            }
                        }
                        attempt = attempt.saturating_add(1);
                        continue;
                    }
                    step_failure = Some(JobOutcome::failed(kind));
                    break;
                }
            }
        }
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

    if let Err(kind) = upload_job_artifacts(job, &cwd, artifacts_dir_path.as_deref(), runtime) {
        return JobOutcome::failed(kind);
    }

    let raw_outputs = read_job_outputs(&output_path).await.unwrap_or_default();
    let outputs: BTreeMap<String, String> = raw_outputs
        .into_iter()
        .map(|(k, v)| (k, scrub_with_redactor(&runtime.redactor, &v)))
        .collect();
    JobOutcome::passed().with_outputs(outputs)
}
