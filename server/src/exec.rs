// SPDX-License-Identifier: AGPL-3.0-only

//! Declarative DAG workflow executor (`kat0-pipeline exec <workflow.toml|json>`).
//!
//! Parses a bounded TOML or JSON workflow via `kat0-pipeline-engine`, schedules jobs with
//! dependencies, conditional expressions, job outputs (`KAT0_PIPELINE_OUTPUT`), automatic retries,
//! process-group isolation, live terminal/browser SSE presentation, and atomic artifact publication.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ffi::OsStr,
    fs as std_fs,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use kat0_pipeline_engine::{
    ArtifactDescriptor, ArtifactPutRequest, ArtifactQuota, CompiledJob, CompiledStep,
    DiagnosticContext, EngineError, EvalContext, ExternalAdapterConfig, JobOutcome,
    SandboxInvocationPlan, SandboxMountRequest, SandboxSpec, ScheduleAction, SchedulerOptions,
    SecretAuditRecord, SecretRedactor, SecretString, ShardItem, ShardSpec, ShardStrategy,
    StepCommand, StepFailureMetadata, WorkflowDoc, WorkflowLockfile, WorkflowSource, assign_shard,
    compute_impact_selection, compute_rerun_plan_for_dag, diagnose_failures,
    durations_from_snapshot, expand_transitive_needs, normalize_workflow_ref, redact_diagnostics,
    resolve_workflow,
};
use kat0_pipeline_protocol::{
    limits::{MAX_CHANGED_PATHS, MAX_JOB_OUTPUTS, MAX_OUTPUT_VALUE_BYTES, MAX_WORKFLOW_BYTES},
    model::{FailureKind as ProtocolFailureKind, PreflightSummary, SkipReason, Status},
    v3::{Event, RunOutcome, RunState, SCHEMA_VERSION, TerminalStatus},
};
use kat0_pipeline_store::{
    ChainedSecretProvider, EncryptedVaultProvider, EnvAllowlistProvider, HistoryStore,
    LocalCasStore, RunMetadata,
};
use tokio::{
    fs,
    io::{AsyncBufReadExt as _, BufReader},
    process::Command,
    sync::{mpsc, watch},
    task::JoinSet,
    time::{sleep, timeout},
};

use crate::{
    RunResult,
    adapters::{AdapterRunContext, run_adapter_step},
    bundle::Bundle,
    junit,
    prepare::{OutputTarget, prepare_output, validate_flat_output_dir},
    runner::{collect_failures, write_snapshot_atomic},
    sandbox::{
        ProcessSandboxRunner, SandboxExecContext, SandboxRunner, ephemeral_container_name,
        restrict_dir_permissions,
    },
    signal::{self, DEFAULT_SHUTDOWN_GRACE},
    ui::{
        UiMode,
        browser::{BrowserSession, DEFAULT_GRACE_PERIOD},
        terminal::TerminalPresenter,
    },
    validate::{self, Failure, FailureKind, FailureSite},
    wire,
};

/// Environment variable pointing to a per-job temporary `KEY=VALUE` output file.
pub const JOB_OUTPUT_ENV: &str = "KAT0_PIPELINE_OUTPUT";

type StepErrorNotes = BTreeMap<(String, Option<String>), String>;

pub struct ExecOptions {
    pub workflow_path: PathBuf,
    pub ui: UiMode,
    pub write_html: bool,
    pub fail_fast_override: Option<bool>,
    pub workers_override: Option<u16>,
    pub shard: Option<ShardSpec>,
    pub shard_strategy: ShardStrategy,
    pub shard_timings: Option<PathBuf>,
    pub rerun_failed: Option<PathBuf>,
    pub changed_since: Option<String>,
    pub strict_digests: bool,
    pub json_output: bool,
    pub artifact_store: Option<PathBuf>,
    #[cfg(test)]
    pub sandbox_runner: Option<Arc<dyn SandboxRunner>>,
    pub lockfile_path: Option<PathBuf>,
    pub history_db: Option<PathBuf>,
    pub vault_path: Option<PathBuf>,
    pub vault_key: Option<SecretString>,
    pub vars_override: BTreeMap<String, String>,
    pub event_context: BTreeMap<String, String>,
    pub trigger_name: String,
    pub external_cancel: Option<watch::Receiver<bool>>,
    pub verbose: bool,
    pub output: OutputTarget,
    pub junit_path: Option<PathBuf>,
    pub open_browser: bool,
    pub browser_grace: Duration,
    pub shutdown_grace: Duration,
    pub bundle: Option<Arc<Bundle>>,
}

impl ExecOptions {
    pub fn with_output(workflow_path: PathBuf, output: OutputTarget) -> Self {
        let open_browser = std::env::var_os("PIPELINE_NO_OPEN").as_deref() != Some("1".as_ref());
        Self {
            workflow_path,
            ui: UiMode::Terminal,
            write_html: true,
            fail_fast_override: None,
            workers_override: None,
            shard: None,
            shard_strategy: ShardStrategy::ConsistentHash,
            shard_timings: None,
            rerun_failed: None,
            changed_since: None,
            strict_digests: false,
            json_output: false,
            artifact_store: None,
            #[cfg(test)]
            sandbox_runner: None,
            lockfile_path: None,
            history_db: None,
            vault_path: None,
            vault_key: None,
            vars_override: BTreeMap::new(),
            event_context: BTreeMap::new(),
            trigger_name: "exec".to_owned(),
            external_cancel: None,
            verbose: false,
            output,
            junit_path: None,
            open_browser,
            browser_grace: DEFAULT_GRACE_PERIOD,
            shutdown_grace: DEFAULT_SHUTDOWN_GRACE,
            bundle: None,
        }
    }
}

enum WorkerMsg {
    Event(Event),
    JobDone { job_id: String, outcome: JobOutcome },
}

struct LiveEmitter {
    state: RunState,
    terminal: Option<TerminalPresenter>,
    browser: Option<BrowserSession>,
    started_at: Instant,
}

impl LiveEmitter {
    fn now_ms(&self) -> u64 {
        let elapsed = u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        elapsed.max(self.state.snapshot().elapsed_ms)
    }

    fn apply(&mut self, event: Event) -> RunResult {
        let updated = self.state.apply(event.clone())?;
        if let Some(browser) = self.browser.as_ref() {
            browser.publish(Arc::new(updated.clone()));
        }
        if let Some(terminal) = self.terminal.as_mut() {
            terminal.on_event(&event, &self.state);
        }
        Ok(())
    }
}

/// Loads, validates, and executes a declarative TOML or JSON workflow file.
pub async fn execute(options: ExecOptions) -> RunResult {
    if let OutputTarget::FlatDir(dir) = &options.output {
        validate_flat_output_dir(dir).await?;
    }
    if let Some(junit_path) = &options.junit_path {
        junit::validate_target(junit_path).await?;
    }

    let workspace_root = options
        .workflow_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));

    let mut workflow = load_and_compile_workflow(
        &options.workflow_path,
        &workspace_root,
        options.lockfile_path.as_deref(),
    )
    .await?;
    if options.strict_digests {
        for job in workflow.jobs.values() {
            job.sandbox.validate(true)?;
        }
        for tpl in workflow.dynamic_templates.values() {
            if let Some(sb) = tpl.job.sandbox.as_ref().or(tpl.default_sandbox.as_ref()) {
                sb.validate(true)?;
            }
        }
    }
    let needs_artifact_store = options.artifact_store.is_some()
        || workflow
            .jobs
            .values()
            .any(|job| !job.artifacts.upload.is_empty() || !job.artifacts.download.is_empty())
        || workflow.dynamic_templates.values().any(|tpl| {
            !tpl.job.artifacts.upload.is_empty() || !tpl.job.artifacts.download.is_empty()
        });
    let (_ephemeral_store_guard, artifact_store) = if let Some(dir) = &options.artifact_store {
        let store = LocalCasStore::open(dir, ArtifactQuota::default())?;
        (None, Some(Arc::new(store)))
    } else if needs_artifact_store {
        let tmp = tempfile::Builder::new().prefix("kat0-cas-").tempdir()?;
        let store = LocalCasStore::open(tmp.path(), ArtifactQuota::default())?;
        (Some(tmp), Some(Arc::new(store)))
    } else {
        (None, None)
    };
    let history_store = match &options.history_db {
        Some(path) => Some(HistoryStore::open(path)?),
        None => None,
    };

    let all_declared_secrets: BTreeSet<String> = workflow
        .jobs
        .values()
        .flat_map(|job| job.allowed_secrets.iter().cloned())
        .chain(
            workflow
                .dynamic_templates
                .values()
                .flat_map(|tpl| tpl.job.secrets.iter().cloned()),
        )
        .collect();
    let mut secret_chain = ChainedSecretProvider::new();
    if let Some(vault_path) = &options.vault_path {
        let vault = match &options.vault_key {
            Some(key) => EncryptedVaultProvider::open(vault_path, key.clone())?,
            None => EncryptedVaultProvider::open_from_env(vault_path)?,
        };
        secret_chain.push(Box::new(vault));
    }
    secret_chain.push(Box::new(EnvAllowlistProvider::new(all_declared_secrets)?));
    let secret_provider = Arc::new(secret_chain);
    let redactor = Arc::new(Mutex::new(SecretRedactor::new()));
    let secret_audits = Arc::new(Mutex::new(Vec::<SecretAuditRecord>::new()));
    let recorded_artifacts = Arc::new(Mutex::new(Vec::<ArtifactDescriptor>::new()));
    let step_error_notes = Arc::new(Mutex::new(StepErrorNotes::new()));

    let run_started_unix_ms = current_unix_ms();
    let run_id = format!("run-{run_started_unix_ms}");
    let external_adapters = Arc::new(workflow.adapters.clone());
    let (parent_run_id, mut selected_jobs) = match &options.rerun_failed {
        Some(target) => {
            let (parent_id, prev_path) = if target.as_os_str() == "latest" {
                let store = history_store.as_ref().ok_or(
                    "--rerun-failed latest requires --history-db <PATH> to resolve the latest run",
                )?;
                let latest = store.latest_run()?.ok_or(
                    "No previous runs recorded in history database for --rerun-failed latest",
                )?;
                let snap_str = latest.snapshot_path.ok_or_else(|| {
                    format!(
                        "Latest run {:?} has no persisted snapshot_path for --rerun-failed latest",
                        latest.run_id
                    )
                })?;
                (Some(latest.run_id), PathBuf::from(snap_str))
            } else {
                (None, target.clone())
            };
            let previous = wire::read(&prev_path).await?;
            let plan = compute_rerun_plan_for_dag(&previous, &workflow.plan)?;
            (parent_id, Some(plan.selected_jobs))
        }
        None => (None, None),
    };
    if let Some(git_ref) = &options.changed_since {
        let changed_paths = resolve_changed_paths(&workspace_root, git_ref).await?;
        let impact = compute_impact_selection(&workflow, &changed_paths)?;
        selected_jobs = Some(match selected_jobs {
            Some(existing) => {
                let intersection: BTreeSet<String> = existing
                    .intersection(&impact.selected_jobs)
                    .cloned()
                    .collect();
                expand_transitive_needs(&workflow, &intersection)
            }
            None => impact.selected_jobs,
        });
    }
    let shard_excluded_jobs = resolve_shard_exclusions(
        &workflow.plan,
        options.shard,
        options.shard_strategy,
        options.shard_timings.as_deref(),
        history_store.as_ref(),
        selected_jobs.as_ref(),
    )
    .await?;

    let workers = options.workers_override.unwrap_or(workflow.workers).max(1);
    let fail_fast = options.fail_fast_override.unwrap_or(workflow.fail_fast);
    let mut vars = workflow.vars.clone();
    vars.extend(options.vars_override.clone());
    let mut env_ctx: BTreeMap<String, String> = std::env::vars().collect();
    env_ctx.extend(workflow.env.clone());

    let mut bundle = match options.bundle {
        Some(prebuilt) => Some(prebuilt),
        None if options.ui.uses_browser() => Some(Arc::new(Bundle::embedded()?)),
        None => None,
    };

    let definition = workflow.plan.definition().clone();
    let start_event = Event::RunStarted {
        schema_version: SCHEMA_VERSION,
        definition,
        workers: Some(workers),
    };
    let state = RunState::start(start_event)?;

    let mut terminal = (!options.json_output && options.ui.uses_terminal())
        .then(|| TerminalPresenter::stdout_with_options(options.verbose));
    if let Some(term) = terminal.as_mut() {
        term.on_start(&state);
    }

    let browser = if options.ui.uses_browser()
        && let Some(bundle_ref) = bundle.as_ref()
    {
        match BrowserSession::start_with_artifacts(
            Arc::new(state.snapshot().clone()),
            Arc::clone(bundle_ref),
            options.open_browser,
            artifact_store.clone(),
        ) {
            Ok(session) => Some(session),
            Err(error) => {
                eprintln!("[kat0-pipeline] Live browser viewer unavailable: {error}");
                None
            }
        }
    } else {
        None
    };

    let started_at = Instant::now();
    let mut emitter = LiveEmitter {
        state,
        terminal,
        browser,
        started_at,
    };

    let mut scheduler = workflow.plan.scheduler(SchedulerOptions {
        max_workers: workers,
        fail_fast,
        retry_budget: workflow.retry_budget.clone(),
        env: env_ctx,
        vars,
        event: options.event_context.clone(),
        selected_jobs,
        shard_excluded_jobs,
    });

    let sandbox_runner: Arc<dyn SandboxRunner> = {
        #[cfg(test)]
        {
            options
                .sandbox_runner
                .clone()
                .unwrap_or_else(|| Arc::new(ProcessSandboxRunner::new()))
        }
        #[cfg(not(test))]
        {
            Arc::new(ProcessSandboxRunner::new())
        }
    };

    let job_runtime = Arc::new(JobRuntimeContext {
        run_id: run_id.clone(),
        workspace_root,
        started_at,
        shutdown_grace: options.shutdown_grace,
        strict_digests: options.strict_digests,
        json_output: options.json_output,
        sandbox_runner,
        external_adapters,
        artifact_store,
        secret_provider,
        redactor: Arc::clone(&redactor),
        secret_audits: Arc::clone(&secret_audits),
        recorded_artifacts: Arc::clone(&recorded_artifacts),
        step_error_notes: Arc::clone(&step_error_notes),
    });

    let (msg_tx, mut msg_rx) = mpsc::channel::<WorkerMsg>(512);
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let mut external_cancel = options.external_cancel;
    let mut in_flight: JoinSet<()> = JoinSet::new();
    let mut interrupted = false;
    let mut expanded_templates: BTreeSet<String> = BTreeSet::new();
    let mut expansion_error: Option<String> = None;

    loop {
        for action in scheduler.poll() {
            match action {
                ScheduleAction::Skip { job_id, reason } => {
                    let at_ms = emitter.now_ms();
                    emitter.apply(Event::JobFinished {
                        job_id,
                        status: TerminalStatus::Skipped,
                        at_ms,
                        kind: None,
                        reason: Some(reason),
                    })?;
                }
                ScheduleAction::Start { job_id, attempt } => {
                    let Some(compiled_job) = workflow.jobs.get(&job_id).cloned() else {
                        continue;
                    };
                    let eval_ctx = scheduler.eval_context_for(&job_id);
                    let at_ms = emitter.now_ms();
                    emitter.apply(Event::JobStarted {
                        job_id: job_id.clone(),
                        at_ms,
                        attempt: (attempt > 1).then_some(attempt),
                    })?;
                    spawn_job_attempt(
                        &mut in_flight,
                        compiled_job,
                        eval_ctx,
                        Arc::clone(&job_runtime),
                        msg_tx.clone(),
                        cancel_rx.clone(),
                    );
                }
            }
        }

        if in_flight.is_empty() && scheduler.is_complete() {
            break;
        }

        tokio::select! {
            biased;
            () = signal::next_shutdown_signal(), if !interrupted => {
                interrupted = true;
                scheduler.mark_cancelled();
                let _ = cancel_tx.send(true);
                eprintln!(
                    "[kat0-pipeline] Cancellation requested; waiting up to {}ms for active steps to exit.",
                    options.shutdown_grace.as_millis()
                );
            }
            () = wait_external_cancel(&mut external_cancel), if !interrupted => {
                interrupted = true;
                scheduler.mark_cancelled();
                let _ = cancel_tx.send(true);
                eprintln!(
                    "[kat0-pipeline] Run cancelled; waiting up to {}ms for active steps to exit.",
                    options.shutdown_grace.as_millis()
                );
            }
            Some(msg) = msg_rx.recv() => {
                match msg {
                    WorkerMsg::Event(event) => {
                        let event = clamp_event_clock(event, emitter.now_ms());
                        if let Err(error) = emitter.apply(event) {
                            eprintln!("[kat0-pipeline] Ignored invalid transition: {error}");
                        }
                    }
                    WorkerMsg::JobDone { job_id, outcome } => {
                        let at_ms = emitter.now_ms();
                        let terminal_status = status_to_terminal(outcome.status);
                        let kind = (terminal_status == TerminalStatus::Failed)
                            .then(|| outcome.failure_kind.unwrap_or(ProtocolFailureKind::Execution));
                        emitter.apply(Event::JobFinished {
                            job_id: job_id.clone(),
                            status: terminal_status,
                            at_ms,
                            kind,
                            reason: None,
                        })?;

                        let completed_status = outcome.status;
                        let completed_outputs = outcome.outputs.clone();
                        if let Some(decision) = scheduler.record_outcome(&job_id, outcome)? {
                            if decision.delay_ms > 0 {
                                let delay = Duration::from_millis(decision.delay_ms);
                                let mut cancel_wait = cancel_rx.clone();
                                tokio::select! {
                                    () = sleep(delay) => {}
                                    _ = cancel_wait.changed() => {}
                                }
                            }
                            if let Some(next_attempt) = scheduler.begin_retry(&job_id)?
                                && let Some(compiled_job) = workflow.jobs.get(&job_id).cloned()
                            {
                                let eval_ctx = scheduler.eval_context_for(&job_id);
                                let retry_ms = emitter.now_ms();
                                emitter.apply(Event::JobStarted {
                                    job_id: job_id.clone(),
                                    at_ms: retry_ms,
                                    attempt: Some(next_attempt),
                                })?;
                                spawn_job_attempt(
                                    &mut in_flight,
                                    compiled_job,
                                    eval_ctx,
                                    Arc::clone(&job_runtime),
                                    msg_tx.clone(),
                                    cancel_rx.clone(),
                                );
                            }
                        } else if completed_status == Status::Passed
                            && !interrupted
                            && expansion_error.is_none()
                        {
                            let matching_templates: Vec<_> = workflow
                                .dynamic_templates
                                .values()
                                .filter(|tpl| {
                                    tpl.source_job_id == job_id
                                        && !expanded_templates.contains(&tpl.template_id)
                                })
                                .cloned()
                                .collect();
                            for tpl in matching_templates {
                                let Some(raw_json) = completed_outputs.get(&tpl.output_key) else {
                                    continue;
                                };
                                match scheduler.expand_from_output(&job_id, &tpl, raw_json) {
                                    Ok(expanded) => {
                                        if options.strict_digests {
                                            for dyn_job in expanded.compiled_jobs.values() {
                                                if let Err(err) = dyn_job.sandbox.validate(true) {
                                                    let msg = scrub_with_redactor(
                                                        &redactor,
                                                        &format!(
                                                            "Dynamic job {:?} failed strict-digests validation: {err}",
                                                            dyn_job.id
                                                        ),
                                                    );
                                                    eprintln!("[kat0-pipeline] {msg}");
                                                    expansion_error = Some(msg);
                                                    scheduler.mark_cancelled();
                                                    let _ = cancel_tx.send(true);
                                                    break;
                                                }
                                            }
                                            if expansion_error.is_some() {
                                                break;
                                            }
                                        }
                                        emitter.apply(expanded.event)?;
                                        workflow.jobs.extend(expanded.compiled_jobs);
                                        expanded_templates.insert(tpl.template_id);
                                    }
                                    Err(err) => {
                                        let msg = scrub_with_redactor(
                                            &redactor,
                                            &format!(
                                                "Dynamic expansion for template {:?} from job {job_id:?} failed: {err}",
                                                tpl.template_id
                                            ),
                                        );
                                        eprintln!("[kat0-pipeline] {msg}");
                                        expansion_error = Some(msg);
                                        scheduler.mark_cancelled();
                                        let _ = cancel_tx.send(true);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Some(_) = in_flight.join_next(), if !in_flight.is_empty() => {}
        }
    }

    drop(msg_tx);
    while let Some(msg) = msg_rx.recv().await {
        if let WorkerMsg::Event(event) = msg {
            let event = clamp_event_clock(event, emitter.now_ms());
            let _ = emitter.apply(event);
        }
    }

    let elapsed_ms = emitter.now_ms();
    let final_outcome = if expansion_error.is_some() {
        RunOutcome::Failed
    } else {
        match scheduler.overall_status() {
            Status::Passed => RunOutcome::Passed,
            Status::Cancelled => RunOutcome::Cancelled,
            _ => RunOutcome::Failed,
        }
    };
    if final_outcome != RunOutcome::Passed {
        let diag_ctx = build_exec_diagnostic_context(
            &workflow,
            history_store.as_ref(),
            options.history_db.as_deref(),
            &options.workflow_path,
            &step_error_notes,
        );
        let raw_hints = diagnose_failures(
            emitter.state.snapshot(),
            emitter.state.failures(),
            &diag_ctx,
        );
        let redacted_hints = match redactor.lock() {
            Ok(guard) => redact_diagnostics(&raw_hints, &guard),
            Err(_) => redact_diagnostics(&raw_hints, &SecretRedactor::new()),
        };
        let _ = emitter.state.attach_diagnostics(redacted_hints);
    }
    if !emitter.state.is_finished() {
        emitter.apply(Event::RunFinished {
            status: final_outcome,
            elapsed_ms,
        })?;
    }

    let LiveEmitter {
        state,
        mut terminal,
        browser,
        ..
    } = emitter;

    let mut failures = collect_failures(&state, None, interrupted);
    let html_target = match prepare_output(&options.output).await {
        Ok(path) => path,
        Err(error) => {
            if let Some(term) = &mut terminal {
                term.on_finish(&state, None);
            }
            if let Some(browser) = browser {
                let _ = browser.close(Duration::ZERO).await;
            }
            return Err(error.into());
        }
    };
    let snapshot_path = html_target
        .parent()
        .ok_or("Reserved report path is missing a parent directory")?
        .join("snapshot.json");

    if let Err(error) = write_snapshot_atomic(&snapshot_path, state.snapshot()).await {
        failures.push(Failure {
            kind: FailureKind::ReportWrite,
            site: FailureSite::Report(snapshot_path.clone()),
            cause: error,
        });
    } else if let Some(store) = &history_store {
        let artifacts_snapshot = recorded_artifacts
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        let audits_snapshot = secret_audits
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        let meta = RunMetadata {
            run_id,
            started_at_ms: run_started_unix_ms,
            git_sha: detect_git_metadata(&["rev-parse", "HEAD"]),
            git_branch: detect_git_metadata(&["rev-parse", "--abbrev-ref", "HEAD"]),
            trigger: options.trigger_name.clone(),
            snapshot_path: Some(snapshot_path.display().to_string()),
            parent_run_id,
        };
        if let Err(err) = store.record_run(
            &meta,
            state.snapshot(),
            &artifacts_snapshot,
            &audits_snapshot,
        ) {
            eprintln!("[kat0-pipeline] Failed to record run into history DB: {err}");
        }
    }
    if let Some(junit_path) = &options.junit_path {
        let raw_xml = junit::render(state.snapshot(), state.failures());
        let xml = scrub_with_redactor(&redactor, &raw_xml);
        if let Err(error) = junit::write_atomic(junit_path, &xml).await {
            failures.push(Failure {
                kind: FailureKind::ReportWrite,
                site: FailureSite::Report(junit_path.clone()),
                cause: error,
            });
        }
    }

    let mut published_html: Option<PathBuf> = None;
    let report_validation = if options.write_html {
        let saved = async {
            let bundle = match bundle.take() {
                Some(existing) => existing,
                None => Arc::new(Bundle::embedded()?),
            };
            bundle.save(state.snapshot(), &html_target).await
        }
        .await;
        let validation = validate::run(failures, &html_target, saved).await;
        if let Some(path) = validation.report_path {
            published_html = Some(path.to_owned());
        }
        validation
            .result
            .map_err(Box::<dyn std::error::Error + Send + Sync>::from)
    } else if failures.is_empty() {
        Ok(())
    } else {
        let combined = failures
            .drain(..)
            .map(|failure| failure.to_string())
            .collect::<Vec<_>>()
            .join("\nAlso: ");
        Err(combined.into())
    };

    if options.json_output {
        let json_line = build_redacted_preflight_json(
            &state,
            &options.workflow_path,
            options.history_db.as_deref(),
            &snapshot_path,
            published_html.as_deref(),
            &redactor,
        )?;
        println!("{json_line}");
    } else if let Some(term) = &mut terminal {
        term.on_finish(&state, published_html.as_deref());
    } else if let Some(path) = &published_html {
        println!("Report: {}", path.display());
    }

    if let Some(browser) = browser {
        let _ = browser.close(options.browser_grace).await;
    }

    report_validation?;
    if let Some(err) = expansion_error {
        return Err(err.into());
    }
    Ok(())
}

async fn wait_external_cancel(rx: &mut Option<watch::Receiver<bool>>) {
    match rx {
        Some(receiver) => {
            if *receiver.borrow() {
                return;
            }
            while receiver.changed().await.is_ok() {
                if *receiver.borrow() {
                    return;
                }
            }
            std::future::pending::<()>().await;
        }
        None => std::future::pending::<()>().await,
    }
}

struct JobRuntimeContext {
    run_id: String,
    workspace_root: PathBuf,
    started_at: Instant,
    shutdown_grace: Duration,
    strict_digests: bool,
    json_output: bool,
    sandbox_runner: Arc<dyn SandboxRunner>,
    external_adapters: Arc<BTreeMap<String, ExternalAdapterConfig>>,
    artifact_store: Option<Arc<LocalCasStore>>,
    secret_provider: Arc<ChainedSecretProvider>,
    redactor: Arc<Mutex<SecretRedactor>>,
    secret_audits: Arc<Mutex<Vec<SecretAuditRecord>>>,
    recorded_artifacts: Arc<Mutex<Vec<ArtifactDescriptor>>>,
    step_error_notes: Arc<Mutex<StepErrorNotes>>,
}

fn spawn_job_attempt(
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
    // Use a private temporary directory so the output file is never held open by the parent
    // process (which causes sharing violations on Windows when child shells append to it).
    let output_dir = match tempfile::Builder::new().prefix("kat0-output-").tempdir() {
        Ok(dir) => dir,
        Err(_) => return JobOutcome::failed(ProtocolFailureKind::Startup),
    };
    if restrict_dir_permissions(output_dir.path()).is_err() {
        return JobOutcome::failed(ProtocolFailureKind::Startup);
    }
    let output_path = output_dir.path().join("output.env");

    let artifacts_dir = if !job.sandbox.backend.is_native() {
        let dir = match tempfile::Builder::new().prefix("kat0-art-").tempdir() {
            Ok(dir) => dir,
            Err(_) => return JobOutcome::failed(ProtocolFailureKind::Startup),
        };
        if restrict_dir_permissions(dir.path()).is_err() {
            return JobOutcome::failed(ProtocolFailureKind::Startup);
        }
        Some(dir)
    } else {
        None
    };

    let cwd = match &job.working_dir {
        Some(rel) => runtime.workspace_root.join(rel),
        None => runtime.workspace_root.clone(),
    };

    // Materialize declared upstream artifacts before starting job steps.
    if !job.artifacts.download.is_empty() {
        let Some(store) = runtime.artifact_store.as_ref() else {
            eprintln!(
                "[kat0-pipeline] Job {:?} requires artifacts but no CAS store is initialized",
                job.id
            );
            return JobOutcome::failed(ProtocolFailureKind::Startup);
        };
        for dl in &job.artifacts.download {
            let desc = match store.find_artifact(&runtime.run_id, &dl.from_job, &dl.name) {
                Ok(Some(found)) => found,
                Ok(None) => {
                    eprintln!(
                        "[kat0-pipeline] Job {:?} missing upstream artifact {:?} from job {:?}",
                        job.id, dl.name, dl.from_job
                    );
                    return JobOutcome::failed(ProtocolFailureKind::Startup);
                }
                Err(err) => {
                    eprintln!(
                        "[kat0-pipeline] Failed to look up artifact {:?} for job {:?}: {err}",
                        dl.name, job.id
                    );
                    return JobOutcome::failed(ProtocolFailureKind::Startup);
                }
            };
            if let Err(err) = store.download_to_workspace(&desc, &cwd, &dl.into) {
                eprintln!(
                    "[kat0-pipeline] Failed to download artifact {:?} into {:?} for job {:?}: {err}",
                    dl.name, dl.into, job.id
                );
                return JobOutcome::failed(ProtocolFailureKind::Startup);
            }
        }
    }

    // Least-privilege secret resolution: fetch ONLY secrets explicitly declared for this job,
    // register their values in the run-wide redactor, and record name-only audit entries.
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
                return JobOutcome::failed(ProtocolFailureKind::Startup);
            }
        }
    }

    for step in &job.steps {
        if *cancel_rx.borrow() {
            return JobOutcome::cancelled();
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
                    output_dir.path(),
                    artifacts_dir
                        .as_ref()
                        .map(tempfile::TempDir::path)
                        .unwrap_or(output_dir.path()),
                    &job_secret_env,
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
                    return JobOutcome::cancelled();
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
                                    return JobOutcome::cancelled();
                                }
                            }
                        }
                        attempt = attempt.saturating_add(1);
                        continue;
                    }
                    return JobOutcome::failed(kind);
                }
            }
        }
    }

    // Upload declared job artifacts into the CAS store after all steps succeed.
    if !job.artifacts.upload.is_empty() {
        let Some(store) = runtime.artifact_store.as_ref() else {
            eprintln!(
                "[kat0-pipeline] Job {:?} declares artifact uploads but no CAS store is initialized",
                job.id
            );
            return JobOutcome::failed(ProtocolFailureKind::Execution);
        };
        let now_ms = current_unix_ms();
        for up in &job.artifacts.upload {
            let ttl_secs = up
                .retention_days
                .map(|days| u64::from(days).saturating_mul(86_400));
            let upload_root = artifacts_dir
                .as_ref()
                .map(tempfile::TempDir::path)
                .filter(|dir| dir.join(&up.path).exists())
                .unwrap_or(cwd.as_path());
            match store.upload_from_workspace(
                ArtifactPutRequest {
                    run_id: &runtime.run_id,
                    job_id: &job.id,
                    name: &up.name,
                    original_rel_path: &up.path,
                    created_at_ms: now_ms,
                    ttl_secs,
                },
                upload_root,
            ) {
                Ok(descriptor) => {
                    if let Ok(mut guard) = runtime.recorded_artifacts.lock() {
                        guard.push(descriptor);
                    }
                }
                Err(err) => {
                    let msg = scrub_with_redactor(&runtime.redactor, &err.to_string());
                    eprintln!(
                        "[kat0-pipeline] Failed to upload artifact {:?} from {:?} in job {:?}: {msg}",
                        up.name, up.path, job.id
                    );
                    return JobOutcome::failed(ProtocolFailureKind::Execution);
                }
            }
        }
    }

    let raw_outputs = read_job_outputs(&output_path).await.unwrap_or_default();
    let outputs: BTreeMap<String, String> = raw_outputs
        .into_iter()
        .map(|(k, v)| (k, scrub_with_redactor(&runtime.redactor, &v)))
        .collect();
    JobOutcome::passed().with_outputs(outputs)
}

pub(crate) enum StepRunOutcome {
    Passed,
    Failed(ProtocolFailureKind),
    Cancelled,
}

pub(crate) fn build_shell_command(script: &str) -> Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        let mut std_cmd = std::process::Command::new("cmd");
        std_cmd.arg("/C").raw_arg(script);
        Command::from(std_cmd)
    }
    #[cfg(not(windows))]
    {
        let mut c = Command::new("sh");
        c.args(["-e", "-c", script]);
        c
    }
}

async fn run_single_step(
    job_id: &str,
    step: &CompiledStep,
    cwd: &Path,
    output_path: &Path,
    job_secret_env: &BTreeMap<String, String>,
    runtime: &JobRuntimeContext,
    cancel_rx: &mut watch::Receiver<bool>,
) -> StepRunOutcome {
    let mut merged_env = job_secret_env.clone();
    merged_env.extend(step.env.clone());

    let mut cmd = match &step.command {
        StepCommand::Shell(script) => build_shell_command(script),
        StepCommand::Argv { program, args } => {
            if program == "kat0-pipeline"
                && args.len() == 4
                && args[0] == "output"
                && args[1] == "set"
            {
                return match crate::cli::output::write_output_entry(output_path, &args[2], &args[3])
                {
                    Ok(()) => StepRunOutcome::Passed,
                    Err(err) => {
                        let msg = scrub_with_redactor(&runtime.redactor, &err.to_string());
                        eprintln!(
                            "[kat0-pipeline] Failed to write job output for {job_id:?}: {msg}"
                        );
                        StepRunOutcome::Failed(ProtocolFailureKind::Execution)
                    }
                };
            }
            let mut command = Command::new(program);
            command.args(args);
            command
        }
        StepCommand::Adapter { name, inputs } => {
            let adapter_ctx = AdapterRunContext {
                job_id,
                step_id: &step.id,
                cwd,
                workspace_root: &runtime.workspace_root,
                output_path,
                env: &merged_env,
                timeout_ms: step.timeout_ms,
                shutdown_grace: runtime.shutdown_grace,
                external_adapters: &runtime.external_adapters,
            };
            return run_adapter_step(name, inputs, &adapter_ctx, cancel_rx).await;
        }
    };

    let scrub_stdio = !job_secret_env.is_empty();
    let pipe_stdout = scrub_stdio || runtime.json_output;
    cmd.current_dir(cwd)
        .env(JOB_OUTPUT_ENV, output_path)
        .envs(&merged_env)
        .stdin(Stdio::null())
        .stdout(if pipe_stdout {
            Stdio::piped()
        } else {
            Stdio::inherit()
        })
        .stderr(if scrub_stdio {
            Stdio::piped()
        } else {
            Stdio::inherit()
        })
        .kill_on_drop(true);
    signal::configure_child_command(&mut cmd);

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            record_step_error_note(
                &runtime.step_error_notes,
                &runtime.redactor,
                job_id,
                Some(&step.id),
                &format!("failed to spawn step command: {err}"),
            );
            return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
        }
    };

    let route_stdout_to_stderr = runtime.json_output;
    let stdout_pump = child.stdout.take().map(|out| {
        let redactor = Arc::clone(&runtime.redactor);
        tokio::spawn(async move {
            pump_redacted_stream(out, redactor, route_stdout_to_stderr).await;
        })
    });
    let stderr_pump = child.stderr.take().map(|err| {
        let redactor = Arc::clone(&runtime.redactor);
        tokio::spawn(async move {
            pump_redacted_stream(err, redactor, true).await;
        })
    });

    let wait_step = async {
        tokio::select! {
            biased;
            changed = cancel_rx.changed() => {
                if changed.is_ok() && *cancel_rx.borrow() {
                    terminate_child(&mut child, runtime.shutdown_grace).await;
                    return StepRunOutcome::Cancelled;
                }
                match child.wait().await {
                    Ok(status) if status.success() => StepRunOutcome::Passed,
                    _ => StepRunOutcome::Failed(ProtocolFailureKind::Execution),
                }
            }
            waited = child.wait() => {
                match waited {
                    Ok(status) if status.success() => StepRunOutcome::Passed,
                    _ => StepRunOutcome::Failed(ProtocolFailureKind::Execution),
                }
            }
        }
    };

    let outcome = match step.timeout_ms {
        Some(limit_ms) => match timeout(Duration::from_millis(limit_ms), wait_step).await {
            Ok(outcome) => outcome,
            Err(_) => {
                terminate_child(&mut child, Duration::from_secs(2)).await;
                StepRunOutcome::Failed(ProtocolFailureKind::Timeout)
            }
        },
        None => wait_step.await,
    };
    if let Some(handle) = stdout_pump {
        let _ = handle.await;
    }
    if let Some(handle) = stderr_pump {
        let _ = handle.await;
    }
    outcome
}

#[allow(clippy::too_many_arguments)]
async fn run_sandboxed_step(
    job_id: &str,
    sandbox: &SandboxSpec,
    working_subdir: Option<&str>,
    step: &CompiledStep,
    attempt: u16,
    output_host_dir: &Path,
    artifacts_host_dir: &Path,
    job_secret_env: &BTreeMap<String, String>,
    runtime: &JobRuntimeContext,
    cancel_rx: &mut watch::Receiver<bool>,
) -> StepRunOutcome {
    let command_argv = match &step.command {
        StepCommand::Shell(script) => {
            vec![
                "sh".to_owned(),
                "-e".to_owned(),
                "-c".to_owned(),
                script.clone(),
            ]
        }
        StepCommand::Argv { program, args } => {
            let mut argv = Vec::with_capacity(1 + args.len());
            argv.push(program.clone());
            argv.extend(args.iter().cloned());
            argv
        }
        StepCommand::Adapter { name, .. } => {
            eprintln!(
                "[kat0-pipeline] Step adapter {name:?} in job {job_id:?} cannot run inside sandbox backend {:?}",
                sandbox.backend.as_str()
            );
            return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
        }
    };

    let canonical_ws = std_fs::canonicalize(&runtime.workspace_root)
        .unwrap_or_else(|_| runtime.workspace_root.clone());
    let (Some(ws_str), Some(out_str), Some(art_str)) = (
        canonical_ws.to_str(),
        output_host_dir.to_str(),
        artifacts_host_dir.to_str(),
    ) else {
        eprintln!("[kat0-pipeline] Sandbox mount path is not valid UTF-8");
        return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
    };

    let mut merged_env = job_secret_env.clone();
    merged_env.extend(step.env.clone());

    let mount_req = SandboxMountRequest {
        container_name: ephemeral_container_name(&runtime.run_id, job_id, &step.id, attempt),
        workspace_host_path: ws_str.to_owned(),
        output_host_dir: out_str.to_owned(),
        artifacts_host_dir: art_str.to_owned(),
        working_subdir: working_subdir.map(str::to_owned),
        command_argv,
        env: merged_env,
        strict_digests: runtime.strict_digests,
    };

    let plan = match SandboxInvocationPlan::build(sandbox, &mount_req) {
        Ok(plan) => plan,
        Err(err) => {
            let msg = scrub_with_redactor(&runtime.redactor, &err.to_string());
            eprintln!("[kat0-pipeline] Invalid sandbox invocation plan for job {job_id:?}: {msg}");
            return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
        }
    };

    let ctx = SandboxExecContext {
        workspace_root: &canonical_ws,
        timeout_ms: step.timeout_ms,
        shutdown_grace: runtime.shutdown_grace,
        scrub_stdio: !job_secret_env.is_empty(),
        route_stdout_to_stderr: runtime.json_output,
        redactor: &runtime.redactor,
    };
    runtime
        .sandbox_runner
        .run_step(&plan, &ctx, cancel_rx)
        .await
}

pub(crate) async fn pump_redacted_stream<R: tokio::io::AsyncRead + Unpin>(
    stream: R,
    redactor: Arc<Mutex<SecretRedactor>>,
    to_stderr: bool,
) {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    while let Ok(read) = reader.read_line(&mut line).await {
        if read == 0 {
            break;
        }
        let scrubbed = scrub_with_redactor(&redactor, &line);
        if to_stderr {
            eprint!("{scrubbed}");
        } else {
            print!("{scrubbed}");
        }
        line.clear();
    }
}

fn scrub_with_redactor(redactor: &Mutex<SecretRedactor>, text: &str) -> String {
    match redactor.lock() {
        Ok(guard) => guard.redact(text),
        Err(_) => text.to_owned(),
    }
}

fn detect_git_metadata(args: &[&str]) -> Option<String> {
    let output = std::process::Command::new("git")
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    Some(trimmed.to_owned())
}

pub(crate) async fn terminate_child(child: &mut tokio::process::Child, grace: Duration) {
    if !grace.is_zero()
        && signal::send_graceful_terminate(child)
        && timeout(grace, child.wait()).await.is_ok()
    {
        return;
    }
    signal::force_kill_tree(child).await;
    let _ = child.wait().await;
}

async fn resolve_shard_exclusions(
    plan: &kat0_pipeline_engine::DagPlan,
    shard: Option<ShardSpec>,
    strategy: ShardStrategy,
    timings_path: Option<&Path>,
    history_store: Option<&HistoryStore>,
    selected_jobs: Option<&BTreeSet<String>>,
) -> RunResult<BTreeSet<String>> {
    let Some(shard_spec) = shard else {
        return Ok(BTreeSet::new());
    };
    let durations = match timings_path {
        Some(path) => {
            let snapshot = wire::read(path).await?;
            durations_from_snapshot(&snapshot)
        }
        None if strategy == ShardStrategy::DurationWeighted => match history_store {
            Some(store) => store.recent_job_durations(20)?,
            None => BTreeMap::new(),
        },
        None => BTreeMap::new(),
    };
    let mut items = Vec::new();
    let mut shardable_ids = BTreeSet::new();
    for job_id in plan.topological_order() {
        let Some(spec) = plan.job(job_id) else {
            continue;
        };
        if !spec.is_test {
            continue;
        }
        if let Some(selected) = selected_jobs
            && !selected.contains(job_id)
        {
            continue;
        }
        shardable_ids.insert(job_id.clone());
        let est = durations.get(job_id).copied().unwrap_or(1);
        items.push(ShardItem::new(job_id.clone(), est));
    }
    let mut owned = assign_shard(&items, shard_spec, strategy);
    // Keep transitive `needs` of shard-owned jobs active so inter-test dependencies never spuriously fail.
    let mut queue: VecDeque<String> = owned.iter().cloned().collect();
    while let Some(job_id) = queue.pop_front() {
        if let Some(spec) = plan.job(&job_id) {
            for dep in &spec.needs {
                if shardable_ids.contains(dep) && owned.insert(dep.clone()) {
                    queue.push_back(dep.clone());
                }
            }
        }
    }
    Ok(shardable_ids.difference(&owned).cloned().collect())
}

struct FsWorkflowSource {
    workspace_root: PathBuf,
}

impl WorkflowSource for FsWorkflowSource {
    fn load(&self, reference: &str) -> Result<String, EngineError> {
        let normalized = normalize_workflow_ref("", reference)?;
        let canonical_root = std_fs::canonicalize(&self.workspace_root).map_err(|err| {
            EngineError::new(format!(
                "Failed to canonicalize workspace root {}: {err}",
                self.workspace_root.display()
            ))
        })?;
        let mut current = canonical_root.clone();
        for segment in normalized.split('/') {
            current.push(segment);
            let meta = std_fs::symlink_metadata(&current).map_err(|err| {
                EngineError::new(format!(
                    "Reusable workflow {normalized:?} not accessible: {err}"
                ))
            })?;
            if meta.file_type().is_symlink() {
                return Err(EngineError::new(format!(
                    "Reusable workflow {normalized:?} must not traverse a symlink"
                )));
            }
        }
        let meta = std_fs::symlink_metadata(&current)
            .map_err(|err| EngineError::new(format!("Failed to inspect {normalized:?}: {err}")))?;
        if !meta.file_type().is_file() {
            return Err(EngineError::new(format!(
                "Reusable workflow {normalized:?} must be a regular file"
            )));
        }
        if meta.len() > MAX_WORKFLOW_BYTES as u64 {
            return Err(EngineError::new(format!(
                "Reusable workflow {normalized:?} exceeds maximum of {} KiB",
                MAX_WORKFLOW_BYTES / 1024
            )));
        }
        let canonical_file = std_fs::canonicalize(&current).map_err(|err| {
            EngineError::new(format!("Failed to canonicalize {normalized:?}: {err}"))
        })?;
        if !canonical_file.starts_with(&canonical_root) {
            return Err(EngineError::new(format!(
                "Reusable workflow {normalized:?} escapes workspace root"
            )));
        }
        std_fs::read_to_string(&canonical_file).map_err(|err| {
            EngineError::new(format!(
                "Failed to read reusable workflow {normalized:?}: {err}"
            ))
        })
    }
}

async fn load_lockfile(
    workspace_root: &Path,
    explicit_path: Option<&Path>,
) -> RunResult<Option<WorkflowLockfile>> {
    let path = match explicit_path {
        Some(p) => p.to_path_buf(),
        None => {
            let default_path = workspace_root.join(".kat0").join("workflows.lock");
            if !default_path.exists() {
                return Ok(None);
            }
            default_path
        }
    };
    let meta = fs::metadata(&path)
        .await
        .map_err(|err| format!("Failed to inspect lockfile {}: {err}", path.display()))?;
    if meta.len() > MAX_WORKFLOW_BYTES as u64 {
        return Err(format!(
            "Workflow lockfile {} exceeds maximum of {} KiB",
            path.display(),
            MAX_WORKFLOW_BYTES / 1024
        )
        .into());
    }
    let content = fs::read_to_string(&path)
        .await
        .map_err(|err| format!("Failed to read lockfile {}: {err}", path.display()))?;
    let lockfile = if path
        .extension()
        .and_then(OsStr::to_str)
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        WorkflowLockfile::parse_json(&content)?
    } else {
        WorkflowLockfile::parse_toml(&content)?
    };
    Ok(Some(lockfile))
}

pub(crate) async fn load_and_compile_workflow(
    path: &Path,
    workspace_root: &Path,
    lockfile_path: Option<&Path>,
) -> RunResult<kat0_pipeline_engine::CompiledWorkflow> {
    let format = WorkflowDoc::format_from_extension(path.extension().and_then(OsStr::to_str))?;
    let meta = fs::metadata(path)
        .await
        .map_err(|error| format!("Failed to inspect workflow {}: {error}", path.display()))?;
    if meta.len() > MAX_WORKFLOW_BYTES as u64 {
        return Err(format!(
            "Workflow {} exceeds maximum of {} KiB",
            path.display(),
            MAX_WORKFLOW_BYTES / 1024
        )
        .into());
    }
    let content = fs::read_to_string(path)
        .await
        .map_err(|error| format!("Failed to read workflow {}: {error}", path.display()))?;
    let doc = WorkflowDoc::parse(format, &content)?;
    let lockfile = load_lockfile(workspace_root, lockfile_path).await?;
    let source = FsWorkflowSource {
        workspace_root: workspace_root.to_path_buf(),
    };
    let resolved = resolve_workflow(&doc, "", &source, lockfile.as_ref())?;
    Ok(resolved.compile()?)
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

async fn read_job_outputs(path: &Path) -> Result<BTreeMap<String, String>, std::io::Error> {
    let max_bytes = MAX_JOB_OUTPUTS.saturating_mul(MAX_OUTPUT_VALUE_BYTES + 128);
    let raw = fs::read_to_string(path).await?;
    if raw.len() > max_bytes {
        return Ok(BTreeMap::new());
    }
    let mut outputs = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if outputs.len() >= MAX_JOB_OUTPUTS {
            break;
        }
        if let Some((key, value)) = trimmed.split_once('=') {
            let key = key.trim();
            let value = value.trim();
            if !key.is_empty()
                && key.len() <= 64
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                && value.len() <= MAX_OUTPUT_VALUE_BYTES
            {
                outputs.insert(key.to_owned(), value.to_owned());
            }
        }
    }
    Ok(outputs)
}

fn elapsed_since(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn clamp_event_clock(mut event: Event, floor_ms: u64) -> Event {
    match &mut event {
        Event::JobStarted { at_ms, .. }
        | Event::CaseStarted { at_ms, .. }
        | Event::StepStarted { at_ms, .. }
        | Event::StepFinished { at_ms, .. }
        | Event::CaseFinished { at_ms, .. }
        | Event::JobFinished { at_ms, .. }
        | Event::AttachmentAdded { at_ms, .. } => {
            *at_ms = (*at_ms).max(floor_ms);
        }
        Event::Tick { elapsed_ms } | Event::RunFinished { elapsed_ms, .. } => {
            *elapsed_ms = (*elapsed_ms).max(floor_ms);
        }
        Event::RunStarted { .. } | Event::GraphExpanded { .. } | _ => {}
    }
    event
}

fn status_to_terminal(status: Status) -> TerminalStatus {
    match status {
        Status::Passed => TerminalStatus::Passed,
        Status::Failed => TerminalStatus::Failed,
        Status::Skipped => TerminalStatus::Skipped,
        Status::Cancelled => TerminalStatus::Cancelled,
        _ => TerminalStatus::Failed,
    }
}

/// Runs `git diff --name-only --relative --no-renames <git_ref> --` without a shell, enforcing
/// [`MAX_CHANGED_PATHS`] and rejecting invalid Git refs.
async fn resolve_changed_paths(
    workspace_root: &Path,
    git_ref: &str,
) -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
    if git_ref.is_empty()
        || git_ref.len() > 256
        || git_ref.starts_with('-')
        || git_ref
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(format!("Invalid --changed-since Git ref {git_ref:?}").into());
    }

    let output = Command::new("git")
        .arg("-C")
        .arg(workspace_root)
        .args([
            "diff",
            "--name-only",
            "--relative",
            "--no-renames",
            git_ref,
            "--",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|err| format!("Failed to run `git diff` for --changed-since: {err}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "`git diff --name-only {git_ref}` failed ({}): {}",
            output.status,
            stderr.trim()
        )
        .into());
    }

    let max_bytes = MAX_CHANGED_PATHS.saturating_mul(1024);
    if output.stdout.len() > max_bytes {
        return Err(format!(
            "`git diff` output exceeds bounded limit for --changed-since ({max_bytes} bytes)"
        )
        .into());
    }

    let text = String::from_utf8(output.stdout)
        .map_err(|err| format!("`git diff` output is not valid UTF-8: {err}"))?;
    let mut paths = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if paths.len() >= MAX_CHANGED_PATHS {
            return Err(
                format!("`git diff` returned more than {MAX_CHANGED_PATHS} changed paths").into(),
            );
        }
        paths.push(trimmed.replace('\\', "/"));
    }
    Ok(paths)
}

fn build_redacted_preflight_json(
    state: &RunState,
    workflow_path: &Path,
    history_db: Option<&Path>,
    snapshot_path: &Path,
    published_html: Option<&Path>,
    redactor: &Arc<Mutex<SecretRedactor>>,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let rerun_command = if state.snapshot().status != Status::Passed {
        let workflow_display = workflow_path.display();
        Some(match history_db {
            Some(db_path) => format!(
                "kat0-pipeline exec --history-db {} --rerun-failed latest {workflow_display}",
                db_path.display()
            ),
            None => format!(
                "kat0-pipeline exec --rerun-failed {} {workflow_display}",
                snapshot_path.display()
            ),
        })
    } else {
        None
    };

    let mut summary = state.preflight_summary(
        rerun_command,
        Some(snapshot_path.display().to_string()),
        published_html.map(|path| path.display().to_string()),
    );
    redact_preflight_summary(&mut summary, redactor);
    let encoded = summary.encode_json()?;
    Ok(encoded)
}

fn redact_preflight_summary(summary: &mut PreflightSummary, redactor: &Arc<Mutex<SecretRedactor>>) {
    summary.title = scrub_with_redactor(redactor, &summary.title);
    if let Some(cmd) = summary.rerun_command.as_mut() {
        *cmd = scrub_with_redactor(redactor, cmd);
    }
    if let Some(path) = summary.snapshot_path.as_mut() {
        *path = scrub_with_redactor(redactor, path);
    }
    if let Some(path) = summary.report_path.as_mut() {
        *path = scrub_with_redactor(redactor, path);
    }
    for failure in &mut summary.failures {
        failure.job_title = scrub_with_redactor(redactor, &failure.job_title);
        if let Some(title) = failure.case_title.as_mut() {
            *title = scrub_with_redactor(redactor, title);
        }
        if let Some(title) = failure.step_title.as_mut() {
            *title = scrub_with_redactor(redactor, title);
        }
    }
    if !summary.diagnostics.is_empty() {
        summary.diagnostics = match redactor.lock() {
            Ok(guard) => redact_diagnostics(&summary.diagnostics, &guard),
            Err(_) => redact_diagnostics(&summary.diagnostics, &SecretRedactor::new()),
        };
    }
}

fn record_step_error_note(
    notes: &Mutex<StepErrorNotes>,
    redactor: &Mutex<SecretRedactor>,
    job_id: &str,
    step_id: Option<&str>,
    raw: &str,
) {
    let scrubbed = scrub_with_redactor(redactor, raw);
    let truncated: String = scrubbed.chars().take(512).collect();
    if let Ok(mut guard) = notes.lock() {
        guard.insert((job_id.to_owned(), step_id.map(str::to_owned)), truncated);
    }
}

fn build_exec_diagnostic_context(
    workflow: &kat0_pipeline_engine::CompiledWorkflow,
    history_store: Option<&HistoryStore>,
    history_db_path: Option<&Path>,
    workflow_path: &Path,
    step_error_notes: &Mutex<StepErrorNotes>,
) -> DiagnosticContext {
    let history = history_store
        .and_then(|store| store.recent_diagnostic_context(20).ok())
        .unwrap_or_default();
    let portability_by_step: BTreeMap<(String, String), kat0_pipeline_engine::PortabilityIssue> =
        workflow
            .check_portability()
            .into_iter()
            .map(|issue| ((issue.job_id.clone(), issue.step_id.clone()), issue))
            .collect();
    let captured_notes = step_error_notes
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or_default();

    let mut step_meta = BTreeMap::new();
    for job in workflow.jobs.values() {
        step_meta.insert(
            (job.id.clone(), None),
            StepFailureMetadata {
                command_label: None,
                error_excerpt: captured_notes.get(&(job.id.clone(), None)).cloned(),
                sandbox_backend: Some(job.sandbox.backend),
                timeout_ms: None,
                portability_issue: None,
            },
        );
        for step in &job.steps {
            let command_label = match &step.command {
                StepCommand::Argv { program, .. } => Some(program.clone()),
                StepCommand::Adapter { name, .. } => Some(format!("adapter:{name}")),
                StepCommand::Shell(_) => None,
            };
            step_meta.insert(
                (job.id.clone(), Some(step.id.clone())),
                StepFailureMetadata {
                    command_label,
                    error_excerpt: captured_notes
                        .get(&(job.id.clone(), Some(step.id.clone())))
                        .cloned(),
                    sandbox_backend: Some(job.sandbox.backend),
                    timeout_ms: step.timeout_ms,
                    portability_issue: portability_by_step
                        .get(&(job.id.clone(), step.id.clone()))
                        .cloned(),
                },
            );
        }
    }

    let rerun_command = Some(match history_db_path {
        Some(db_path) => format!(
            "kat0-pipeline exec --history-db {} --rerun-failed latest {}",
            db_path.display(),
            workflow_path.display()
        ),
        None => format!("kat0-pipeline exec --verbose {}", workflow_path.display()),
    });

    DiagnosticContext {
        history,
        step_meta,
        rerun_command,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kat0_pipeline_protocol::v2;

    #[tokio::test]
    async fn exec_runs_declarative_toml_dag_with_outputs_conditions_and_retries() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("flaky.marker");
        let workflow_path = dir.path().join("kat0-pipeline.toml");
        let report_dir = dir.path().join("report");
        let junit_path = dir.path().join("junit.xml");

        #[cfg(not(windows))]
        let (emit_cmd, flaky_cmd) = {
            let marker_str = marker.to_str().unwrap().replace('\\', "/");
            (
                r#"echo target=staging >> "$KAT0_PIPELINE_OUTPUT""#.to_owned(),
                format!(
                    "if [ -f '{marker_str}' ]; then exit 0; else touch '{marker_str}'; exit 1; fi"
                ),
            )
        };
        #[cfg(windows)]
        let (emit_cmd, flaky_cmd) = {
            let win_marker = marker.display().to_string();
            (
                "echo target=staging>>\"%KAT0_PIPELINE_OUTPUT%\"".to_owned(),
                format!(
                    "if exist \"{win_marker}\" (exit 0) else (type nul > \"{win_marker}\" & exit 1)"
                ),
            )
        };
        let toml_body = format!(
            r#"
schema_version = 1
title = "Declarative DAG"
description = "Tests outputs, conditions, and retries"
workers = 2

[jobs.build]
title = "Build"
stage = "Build"
is_test = false
steps = [
  {{ id = "emit", title = "Emit output", run = {emit_cmd:?} }},
]

[jobs.flaky_test]
title = "Flaky check"
stage = "Verify"
needs = ["build"]
if = "needs.build.outputs.target == 'staging'"
retries = {{ max = 2, backoff_ms = 10 }}
steps = [
  {{ id = "check", title = "Pass on second attempt", run = {flaky_cmd:?} }},
]

[jobs.skipped_prod]
title = "Prod deploy"
stage = "Verify"
needs = ["build"]
if = "needs.build.outputs.target == 'prod'"
steps = [
  {{ id = "deploy", title = "Never runs", run = "exit 1" }},
]
"#
        );
        std::fs::write(&workflow_path, toml_body).unwrap();

        let mut opts =
            ExecOptions::with_output(workflow_path, OutputTarget::FlatDir(report_dir.clone()));
        opts.ui = UiMode::Terminal;
        opts.write_html = false;
        opts.junit_path = Some(junit_path.clone());

        execute(opts).await.unwrap();

        let snap_bytes = std::fs::read(report_dir.join("snapshot.json")).unwrap();
        let snapshot = v2::decode(&snap_bytes).unwrap();
        assert_eq!(snapshot.status, Status::Passed);
        assert_eq!(snapshot.job_status("build"), Some(Status::Passed));
        assert_eq!(snapshot.job_status("flaky_test"), Some(Status::Passed));
        assert!(snapshot.row("flaky_test", None).unwrap().is_flaky());
        assert_eq!(snapshot.job_status("skipped_prod"), Some(Status::Skipped));
        assert_eq!(
            snapshot.row("skipped_prod", None).unwrap().skip_reason,
            Some(SkipReason::ConditionFalse)
        );
        let summary = snapshot.summary();
        assert_eq!(summary.cases_passed, 1);
        assert_eq!(summary.cases_flaky, 1);
        assert_eq!(summary.cases_skipped, 1);

        let xml = std::fs::read_to_string(&junit_path).unwrap();
        assert!(xml.contains("<flakyFailure"));
        assert!(xml.contains("<skipped message=\"condition false\"/>"));
    }

    #[tokio::test]
    async fn exec_supports_matrix_sharding_merge_and_rerun_failed() {
        use kat0_pipeline_engine::merge_snapshots;

        let dir = tempfile::tempdir().unwrap();
        let workflow_path = dir.path().join("matrix.toml");
        let fail_flag = dir.path().join("fail_beta.flag");
        std::fs::write(&fail_flag, b"fail").unwrap();

        #[cfg(not(windows))]
        let step_cmd = {
            let flag = fail_flag.to_str().unwrap().replace('\\', "/");
            format!(
                "if [ \"${{{{ matrix.env }}}}\" = \"beta\" ] && [ -f '{flag}' ]; then exit 1; else exit 0; fi"
            )
        };
        #[cfg(windows)]
        let step_cmd = {
            let flag = fail_flag.display().to_string();
            format!("if \"${{{{ matrix.env }}}}\"==\"beta\" (if exist \"{flag}\" exit 1) & exit 0")
        };

        let toml_body = format!(
            r#"
schema_version = 1
title = "Matrix Sharded Workflow"
description = "Tests matrix + shard + merge + rerun-failed"
workers = 2

[jobs.prepare]
title = "Prepare"
stage = "Prepare"
is_test = false
steps = [{{ id = "init", title = "Init", run = "echo init" }}]

[jobs.check]
title = "Check ${{{{ matrix.env }}}}"
stage = "Verify"
needs = ["prepare"]
steps = [{{ id = "run", title = "Run ${{{{ matrix.env }}}}", run = {step_cmd:?} }}]

[jobs.check.matrix]
max_parallel = 2

[jobs.check.matrix.axes]
env = ["alpha", "beta", "gamma"]

[jobs.cleanup]
title = "Cleanup"
stage = "Cleanup"
is_test = false
needs = ["check"]
if = "always()"
steps = [{{ id = "clean", title = "Clean", run = "echo clean" }}]
"#
        );
        std::fs::write(&workflow_path, toml_body).unwrap();

        // 1) Run shard 1/2 and shard 2/2 and merge them.
        let shard1_dir = dir.path().join("shard1");
        let shard2_dir = dir.path().join("shard2");

        let mut opts1 = ExecOptions::with_output(
            workflow_path.clone(),
            OutputTarget::FlatDir(shard1_dir.clone()),
        );
        opts1.write_html = false;
        opts1.shard = Some(ShardSpec::new(1, 2).unwrap());
        opts1.shard_strategy = ShardStrategy::RoundRobin;
        let _ = execute(opts1).await; // beta fails in one of the shards

        let mut opts2 = ExecOptions::with_output(
            workflow_path.clone(),
            OutputTarget::FlatDir(shard2_dir.clone()),
        );
        opts2.write_html = false;
        opts2.shard = Some(ShardSpec::new(2, 2).unwrap());
        opts2.shard_strategy = ShardStrategy::RoundRobin;
        let _ = execute(opts2).await;

        let s1 = v2::decode(&std::fs::read(shard1_dir.join("snapshot.json")).unwrap()).unwrap();
        let s2 = v2::decode(&std::fs::read(shard2_dir.join("snapshot.json")).unwrap()).unwrap();
        let merged = merge_snapshots(&[s1, s2]).unwrap();
        assert_eq!(merged.status, Status::Failed);
        assert_eq!(merged.summary().cases_total, 3);
        assert_eq!(merged.summary().cases_passed, 2);
        assert_eq!(merged.summary().cases_failed, 1);
        assert_eq!(merged.summary().cases_skipped, 0);

        let merged_path = dir.path().join("merged.json");
        std::fs::write(&merged_path, v2::encode(&merged).unwrap()).unwrap();

        // 2) Fix beta and rerun only failed tasks via --rerun-failed.
        std::fs::remove_file(&fail_flag).unwrap();
        let rerun_dir = dir.path().join("rerun");
        let mut rerun_opts =
            ExecOptions::with_output(workflow_path, OutputTarget::FlatDir(rerun_dir.clone()));
        rerun_opts.write_html = false;
        rerun_opts.rerun_failed = Some(merged_path);
        execute(rerun_opts).await.unwrap();

        let rerun_snap =
            v2::decode(&std::fs::read(rerun_dir.join("snapshot.json")).unwrap()).unwrap();
        assert_eq!(rerun_snap.status, Status::Passed);
        assert_eq!(rerun_snap.job_status("prepare"), Some(Status::Passed));
        assert_eq!(rerun_snap.job_status("check__beta"), Some(Status::Passed));
        assert_eq!(rerun_snap.job_status("cleanup"), Some(Status::Passed));
        assert_eq!(
            rerun_snap
                .row("check__alpha", None)
                .and_then(|r| r.skip_reason),
            Some(SkipReason::Filtered)
        );
        assert_eq!(
            rerun_snap
                .row("check__gamma", None)
                .and_then(|r| r.skip_reason),
            Some(SkipReason::Filtered)
        );
    }

    #[tokio::test]
    async fn exec_resolves_reusable_workflows_with_lockfile_and_artifact_cas_handoff() {
        let dir = tempfile::tempdir().unwrap();
        let workflows_dir = dir.path().join("workflows");
        std_fs::create_dir_all(&workflows_dir).unwrap();
        std_fs::create_dir_all(dir.path().join(".kat0")).unwrap();

        #[cfg(not(windows))]
        let write_cmd = "mkdir -p dist && printf 'artifact-%s' '${{ inputs.tag }}' > dist/out.txt";
        #[cfg(windows)]
        let write_cmd = "mkdir dist && >dist\\out.txt echo artifact-${{ inputs.tag }}";

        let reusable_body = format!(
            r#"
schema_version = 1
title = "Reusable Producer"
description = "Writes a tagged artifact"

[inputs.tag]
type = "string"
required = true

[jobs.produce]
title = "Produce ${{{{ inputs.tag }}}}"
stage = "Build"
is_test = false
steps = [
  {{ id = "gen", title = "Generate", run = {write_cmd:?} }},
]
[jobs.produce.artifacts]
upload = [{{ name = "bundle", path = "dist/out.txt", retention_days = 1 }}]
"#
        );
        let reusable_path = workflows_dir.join("produce.toml");
        std_fs::write(&reusable_path, &reusable_body).unwrap();

        let digest = kat0_pipeline_engine::sha256::hex_prefix(reusable_body.as_bytes(), 32);
        let lockfile_body = format!(
            "schema_version = 1\n\n[workflows.\"workflows/produce.toml\"]\nsha256 = \"{digest}\"\n"
        );
        let lockfile_path = dir.path().join(".kat0").join("workflows.lock");
        std_fs::write(&lockfile_path, &lockfile_body).unwrap();

        #[cfg(not(windows))]
        let verify_cmd = "grep -qx 'artifact-v5' in/out.txt";
        #[cfg(windows)]
        let verify_cmd = "findstr /X /C:\"artifact-v5\" in\\out.txt >nul";

        let root_toml = format!(
            r#"
schema_version = 1
title = "Root Pipeline"
description = "Reusable workflow + CAS artifact handoff"
workers = 2

[jobs.prep]
uses = "./workflows/produce.toml"
with = {{ tag = "v5" }}

[jobs.verify]
title = "Verify downloaded artifact"
stage = "Verify"
needs = ["prep"]
steps = [
  {{ id = "check", title = "Verify content", run = {verify_cmd:?} }},
]
[jobs.verify.artifacts]
download = [{{ from_job = "prep__produce", name = "bundle", into = "in/out.txt" }}]
"#
        );
        let workflow_path = dir.path().join("kat0-pipeline.toml");
        std_fs::write(&workflow_path, root_toml).unwrap();

        let cas_dir = dir.path().join("cas-store");
        let report_dir = dir.path().join("report");
        let mut opts = ExecOptions::with_output(
            workflow_path.clone(),
            OutputTarget::FlatDir(report_dir.clone()),
        );
        opts.write_html = false;
        opts.artifact_store = Some(cas_dir.clone());
        execute(opts).await.unwrap();

        let snap = v2::decode(&std_fs::read(report_dir.join("snapshot.json")).unwrap()).unwrap();
        assert_eq!(snap.status, Status::Passed);
        assert_eq!(snap.job_status("prep__produce"), Some(Status::Passed));
        assert_eq!(snap.job_status("verify"), Some(Status::Passed));
        assert_eq!(
            std_fs::read_to_string(dir.path().join("in/out.txt"))
                .unwrap()
                .trim_end_matches(['\r', '\n']),
            "artifact-v5"
        );

        // Tampering with the lockfile digest must reject execution before running any job.
        let bad_lock = "schema_version = 1\n\n[workflows.\"workflows/produce.toml\"]\nsha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\n";
        std_fs::write(&lockfile_path, bad_lock).unwrap();
        let bad_report = dir.path().join("report-bad-lock");
        let mut bad_opts =
            ExecOptions::with_output(workflow_path, OutputTarget::FlatDir(bad_report));
        bad_opts.write_html = false;
        assert!(execute(bad_opts).await.is_err());
    }

    #[tokio::test]
    async fn exec_runs_http_adapter_and_pinned_external_adapter_with_sha256_enforcement() {
        use axum::{Router, routing::get};

        let server = crate::http::LocalServer::start(None, |_| {
            Router::new().route("/health", get(|| async { "service-ready" }))
        })
        .unwrap();
        let health_url = format!("{}/health", server.origin());

        let dir = tempfile::tempdir().unwrap();
        let tools_dir = dir.path().join("tools");
        std_fs::create_dir_all(&tools_dir).unwrap();

        #[cfg(not(windows))]
        let (adapter_rel, adapter_bytes) = {
            let script = "#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{\"schema_version\":1,\"status\":\"passed\",\"outputs\":{\"greeting\":\"hello-adapter\"}}'\n";
            ("tools/kat0-adapter-echo.sh", script.as_bytes().to_vec())
        };
        #[cfg(windows)]
        let (adapter_rel, adapter_bytes) = {
            let script = "@echo off\r\nset /p _req=\r\necho {\"schema_version\":1,\"status\":\"passed\",\"outputs\":{\"greeting\":\"hello-adapter\"}}\r\n";
            ("tools/kat0-adapter-echo.cmd", script.as_bytes().to_vec())
        };
        let adapter_path = dir.path().join(adapter_rel);
        std_fs::write(&adapter_path, &adapter_bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std_fs::set_permissions(&adapter_path, std_fs::Permissions::from_mode(0o755)).unwrap();
        }
        let adapter_sha = kat0_pipeline_engine::sha256::hex_prefix(&adapter_bytes, 32);

        let workflow_toml = format!(
            r#"
schema_version = 1
title = "Adapter Suite"
description = "HTTP probe + pinned external adapter"

[adapters.echo_ext]
path = {adapter_rel:?}
sha256 = {adapter_sha:?}
capabilities = ["exec_process"]

[jobs.probe_and_ext]
title = "Probe and External"
stage = "Verify"
steps = [
  {{ id = "http_ok", title = "HTTP 200", adapter = "http", with = {{ url = {health_url:?}, expect_status = "200", expect_body_contains = "service-ready" }} }},
  {{ id = "ext_ok", title = "External echo", adapter = "echo_ext", with = {{ mode = "test" }} }},
]

[jobs.after]
title = "Consume output"
stage = "Done"
needs = ["probe_and_ext"]
if = "needs.probe_and_ext.outputs.greeting == 'hello-adapter'"
steps = [
  {{ id = "ok", title = "OK", adapter = "exec", with = {{ run = "echo ok" }} }},
]
"#
        );
        let workflow_path = dir.path().join("kat0-pipeline.toml");
        std_fs::write(&workflow_path, workflow_toml).unwrap();

        let report_dir = dir.path().join("report-ok");
        let mut opts = ExecOptions::with_output(
            workflow_path.clone(),
            OutputTarget::FlatDir(report_dir.clone()),
        );
        opts.write_html = false;
        execute(opts).await.unwrap();

        let snap = v2::decode(&std_fs::read(report_dir.join("snapshot.json")).unwrap()).unwrap();
        assert_eq!(snap.status, Status::Passed);
        assert_eq!(snap.job_status("probe_and_ext"), Some(Status::Passed));
        assert_eq!(snap.job_status("after"), Some(Status::Passed));

        // Tampering with the external adapter binary on disk must cause SHA-256 refusal!
        let mut tampered = adapter_bytes;
        tampered.extend_from_slice(b"\n# tampered\n");
        std_fs::write(&adapter_path, &tampered).unwrap();
        let bad_report = dir.path().join("report-tampered");
        let mut bad_opts =
            ExecOptions::with_output(workflow_path, OutputTarget::FlatDir(bad_report.clone()));
        bad_opts.write_html = false;
        assert!(execute(bad_opts).await.is_err());
        let bad_snap =
            v2::decode(&std_fs::read(bad_report.join("snapshot.json")).unwrap()).unwrap();
        assert_eq!(bad_snap.status, Status::Failed);
        assert_eq!(bad_snap.job_status("probe_and_ext"), Some(Status::Failed));

        server.close().await.unwrap();
    }

    #[tokio::test]
    async fn exec_records_history_supports_rerun_latest_and_never_leaks_vault_secrets() {
        use kat0_pipeline_engine::analyze_flaky_history;

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("history.db");
        let vault_path = dir.path().join("vault.enc");
        let master_key = SecretString::new("test-vault-master-key-etapa4");
        let secret_val = "kat0_super_secret_vault_value_987654321";
        let undeclared_val = "kat0_undeclared_secret_never_exposed_42";

        {
            let mut vault = EncryptedVaultProvider::open_with_iterations(
                &vault_path,
                master_key.clone(),
                10_000,
            )
            .unwrap();
            vault
                .set_secret("DEPLOY_TOKEN", SecretString::new(secret_val))
                .unwrap();
            vault
                .set_secret("OTHER_SECRET", SecretString::new(undeclared_val))
                .unwrap();
        }

        let fail_flag = dir.path().join("fail_second.flag");
        std_fs::write(&fail_flag, "1").unwrap();

        #[cfg(not(windows))]
        let (secret_cmd, flaky_cmd) = {
            let flag = fail_flag.to_str().unwrap().replace('\\', "/");
            (
                r#"test -n "$DEPLOY_TOKEN" && test -z "${OTHER_SECRET:-}" && echo "stdout:$DEPLOY_TOKEN" && echo "stderr:$DEPLOY_TOKEN" >&2 && echo "leaked=$DEPLOY_TOKEN" >> "$KAT0_PIPELINE_OUTPUT""#.to_owned(),
                format!("if [ -f '{flag}' ]; then exit 1; else exit 0; fi"),
            )
        };
        #[cfg(windows)]
        let (secret_cmd, flaky_cmd) = {
            let flag = fail_flag.display().to_string();
            (
                "(if not defined DEPLOY_TOKEN exit /b 1) && (if defined OTHER_SECRET exit /b 1) && echo stdout:%DEPLOY_TOKEN% && echo stderr:%DEPLOY_TOKEN% 1>&2 && echo leaked=%DEPLOY_TOKEN%>>\"%KAT0_PIPELINE_OUTPUT%\"".to_owned(),
                format!("if exist \"{flag}\" (exit /b 1) else (exit /b 0)"),
            )
        };

        let workflow_toml = format!(
            r#"
schema_version = 1
title = "History and Vault Security"
description = "Verifies SQLite history, rerun latest, and zero secret leaks"
workers = 2

[jobs.deploy]
title = "Deploy with secret"
stage = "Deploy"
secrets = ["DEPLOY_TOKEN"]
steps = [
  {{ id = "use_secret", title = "Use secret", run = {secret_cmd:?} }},
]

[jobs.verify_redacted]
title = "Verify output scrubbed"
stage = "Verify"
needs = ["deploy"]
if = "needs.deploy.outputs.leaked == '[REDACTED]'"
steps = [
  {{ id = "check", title = "Check", run = {flaky_cmd:?} }},
]
"#
        );
        let workflow_path = dir.path().join("kat0-pipeline.toml");
        std_fs::write(&workflow_path, workflow_toml).unwrap();

        // Run 1: deploy passes with vault secret, verify_redacted fails because flag exists.
        let report1 = dir.path().join("report-1");
        let junit1 = dir.path().join("junit-1.xml");
        let mut opts1 = ExecOptions::with_output(
            workflow_path.clone(),
            OutputTarget::FlatDir(report1.clone()),
        );
        opts1.write_html = true;
        opts1.bundle = Some(Arc::new(Bundle::for_test()));
        opts1.junit_path = Some(junit1.clone());
        opts1.history_db = Some(db_path.clone());
        opts1.vault_path = Some(vault_path.clone());
        opts1.vault_key = Some(master_key.clone());
        assert!(execute(opts1).await.is_err());

        // Verify ZERO secret leakage across snapshot.json, index.html, junit.xml, and raw SQLite DB bytes.
        for artifact_path in [
            report1.join("snapshot.json"),
            report1.join("index.html"),
            junit1,
            db_path.clone(),
        ] {
            let raw_bytes = std_fs::read(&artifact_path).unwrap();
            let text = String::from_utf8_lossy(&raw_bytes);
            assert!(
                !text.contains(secret_val),
                "SECRET LEAKED into {}",
                artifact_path.display()
            );
            assert!(
                !text.contains(undeclared_val),
                "UNDECLARED SECRET LEAKED into {}",
                artifact_path.display()
            );
        }

        // Verify history recorded the run and name-only secret audit.
        let store = HistoryStore::open(&db_path).unwrap();
        let latest = store.latest_run().unwrap().unwrap();
        assert_eq!(latest.status, Status::Failed);
        let detail = store.get_run(&latest.run_id).unwrap().unwrap();
        assert_eq!(detail.secret_audits.len(), 1);
        assert_eq!(detail.secret_audits[0].secret_name, "DEPLOY_TOKEN");
        assert_eq!(detail.secret_audits[0].provider, "vault");

        // Run 2: remove flag and run `--rerun-failed latest` resolved automatically from history.db.
        std_fs::remove_file(&fail_flag).unwrap();
        let report2 = dir.path().join("report-2");
        let mut opts2 =
            ExecOptions::with_output(workflow_path, OutputTarget::FlatDir(report2.clone()));
        opts2.write_html = false;
        opts2.history_db = Some(db_path.clone());
        opts2.vault_path = Some(vault_path);
        opts2.vault_key = Some(master_key);
        opts2.rerun_failed = Some(PathBuf::from("latest"));
        execute(opts2).await.unwrap();

        let runs = store
            .list_runs(&kat0_pipeline_engine::HistoryFilter::default())
            .unwrap();
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].status, Status::Passed);
        assert_eq!(
            runs[0].parent_run_id.as_deref(),
            Some(latest.run_id.as_str())
        );

        // Diff run 1 -> run 2 shows `verify_redacted` fixed.
        let diff = store.diff_runs(&runs[1].run_id, &runs[0].run_id).unwrap();
        assert_eq!(diff.fixes.len(), 1);
        assert_eq!(diff.fixes[0].job_id, "verify_redacted");

        // Flaky analysis detects the Fail -> Pass oscillation on `verify_redacted`.
        let obs = store.recent_case_observations(20).unwrap();
        let flaky_report = analyze_flaky_history(&obs, 20, 0.15, None).unwrap();
        assert!(
            flaky_report
                .flaky_cases
                .iter()
                .any(|c| c.job_id == "verify_redacted" && c.flake_score >= 0.5)
        );
    }

    #[tokio::test]
    async fn exec_changed_since_preserves_transitive_needs_and_skips_unrelated_jobs() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Initialize a minimal local git repository with two tracked packages.
        let run_git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .current_dir(root)
                .args(args)
                .env("GIT_AUTHOR_NAME", "kat0")
                .env("GIT_AUTHOR_EMAIL", "kat0@example.com")
                .env("GIT_COMMITTER_NAME", "kat0")
                .env("GIT_COMMITTER_EMAIL", "kat0@example.com")
                .status()
                .expect("git must be available");
            assert!(status.success(), "git {args:?} failed");
        };

        std_fs::create_dir_all(root.join("crates/core")).unwrap();
        std_fs::create_dir_all(root.join("crates/web")).unwrap();
        std_fs::create_dir_all(root.join("docs")).unwrap();
        std_fs::write(root.join("crates/core/lib.rs"), "pub fn a() {}\n").unwrap();
        std_fs::write(root.join("crates/web/app.rs"), "pub fn b() {}\n").unwrap();
        std_fs::write(root.join("docs/guide.md"), "# Guide\n").unwrap();

        let workflow_path = root.join("kat0-pipeline.toml");
        std_fs::write(
            &workflow_path,
            r#"
schema_version = 1
title = "Impact DAG"
description = "Test --changed-since transitive needs"

[jobs.setup]
title = "Setup"
paths = ["Cargo.toml"]
steps = [{ id = "prep", title = "Prep", run = "echo setup" }]

[jobs.core]
title = "Core"
needs = ["setup"]
paths = ["crates/core/**"]
steps = [{ id = "core-step", title = "Core check", run = "echo core" }]

[jobs.web]
title = "Web"
needs = ["core"]
paths = ["crates/web/**"]
steps = [{ id = "web-step", title = "Web check", run = "echo web" }]

[jobs.docs]
title = "Docs"
paths = ["docs/**"]
steps = [{ id = "docs-step", title = "Docs check", run = "echo docs" }]
"#,
        )
        .unwrap();

        run_git(&["init", "-q"]);
        run_git(&["add", "."]);
        run_git(&["commit", "-q", "-m", "initial"]);

        // Modify only crates/web/app.rs so `web` is directly impacted, pulling in `core` and `setup`
        // transitively while leaving `docs` skipped.
        std_fs::write(
            root.join("crates/web/app.rs"),
            "pub fn b() { /* changed */ }\n",
        )
        .unwrap();

        let out_dir = tempfile::tempdir().unwrap();
        let report_dir = out_dir.path().join("report");
        let mut opts =
            ExecOptions::with_output(workflow_path, OutputTarget::FlatDir(report_dir.clone()));
        opts.write_html = false;
        opts.changed_since = Some("HEAD".to_owned());

        execute(opts).await.unwrap();

        let snap_bytes = std_fs::read(report_dir.join("snapshot.json")).unwrap();
        let snapshot = v2::decode(&snap_bytes).unwrap();
        assert_eq!(snapshot.status, Status::Passed);
        assert_eq!(snapshot.job_status("setup"), Some(Status::Passed));
        assert_eq!(snapshot.job_status("core"), Some(Status::Passed));
        assert_eq!(snapshot.job_status("web"), Some(Status::Passed));
        assert_eq!(snapshot.job_status("docs"), Some(Status::Skipped));
    }

    #[test]
    fn preflight_json_redacts_secrets_and_includes_rerun_latest_command() {
        let secret_val = "s3cr3t-tok3n-\"quoted\"-998877";
        let def = kat0_pipeline_protocol::builder::PipelineBuilder::new(
            format!("Verify {secret_val}"),
            "Pre-flight",
        )
        .stage("Test", |stage| {
            stage.test_job("api", "API suite", |job| {
                job.step("auth", format!("Check {secret_val}"));
            });
        })
        .build()
        .unwrap();

        let mut state = RunState::start(Event::RunStarted {
            schema_version: SCHEMA_VERSION,
            definition: def,
            workers: Some(1),
        })
        .unwrap();
        state
            .apply(Event::JobStarted {
                job_id: "api".into(),
                at_ms: 0,
                attempt: None,
            })
            .unwrap();
        state
            .apply(Event::StepStarted {
                job_id: "api".into(),
                case_id: None,
                step_id: "auth".into(),
                title: None,
                at_ms: 10,
                attempt: None,
            })
            .unwrap();
        state
            .apply(Event::StepFinished {
                job_id: "api".into(),
                case_id: None,
                step_id: "auth".into(),
                status: TerminalStatus::Failed,
                at_ms: 95,
                kind: Some(ProtocolFailureKind::Assertion),
                reason: None,
            })
            .unwrap();
        state
            .apply(Event::JobFinished {
                job_id: "api".into(),
                status: TerminalStatus::Failed,
                at_ms: 100,
                kind: Some(ProtocolFailureKind::Assertion),
                reason: None,
            })
            .unwrap();
        state
            .apply(Event::RunFinished {
                status: RunOutcome::Failed,
                elapsed_ms: 105,
            })
            .unwrap();

        let mut redactor_inner = SecretRedactor::new();
        redactor_inner.register(&SecretString::new(secret_val.to_owned()));
        let redactor = Arc::new(Mutex::new(redactor_inner));

        let json = build_redacted_preflight_json(
            &state,
            Path::new("kat0-pipeline.toml"),
            Some(Path::new(".kat0/history.db")),
            Path::new("out/snapshot.json"),
            Some(Path::new("out/index.html")),
            &redactor,
        )
        .unwrap();

        assert!(
            !json.contains(secret_val),
            "secret leaked into --json preflight summary: {json}"
        );
        let decoded = PreflightSummary::decode_json(json.as_bytes()).unwrap();
        assert_eq!(decoded.status, Status::Failed);
        assert_eq!(decoded.failures.len(), 1);
        assert_eq!(decoded.failures[0].step_id.as_deref(), Some("auth"));
        assert_eq!(decoded.failures[0].kind, ProtocolFailureKind::Assertion);
        assert_eq!(decoded.failures[0].duration_ms, Some(85));
        assert!(
            decoded
                .rerun_command
                .as_deref()
                .unwrap()
                .contains("--rerun-failed latest")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exec_enforces_strict_digests_and_extracts_only_declared_sandbox_artifacts() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("workspace");
        let cas_dir = dir.path().join("cas");
        let report_dir = dir.path().join("report");
        std_fs::create_dir_all(&ws).unwrap();

        // 1. Unpinned sandbox workflow must fail upfront under --strict-digests.
        let unpinned_wf = ws.join("unpinned.toml");
        std_fs::write(
            &unpinned_wf,
            r#"
schema_version = 1
title = "Strict Digest Check"

[sandbox]
backend = "podman"
image = "docker.io/library/alpine:3.21"

[jobs.verify]
title = "Verify"
steps = [{ id = "s1", title = "Step", command = ["echo", "ok"] }]
"#,
        )
        .unwrap();
        let mut strict_opts = ExecOptions::with_output(
            unpinned_wf,
            OutputTarget::FlatDir(dir.path().join("strict-out")),
        );
        strict_opts.write_html = false;
        strict_opts.strict_digests = true;
        let err = execute(strict_opts).await.unwrap_err();
        assert!(
            err.to_string().contains("--strict-digests"),
            "unexpected strict_digests error: {err}"
        );

        // 2. Pinned sandbox workflow runs via ProcessSandboxRunner, stages only declared artifact
        // into CAS and output.env, leaving workspace untouched (zero residue).
        let digest = format!("sha256:{}", "d".repeat(64));
        let pinned_wf = ws.join("pinned.toml");
        std_fs::write(
            &pinned_wf,
            format!(
                r#"
schema_version = 1
title = "Pinned Ephemeral Sandbox"

[sandbox]
backend = "podman"
oci_runtime = "krun"
image = "docker.io/library/alpine:3.21"
image_digest = "{digest}"
network = "none"
read_only_workspace = true
ephemeral = true

[jobs.build]
title = "Sandboxed build"
artifacts.upload = [{{ name = "dist-report", path = "out/result.txt" }}]
steps = [{{ id = "run", title = "Build in sandbox", command = ["sh", "-c", "true"] }}]
"#
            ),
        )
        .unwrap();

        // Fake OCI runtime inspects `-v <host>:/kat0-out:rw` and `-v <host>:/kat0-artifacts:rw`
        // mounts from argv and writes output + declared artifact there.
        let fake_oci = dir.path().join("fake-oci.sh");
        std_fs::write(
            &fake_oci,
            r#"#!/bin/sh
set -eu
out_host=""
art_host=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-v" ]; then
    shift
    case "$1" in
      *:/kat0-out:rw) out_host="${1%:/kat0-out:rw}" ;;
      *:/kat0-artifacts:rw) art_host="${1%:/kat0-artifacts:rw}" ;;
    esac
  fi
  shift
done
printf 'built=yes\n' > "${out_host}/output.env"
mkdir -p "${art_host}/out"
printf 'clean-artifact-payload\n' > "${art_host}/out/result.txt"
"#,
        )
        .unwrap();
        std_fs::set_permissions(&fake_oci, std_fs::Permissions::from_mode(0o755)).unwrap();

        let mut opts =
            ExecOptions::with_output(pinned_wf, OutputTarget::FlatDir(report_dir.clone()));
        opts.write_html = false;
        opts.strict_digests = true;
        opts.artifact_store = Some(cas_dir.clone());
        opts.sandbox_runner = Some(Arc::new(ProcessSandboxRunner::with_program_override(
            fake_oci,
        )));

        execute(opts).await.unwrap();

        // Verify snapshot passed, declared artifact landed in CAS, and workspace has zero residue.
        let snap = v2::decode(&std_fs::read(report_dir.join("snapshot.json")).unwrap()).unwrap();
        assert_eq!(snap.status, Status::Passed);
        assert!(
            !ws.join("out").exists(),
            "workspace must remain residue-free"
        );

        let cas = LocalCasStore::open(&cas_dir, ArtifactQuota::default()).unwrap();
        let expected_sha =
            kat0_pipeline_engine::sha256::hex_prefix(b"clean-artifact-payload\n", 32);
        let stored_bytes =
            <LocalCasStore as kat0_pipeline_engine::ArtifactStore>::get_bytes(&cas, &expected_sha)
                .unwrap();
        assert_eq!(stored_bytes, b"clean-artifact-payload\n");
    }

    #[tokio::test]
    async fn exec_expands_dynamic_matrix_from_output_records_origin_and_rejects_hostile_payload() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std_fs::create_dir_all(ws.join(".kat0")).unwrap();
        std_fs::create_dir_all(ws.join("workflows")).unwrap();

        let child_toml = r#"
schema_version = 1
title = "Pkg Check"

[jobs.verify]
title = "Verify ${{ matrix.pkg }}"
stage = "Dynamic Check"
steps = [{ id = "v", title = "Check ${{ matrix.pkg }}", run = "echo ok-${{ matrix.pkg }}" }]
"#;
        std_fs::write(ws.join("workflows/pkg.toml"), child_toml).unwrap();
        let child_sha = kat0_pipeline_engine::sha256::hex_prefix(child_toml.as_bytes(), 32);
        std_fs::write(
            ws.join(".kat0/workflows.lock"),
            format!(
                "schema_version = 1\n[workflows.\"workflows/pkg.toml\"]\nsha256 = \"{child_sha}\"\n"
            ),
        )
        .unwrap();

        let raw_payload = r#"{"include":[{"pkg":"alpha"},{"pkg":"beta"}]}"#;
        let expected_payload_sha =
            kat0_pipeline_engine::sha256::hex_prefix(raw_payload.as_bytes(), 32);
        let wf_path = ws.join("kat0-pipeline.toml");
        std_fs::write(
            &wf_path,
            format!(
                r#"
schema_version = 1
title = "Hybrid Dynamic DAG"
description = "Static planner -> dynamic matrix + locked child workflow"

[jobs.plan]
title = "Plan Targets"
stage = "Plan"
is_test = false
steps = [
  {{ id = "emit", title = "Emit matrix", command = ["kat0-pipeline", "output", "set", "matrix", {raw_payload:?}] }}
]

[jobs.test_pkg]
title = "Test ${{{{ matrix.pkg }}}}"
stage = "Dynamic Test"
needs = ["plan"]
steps = [
  {{ id = "run", title = "Echo ${{{{ matrix.pkg }}}}", run = "echo testing-${{{{ matrix.pkg }}}}" }}
]
[jobs.test_pkg.matrix]
from_output = "needs.plan.outputs.matrix"
max_parallel = 2

[jobs.child_pkg]
title = "Child ${{{{ matrix.pkg }}}}"
stage = "Dynamic Child"
needs = ["plan"]
uses = "./workflows/pkg.toml"
[jobs.child_pkg.matrix]
from_output = "needs.plan.outputs.matrix"
"#
            ),
        )
        .unwrap();

        let report_dir = dir.path().join("report");
        let history_db = dir.path().join("history.db");
        let mut opts = ExecOptions::with_output(wf_path, OutputTarget::FlatDir(report_dir.clone()));
        opts.history_db = Some(history_db.clone());
        opts.write_html = true;
        opts.bundle = Some(Arc::new(Bundle::embedded().unwrap()));

        execute(opts).await.unwrap();

        // 1. Verify snapshot.json has 1 static + 4 dynamic jobs with exact JobOrigin provenance.
        let snap = v2::decode(&std_fs::read(report_dir.join("snapshot.json")).unwrap()).unwrap();
        assert_eq!(snap.status, Status::Passed);
        assert_eq!(snap.definition().jobs().count(), 5);
        let dyn_jobs: Vec<_> = snap
            .definition()
            .jobs()
            .filter(|j| j.origin.is_dynamic())
            .collect();
        assert_eq!(dyn_jobs.len(), 4);
        for job in &dyn_jobs {
            assert_eq!(
                job.origin,
                kat0_pipeline_protocol::model::JobOrigin::Dynamic {
                    parent_job_id: "plan".into(),
                    payload_sha256: expected_payload_sha.clone(),
                }
            );
        }

        // 2. Verify HistoryStore (SQLite) persisted parent_job_id + payload_sha256 for dynamic jobs.
        let store = HistoryStore::open(&history_db).unwrap();
        let latest = store.latest_run().unwrap().unwrap();
        let detail = store.get_run(&latest.run_id).unwrap().unwrap();
        let sqlite_dyn: Vec<_> = detail
            .jobs
            .iter()
            .filter(|j| j.origin.is_dynamic())
            .collect();
        assert_eq!(sqlite_dyn.len(), 4);
        for rec in &sqlite_dyn {
            assert_eq!(
                rec.origin,
                kat0_pipeline_protocol::model::JobOrigin::Dynamic {
                    parent_job_id: "plan".into(),
                    payload_sha256: expected_payload_sha.clone(),
                }
            );
        }

        // 3. Verify offline index.html embeds the dynamic origin traceability payload.
        let html = std_fs::read_to_string(report_dir.join("index.html")).unwrap();
        assert!(html.contains(&expected_payload_sha));
        assert!(html.contains("\"parent_job_id\":\"plan\""));

        // 4. Negative: hostile generator JSON attempting command injection fails closed.
        let hostile_payload = r#"{"include":[{"pkg":"a"}],"run":"rm -rf /"}"#;
        let hostile_wf = ws.join("hostile.toml");
        std_fs::write(
            &hostile_wf,
            format!(
                r#"
schema_version = 1
title = "Hostile Dynamic"

[jobs.plan]
title = "Plan"
stage = "Plan"
steps = [
  {{ id = "emit", title = "Emit bad JSON", command = ["kat0-pipeline", "output", "set", "matrix", {hostile_payload:?}] }}
]

[jobs.test_pkg]
title = "Test ${{{{ matrix.pkg }}}}"
stage = "Dynamic"
needs = ["plan"]
steps = [{{ id = "r", title = "Run", run = "echo ${{{{ matrix.pkg }}}}" }}]
[jobs.test_pkg.matrix]
from_output = "needs.plan.outputs.matrix"
"#
            ),
        )
        .unwrap();
        let mut bad_opts = ExecOptions::with_output(
            hostile_wf,
            OutputTarget::FlatDir(dir.path().join("bad-out")),
        );
        bad_opts.write_html = false;
        assert!(execute(bad_opts).await.is_err());
    }

    #[tokio::test]
    async fn exec_generates_redacted_diagnostics_with_history_regression_correlation() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std_fs::create_dir_all(&ws).unwrap();
        let history_db = dir.path().join("history.db");
        let vault_path = dir.path().join("secrets.vault");
        let vault_key = SecretString::new("stage10-vault-master-key-0123456789");
        let secret_val = "diag-secret-never-leak-777";
        {
            let mut vault = EncryptedVaultProvider::open_with_iterations(
                &vault_path,
                vault_key.clone(),
                10_000,
            )
            .unwrap();
            vault
                .set_secret("DIAG_TOKEN", SecretString::new(secret_val))
                .unwrap();
        }

        // 1. Passing baseline run recorded in HistoryStore.
        let wf_path = ws.join("ci.toml");
        std_fs::write(
            &wf_path,
            format!(
                r#"
schema_version = 1
title = "Diag Regression"

[jobs.api]
title = "API ({secret_val})"
secrets = ["DIAG_TOKEN"]
steps = [{{ id = "run", title = "Check API", run = "exit 0" }}]
"#
            ),
        )
        .unwrap();
        let mut ok_opts = ExecOptions::with_output(
            wf_path.clone(),
            OutputTarget::FlatDir(dir.path().join("run-1")),
        );
        ok_opts.history_db = Some(history_db.clone());
        ok_opts.vault_path = Some(vault_path.clone());
        ok_opts.vault_key = Some(vault_key.clone());
        ok_opts.write_html = false;
        execute(ok_opts).await.unwrap();

        // 2. Failing run on the same job -> correlated as NewRegression & secret scrubbed everywhere!
        std_fs::write(
            &wf_path,
            format!(
                r#"
schema_version = 1
title = "Diag Regression"

[jobs.api]
title = "API ({secret_val})"
secrets = ["DIAG_TOKEN"]
steps = [{{ id = "run", title = "Check API", run = "exit 1" }}]
"#
            ),
        )
        .unwrap();
        let report_dir = dir.path().join("run-2");
        let mut fail_opts =
            ExecOptions::with_output(wf_path, OutputTarget::FlatDir(report_dir.clone()));
        fail_opts.history_db = Some(history_db.clone());
        fail_opts.vault_path = Some(vault_path);
        fail_opts.vault_key = Some(vault_key);
        fail_opts.write_html = true;
        fail_opts.bundle = Some(Arc::new(Bundle::embedded().unwrap()));
        assert!(execute(fail_opts).await.is_err());

        let snap = v2::decode(&std_fs::read(report_dir.join("snapshot.json")).unwrap()).unwrap();
        assert_eq!(snap.status, Status::Failed);
        assert_eq!(snap.diagnostics().len(), 1);
        let hint = &snap.diagnostics()[0];
        assert_eq!(hint.job_id, "api");
        assert_eq!(hint.step_id.as_deref(), Some("run"));
        assert_eq!(
            hint.origin,
            kat0_pipeline_protocol::model::FailureOrigin::NewRegression
        );
        let diag_json = serde_json::to_string(hint).unwrap();
        assert!(
            !diag_json.contains(secret_val),
            "secret leaked into diagnostic hint: {diag_json}"
        );
        assert!(diag_json.contains("[REDACTED]"));

        // Offline HTML embeds the diagnostic hint too.
        let html = std_fs::read_to_string(report_dir.join("index.html")).unwrap();
        assert!(html.contains("\"new_regression\""));
        assert!(html.contains("\"execution_failed\""));
    }
}
