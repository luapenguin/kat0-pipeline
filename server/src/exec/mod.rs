// SPDX-License-Identifier: AGPL-3.0-only

//! Declarative DAG workflow executor (`kat0-pipeline exec <workflow.toml|json>`).
//!
//! Parses a bounded TOML or JSON workflow via `kat0-pipeline-engine`, schedules jobs with
//! dependencies, conditional expressions, job outputs (`KAT0_PIPELINE_OUTPUT`), automatic retries,
//! process-group isolation, bounded redacted `stderr` diagnostic capture, live terminal/browser
//! SSE presentation, and atomic artifact publication.

mod artifacts;
mod diagnostics;
mod job;
mod output_file;
mod report;
mod step;
#[cfg(test)]
mod tests_core;
#[cfg(test)]
mod tests_diagnostics;
mod workflow;

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use kat0_pipeline_engine::{
    ArtifactDescriptor, JobOutcome, ScheduleAction, SchedulerOptions, SecretAuditRecord,
    SecretRedactor, SecretString, ShardSpec, ShardStrategy, compute_impact_selection,
    diagnose_failures, expand_transitive_needs, redact_diagnostics, validate_job_services,
};
use kat0_pipeline_protocol::{
    model::{FailureKind as ProtocolFailureKind, Status},
    v3::{Event, RunOutcome, RunState, SCHEMA_VERSION, TerminalStatus},
};
use kat0_pipeline_store::{
    ChainedSecretProvider, EncryptedVaultProvider, EnvAllowlistProvider, HistoryStore,
    VAULT_KEY_ENV,
};
use tokio::{
    sync::{mpsc, watch},
    task::JoinSet,
    time::{MissedTickBehavior, interval, sleep},
};

use crate::{
    RunResult,
    bundle::Bundle,
    junit,
    prepare::{OutputTarget, validate_flat_output_dir},
    sandbox::{ProcessSandboxRunner, SandboxRunner},
    signal::{self, DEFAULT_SHUTDOWN_GRACE},
    ui::{
        UiMode,
        browser::{BrowserSession, DEFAULT_GRACE_PERIOD, LIVE_COALESCE_INTERVAL},
        terminal::TerminalPresenter,
    },
};

use self::{
    artifacts::init_artifact_store,
    diagnostics::build_exec_diagnostic_context,
    job::{JobRuntimeContext, spawn_job_attempt},
    report::{PublishContext, detect_git_metadata, publish_run_outputs},
    workflow::{resolve_changed_paths, resolve_rerun_selection, resolve_shard_exclusions},
};

pub(crate) use self::{
    diagnostics::{StepErrorNotes, lock_recover, record_step_error_note, scrub_with_redactor},
    output_file::append_job_output,
    step::{
        RedactedStdioConfig, StepRunOutcome, attach_redacted_pumps, attach_redacted_stderr_pump,
        build_shell_command, configure_redacted_stdio, terminate_child,
    },
    workflow::{load_and_compile_workflow, resolve_workspace_root},
};

/// Environment variable pointing to a per-job temporary `KEY=VALUE` output file.
pub(crate) const JOB_OUTPUT_ENV: &str = "KAT0_PIPELINE_OUTPUT";

pub(crate) struct ExecOptions {
    pub(crate) workflow_path: PathBuf,
    pub(crate) workspace_root: Option<PathBuf>,
    pub(crate) ui: UiMode,
    pub(crate) write_html: bool,
    pub(crate) fail_fast_override: Option<bool>,
    pub(crate) workers_override: Option<u16>,
    pub(crate) shard: Option<ShardSpec>,
    pub(crate) shard_strategy: ShardStrategy,
    pub(crate) shard_timings: Option<PathBuf>,
    pub(crate) rerun_failed: Option<PathBuf>,
    pub(crate) changed_since: Option<String>,
    pub(crate) strict_digests: bool,
    pub(crate) json_output: bool,
    pub(crate) artifact_store: Option<PathBuf>,
    #[cfg(test)]
    pub(crate) sandbox_runner: Option<Arc<dyn SandboxRunner>>,
    pub(crate) lockfile_path: Option<PathBuf>,
    pub(crate) history_db: Option<PathBuf>,
    pub(crate) vault_path: Option<PathBuf>,
    pub(crate) vault_key: Option<SecretString>,
    pub(crate) vars_override: BTreeMap<String, String>,
    pub(crate) event_context: BTreeMap<String, String>,
    pub(crate) trigger_name: String,
    pub(crate) external_cancel: Option<watch::Receiver<bool>>,
    pub(crate) verbose: bool,
    pub(crate) output: OutputTarget,
    pub(crate) junit_path: Option<PathBuf>,
    pub(crate) open_browser: bool,
    pub(crate) browser_grace: Duration,
    pub(crate) shutdown_grace: Duration,
    pub(crate) bundle: Option<Arc<Bundle>>,
}

impl ExecOptions {
    pub(crate) fn with_output(workflow_path: PathBuf, output: OutputTarget) -> Self {
        let open_browser = std::env::var_os("PIPELINE_NO_OPEN").as_deref() != Some("1".as_ref());
        Self {
            workflow_path,
            workspace_root: None,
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

pub(super) enum WorkerMsg {
    Event(Event),
    JobDone { job_id: String, outcome: JobOutcome },
}

struct LiveEmitter {
    state: RunState,
    terminal: Option<TerminalPresenter>,
    browser: Option<BrowserSession>,
    browser_dirty: bool,
    started_at: Instant,
}

impl LiveEmitter {
    fn now_ms(&self) -> u64 {
        let elapsed = u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        elapsed.max(self.state.snapshot().elapsed_ms)
    }

    fn has_pending_browser_update(&self) -> bool {
        self.browser_dirty && self.browser.is_some()
    }

    fn flush_browser(&mut self) {
        if self.browser_dirty {
            self.browser_dirty = false;
            if let Some(browser) = self.browser.as_ref() {
                browser.publish(Arc::new(self.state.snapshot().clone()));
            }
        }
    }

    fn apply(&mut self, event: Event) -> RunResult {
        let flush_now = matches!(
            event,
            Event::RunStarted { .. } | Event::GraphExpanded { .. } | Event::RunFinished { .. }
        );
        let for_terminal = self.terminal.is_some().then(|| event.clone());
        let updated = self.state.apply(event)?;
        if self.browser.is_some() {
            if flush_now || updated.status.is_terminal() {
                self.browser_dirty = false;
                if let Some(browser) = self.browser.as_ref() {
                    browser.publish(Arc::new(updated.clone()));
                }
            } else {
                self.browser_dirty = true;
            }
        }
        if let (Some(terminal), Some(ev)) = (self.terminal.as_mut(), for_terminal.as_ref()) {
            terminal.on_event(ev, &self.state);
        }
        Ok(())
    }
}

/// Loads, validates, and executes a declarative TOML or JSON workflow file.
pub(crate) async fn execute(mut options: ExecOptions) -> RunResult {
    validate_exec_targets(&options).await?;

    let (workspace_root, root_rel_path) =
        resolve_workspace_root(&options.workflow_path, options.workspace_root.as_deref())?;

    let mut workflow = load_and_compile_workflow(
        &options.workflow_path,
        &workspace_root,
        &root_rel_path,
        options.lockfile_path.as_deref(),
    )
    .await?;
    if options.strict_digests {
        workflow.validate_strict_digests()?;
    }

    let (_ephemeral_store_guard, artifact_store) =
        init_artifact_store(options.artifact_store.as_deref(), &workflow)?;
    let history_store = match options.history_db.clone() {
        Some(path) => Some(crate::runner::open_history_store_async(path).await?),
        None => None,
    };

    let (secret_provider, redactor) = init_secret_pipeline(
        &workflow,
        options.vault_path.clone(),
        options.vault_key.clone(),
    )
    .await?;
    let secret_audits = Arc::new(Mutex::new(Vec::<SecretAuditRecord>::new()));
    let recorded_artifacts = Arc::new(Mutex::new(Vec::<ArtifactDescriptor>::new()));
    let step_error_notes = Arc::new(Mutex::new(StepErrorNotes::new()));

    let run_started_unix_ms = current_unix_ms();
    let run_id = crate::runner::next_run_id(run_started_unix_ms);
    let (parent_run_id, selected_jobs, shard_excluded_jobs) =
        resolve_job_selection(&options, &workflow, &workspace_root, history_store.as_ref()).await?;

    let workers = options.workers_override.unwrap_or(workflow.workers).max(1);
    let fail_fast = options.fail_fast_override.unwrap_or(workflow.fail_fast);
    let mut vars = workflow.vars.clone();
    vars.extend(options.vars_override.clone());
    let mut env_ctx: BTreeMap<String, String> = std::env::vars().collect();
    env_ctx.remove(VAULT_KEY_ENV);
    env_ctx.extend(workflow.env.clone());

    let bundle = match options.bundle.take() {
        Some(prebuilt) => Some(prebuilt),
        None if options.ui.uses_browser() => Some(Arc::new(Bundle::embedded()?)),
        None => None,
    };

    let mut emitter = start_live_emitter(
        &options,
        &workflow,
        workers,
        &run_id,
        bundle.as_ref(),
        artifact_store.as_ref(),
    )?;

    let scheduler = workflow.plan.scheduler(SchedulerOptions {
        max_workers: workers,
        fail_fast,
        retry_budget: workflow.retry_budget.clone(),
        env: env_ctx,
        vars,
        event: options.event_context.clone(),
        selected_jobs,
        shard_excluded_jobs,
    });

    let canonical_workspace_root = std::fs::canonicalize(&workspace_root).map_err(|err| {
        format!(
            "Failed to canonicalize workspace root {}: {err}",
            workspace_root.display()
        )
    })?;

    let job_runtime = Arc::new(JobRuntimeContext {
        run_id: run_id.clone(),
        workspace_root: workspace_root.clone(),
        canonical_workspace_root,
        started_at: emitter.started_at,
        shutdown_grace: options.shutdown_grace,
        strict_digests: options.strict_digests,
        json_output: options.json_output,
        sandbox_runner: build_sandbox_runner(&options),
        external_adapters: Arc::new(workflow.adapters.clone()),
        external_sandbox_drivers: Arc::new(workflow.sandbox_drivers.clone()),
        artifact_store,
        secret_provider,
        redactor: Arc::clone(&redactor),
        secret_audits: Arc::clone(&secret_audits),
        recorded_artifacts: Arc::clone(&recorded_artifacts),
        step_error_notes: Arc::clone(&step_error_notes),
    });

    let external_cancel = options.external_cancel.take();
    let (interrupted, expansion_error, overall_status) = run_exec_loop(
        &mut workflow,
        scheduler,
        &mut emitter,
        job_runtime,
        &options,
        external_cancel,
    )
    .await?;

    let (git_sha, git_branch) = tokio::join!(
        detect_git_metadata(&workspace_root, &["rev-parse", "HEAD"]),
        detect_git_metadata(&workspace_root, &["rev-parse", "--abbrev-ref", "HEAD"]),
    );

    let elapsed_ms = emitter.now_ms();
    let final_outcome = if expansion_error.is_some() {
        RunOutcome::Failed
    } else {
        match overall_status {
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
            git_sha.clone(),
        )
        .await;
        let raw_hints = diagnose_failures(
            emitter.state.snapshot(),
            emitter.state.failures(),
            &diag_ctx,
        );
        let redacted_hints = {
            let guard = lock_recover(&redactor);
            redact_diagnostics(&raw_hints, &guard)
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
        terminal,
        browser,
        ..
    } = emitter;

    publish_run_outputs(PublishContext {
        state,
        terminal,
        browser,
        bundle,
        output: &options.output,
        write_html: options.write_html,
        json_output: options.json_output,
        junit_path: options.junit_path.as_deref(),
        workflow_path: &options.workflow_path,
        history_db: options.history_db.as_deref(),
        history_store: history_store.as_ref(),
        run_id,
        run_started_unix_ms,
        git_sha,
        git_branch,
        trigger_name: options.trigger_name,
        parent_run_id,
        recorded_artifacts: &recorded_artifacts,
        secret_audits: &secret_audits,
        redactor: &redactor,
        browser_grace: options.browser_grace,
        interrupted,
        expansion_error,
    })
    .await
}

async fn validate_exec_targets(options: &ExecOptions) -> RunResult {
    if let OutputTarget::FlatDir(dir) = &options.output {
        validate_flat_output_dir(dir).await?;
    }
    if let Some(junit_path) = &options.junit_path {
        junit::validate_target(junit_path).await?;
    }
    Ok(())
}

async fn init_secret_pipeline(
    workflow: &kat0_pipeline_engine::CompiledWorkflow,
    vault_path: Option<PathBuf>,
    vault_key: Option<SecretString>,
) -> Result<
    (Arc<ChainedSecretProvider>, Arc<Mutex<SecretRedactor>>),
    Box<dyn std::error::Error + Send + Sync>,
> {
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
    let mut initial_redactor = SecretRedactor::new();
    if let Some(vault_path) = vault_path {
        let (vault, master_key) = tokio::task::spawn_blocking(move || match vault_key {
            Some(key) => {
                let vault = EncryptedVaultProvider::open(&vault_path, key.clone())?;
                Ok::<_, kat0_pipeline_engine::EngineError>((vault, Some(key)))
            }
            None => {
                let vault = EncryptedVaultProvider::open_from_env(&vault_path)?;
                let key = std::env::var(VAULT_KEY_ENV).ok().map(SecretString::new);
                Ok((vault, key))
            }
        })
        .await
        .map_err(|err| format!("Vault open task failed: {err}"))??;
        if let Some(key) = master_key {
            initial_redactor.register(&key);
        }
        secret_chain.push(Box::new(vault));
    }
    secret_chain.push(Box::new(EnvAllowlistProvider::new(all_declared_secrets)?));
    Ok((
        Arc::new(secret_chain),
        Arc::new(Mutex::new(initial_redactor)),
    ))
}

type ExecSelection = (Option<String>, Option<BTreeSet<String>>, BTreeSet<String>);

async fn resolve_job_selection(
    options: &ExecOptions,
    workflow: &kat0_pipeline_engine::CompiledWorkflow,
    workspace_root: &Path,
    history_store: Option<&HistoryStore>,
) -> Result<ExecSelection, Box<dyn std::error::Error + Send + Sync>> {
    let (parent_run_id, mut selected_jobs) =
        resolve_rerun_selection(options, workflow, history_store).await?;
    if let Some(git_ref) = &options.changed_since {
        let changed_paths = resolve_changed_paths(workspace_root, git_ref).await?;
        let impact = compute_impact_selection(workflow, &changed_paths)?;
        selected_jobs = Some(match selected_jobs {
            Some(existing) => {
                let intersection: BTreeSet<String> = existing
                    .intersection(&impact.selected_jobs)
                    .cloned()
                    .collect();
                expand_transitive_needs(workflow, &intersection)
            }
            None => impact.selected_jobs,
        });
    }
    let shard_excluded_jobs = resolve_shard_exclusions(
        &workflow.plan,
        options.shard,
        options.shard_strategy,
        options.shard_timings.as_deref(),
        history_store,
        selected_jobs.as_ref(),
    )
    .await?;
    Ok((parent_run_id, selected_jobs, shard_excluded_jobs))
}

fn start_live_emitter(
    options: &ExecOptions,
    workflow: &kat0_pipeline_engine::CompiledWorkflow,
    workers: u16,
    run_id: &str,
    bundle: Option<&Arc<Bundle>>,
    artifact_store: Option<&Arc<kat0_pipeline_store::LocalCasStore>>,
) -> Result<LiveEmitter, Box<dyn std::error::Error + Send + Sync>> {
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
        && let Some(bundle_ref) = bundle
    {
        match BrowserSession::start_with_artifacts(
            Arc::new(state.snapshot().clone()),
            Arc::clone(bundle_ref),
            options.open_browser,
            artifact_store.map(|store| (Arc::clone(store), run_id.to_owned())),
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

    Ok(LiveEmitter {
        state,
        terminal,
        browser,
        browser_dirty: false,
        started_at: Instant::now(),
    })
}

fn build_sandbox_runner(options: &ExecOptions) -> Arc<dyn SandboxRunner> {
    #[cfg(test)]
    {
        options
            .sandbox_runner
            .clone()
            .unwrap_or_else(|| Arc::new(ProcessSandboxRunner::new()))
    }
    #[cfg(not(test))]
    {
        let _ = options;
        Arc::new(ProcessSandboxRunner::new())
    }
}

struct ExecLoopCtx<'a> {
    workflow: &'a mut kat0_pipeline_engine::CompiledWorkflow,
    scheduler: kat0_pipeline_engine::DagScheduler,
    emitter: &'a mut LiveEmitter,
    job_runtime: Arc<JobRuntimeContext>,
    msg_tx: mpsc::Sender<WorkerMsg>,
    cancel_tx: watch::Sender<bool>,
    cancel_rx: watch::Receiver<bool>,
    in_flight: JoinSet<()>,
    interrupted: bool,
    expanded_templates: BTreeSet<String>,
    expansion_error: Option<String>,
    strict_digests: bool,
}

async fn run_exec_loop(
    workflow: &mut kat0_pipeline_engine::CompiledWorkflow,
    scheduler: kat0_pipeline_engine::DagScheduler,
    emitter: &mut LiveEmitter,
    job_runtime: Arc<JobRuntimeContext>,
    options: &ExecOptions,
    mut external_cancel: Option<watch::Receiver<bool>>,
) -> Result<(bool, Option<String>, Status), Box<dyn std::error::Error + Send + Sync>> {
    let (msg_tx, mut msg_rx) = mpsc::channel::<WorkerMsg>(512);
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let mut loop_ctx = ExecLoopCtx {
        workflow,
        scheduler,
        emitter,
        job_runtime,
        msg_tx,
        cancel_tx,
        cancel_rx,
        in_flight: JoinSet::new(),
        interrupted: false,
        expanded_templates: BTreeSet::new(),
        expansion_error: None,
        strict_digests: options.strict_digests,
    };

    let mut browser_flush = interval(LIVE_COALESCE_INTERVAL);
    browser_flush.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        dispatch_ready_jobs(&mut loop_ctx)?;
        if loop_ctx.in_flight.is_empty() && loop_ctx.scheduler.is_complete() {
            break;
        }

        tokio::select! {
            biased;
            () = signal::next_shutdown_signal(), if !loop_ctx.interrupted => {
                trigger_exec_cancellation(
                    &mut loop_ctx,
                    "[kat0-pipeline] Cancellation requested; waiting up to {}ms for active steps to exit.",
                    options.shutdown_grace,
                );
            }
            () = wait_external_cancel(&mut external_cancel), if !loop_ctx.interrupted => {
                trigger_exec_cancellation(
                    &mut loop_ctx,
                    "[kat0-pipeline] Run cancelled; waiting up to {}ms for active steps to exit.",
                    options.shutdown_grace,
                );
            }
            Some(msg) = msg_rx.recv() => {
                handle_worker_message(&mut loop_ctx, msg).await?;
            }
            _ = browser_flush.tick(), if loop_ctx.emitter.has_pending_browser_update() => {
                loop_ctx.emitter.flush_browser();
            }
            Some(_) = loop_ctx.in_flight.join_next(), if !loop_ctx.in_flight.is_empty() => {}
        }
    }

    let overall_status = loop_ctx.scheduler.overall_status();
    let interrupted = loop_ctx.interrupted;
    let expansion_error = loop_ctx.expansion_error;
    drop(loop_ctx.msg_tx);
    while let Some(msg) = msg_rx.recv().await {
        if let WorkerMsg::Event(event) = msg {
            let event = clamp_event_clock(event, loop_ctx.emitter.now_ms());
            let _ = loop_ctx.emitter.apply(event);
        }
    }
    loop_ctx.emitter.flush_browser();
    Ok((interrupted, expansion_error, overall_status))
}

fn trigger_exec_cancellation(ctx: &mut ExecLoopCtx<'_>, label: &str, shutdown_grace: Duration) {
    ctx.interrupted = true;
    ctx.scheduler.mark_cancelled();
    let _ = ctx.cancel_tx.send(true);
    let formatted = label.replace("{}", &shutdown_grace.as_millis().to_string());
    eprintln!("{formatted}");
}

fn dispatch_ready_jobs(ctx: &mut ExecLoopCtx<'_>) -> RunResult {
    for action in ctx.scheduler.poll() {
        match action {
            ScheduleAction::Skip { job_id, reason } => {
                let at_ms = ctx.emitter.now_ms();
                ctx.emitter.apply(Event::JobFinished {
                    job_id,
                    status: TerminalStatus::Skipped,
                    at_ms,
                    kind: None,
                    reason: Some(reason),
                })?;
            }
            ScheduleAction::Start { job_id, attempt } => {
                let Some(compiled_job) = ctx.workflow.jobs.get(&job_id).cloned() else {
                    continue;
                };
                let eval_ctx = ctx.scheduler.eval_context_for(&job_id);
                let at_ms = ctx.emitter.now_ms();
                ctx.emitter.apply(Event::JobStarted {
                    job_id: job_id.clone(),
                    at_ms,
                    attempt: (attempt > 1).then_some(attempt),
                })?;
                spawn_job_attempt(
                    &mut ctx.in_flight,
                    compiled_job,
                    eval_ctx,
                    Arc::clone(&ctx.job_runtime),
                    ctx.msg_tx.clone(),
                    ctx.cancel_rx.clone(),
                );
            }
        }
    }
    Ok(())
}

async fn handle_worker_message(ctx: &mut ExecLoopCtx<'_>, msg: WorkerMsg) -> RunResult {
    match msg {
        WorkerMsg::Event(event) => {
            let event = clamp_event_clock(event, ctx.emitter.now_ms());
            if let Err(error) = ctx.emitter.apply(event) {
                eprintln!("[kat0-pipeline] Ignored invalid transition: {error}");
            }
        }
        WorkerMsg::JobDone { job_id, outcome } => {
            let at_ms = ctx.emitter.now_ms();
            let terminal_status = status_to_terminal(outcome.status);
            let kind = (terminal_status == TerminalStatus::Failed).then(|| {
                outcome
                    .failure_kind
                    .unwrap_or(ProtocolFailureKind::Execution)
            });
            ctx.emitter.apply(Event::JobFinished {
                job_id: job_id.clone(),
                status: terminal_status,
                at_ms,
                kind,
                reason: None,
            })?;

            let completed_status = outcome.status;
            let completed_outputs = outcome.outputs.clone();
            if let Some(decision) = ctx.scheduler.record_outcome(&job_id, outcome)? {
                schedule_job_retry(ctx, &job_id, decision.delay_ms).await?;
            } else if completed_status == Status::Passed
                && !ctx.interrupted
                && ctx.expansion_error.is_none()
            {
                expand_dynamic_templates(ctx, &job_id, &completed_outputs)?;
            }
        }
    }
    Ok(())
}

async fn schedule_job_retry(ctx: &mut ExecLoopCtx<'_>, job_id: &str, delay_ms: u64) -> RunResult {
    if delay_ms > 0 {
        let delay = Duration::from_millis(delay_ms);
        let mut cancel_wait = ctx.cancel_rx.clone();
        tokio::select! {
            () = sleep(delay) => {}
            _ = cancel_wait.changed() => {}
        }
    }
    if let Some(next_attempt) = ctx.scheduler.begin_retry(job_id)?
        && let Some(compiled_job) = ctx.workflow.jobs.get(job_id).cloned()
    {
        let eval_ctx = ctx.scheduler.eval_context_for(job_id);
        let retry_ms = ctx.emitter.now_ms();
        ctx.emitter.apply(Event::JobStarted {
            job_id: job_id.to_owned(),
            at_ms: retry_ms,
            attempt: Some(next_attempt),
        })?;
        spawn_job_attempt(
            &mut ctx.in_flight,
            compiled_job,
            eval_ctx,
            Arc::clone(&ctx.job_runtime),
            ctx.msg_tx.clone(),
            ctx.cancel_rx.clone(),
        );
    }
    Ok(())
}

fn expand_dynamic_templates(
    ctx: &mut ExecLoopCtx<'_>,
    job_id: &str,
    completed_outputs: &BTreeMap<String, String>,
) -> RunResult {
    let matching_templates: Vec<_> = ctx
        .workflow
        .dynamic_templates
        .values()
        .filter(|tpl| {
            tpl.source_job_id == job_id && !ctx.expanded_templates.contains(&tpl.template_id)
        })
        .cloned()
        .collect();
    for tpl in matching_templates {
        let Some(raw_json) = completed_outputs.get(&tpl.output_key) else {
            continue;
        };
        match ctx.scheduler.expand_from_output(job_id, &tpl, raw_json) {
            Ok(expanded) => {
                if ctx.strict_digests
                    && let Err(msg) = validate_expanded_strict_digests(
                        &expanded.compiled_jobs,
                        &ctx.job_runtime.redactor,
                    )
                {
                    eprintln!("[kat0-pipeline] {msg}");
                    ctx.expansion_error = Some(msg);
                    ctx.scheduler.mark_cancelled();
                    let _ = ctx.cancel_tx.send(true);
                    break;
                }
                ctx.emitter.apply(expanded.event)?;
                ctx.workflow.jobs.extend(expanded.compiled_jobs);
                ctx.expanded_templates.insert(tpl.template_id);
            }
            Err(err) => {
                let msg = scrub_with_redactor(
                    &ctx.job_runtime.redactor,
                    &format!(
                        "Dynamic expansion for template {:?} from job {job_id:?} failed: {err}",
                        tpl.template_id
                    ),
                );
                eprintln!("[kat0-pipeline] {msg}");
                ctx.expansion_error = Some(msg);
                ctx.scheduler.mark_cancelled();
                let _ = ctx.cancel_tx.send(true);
                break;
            }
        }
    }
    Ok(())
}

fn validate_expanded_strict_digests(
    compiled_jobs: &BTreeMap<String, kat0_pipeline_engine::CompiledJob>,
    redactor: &Arc<Mutex<SecretRedactor>>,
) -> Result<(), String> {
    for dyn_job in compiled_jobs.values() {
        let strict_res = dyn_job.sandbox.validate(true).and_then(|()| {
            validate_job_services(&dyn_job.id, &dyn_job.services, &dyn_job.sandbox, true)
        });
        if let Err(err) = strict_res {
            return Err(scrub_with_redactor(
                redactor,
                &format!(
                    "Dynamic job {:?} failed strict-digests validation: {err}",
                    dyn_job.id
                ),
            ));
        }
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

pub(super) fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub(super) fn elapsed_since(started: Instant) -> u64 {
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
