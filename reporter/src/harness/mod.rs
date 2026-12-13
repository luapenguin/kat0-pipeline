// SPDX-License-Identifier: AGPL-3.0-only

//! Domain-agnostic lifecycle harness with per-case boxed dispatch, guaranteed cleanup,
//! `--filter` / `--list` / `--fail-fast`, and bounded parallel job execution.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use kat0_pipeline_engine::{
    Condition, DagJobSpec, DagPlan, EvalContext, MatrixSpec, RetryBudget, RetryPolicy,
};
use kat0_pipeline_protocol::model::{Case, SkipReason, Snapshot};

use crate::{
    error::RunResult,
    execute,
    redact::RedactorFn,
    reporter::Reporter,
    scoped::{CaseReporter, JobReporter},
    snapshot::SnapshotFile,
};

mod args;
mod execution;

pub use args::HarnessArgs;
use execution::{
    DagExecutionConfig, apply_timeout, expand_matrix_needs, load_rerun_selection,
    resolve_shard_cases, run_dag_jobs,
};

/// Sendable, heap-allocated future used to prevent debug-build stack overflows across large suites.
pub type BoxFuture<'a, T = ()> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Boxes an async case or hook behind a `#[inline(never)]` boundary so dispatching dozens or
/// hundreds of large async scenarios never accumulates their future states on one stack frame.
///
/// Inside [`PipelineHarness`], each registered case already runs in its own closure so
/// `box_case(scenario(ctx, case))` keeps stack usage constant. For imperative `match` dispatch
/// outside [`PipelineHarness`], prefer [`box_case_with`] so `rustc` constructs the future inside
/// the `#[inline(never)]` frame instead of the caller's `match` frame in debug builds.
#[inline(never)]
pub fn box_case<'a, F>(future: F) -> BoxFuture<'a, RunResult>
where
    F: Future<Output = RunResult> + Send + 'a,
{
    Box::pin(future)
}

/// Lazily constructs and boxes an async case or hook inside a `#[inline(never)]` boundary.
///
/// Unlike [`box_case`], taking a closure ensures that even a large imperative `match` in debug
/// builds only places a tiny closure on the caller's stack; the concrete future `F` is built
/// directly inside `box_case_with`'s isolated stack frame and moved onto the heap.
///
/// # Example
///
/// ```no_run
/// use kat0_pipeline_reporter::{BoxFuture, RunResult, box_case_with};
///
/// async fn scenario_a() -> RunResult {
///     Ok(())
/// }
///
/// async fn scenario_b() -> RunResult {
///     Ok(())
/// }
///
/// fn dispatch(id: &str) -> BoxFuture<'static, RunResult> {
///     match id {
///         "a" => box_case_with(scenario_a),
///         _ => box_case_with(scenario_b),
///     }
/// }
/// ```
#[inline(never)]
pub fn box_case_with<'a, F, B>(build: B) -> BoxFuture<'a, RunResult>
where
    B: FnOnce() -> F,
    F: Future<Output = RunResult> + Send + 'a,
{
    Box::pin(build())
}

/// Boxes a value-producing async hook (such as `prepare`) behind a `#[inline(never)]` boundary.
///
/// For imperative `match` dispatch outside [`PipelineHarness`], prefer [`box_value_with`].
#[inline(never)]
pub fn box_value<'a, T, F>(future: F) -> BoxFuture<'a, RunResult<T>>
where
    F: Future<Output = RunResult<T>> + Send + 'a,
{
    Box::pin(future)
}

/// Lazily constructs and boxes a value-producing async hook inside a `#[inline(never)]` boundary
/// so large future states never accumulate on an imperative caller's stack frame in debug builds.
///
/// # Example
///
/// ```no_run
/// use kat0_pipeline_reporter::{BoxFuture, RunResult, box_value_with};
///
/// async fn load_primary() -> RunResult<usize> {
///     Ok(1)
/// }
///
/// async fn load_fallback() -> RunResult<usize> {
///     Ok(2)
/// }
///
/// fn dispatch(primary: bool) -> BoxFuture<'static, RunResult<usize>> {
///     if primary {
///         box_value_with(load_primary)
///     } else {
///         box_value_with(load_fallback)
///     }
/// }
/// ```
#[inline(never)]
pub fn box_value_with<'a, T, F, B>(build: B) -> BoxFuture<'a, RunResult<T>>
where
    B: FnOnce() -> F,
    F: Future<Output = RunResult<T>> + Send + 'a,
{
    Box::pin(build())
}

type PrepareHandler<Ctx> =
    Box<dyn for<'a> Fn(JobReporter<'a>) -> BoxFuture<'a, RunResult<Ctx>> + Send + Sync>;
type CaseHandler<Ctx> =
    Box<dyn for<'a> Fn(&'a Ctx, CaseReporter<'a>) -> BoxFuture<'a, RunResult> + Send + Sync>;
type JobHookHandler<Ctx> =
    Box<dyn for<'a> Fn(&'a Ctx, JobReporter<'a>) -> BoxFuture<'a, RunResult> + Send + Sync>;
type CleanupHandler<Ctx> =
    Box<dyn for<'a> Fn(Ctx, JobReporter<'a>) -> BoxFuture<'a, RunResult> + Send + Sync>;

type PredicateHandler = Arc<dyn Fn(&EvalContext) -> bool + Send + Sync>;

/// Metadata for a registered test case returned when [`HarnessArgs::list`] is enabled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseDescriptor {
    /// Parent test job identifier.
    pub job_id: String,
    /// Parent test job display title.
    pub job_title: String,
    /// Test case identifier.
    pub case_id: String,
    /// Test case display title.
    pub case_title: String,
}

/// Result returned by [`PipelineHarness::run`].
#[derive(Debug)]
pub enum HarnessOutcome {
    /// `--list` was requested; returns all matching cases without executing hooks.
    Listed(Vec<CaseDescriptor>),
    /// Pipeline completed (all stages including guaranteed cleanup); contains the final [`Snapshot`].
    Executed(Snapshot),
}

struct RegisteredCase<Ctx> {
    id: String,
    title: String,
    retry: Option<RetryPolicy>,
    handler: Arc<CaseHandler<Ctx>>,
}

struct RegisteredJob<Ctx> {
    id: String,
    title: String,
    stage: Option<String>,
    is_test: bool,
    needs: Vec<String>,
    condition: Option<Condition>,
    predicate: Option<PredicateHandler>,
    job_retry: RetryPolicy,
    default_case_retry: Option<RetryPolicy>,
    cases: Vec<RegisteredCase<Ctx>>,
    matrix_group: Option<String>,
    matrix_values: BTreeMap<String, String>,
    matrix_max_parallel: Option<u16>,
    matrix_fail_fast: Option<bool>,
}

struct PrepareSpec<Ctx> {
    stage_title: String,
    job_id: String,
    job_title: String,
    handler: PrepareHandler<Ctx>,
}

struct ChecksSpec<Ctx> {
    stage_title: String,
    job_id: String,
    job_title: String,
    handler: JobHookHandler<Ctx>,
}

struct CleanupSpec<Ctx> {
    stage_title: String,
    job_id: String,
    job_title: String,
    handler: CleanupHandler<Ctx>,
}

/// Builder for a single job inside [`PipelineHarness`], supporting nested cases, inter-job DAG
/// dependencies (`needs`), conditional expressions (`when` / `when_fn`), and retry policies.
pub struct HarnessJobBuilder<'a, Ctx> {
    stage: &'a mut Option<String>,
    is_test: &'a mut bool,
    needs: &'a mut Vec<String>,
    condition: &'a mut Option<Condition>,
    predicate: &'a mut Option<PredicateHandler>,
    job_retry: &'a mut RetryPolicy,
    default_case_retry: &'a mut Option<RetryPolicy>,
    cases: &'a mut Vec<RegisteredCase<Ctx>>,
}

impl<Ctx> std::fmt::Debug for HarnessJobBuilder<'_, Ctx> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HarnessJobBuilder")
            .field("stage", self.stage)
            .field("is_test", self.is_test)
            .field("needs", self.needs)
            .field("case_count", &self.cases.len())
            .finish_non_exhaustive()
    }
}

impl<Ctx> HarnessJobBuilder<'_, Ctx> {
    /// Sets a custom stage column heading hint for this job's topological column.
    pub fn stage(&mut self, title: impl Into<String>) -> &mut Self {
        *self.stage = Some(title.into());
        self
    }

    /// Declares an upstream job ID that must finish before this job is evaluated.
    pub fn needs(&mut self, job_id: impl Into<String>) -> &mut Self {
        self.needs.push(job_id.into());
        self
    }

    /// Declares multiple upstream job IDs that must finish before this job is evaluated.
    pub fn needs_all<I, S>(&mut self, job_ids: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.needs.extend(job_ids.into_iter().map(Into::into));
        self
    }

    /// Marks this job as a non-test lifecycle job (excluded from test counts).
    pub fn non_test(&mut self) -> &mut Self {
        *self.is_test = false;
        self
    }

    /// Attaches a declarative [`Condition`] (`success()`, `failure()`, `always()`, `needs.<id>.result`, etc.).
    pub fn when(&mut self, condition: Condition) -> &mut Self {
        *self.condition = Some(condition);
        self
    }

    /// Attaches a programmatic Rust predicate evaluated against upstream dependency [`EvalContext`].
    pub fn when_fn<F>(&mut self, predicate: F) -> &mut Self
    where
        F: Fn(&EvalContext) -> bool + Send + Sync + 'static,
    {
        *self.predicate = Some(Arc::new(predicate));
        self
    }

    /// Sets a job-level [`RetryPolicy`] (re-runs the entire job when a job attempt fails).
    pub fn retries(&mut self, policy: RetryPolicy) -> &mut Self {
        *self.job_retry = policy;
        self
    }

    /// Sets a default case-level [`RetryPolicy`] for all cases registered inside this job.
    pub fn case_retries(&mut self, policy: RetryPolicy) -> &mut Self {
        *self.default_case_retry = Some(policy);
        self
    }

    /// Registers a test case whose future is boxed via [`box_case`] to keep stack usage constant.
    pub fn case<F>(
        &mut self,
        id: impl Into<String>,
        title: impl Into<String>,
        handler: F,
    ) -> &mut Self
    where
        F: for<'a> Fn(&'a Ctx, CaseReporter<'a>) -> BoxFuture<'a, RunResult>
            + Send
            + Sync
            + 'static,
    {
        self.cases.push(RegisteredCase {
            id: id.into(),
            title: title.into(),
            retry: None,
            handler: Arc::new(Box::new(handler)),
        });
        self
    }

    /// Registers a test case with an explicit per-case [`RetryPolicy`] override.
    pub fn case_with_retry<F>(
        &mut self,
        id: impl Into<String>,
        title: impl Into<String>,
        policy: RetryPolicy,
        handler: F,
    ) -> &mut Self
    where
        F: for<'a> Fn(&'a Ctx, CaseReporter<'a>) -> BoxFuture<'a, RunResult>
            + Send
            + Sync
            + 'static,
    {
        self.cases.push(RegisteredCase {
            id: id.into(),
            title: title.into(),
            retry: Some(policy),
            handler: Arc::new(Box::new(handler)),
        });
        self
    }
}

/// Optional domain-agnostic pipeline runner implementing `Prepare -> DAG Jobs/Cases -> Checks ->
/// Guaranteed Cleanup -> Report` with automatic topological layout, conditional execution, and
/// bounded retries.
pub struct PipelineHarness<Ctx: Send + Sync + 'static> {
    title: String,
    description: String,
    tests_stage_title: String,
    prepare: Option<PrepareSpec<Ctx>>,
    jobs: Vec<RegisteredJob<Ctx>>,
    checks: Option<ChecksSpec<Ctx>>,
    cleanup: Option<CleanupSpec<Ctx>>,
    secrets: Vec<String>,
    redactors: Vec<RedactorFn>,
    vars: BTreeMap<String, String>,
    default_step_timeout: Option<Duration>,
    default_case_retry: RetryPolicy,
    retry_budget: RetryBudget,
    tick_interval: Option<Duration>,
    socket_override: Option<Option<PathBuf>>,
}

impl<Ctx: Send + Sync + 'static> std::fmt::Debug for PipelineHarness<Ctx> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipelineHarness")
            .field("title", &self.title)
            .field("description", &self.description)
            .field("job_count", &self.jobs.len())
            .field("secrets_count", &self.secrets.len())
            .field("redactors_count", &self.redactors.len())
            .finish_non_exhaustive()
    }
}

impl<Ctx: Send + Sync + 'static> PipelineHarness<Ctx> {
    /// Creates a new harness with the given pipeline title and description.
    pub fn new(title: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            description: description.into(),
            tests_stage_title: "Tests".to_owned(),
            prepare: None,
            jobs: Vec::new(),
            checks: None,
            cleanup: None,
            secrets: Vec::new(),
            redactors: Vec::new(),
            vars: BTreeMap::new(),
            default_step_timeout: None,
            default_case_retry: RetryPolicy::none(),
            retry_budget: RetryBudget::unlimited(),
            tick_interval: Some(Duration::from_millis(250)),
            socket_override: None,
        }
    }

    /// Customizes the default stage heading used for test jobs (defaults to `"Tests"`).
    pub fn tests_stage(mut self, title: impl Into<String>) -> Self {
        self.tests_stage_title = title.into();
        self
    }

    /// Registers a workflow variable exposed via `vars.<KEY>` in conditional expressions.
    pub fn var(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.vars.insert(key.into(), value.into());
        self
    }

    /// Sets a suite-wide default [`RetryPolicy`] for test cases (overridable per job/case or `--retries`).
    pub fn default_case_retries(mut self, policy: RetryPolicy) -> Self {
        self.default_case_retry = policy;
        self
    }

    /// Sets a run-wide retry budget across job retries.
    pub fn retry_budget(mut self, max_total_retries: usize) -> Self {
        self.retry_budget = RetryBudget::bounded(max_total_retries);
        self
    }

    /// Registers the `Prepare` hook that initializes shared context `Ctx`.
    pub fn prepare<F>(
        mut self,
        job_id: impl Into<String>,
        job_title: impl Into<String>,
        handler: F,
    ) -> Self
    where
        F: for<'a> Fn(JobReporter<'a>) -> BoxFuture<'a, RunResult<Ctx>> + Send + Sync + 'static,
    {
        self.prepare = Some(PrepareSpec {
            stage_title: "Prepare".to_owned(),
            job_id: job_id.into(),
            job_title: job_title.into(),
            handler: Box::new(handler),
        });
        self
    }

    /// Registers a test job (aspect/group) and its nested cases, dependencies, conditions, and retries.
    /// Jobs with zero matching cases are automatically skipped via `Reporter::skip_job_with_reason`.
    pub fn test_job(
        mut self,
        id: impl Into<String>,
        title: impl Into<String>,
        configure: impl FnOnce(&mut HarnessJobBuilder<'_, Ctx>),
    ) -> Self {
        let mut stage = None;
        let mut is_test = true;
        let mut needs = Vec::new();
        let mut condition = None;
        let mut predicate = None;
        let mut job_retry = RetryPolicy::none();
        let mut default_case_retry = None;
        let mut cases = Vec::new();
        let mut builder = HarnessJobBuilder {
            stage: &mut stage,
            is_test: &mut is_test,
            needs: &mut needs,
            condition: &mut condition,
            predicate: &mut predicate,
            job_retry: &mut job_retry,
            default_case_retry: &mut default_case_retry,
            cases: &mut cases,
        };
        configure(&mut builder);
        self.jobs.push(RegisteredJob {
            id: id.into(),
            title: title.into(),
            stage,
            is_test,
            needs,
            condition,
            predicate,
            job_retry,
            default_case_retry,
            cases,
            matrix_group: None,
            matrix_values: BTreeMap::new(),
            matrix_max_parallel: None,
            matrix_fail_fast: None,
        });
        self
    }

    /// Expands a [`MatrixSpec`] into concrete test jobs, invoking `configure` for each matrix point
    /// with its resolved axis values. Downstream jobs referencing `base_id` in `.needs(...)`
    /// automatically depend on all expanded matrix jobs.
    pub fn matrix_job(
        mut self,
        base_id: impl Into<String>,
        base_title: impl Into<String>,
        matrix: MatrixSpec,
        mut configure: impl FnMut(&BTreeMap<String, String>, &mut HarnessJobBuilder<'_, Ctx>),
    ) -> RunResult<Self> {
        let base_id = base_id.into();
        let base_title = base_title.into();
        let entries = matrix.expand(&base_id, &base_title)?;
        for entry in entries {
            let mut stage = None;
            let mut is_test = true;
            let mut needs = Vec::new();
            let mut condition = None;
            let mut predicate = None;
            let mut job_retry = RetryPolicy::none();
            let mut default_case_retry = None;
            let mut cases = Vec::new();
            let mut builder = HarnessJobBuilder {
                stage: &mut stage,
                is_test: &mut is_test,
                needs: &mut needs,
                condition: &mut condition,
                predicate: &mut predicate,
                job_retry: &mut job_retry,
                default_case_retry: &mut default_case_retry,
                cases: &mut cases,
            };
            configure(&entry.values, &mut builder);
            self.jobs.push(RegisteredJob {
                id: entry.job_id,
                title: entry.title,
                stage,
                is_test,
                needs,
                condition,
                predicate,
                job_retry,
                default_case_retry,
                cases,
                matrix_group: Some(entry.matrix_group),
                matrix_values: entry.values,
                matrix_max_parallel: matrix.max_parallel,
                matrix_fail_fast: matrix.fail_fast,
            });
        }
        Ok(self)
    }

    /// Registers an optional `Checks` stage executed after test jobs finish.
    pub fn checks<F>(
        mut self,
        job_id: impl Into<String>,
        job_title: impl Into<String>,
        handler: F,
    ) -> Self
    where
        F: for<'a> Fn(&'a Ctx, JobReporter<'a>) -> BoxFuture<'a, RunResult> + Send + Sync + 'static,
    {
        self.checks = Some(ChecksSpec {
            stage_title: "Checks".to_owned(),
            job_id: job_id.into(),
            job_title: job_title.into(),
            handler: Box::new(handler),
        });
        self
    }

    /// Registers the guaranteed `Cleanup` hook invoked whenever `prepare` succeeded, even after
    /// case failures or `--fail-fast`.
    pub fn cleanup<F>(
        mut self,
        job_id: impl Into<String>,
        job_title: impl Into<String>,
        handler: F,
    ) -> Self
    where
        F: for<'a> Fn(Ctx, JobReporter<'a>) -> BoxFuture<'a, RunResult> + Send + Sync + 'static,
    {
        self.cleanup = Some(CleanupSpec {
            stage_title: "Cleanup".to_owned(),
            job_id: job_id.into(),
            job_title: job_title.into(),
            handler: Box::new(handler),
        });
        self
    }

    /// Registers a literal secret to redact from errors and titles.
    pub fn redact_secret(mut self, secret: impl Into<String>) -> Self {
        let secret = secret.into();
        if !secret.is_empty() {
            self.secrets.push(secret);
        }
        self
    }

    /// Registers a custom redactor closure.
    pub fn with_redactor(
        mut self,
        redactor: impl Fn(&str) -> String + Send + Sync + 'static,
    ) -> Self {
        self.redactors.push(Arc::new(redactor));
        self
    }

    /// Configures a default timeout applied to every step in [`JobReporter`] and [`CaseReporter`].
    pub fn default_step_timeout(mut self, timeout: Duration) -> Self {
        self.default_step_timeout = Some(timeout);
        self
    }

    /// Configures the background tick interval (`None` disables ticking).
    pub fn tick_interval(mut self, interval: Option<Duration>) -> Self {
        self.tick_interval = interval;
        self
    }

    /// Overrides the IPC socket path instead of reading `KAT0_PIPELINE_EVENTS_SOCK`.
    pub fn socket_path(mut self, path: Option<PathBuf>) -> Self {
        self.socket_override = Some(path);
        self
    }

    /// Returns descriptors for all test cases matching `args.filters`.
    pub fn list_cases(&self, args: &HarnessArgs) -> Vec<CaseDescriptor> {
        let mut out = Vec::new();
        for job in &self.jobs {
            for case in &job.cases {
                if args.matches(&job.id, &job.title, &case.id, &case.title) {
                    out.push(CaseDescriptor {
                        job_id: job.id.clone(),
                        job_title: job.title.clone(),
                        case_id: case.id.clone(),
                        case_title: case.title.clone(),
                    });
                }
            }
        }
        out
    }

    /// Executes the harness according to `args` (listing only, or running the full lifecycle).
    pub async fn run(self, args: &HarnessArgs) -> RunResult<HarnessOutcome> {
        if args.list {
            return Ok(HarnessOutcome::Listed(self.list_cases(args)));
        }
        if self.jobs.is_empty() && self.prepare.is_none() {
            return Err("PipelineHarness requires at least one job".into());
        }

        let dag_plan = self.build_dag_plan(args)?;
        let definition = dag_plan.definition().clone();
        let rerun_selection = load_rerun_selection(args, &definition).await?;
        let shard_owned_cases =
            resolve_shard_cases(&self.jobs, args, rerun_selection.as_ref()).await?;
        let workers = args.workers.unwrap_or(1).max(1);

        let mut builder = Reporter::builder(definition, workers).redact_secrets(self.secrets);
        for redactor in self.redactors {
            builder = builder.with_redactor(move |input| redactor(input));
        }
        if args.fail_fast {
            builder = builder.fail_fast(true);
        }
        if let Some(explicit_socket) = &self.socket_override {
            builder = builder.socket_path(explicit_socket.as_deref());
        }
        let reporter = builder.start().await?;
        let sink = match &args.report_dir {
            Some(dir) => Some(SnapshotFile::for_reporter(dir, &reporter)?),
            None => None,
        };
        let ticker = self
            .tick_interval
            .map(|interval| reporter.start_ticking(interval));

        let step_timeout = self.default_step_timeout;
        let default_case_retry = match args.retries {
            Some(count) => RetryPolicy::fixed(count, 0),
            None => self.default_case_retry,
        };
        let retry_budget = self.retry_budget;
        let vars = self.vars;
        let prepare_spec = self.prepare;
        let checks_spec = self.checks;
        let cleanup_spec = self.cleanup;
        let jobs = self.jobs;
        let rerun_selection = rerun_selection.map(Arc::new);
        let shard_owned_cases = shard_owned_cases.map(Arc::new);

        let prepared: RunResult<Option<Ctx>> = match prepare_spec {
            Some(spec) => {
                let handler = spec.handler;
                reporter
                    .with_job(&spec.job_id, async |job| {
                        let job = apply_timeout(job, step_timeout);
                        handler(job).await
                    })
                    .await
                    .map(Some)
            }
            None => Ok(None),
        };

        let run_result: RunResult = match prepared {
            Ok(Some(ctx)) => {
                let shared_ctx = Arc::new(ctx);
                let tests_outcome = run_dag_jobs(
                    &reporter,
                    &shared_ctx,
                    jobs,
                    DagExecutionConfig {
                        args,
                        workers,
                        step_timeout,
                        default_case_retry: &default_case_retry,
                        retry_budget,
                        vars,
                        rerun_selection: rerun_selection.clone(),
                        shard_owned_cases: shard_owned_cases.clone(),
                    },
                )
                .await;

                let checks_outcome = match checks_spec {
                    Some(spec) => {
                        if reporter.should_stop() {
                            reporter
                                .skip_job_with_reason(&spec.job_id, SkipReason::FailFast)
                                .await
                        } else {
                            let handler = spec.handler;
                            reporter
                                .with_job(&spec.job_id, async |job| {
                                    let job = apply_timeout(job, step_timeout);
                                    handler(shared_ctx.as_ref(), job).await
                                })
                                .await
                        }
                    }
                    None => Ok(()),
                };

                let combined_work = execute::combine(tests_outcome, checks_outcome);

                let cleanup_outcome = match cleanup_spec {
                    Some(spec) => match Arc::try_unwrap(shared_ctx) {
                        Ok(owned_ctx) => {
                            let handler = spec.handler;
                            reporter
                                .with_job(&spec.job_id, async |job| {
                                    let job = apply_timeout(job, step_timeout);
                                    handler(owned_ctx, job).await
                                })
                                .await
                        }
                        Err(_) => Err(
                            "Internal harness error: shared context still borrowed during cleanup"
                                .into(),
                        ),
                    },
                    None => Ok(()),
                };

                execute::combine(combined_work, cleanup_outcome)
            }
            Ok(None) => {
                Err("PipelineHarness::prepare must be configured to construct context".into())
            }
            Err(prepare_err) => {
                for job in &jobs {
                    let _ = reporter
                        .skip_job_with_reason(&job.id, SkipReason::DependencyFailed)
                        .await;
                }
                if let Some(spec) = &checks_spec {
                    let _ = reporter
                        .skip_job_with_reason(&spec.job_id, SkipReason::DependencyFailed)
                        .await;
                }
                if let Some(spec) = &cleanup_spec {
                    let _ = reporter
                        .skip_job_with_reason(&spec.job_id, SkipReason::DependencyFailed)
                        .await;
                }
                Err(prepare_err)
            }
        };

        if let Some(ticker) = ticker {
            ticker.stop().await;
        }
        let snapshot = reporter.finish(run_result.is_ok()).await?;
        let sink_outcome = match sink {
            Some(sink) => sink.write(snapshot.clone()).await,
            None => Ok(()),
        };
        execute::combine(run_result, sink_outcome)?;
        Ok(HarnessOutcome::Executed(snapshot))
    }

    fn build_dag_plan(&self, args: &HarnessArgs) -> RunResult<DagPlan> {
        let mut specs = Vec::new();
        let prepare_id = self.prepare.as_ref().map(|spec| spec.job_id.clone());

        if let Some(spec) = &self.prepare {
            let mut prep = DagJobSpec::new(spec.job_id.clone(), spec.job_title.clone());
            prep.stage = Some(spec.stage_title.clone());
            prep.is_test = false;
            specs.push(prep);
        }

        let mut test_job_ids = Vec::with_capacity(self.jobs.len());
        let mut expanded_by_group: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for job in &self.jobs {
            if let Some(group) = &job.matrix_group {
                expanded_by_group
                    .entry(group.as_str())
                    .or_default()
                    .push(job.id.clone());
            }
        }
        let mut depended_by_other_test = BTreeSet::new();
        for job in &self.jobs {
            for dep in expand_matrix_needs(&job.needs, &expanded_by_group) {
                depended_by_other_test.insert(dep);
            }
        }
        for job in &self.jobs {
            test_job_ids.push(job.id.clone());
            let mut needs = expand_matrix_needs(&job.needs, &expanded_by_group);
            if needs.is_empty()
                && let Some(prep) = &prepare_id
            {
                needs.push(prep.clone());
            }
            let cases = job
                .cases
                .iter()
                .filter(|case| args.matches(&job.id, &job.title, &case.id, &case.title))
                .map(|case| Case {
                    id: case.id.clone(),
                    title: case.title.clone(),
                    steps: Vec::new(),
                })
                .collect();
            let mut spec = DagJobSpec::new(job.id.clone(), job.title.clone());
            spec.stage = Some(
                job.stage
                    .clone()
                    .unwrap_or_else(|| self.tests_stage_title.clone()),
            );
            spec.is_test = job.is_test;
            spec.needs = needs;
            spec.condition = job.condition.clone();
            spec.retry = job.job_retry.clone();
            spec.cases = cases;
            spec.matrix_group = job.matrix_group.clone();
            spec.matrix_values = job.matrix_values.clone();
            spec.matrix_max_parallel = job.matrix_max_parallel;
            spec.matrix_fail_fast = job.matrix_fail_fast;
            specs.push(spec);
        }

        // Terminal test jobs (leaves of the test DAG) feed into Checks / Cleanup.
        let mut pre_cleanup_deps: Vec<String> = if !test_job_ids.is_empty() {
            test_job_ids
                .iter()
                .filter(|id| !depended_by_other_test.contains(*id))
                .cloned()
                .collect()
        } else {
            prepare_id.iter().cloned().collect()
        };
        if pre_cleanup_deps.is_empty() && !test_job_ids.is_empty() {
            pre_cleanup_deps = test_job_ids;
        }

        if let Some(spec) = &self.checks {
            let mut check = DagJobSpec::new(spec.job_id.clone(), spec.job_title.clone());
            check.stage = Some(spec.stage_title.clone());
            check.is_test = false;
            check.needs = pre_cleanup_deps.clone();
            specs.push(check);
            pre_cleanup_deps = vec![spec.job_id.clone()];
        }

        if let Some(spec) = &self.cleanup {
            let mut clean = DagJobSpec::new(spec.job_id.clone(), spec.job_title.clone());
            clean.stage = Some(spec.stage_title.clone());
            clean.is_test = false;
            clean.needs = pre_cleanup_deps;
            clean.condition = Some(Condition::always());
            specs.push(clean);
        }

        Ok(DagPlan::compile(
            self.title.clone(),
            self.description.clone(),
            specs,
        )?)
    }
}

#[cfg(test)]
mod tests;
