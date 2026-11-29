// SPDX-License-Identifier: AGPL-3.0-only

//! Domain-agnostic lifecycle harness with per-case boxed dispatch, guaranteed cleanup,
//! `--filter` / `--list` / `--fail-fast`, and bounded parallel job execution.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use kat0_pipeline_engine::{
    Condition, DagJobSpec, DagPlan, EvalContext, JobOutcome, MatrixSpec, RerunSelection,
    RetryBudget, RetryPolicy, ScheduleAction, SchedulerOptions, ShardItem, ShardSpec,
    ShardStrategy, assign_shard, compute_rerun_plan, durations_from_snapshot,
};
use kat0_pipeline_protocol::{
    limits::{MAX_RETRIES_PER_ITEM, MAX_SNAPSHOT_BYTES},
    model::{Case, SkipReason, Snapshot, Status},
    v2,
};
use tokio::task::JoinSet;

use crate::{
    error::{BoxError, RunResult, classify_error},
    execute,
    redact::RedactorFn,
    reporter::{Reporter, SELECTION_FILE_ENV, SHARD_ENV},
    scoped::{CaseReporter, JobReporter},
    snapshot::SnapshotFile,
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

/// CLI options supported by [`PipelineHarness::run`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HarnessArgs {
    /// Case-insensitive substring filters matched against job/case IDs and titles.
    pub filters: Vec<String>,
    /// Print matching test cases and exit without running `prepare` or opening IPC.
    pub list: bool,
    /// Stop dispatching further cases after the first failure.
    pub fail_fast: bool,
    /// Optional root directory for standalone `snapshot.json` persistence.
    pub report_dir: Option<PathBuf>,
    /// Maximum concurrent test jobs (`>= 1`, defaults to 1).
    pub workers: Option<u16>,
    /// Optional default retry count for failed test cases (`0..=MAX_RETRIES_PER_ITEM`).
    pub retries: Option<u16>,
    /// Optional deterministic shard partition (`<index>/<total>`, falls back to `KAT0_PIPELINE_SHARD`).
    pub shard: Option<ShardSpec>,
    /// Strategy used when [`Self::shard`] is active (defaults to [`ShardStrategy::ConsistentHash`]).
    pub shard_strategy: ShardStrategy,
    /// Optional prior v2 snapshot supplying historical durations for [`ShardStrategy::DurationWeighted`].
    pub shard_timings: Option<PathBuf>,
    /// Optional prior v2 snapshot to rerun only failed/cancelled cases and their transitive `needs`.
    pub rerun_failed: Option<PathBuf>,
    /// Optional JSON selection file path (defaults to `KAT0_PIPELINE_SELECTION_FILE` when set).
    pub selection_file: Option<PathBuf>,
}

impl HarnessArgs {
    /// Parses harness arguments from `std::env::args_os().skip(1)` and picks up `KAT0_PIPELINE_SHARD`
    /// and `KAT0_PIPELINE_SELECTION_FILE` when not explicitly set via CLI flags.
    pub fn from_env() -> Result<Self, String> {
        let args: Vec<OsString> = std::env::args_os().skip(1).collect();
        let mut parsed = Self::parse(&args)?;
        if parsed.shard.is_none()
            && let Ok(raw) = std::env::var(SHARD_ENV)
            && !raw.trim().is_empty()
        {
            parsed.shard = Some(ShardSpec::parse(&raw).map_err(|e| e.to_string())?);
        }
        if parsed.rerun_failed.is_none()
            && parsed.selection_file.is_none()
            && let Some(path) = std::env::var_os(SELECTION_FILE_ENV)
            && !path.is_empty()
        {
            parsed.selection_file = Some(PathBuf::from(path));
        }
        Ok(parsed)
    }

    /// Parses harness arguments (`--filter`, `--list`, `--fail-fast`, `--report-dir`, `--workers`,
    /// `--retries`, `--shard`, `--shard-strategy`, `--shard-timings`, `--rerun-failed`).
    pub fn parse(args: &[OsString]) -> Result<Self, String> {
        let mut parsed = Self::default();
        let mut index = 0;
        while index < args.len() {
            match args[index].to_str() {
                Some("--list") => {
                    parsed.list = true;
                    index += 1;
                }
                Some("--fail-fast") => {
                    parsed.fail_fast = true;
                    index += 1;
                }
                Some("--filter") => {
                    let value = args
                        .get(index + 1)
                        .and_then(|value| value.to_str())
                        .ok_or_else(|| "Missing pattern after --filter".to_owned())?;
                    if !value.is_empty() {
                        parsed.filters.push(value.to_owned());
                    }
                    index += 2;
                }
                Some("--report-dir") => {
                    let value = args
                        .get(index + 1)
                        .ok_or_else(|| "Missing path after --report-dir".to_owned())?;
                    parsed.report_dir = Some(PathBuf::from(value));
                    index += 2;
                }
                Some("--workers") => {
                    let raw = args
                        .get(index + 1)
                        .and_then(|value| value.to_str())
                        .ok_or_else(|| "Missing integer after --workers".to_owned())?;
                    let workers: u16 = raw
                        .parse()
                        .map_err(|_| format!("Invalid --workers value: {raw:?}"))?;
                    if workers == 0 {
                        return Err("--workers must be at least 1".to_owned());
                    }
                    parsed.workers = Some(workers);
                    index += 2;
                }
                Some("--retries") => {
                    let raw = args
                        .get(index + 1)
                        .and_then(|value| value.to_str())
                        .ok_or_else(|| "Missing integer after --retries".to_owned())?;
                    let retries: u16 = raw
                        .parse()
                        .map_err(|_| format!("Invalid --retries value: {raw:?}"))?;
                    if usize::from(retries) > MAX_RETRIES_PER_ITEM {
                        return Err(format!(
                            "--retries must be at most {MAX_RETRIES_PER_ITEM} (got {retries})"
                        ));
                    }
                    parsed.retries = Some(retries);
                    index += 2;
                }
                Some("--shard") => {
                    let raw = args
                        .get(index + 1)
                        .and_then(|value| value.to_str())
                        .ok_or_else(|| "Missing <index>/<total> after --shard".to_owned())?;
                    parsed.shard = Some(ShardSpec::parse(raw).map_err(|e| e.to_string())?);
                    index += 2;
                }
                Some("--shard-strategy") => {
                    let raw = args
                        .get(index + 1)
                        .and_then(|value| value.to_str())
                        .ok_or_else(|| {
                            "Missing strategy after --shard-strategy (round-robin, hash, duration)"
                                .to_owned()
                        })?;
                    parsed.shard_strategy = ShardStrategy::parse(raw).map_err(|e| e.to_string())?;
                    index += 2;
                }
                Some("--shard-timings") => {
                    let value = args
                        .get(index + 1)
                        .ok_or_else(|| "Missing snapshot path after --shard-timings".to_owned())?;
                    parsed.shard_timings = Some(PathBuf::from(value));
                    index += 2;
                }
                Some("--rerun-failed") => {
                    let value = args
                        .get(index + 1)
                        .ok_or_else(|| "Missing snapshot path after --rerun-failed".to_owned())?;
                    parsed.rerun_failed = Some(PathBuf::from(value));
                    index += 2;
                }
                Some(other) => {
                    return Err(format!(
                        "Unrecognized harness option {other:?}. Supported: --filter <PAT>, --list, --fail-fast, --report-dir <DIR>, --workers <N>, --retries <N>, --shard <K/N>, --shard-strategy <MODE>, --shard-timings <SNAPSHOT>, --rerun-failed <SNAPSHOT>"
                    ));
                }
                None => return Err("Non-UTF-8 harness argument".to_owned()),
            }
        }
        Ok(parsed)
    }

    fn matches(&self, job_id: &str, job_title: &str, case_id: &str, case_title: &str) -> bool {
        if self.filters.is_empty() {
            return true;
        }
        let haystack = format!("{job_id} {job_title} {case_id} {case_title}").to_ascii_lowercase();
        self.filters
            .iter()
            .any(|pattern| haystack.contains(&pattern.to_ascii_lowercase()))
    }
}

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
                    args,
                    workers,
                    step_timeout,
                    &default_case_retry,
                    retry_budget,
                    vars,
                    rerun_selection.clone(),
                    shard_owned_cases.clone(),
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

fn expand_matrix_needs(
    needs: &[String],
    expanded_by_group: &BTreeMap<&str, Vec<String>>,
) -> Vec<String> {
    let mut resolved = Vec::with_capacity(needs.len());
    for dep in needs {
        if let Some(members) = expanded_by_group.get(dep.as_str()) {
            resolved.extend(members.iter().cloned());
        } else {
            resolved.push(dep.clone());
        }
    }
    resolved
}

async fn read_bounded_file(path: &std::path::Path, max_bytes: usize) -> RunResult<Vec<u8>> {
    let meta = tokio::fs::metadata(path)
        .await
        .map_err(|error| format!("Failed to inspect {}: {error}", path.display()))?;
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "{} exceeds maximum of {} KiB",
            path.display(),
            max_bytes / 1024
        )
        .into());
    }
    tokio::fs::read(path)
        .await
        .map_err(|error| format!("Failed to read {}: {error}", path.display()).into())
}

async fn load_rerun_selection(
    args: &HarnessArgs,
    definition: &kat0_pipeline_protocol::model::Definition,
) -> RunResult<Option<RerunSelection>> {
    if let Some(snapshot_path) = &args.rerun_failed {
        let bytes = read_bounded_file(snapshot_path, MAX_SNAPSHOT_BYTES).await?;
        let previous = v2::decode(&bytes)?;
        let plan = compute_rerun_plan(&previous, definition)?;
        return Ok(Some(plan));
    }
    if let Some(selection_path) = &args.selection_file {
        let bytes = read_bounded_file(selection_path, MAX_SNAPSHOT_BYTES).await?;
        let selection = RerunSelection::decode_json(&bytes)?;
        return Ok(Some(selection));
    }
    Ok(None)
}

async fn resolve_shard_cases<Ctx>(
    jobs: &[RegisteredJob<Ctx>],
    args: &HarnessArgs,
    rerun_selection: Option<&RerunSelection>,
) -> RunResult<Option<BTreeSet<String>>> {
    let Some(shard_spec) = args.shard else {
        return Ok(None);
    };
    let durations = match &args.shard_timings {
        Some(path) => {
            let bytes = read_bounded_file(path, MAX_SNAPSHOT_BYTES).await?;
            let snapshot = v2::decode(&bytes)?;
            durations_from_snapshot(&snapshot)
        }
        None => BTreeMap::new(),
    };
    let mut items = Vec::new();
    for job in jobs {
        if let Some(selection) = rerun_selection
            && !selection.should_run_job(&job.id)
        {
            continue;
        }
        for case in &job.cases {
            if !args.matches(&job.id, &job.title, &case.id, &case.title) {
                continue;
            }
            if let Some(selection) = rerun_selection
                && !selection.should_run_case(&job.id, &case.id)
            {
                continue;
            }
            let key = format!("{}/{}", job.id, case.id);
            let est = durations.get(&key).copied().unwrap_or(1);
            items.push(ShardItem::new(key, est));
        }
    }
    Ok(Some(assign_shard(&items, shard_spec, args.shard_strategy)))
}

fn apply_timeout(job: JobReporter<'_>, timeout: Option<Duration>) -> JobReporter<'_> {
    match timeout {
        Some(limit) => job.with_default_timeout(limit),
        None => job,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_dag_jobs<Ctx: Send + Sync + 'static>(
    reporter: &Reporter,
    ctx: &Arc<Ctx>,
    jobs: Vec<RegisteredJob<Ctx>>,
    args: &HarnessArgs,
    workers: u16,
    step_timeout: Option<Duration>,
    default_case_retry: &RetryPolicy,
    retry_budget: RetryBudget,
    vars: BTreeMap<String, String>,
    rerun_selection: Option<Arc<RerunSelection>>,
    shard_owned_cases: Option<Arc<BTreeSet<String>>>,
) -> RunResult {
    if jobs.is_empty() {
        return Ok(());
    }

    // Compile the test-job sub-DAG for scheduling (prepare already succeeded).
    let mut expanded_by_group: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for job in &jobs {
        if let Some(group) = &job.matrix_group {
            expanded_by_group
                .entry(group.clone())
                .or_default()
                .push(job.id.clone());
        }
    }
    let expanded_refs: BTreeMap<&str, Vec<String>> = expanded_by_group
        .iter()
        .map(|(k, v)| (k.as_str(), v.clone()))
        .collect();

    let mut sub_specs = Vec::with_capacity(jobs.len());
    let mut job_map: BTreeMap<String, Arc<RegisteredJob<Ctx>>> = BTreeMap::new();
    for job in jobs {
        let mut spec = DagJobSpec::new(job.id.clone(), job.title.clone());
        spec.is_test = job.is_test;
        spec.needs = expand_matrix_needs(&job.needs, &expanded_refs);
        spec.condition = job.condition.clone();
        spec.retry = job.job_retry.clone();
        spec.matrix_group = job.matrix_group.clone();
        spec.matrix_values = job.matrix_values.clone();
        spec.matrix_max_parallel = job.matrix_max_parallel;
        spec.matrix_fail_fast = job.matrix_fail_fast;
        sub_specs.push(spec);
        job_map.insert(job.id.clone(), Arc::new(job));
    }

    let plan = DagPlan::compile("test-subdag", "Scheduled test jobs", sub_specs)?;
    let env_map: BTreeMap<String, String> = std::env::vars().collect();
    let selected_jobs = rerun_selection
        .as_ref()
        .map(|sel| sel.selected_jobs.clone());
    let mut scheduler = plan.scheduler(SchedulerOptions {
        max_workers: workers.max(1),
        fail_fast: reporter.fail_fast(),
        retry_budget,
        env: env_map,
        vars,
        event: BTreeMap::new(),
        selected_jobs,
        shard_excluded_jobs: BTreeSet::new(),
    });

    let mut in_flight: JoinSet<(String, RunResult)> = JoinSet::new();
    let mut combined: RunResult = Ok(());

    loop {
        for action in scheduler.poll() {
            match action {
                ScheduleAction::Skip { job_id, reason } => {
                    let _ = reporter.skip_job_with_reason(&job_id, reason).await;
                }
                ScheduleAction::Start { job_id, attempt } => {
                    let Some(job) = job_map.get(&job_id).cloned() else {
                        continue;
                    };
                    // Evaluate optional programmatic Rust predicate if present.
                    if let Some(predicate) = &job.predicate {
                        let eval_ctx = scheduler.eval_context_for(&job_id);
                        if !predicate(&eval_ctx) {
                            let _ = reporter
                                .skip_job_with_reason(&job_id, SkipReason::ConditionFalse)
                                .await;
                            let _ = scheduler.record_outcome(
                                &job_id,
                                JobOutcome {
                                    status: Status::Skipped,
                                    failure_kind: None,
                                    outputs: BTreeMap::new(),
                                },
                            );
                            continue;
                        }
                    }

                    let reporter_clone = reporter.clone();
                    let ctx_clone = Arc::clone(ctx);
                    let args_clone = args.clone();
                    let default_case_retry_clone = default_case_retry.clone();
                    let rerun_clone = rerun_selection.clone();
                    let shard_clone = shard_owned_cases.clone();
                    let will_possibly_retry = job.job_retry.max_retries > 0;
                    in_flight.spawn(async move {
                        let res = execute_single_job_attempt(
                            &reporter_clone,
                            &ctx_clone,
                            &job,
                            &args_clone,
                            step_timeout,
                            &default_case_retry_clone,
                            rerun_clone.as_deref(),
                            shard_clone.as_deref(),
                            attempt,
                            !will_possibly_retry,
                        )
                        .await;
                        (job_id, res)
                    });
                }
            }
        }

        if in_flight.is_empty() {
            if scheduler.is_complete() {
                break;
            }
            return Err("Internal scheduler error: no active jobs while DAG is incomplete".into());
        }

        if let Some(joined) = in_flight.join_next().await {
            let (job_id, result) = match joined {
                Ok(pair) => pair,
                Err(join_err) => {
                    combined = execute::combine(combined, Err(BoxError::from(join_err)));
                    continue;
                }
            };
            match result {
                Ok(()) => {
                    let _ = scheduler.record_outcome(&job_id, JobOutcome::passed())?;
                }
                Err(err) => {
                    let kind = classify_error(err.as_ref());
                    if let Some(decision) =
                        scheduler.record_outcome(&job_id, JobOutcome::failed(kind))?
                    {
                        if decision.delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(decision.delay_ms)).await;
                        }
                        if let Some(next_attempt) = scheduler.begin_retry(&job_id)?
                            && let Some(job) = job_map.get(&job_id).cloned()
                        {
                            let reporter_clone = reporter.clone();
                            let ctx_clone = Arc::clone(ctx);
                            let args_clone = args.clone();
                            let default_case_retry_clone = default_case_retry.clone();
                            let rerun_clone = rerun_selection.clone();
                            let shard_clone = shard_owned_cases.clone();
                            let is_final = next_attempt > job.job_retry.max_retries;
                            in_flight.spawn(async move {
                                let res = execute_single_job_attempt(
                                    &reporter_clone,
                                    &ctx_clone,
                                    &job,
                                    &args_clone,
                                    step_timeout,
                                    &default_case_retry_clone,
                                    rerun_clone.as_deref(),
                                    shard_clone.as_deref(),
                                    next_attempt,
                                    is_final,
                                )
                                .await;
                                (job_id, res)
                            });
                            continue;
                        }
                    }
                    combined = execute::combine(combined, Err(err));
                }
            }
        }
    }

    combined
}

#[allow(clippy::too_many_arguments)]
async fn execute_single_job_attempt<Ctx: Send + Sync + 'static>(
    reporter: &Reporter,
    ctx: &Arc<Ctx>,
    job: &RegisteredJob<Ctx>,
    args: &HarnessArgs,
    step_timeout: Option<Duration>,
    default_case_retry: &RetryPolicy,
    rerun_selection: Option<&RerunSelection>,
    shard_owned_cases: Option<&BTreeSet<String>>,
    attempt: u16,
    mark_failed_on_err: bool,
) -> RunResult {
    let filter_matched: Vec<&RegisteredCase<Ctx>> = job
        .cases
        .iter()
        .filter(|case| args.matches(&job.id, &job.title, &case.id, &case.title))
        .collect();

    if filter_matched.is_empty() {
        return reporter
            .skip_job_with_reason(&job.id, SkipReason::Filtered)
            .await;
    }

    enum CaseDisposition<'a, Ctx> {
        Run(&'a RegisteredCase<Ctx>),
        Skip(&'a RegisteredCase<Ctx>, SkipReason),
    }

    let mut plan = Vec::with_capacity(filter_matched.len());
    let mut runnable = 0usize;
    let mut shard_excluded = 0usize;
    for case in filter_matched {
        if let Some(selection) = rerun_selection
            && !selection.should_run_case(&job.id, &case.id)
        {
            plan.push(CaseDisposition::Skip(case, SkipReason::Filtered));
            continue;
        }
        if let Some(owned) = shard_owned_cases {
            let key = format!("{}/{}", job.id, case.id);
            if !owned.contains(&key) {
                shard_excluded += 1;
                plan.push(CaseDisposition::Skip(case, SkipReason::ShardExcluded));
                continue;
            }
        }
        runnable += 1;
        plan.push(CaseDisposition::Run(case));
    }

    if runnable == 0 {
        let reason = if shard_excluded > 0 {
            SkipReason::ShardExcluded
        } else {
            SkipReason::Filtered
        };
        return reporter.skip_job_with_reason(&job.id, reason).await;
    }
    if reporter.should_stop() {
        return reporter
            .skip_job_with_reason(&job.id, SkipReason::FailFast)
            .await;
    }

    reporter
        .with_job_attempt(&job.id, attempt, mark_failed_on_err, async |job_reporter| {
            let job_reporter = apply_timeout(job_reporter, step_timeout);
            let mut job_outcome: RunResult = Ok(());
            for item in plan {
                let case = match item {
                    CaseDisposition::Skip(case, reason) => {
                        let _ = job_reporter.skip_case_with_reason(&case.id, reason).await;
                        continue;
                    }
                    CaseDisposition::Run(case) => case,
                };
                if reporter.should_stop() {
                    let _ = job_reporter
                        .skip_case_with_reason(&case.id, SkipReason::FailFast)
                        .await;
                    continue;
                }
                let effective_policy = case
                    .retry
                    .as_ref()
                    .or(job.default_case_retry.as_ref())
                    .unwrap_or(default_case_retry);
                let handler = Arc::clone(&case.handler);
                let case_result = if effective_policy.max_retries > 0 {
                    job_reporter
                        .with_case_retry(
                            &case.id,
                            None,
                            effective_policy,
                            move |_attempt, case_rep| {
                                let handler = Arc::clone(&handler);
                                let ctx_ref = ctx.as_ref();
                                async move { handler(ctx_ref, case_rep).await }
                            },
                        )
                        .await
                } else {
                    job_reporter
                        .with_case(&case.id, None, async |case_reporter| {
                            handler(ctx.as_ref(), case_reporter).await
                        })
                        .await
                };
                job_outcome = execute::combine(job_outcome, case_result);
            }
            job_outcome
        })
        .await
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use kat0_pipeline_protocol::model::Status;

    use super::*;
    use crate::error::TypedFailure;

    #[test]
    fn parses_harness_args_and_rejects_invalid_flags() {
        let os = |items: &[&str]| items.iter().map(OsString::from).collect::<Vec<_>>();
        let parsed = HarnessArgs::parse(&os(&[
            "--filter",
            "auth",
            "--filter",
            "orgs",
            "--fail-fast",
            "--workers",
            "4",
            "--report-dir",
            "/tmp/rep",
        ]))
        .unwrap();
        assert_eq!(parsed.filters, vec!["auth", "orgs"]);
        assert!(parsed.fail_fast);
        assert_eq!(parsed.workers, Some(4));
        assert_eq!(parsed.report_dir, Some(PathBuf::from("/tmp/rep")));
        assert!(!parsed.list);

        assert!(HarnessArgs::parse(&os(&["--workers", "0"])).is_err());
        assert!(HarnessArgs::parse(&os(&["--retries", "99"])).is_err());
        assert!(HarnessArgs::parse(&os(&["--filter"])).is_err());
        assert!(HarnessArgs::parse(&os(&["--unknown"])).is_err());
        assert_eq!(
            HarnessArgs::parse(&os(&["--retries", "2"]))
                .unwrap()
                .retries,
            Some(2)
        );
        let sharded = HarnessArgs::parse(&os(&[
            "--shard",
            "2/4",
            "--shard-strategy",
            "duration",
            "--shard-timings",
            "/tmp/prev.json",
            "--rerun-failed",
            "/tmp/failed.json",
        ]))
        .unwrap();
        assert_eq!(sharded.shard, Some(ShardSpec::new(2, 4).unwrap()));
        assert_eq!(sharded.shard_strategy, ShardStrategy::DurationWeighted);
        assert_eq!(sharded.shard_timings, Some(PathBuf::from("/tmp/prev.json")));
        assert_eq!(
            sharded.rerun_failed,
            Some(PathBuf::from("/tmp/failed.json"))
        );
        assert!(HarnessArgs::parse(&os(&["--shard", "5/4"])).is_err());
        assert!(HarnessArgs::parse(&os(&["--shard-strategy", "bogus"])).is_err());
    }

    #[tokio::test]
    async fn harness_supports_matrix_sharding_merge_and_rerun_failed() {
        use kat0_pipeline_engine::merge_snapshots;

        let build_harness = |fail_second: bool, executed: Arc<std::sync::Mutex<Vec<String>>>| {
            let matrix = MatrixSpec::new()
                .axis("env", ["alpha", "beta"])
                .max_parallel(2);
            PipelineHarness::<()>::new("Matrix Suite", "Sharding + rerun test")
                .socket_path(None)
                .tick_interval(None)
                .prepare("prep", "Prepare", |_| box_value(async { Ok(()) }))
                .matrix_job("api", "API", matrix, move |vals, job| {
                    let env_name = vals.get("env").cloned().unwrap_or_default();
                    for cid in ["c1", "c2"] {
                        let executed = Arc::clone(&executed);
                        let env_for_case = env_name.clone();
                        let should_fail = fail_second && env_for_case == "beta" && cid == "c2";
                        job.case(cid, format!("Case {cid}"), move |_, case| {
                            let executed = Arc::clone(&executed);
                            let label = format!("{env_for_case}/{cid}");
                            box_case(async move {
                                executed.lock().unwrap().push(label);
                                case.step("check", "Verify", async move {
                                    if should_fail {
                                        Err(TypedFailure::assertion("beta c2 failed"))
                                    } else {
                                        Ok(())
                                    }
                                })
                                .await
                            })
                        });
                    }
                })
                .unwrap()
        };

        // 1) Run across 2 shards and verify disjoint union covers 100% of 4 matrix cases.
        let ran_s1 = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let ran_s2 = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));

        let out_s1 = build_harness(false, Arc::clone(&ran_s1))
            .run(&HarnessArgs {
                shard: Some(ShardSpec::new(1, 2).unwrap()),
                shard_strategy: ShardStrategy::RoundRobin,
                ..Default::default()
            })
            .await
            .unwrap();
        let HarnessOutcome::Executed(snap_s1) = out_s1 else {
            panic!("expected executed");
        };

        let out_s2 = build_harness(false, Arc::clone(&ran_s2))
            .run(&HarnessArgs {
                shard: Some(ShardSpec::new(2, 2).unwrap()),
                shard_strategy: ShardStrategy::RoundRobin,
                ..Default::default()
            })
            .await
            .unwrap();
        let HarnessOutcome::Executed(snap_s2) = out_s2 else {
            panic!("expected executed");
        };

        let mut all_ran: BTreeSet<String> = ran_s1.lock().unwrap().iter().cloned().collect();
        for item in ran_s2.lock().unwrap().iter() {
            assert!(
                all_ran.insert(item.clone()),
                "duplicate across shards: {item}"
            );
        }
        assert_eq!(all_ran.len(), 4);

        // Merge both shard snapshots into a single validated v2 snapshot.
        let merged = merge_snapshots(&[snap_s1, snap_s2]).unwrap();
        assert_eq!(merged.status, Status::Passed);
        assert_eq!(merged.summary().cases_total, 4);
        assert_eq!(merged.summary().cases_passed, 4);
        assert_eq!(merged.summary().cases_skipped, 0);

        // 2) Simulate a failing run, save snapshot, and rerun only failed cases via --rerun-failed.
        let dir = tempfile::tempdir().unwrap();
        let prev_dir = dir.path().join("prev");
        let ran_initial = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let err = build_harness(true, Arc::clone(&ran_initial))
            .run(&HarnessArgs {
                report_dir: Some(prev_dir.clone()),
                ..Default::default()
            })
            .await
            .expect_err("beta/c2 must fail");
        assert!(err.to_string().contains("beta c2 failed"));
        let prev_snapshot = std::fs::read_dir(&prev_dir)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|e| e.path().join("snapshot.json")))
            .find(|path| path.is_file())
            .expect("expected run-*/snapshot.json under prev_dir");

        let ran_rerun = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let rerun_out = build_harness(false, Arc::clone(&ran_rerun))
            .run(&HarnessArgs {
                rerun_failed: Some(prev_snapshot),
                ..Default::default()
            })
            .await
            .unwrap();
        let HarnessOutcome::Executed(rerun_snap) = rerun_out else {
            panic!("expected executed");
        };
        assert_eq!(rerun_snap.status, Status::Passed);
        assert_eq!(*ran_rerun.lock().unwrap(), vec!["beta/c2"]);
        assert_eq!(
            rerun_snap
                .row("api__alpha", None)
                .and_then(|r| r.skip_reason),
            Some(SkipReason::Filtered)
        );
        assert_eq!(
            rerun_snap
                .case_row("api__beta", "c1", None)
                .and_then(|r| r.skip_reason),
            Some(SkipReason::Filtered)
        );
        assert_eq!(
            rerun_snap
                .case_row("api__beta", "c2", None)
                .map(|r| r.status),
            Some(Status::Passed)
        );
    }

    #[tokio::test]
    async fn harness_executes_dag_dependencies_conditions_and_flaky_retries() {
        let log = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let attempts = Arc::new(AtomicUsize::new(0));

        let log_seed = Arc::clone(&log);
        let log_api = Arc::clone(&log);
        let log_skipped = Arc::clone(&log);
        let attempts_api = Arc::clone(&attempts);

        let harness = PipelineHarness::<()>::new("DAG suite", "Dependencies, conditions, retries")
            .socket_path(None)
            .tick_interval(None)
            .var("env", "ci")
            .prepare("prep", "Prepare", |_| box_value(async { Ok(()) }))
            .test_job("seed", "Seed data", |job| {
                job.stage("Seed")
                    .case("load", "Load fixtures", move |_, case| {
                        let log_seed = Arc::clone(&log_seed);
                        box_case(async move {
                            log_seed.lock().unwrap().push("seed".into());
                            case.step("insert", "Insert rows", async {
                                Ok::<_, std::io::Error>(())
                            })
                            .await
                        })
                    });
            })
            .test_job("api", "API tests", |job| {
                job.stage("Verify")
                    .needs("seed")
                    .when(Condition::parse("success() && vars.env == 'ci'").unwrap())
                    .case_with_retry(
                        "flaky-login",
                        "Flaky login",
                        RetryPolicy::fixed(2, 0),
                        move |_, case| {
                            let log_api = Arc::clone(&log_api);
                            let attempts_api = Arc::clone(&attempts_api);
                            box_case(async move {
                                let attempt = attempts_api.fetch_add(1, Ordering::SeqCst) + 1;
                                log_api.lock().unwrap().push(format!("api-{attempt}"));
                                if attempt == 1 {
                                    case.step("call", "Call API", async {
                                        Err::<(), _>(TypedFailure::timeout("transient timeout"))
                                    })
                                    .await
                                } else {
                                    case.step("call", "Call API", async {
                                        Ok::<_, std::io::Error>(())
                                    })
                                    .await
                                }
                            })
                        },
                    );
            })
            .test_job("prod-only", "Prod check", |job| {
                job.stage("Verify")
                    .needs("seed")
                    .when(Condition::parse("vars.env == 'prod'").unwrap())
                    .case("check", "Never runs in ci", move |_, _case| {
                        let log_skipped = Arc::clone(&log_skipped);
                        box_case(async move {
                            log_skipped.lock().unwrap().push("prod-only".into());
                            Ok(())
                        })
                    });
            });

        let outcome = harness
            .run(&HarnessArgs {
                workers: Some(2),
                ..Default::default()
            })
            .await
            .unwrap();
        let HarnessOutcome::Executed(snap) = outcome else {
            panic!("expected executed outcome");
        };
        assert_eq!(snap.status, Status::Passed);
        let events = log.lock().unwrap().clone();
        assert_eq!(events, vec!["seed", "api-1", "api-2"]);
        let summary = snap.summary();
        assert_eq!(summary.cases_passed, 2);
        assert_eq!(summary.cases_flaky, 1);
        assert_eq!(summary.cases_skipped, 1);
        assert_eq!(summary.retries_total, 1);
        assert_eq!(
            snap.row("prod-only", None).and_then(|row| row.skip_reason),
            Some(SkipReason::ConditionFalse)
        );
    }

    #[tokio::test]
    async fn harness_runs_filter_fail_fast_and_guarantees_cleanup() {
        let cleaned = Arc::new(AtomicBool::new(false));
        let cleaned_hook = Arc::clone(&cleaned);
        let ran = Arc::new(AtomicUsize::new(0));
        let ran1 = Arc::clone(&ran);
        let ran2 = Arc::clone(&ran);
        let ran3 = Arc::clone(&ran);

        let harness = PipelineHarness::<String>::new("Harness suite", "Lifecycle test")
            .socket_path(None)
            .tick_interval(None)
            .prepare("prepare", "Prepare fixture", |job| {
                box_value(async move {
                    job.step("boot", "Boot env", async { Ok::<_, std::io::Error>(()) })
                        .await?;
                    Ok("ctx-ready".to_owned())
                })
            })
            .test_job("auth", "Authentication", |job| {
                job.case("c1", "Fails first", move |ctx, case| {
                    let ran1 = Arc::clone(&ran1);
                    box_case(async move {
                        assert_eq!(ctx, "ctx-ready");
                        ran1.fetch_add(1, Ordering::Relaxed);
                        case.step("fail", "Assert fail", async {
                            Err::<(), _>(TypedFailure::assertion("expected 200"))
                        })
                        .await
                    })
                })
                .case("c2", "Skipped by fail-fast", move |_ctx, _case| {
                    let ran2 = Arc::clone(&ran2);
                    box_case(async move {
                        ran2.fetch_add(1, Ordering::Relaxed);
                        Ok(())
                    })
                });
            })
            .test_job("empty-perf", "Performance", |_| {})
            .test_job("other", "Other aspect", |job| {
                job.case("c3", "Never runs under fail-fast", move |_ctx, _case| {
                    let ran3 = Arc::clone(&ran3);
                    box_case(async move {
                        ran3.fetch_add(1, Ordering::Relaxed);
                        Ok(())
                    })
                });
            })
            .cleanup("cleanup", "Clean up", move |ctx, job| {
                let cleaned_hook = Arc::clone(&cleaned_hook);
                box_case(async move {
                    assert_eq!(ctx, "ctx-ready");
                    job.step("teardown", "Stop fixture", async {
                        cleaned_hook.store(true, Ordering::Release);
                        Ok::<_, std::io::Error>(())
                    })
                    .await
                })
            });

        // --list returns matching cases without running prepare or cleanup.
        let list_args = HarnessArgs {
            list: true,
            filters: vec!["auth".into()],
            ..Default::default()
        };
        let listed = harness.list_cases(&list_args);
        assert_eq!(listed.len(), 2);
        assert!(!cleaned.load(Ordering::Acquire));

        let dir = tempfile::tempdir().unwrap();
        let args = HarnessArgs {
            fail_fast: true,
            report_dir: Some(dir.path().to_owned()),
            ..Default::default()
        };
        let err = harness
            .run(&args)
            .await
            .expect_err("failing case must return error");
        assert!(err.to_string().contains("expected 200"));
        assert!(cleaned.load(Ordering::Acquire), "cleanup must always run");
        assert_eq!(
            ran.load(Ordering::Relaxed),
            1,
            "fail-fast must stop dispatching remaining cases"
        );
    }

    #[test]
    fn boxed_dispatch_handles_64_large_async_cases_on_small_debug_stack() {
        let handle = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async {
                    let mut harness = PipelineHarness::<()>::new("Stress", "64 boxed cases")
                        .socket_path(None)
                        .tick_interval(None)
                        .prepare("prep", "Prep", |_| box_value(async { Ok(()) }));

                    harness = harness.test_job("suite", "Large suite", |job| {
                        for i in 0..64 {
                            job.case(format!("case-{i}"), format!("Case {i}"), move |_, case| {
                                box_case(async move {
                                    // Large stack array inside each async future state.
                                    let buf = [i as u8; 8192];
                                    case.step("check", "Verify", async move {
                                        assert_eq!(buf[0], i as u8);
                                        Ok::<_, std::io::Error>(())
                                    })
                                    .await
                                })
                            });
                        }
                    });

                    let outcome = harness.run(&HarnessArgs::default()).await.unwrap();
                    let HarnessOutcome::Executed(snap) = outcome else {
                        panic!("expected executed outcome");
                    };
                    assert_eq!(snap.status, Status::Passed);
                    assert_eq!(snap.summary().cases_passed, 64);
                });
            })
            .unwrap();
        handle.join().unwrap();
    }

    #[tokio::test]
    async fn box_case_with_and_box_value_with_propagate_results_and_errors() {
        let ok = box_case_with(|| async { Ok(()) }).await;
        assert!(ok.is_ok());

        let err = box_case_with(|| async { Err(TypedFailure::assertion("boom").boxed()) })
            .await
            .expect_err("expected boxed error");
        assert!(err.to_string().contains("boom"));

        let value = box_value_with(|| async { Ok(42usize) }).await.unwrap();
        assert_eq!(value, 42);

        let val_err = box_value_with::<usize, _, _>(|| async {
            Err(TypedFailure::startup("init failed").boxed())
        })
        .await
        .expect_err("expected value error");
        assert!(val_err.to_string().contains("init failed"));
    }

    #[test]
    fn box_case_with_protects_large_imperative_match_on_small_debug_stack() {
        macro_rules! define_large_cases {
            ($($name:ident => $val:expr),+ $(,)?) => {
                $(
                    async fn $name(expected: u8) -> RunResult {
                        let buf = [$val; 128 * 1024];
                        tokio::task::yield_now().await;
                        assert_eq!(buf[0], expected);
                        assert_eq!(buf[buf.len() - 1], expected);
                        Ok(())
                    }
                )+

                #[inline(never)]
                fn dispatch_imperative(id: u8) -> BoxFuture<'static, RunResult> {
                    match id {
                        $($val => box_case_with(move || $name(id)),)+
                        _ => box_case_with(|| async { Err("unknown case".into()) }),
                    }
                }
            };
        }

        // 24 distinct async fns x 128 KiB = 3 MiB combined state if eagerly placed on the match
        // stack frame; runs safely on a 2 MiB debug thread stack because box_case_with builds
        // each future inside its own #[inline(never)] frame.
        define_large_cases!(
            c0 => 0, c1 => 1, c2 => 2, c3 => 3, c4 => 4, c5 => 5,
            c6 => 6, c7 => 7, c8 => 8, c9 => 9, c10 => 10, c11 => 11,
            c12 => 12, c13 => 13, c14 => 14, c15 => 15, c16 => 16, c17 => 17,
            c18 => 18, c19 => 19, c20 => 20, c21 => 21, c22 => 22, c23 => 23,
        );

        let handle = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async {
                    for id in 0..24u8 {
                        dispatch_imperative(id).await.unwrap();
                    }
                });
            })
            .unwrap();
        handle.join().unwrap();
    }
}
