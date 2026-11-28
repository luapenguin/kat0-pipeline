// SPDX-License-Identifier: AGPL-3.0-only

//! Domain-agnostic lifecycle harness with per-case boxed dispatch, guaranteed cleanup,
//! `--filter` / `--list` / `--fail-fast`, and bounded parallel job execution.

use std::{ffi::OsString, future::Future, path::PathBuf, pin::Pin, sync::Arc, time::Duration};

use kat0_pipeline_protocol::{
    builder::PipelineBuilder,
    model::{Definition, Snapshot},
};
use tokio::{sync::Semaphore, task::JoinSet};

use crate::{
    error::{BoxError, RunResult},
    execute,
    redact::RedactorFn,
    reporter::Reporter,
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
}

impl HarnessArgs {
    /// Parses harness arguments from `std::env::args_os().skip(1)`.
    pub fn from_env() -> Result<Self, String> {
        let args: Vec<OsString> = std::env::args_os().skip(1).collect();
        Self::parse(&args)
    }

    /// Parses harness arguments (`--filter`, `--list`, `--fail-fast`, `--report-dir`, `--workers`).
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
                Some(other) => {
                    return Err(format!(
                        "Unrecognized harness option {other:?}. Supported: --filter <PAT>, --list, --fail-fast, --report-dir <DIR>, --workers <N>"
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
    handler: CaseHandler<Ctx>,
}

struct RegisteredJob<Ctx> {
    id: String,
    title: String,
    cases: Vec<RegisteredCase<Ctx>>,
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

/// Builder for test cases belonging to a single test job inside [`PipelineHarness`].
pub struct HarnessJobBuilder<'a, Ctx> {
    cases: &'a mut Vec<RegisteredCase<Ctx>>,
}

impl<Ctx> HarnessJobBuilder<'_, Ctx> {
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
            handler: Box::new(handler),
        });
        self
    }
}

/// Optional domain-agnostic pipeline runner implementing the canonical
/// `Prepare -> Test Jobs/Cases -> Checks -> Guaranteed Cleanup -> Report` lifecycle.
///
/// Imperative callers who need custom DAG topologies can continue using [`Reporter`] directly.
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
    default_step_timeout: Option<Duration>,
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
            default_step_timeout: None,
            tick_interval: Some(Duration::from_millis(250)),
            socket_override: None,
        }
    }

    /// Customizes the stage heading used for test jobs (defaults to `"Tests"`).
    pub fn tests_stage(mut self, title: impl Into<String>) -> Self {
        self.tests_stage_title = title.into();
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

    /// Registers a test job (aspect/group) and its nested cases.
    /// Jobs with zero matching cases are automatically skipped via `Reporter::skip_job`.
    pub fn test_job(
        mut self,
        id: impl Into<String>,
        title: impl Into<String>,
        configure: impl FnOnce(&mut HarnessJobBuilder<'_, Ctx>),
    ) -> Self {
        let mut cases = Vec::new();
        let mut builder = HarnessJobBuilder { cases: &mut cases };
        configure(&mut builder);
        self.jobs.push(RegisteredJob {
            id: id.into(),
            title: title.into(),
            cases,
        });
        self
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

        let definition = self.build_definition(args)?;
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
        let prepare_spec = self.prepare;
        let checks_spec = self.checks;
        let cleanup_spec = self.cleanup;
        let jobs = self.jobs;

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
                let tests_outcome =
                    run_test_jobs(&reporter, &shared_ctx, jobs, args, workers, step_timeout).await;

                let checks_outcome = match checks_spec {
                    Some(spec) => {
                        if reporter.should_stop() {
                            reporter.skip_job(&spec.job_id).await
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
                // No `prepare` hook configured: only valid when jobs/hooks require no context;
                // skip all test jobs if `Ctx` could not be constructed.
                Err("PipelineHarness::prepare must be configured to construct context".into())
            }
            Err(prepare_err) => {
                // Skip downstream stages cleanly so snapshot invariants remain valid.
                for job in &jobs {
                    let _ = reporter.skip_job(&job.id).await;
                }
                if let Some(spec) = &checks_spec {
                    let _ = reporter.skip_job(&spec.job_id).await;
                }
                if let Some(spec) = &cleanup_spec {
                    let _ = reporter.skip_job(&spec.job_id).await;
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

    fn build_definition(&self, args: &HarnessArgs) -> RunResult<Definition> {
        let mut builder = PipelineBuilder::new(self.title.clone(), self.description.clone());
        let prepare_id = self.prepare.as_ref().map(|spec| spec.job_id.clone());

        if let Some(spec) = &self.prepare {
            builder = builder.stage(spec.stage_title.clone(), |stage| {
                stage.job(spec.job_id.clone(), spec.job_title.clone(), |_| {});
            });
        }

        let mut test_job_ids = Vec::with_capacity(self.jobs.len());
        if !self.jobs.is_empty() {
            builder = builder.stage(self.tests_stage_title.clone(), |stage| {
                for job in &self.jobs {
                    test_job_ids.push(job.id.clone());
                    stage.test_job(job.id.clone(), job.title.clone(), |job_builder| {
                        if let Some(dep) = &prepare_id {
                            job_builder.depends_on(dep.clone());
                        }
                        for case in &job.cases {
                            if args.matches(&job.id, &job.title, &case.id, &case.title) {
                                job_builder.case(case.id.clone(), case.title.clone(), |_| {});
                            }
                        }
                    });
                }
            });
        }

        let mut pre_cleanup_deps = if !test_job_ids.is_empty() {
            test_job_ids.clone()
        } else {
            prepare_id.iter().cloned().collect()
        };

        if let Some(spec) = &self.checks {
            let deps = pre_cleanup_deps.clone();
            builder = builder.stage(spec.stage_title.clone(), |stage| {
                stage.job(spec.job_id.clone(), spec.job_title.clone(), |job_builder| {
                    job_builder.depends_on_all(deps);
                });
            });
            pre_cleanup_deps = vec![spec.job_id.clone()];
        }

        if let Some(spec) = &self.cleanup {
            let deps = pre_cleanup_deps;
            builder = builder.stage(spec.stage_title.clone(), |stage| {
                stage.job(spec.job_id.clone(), spec.job_title.clone(), |job_builder| {
                    job_builder.depends_on_all(deps);
                });
            });
        }

        Ok(builder.build()?)
    }
}

fn apply_timeout(job: JobReporter<'_>, timeout: Option<Duration>) -> JobReporter<'_> {
    match timeout {
        Some(limit) => job.with_default_timeout(limit),
        None => job,
    }
}

async fn run_test_jobs<Ctx: Send + Sync + 'static>(
    reporter: &Reporter,
    ctx: &Arc<Ctx>,
    jobs: Vec<RegisteredJob<Ctx>>,
    args: &HarnessArgs,
    workers: u16,
    step_timeout: Option<Duration>,
) -> RunResult {
    if workers <= 1 || jobs.len() <= 1 {
        let mut combined: RunResult = Ok(());
        for job in jobs {
            let result = execute_single_job(reporter, ctx, job, args, step_timeout).await;
            combined = execute::combine(combined, result);
        }
        return combined;
    }

    let permits = Arc::new(Semaphore::new(usize::from(workers)));
    let mut set = JoinSet::new();
    for job in jobs {
        let reporter = reporter.clone();
        let ctx = Arc::clone(ctx);
        let args = args.clone();
        let permits = Arc::clone(&permits);
        set.spawn(async move {
            let Ok(_permit) = permits.acquire_owned().await else {
                return Err(BoxError::from("Worker semaphore closed unexpectedly"));
            };
            execute_single_job(&reporter, &ctx, job, &args, step_timeout).await
        });
    }

    let mut combined: RunResult = Ok(());
    while let Some(joined) = set.join_next().await {
        let outcome = match joined {
            Ok(result) => result,
            Err(join_err) => Err(BoxError::from(join_err)),
        };
        combined = execute::combine(combined, outcome);
    }
    combined
}

async fn execute_single_job<Ctx: Send + Sync + 'static>(
    reporter: &Reporter,
    ctx: &Arc<Ctx>,
    job: RegisteredJob<Ctx>,
    args: &HarnessArgs,
    step_timeout: Option<Duration>,
) -> RunResult {
    let selected: Vec<RegisteredCase<Ctx>> = job
        .cases
        .into_iter()
        .filter(|case| args.matches(&job.id, &job.title, &case.id, &case.title))
        .collect();

    if selected.is_empty() || reporter.should_stop() {
        return reporter.skip_job(&job.id).await;
    }

    reporter
        .with_job(&job.id, async |job_reporter| {
            let job_reporter = apply_timeout(job_reporter, step_timeout);
            let mut job_outcome: RunResult = Ok(());
            for case in selected {
                if reporter.should_stop() {
                    let _ = job_reporter.skip_case(&case.id).await;
                    continue;
                }
                let handler = case.handler;
                let case_result = job_reporter
                    .with_case(&case.id, None, async |case_reporter| {
                        handler(ctx.as_ref(), case_reporter).await
                    })
                    .await;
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
        assert!(HarnessArgs::parse(&os(&["--filter"])).is_err());
        assert!(HarnessArgs::parse(&os(&["--unknown"])).is_err());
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
