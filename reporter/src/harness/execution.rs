// SPDX-License-Identifier: AGPL-3.0-only

//! DAG job scheduling, sharding, rerun selection, and per-attempt execution for
//! [`super::PipelineHarness`].

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::Arc,
    time::Duration,
};

use kat0_pipeline_engine::{
    DagJobSpec, DagPlan, JobOutcome, RerunSelection, RetryBudget, RetryPolicy, ScheduleAction,
    SchedulerOptions, ShardItem, assign_shard, compute_rerun_plan, durations_from_snapshot,
};
use kat0_pipeline_protocol::{
    limits::MAX_SNAPSHOT_BYTES,
    model::{Definition, SkipReason, Status},
    v2,
};
use tokio::{io::AsyncReadExt as _, task::JoinSet};

use crate::{
    error::{BoxError, RunResult, classify_error},
    execute,
    reporter::Reporter,
    scoped::JobReporter,
};

use super::{HarnessArgs, RegisteredCase, RegisteredJob};

pub(super) fn expand_matrix_needs(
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

async fn read_bounded_file(path: &Path, max_bytes: usize) -> RunResult<Vec<u8>> {
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|error| format!("Failed to open {}: {error}", path.display()))?;
    let meta = file
        .metadata()
        .await
        .map_err(|error| format!("Failed to inspect {}: {error}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("Refusing to read non-regular file {}", path.display()).into());
    }
    let mut bytes = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .await
        .map_err(|error| format!("Failed to read {}: {error}", path.display()))?;
    if bytes.len() > max_bytes {
        return Err(format!(
            "{} exceeds maximum of {} KiB",
            path.display(),
            max_bytes / 1024
        )
        .into());
    }
    Ok(bytes)
}

pub(super) async fn load_rerun_selection(
    args: &HarnessArgs,
    definition: &Definition,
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

pub(super) async fn resolve_shard_cases<Ctx>(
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

pub(super) fn apply_timeout(job: JobReporter<'_>, timeout: Option<Duration>) -> JobReporter<'_> {
    match timeout {
        Some(limit) => job.with_default_timeout(limit),
        None => job,
    }
}

pub(super) struct DagExecutionConfig<'a> {
    pub(super) args: &'a HarnessArgs,
    pub(super) workers: u16,
    pub(super) step_timeout: Option<Duration>,
    pub(super) default_case_retry: &'a RetryPolicy,
    pub(super) retry_budget: RetryBudget,
    pub(super) vars: BTreeMap<String, String>,
    pub(super) rerun_selection: Option<Arc<RerunSelection>>,
    pub(super) shard_owned_cases: Option<Arc<BTreeSet<String>>>,
}

struct JobAttemptConfig<'a> {
    args: &'a HarnessArgs,
    step_timeout: Option<Duration>,
    default_case_retry: &'a RetryPolicy,
    rerun_selection: Option<&'a RerunSelection>,
    shard_owned_cases: Option<&'a BTreeSet<String>>,
    attempt: u16,
    mark_failed_on_err: bool,
}

pub(super) async fn run_dag_jobs<Ctx: Send + Sync + 'static>(
    reporter: &Reporter,
    ctx: &Arc<Ctx>,
    jobs: Vec<RegisteredJob<Ctx>>,
    config: DagExecutionConfig<'_>,
) -> RunResult {
    let DagExecutionConfig {
        args,
        workers,
        step_timeout,
        default_case_retry,
        retry_budget,
        vars,
        rerun_selection,
        shard_owned_cases,
    } = config;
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
                            &JobAttemptConfig {
                                args: &args_clone,
                                step_timeout,
                                default_case_retry: &default_case_retry_clone,
                                rerun_selection: rerun_clone.as_deref(),
                                shard_owned_cases: shard_clone.as_deref(),
                                attempt,
                                mark_failed_on_err: !will_possibly_retry,
                            },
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
                                    &JobAttemptConfig {
                                        args: &args_clone,
                                        step_timeout,
                                        default_case_retry: &default_case_retry_clone,
                                        rerun_selection: rerun_clone.as_deref(),
                                        shard_owned_cases: shard_clone.as_deref(),
                                        attempt: next_attempt,
                                        mark_failed_on_err: is_final,
                                    },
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

async fn execute_single_job_attempt<Ctx: Send + Sync + 'static>(
    reporter: &Reporter,
    ctx: &Arc<Ctx>,
    job: &RegisteredJob<Ctx>,
    config: &JobAttemptConfig<'_>,
) -> RunResult {
    let JobAttemptConfig {
        args,
        step_timeout,
        default_case_retry,
        rerun_selection,
        shard_owned_cases,
        attempt,
        mark_failed_on_err,
    } = *config;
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
