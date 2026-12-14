// SPDX-License-Identifier: AGPL-3.0-only

//! Deterministic DAG scheduler state machine coordinating job dependencies, conditions,
//! fail-fast propagation, job outputs, retries, and dynamic graph expansions.

use std::collections::{BTreeMap, BTreeSet};

use kat0_pipeline_protocol::{
    limits::{MAX_DYNAMIC_EXPANSIONS_PER_RUN, MAX_JOB_OUTPUTS, MAX_OUTPUT_VALUE_BYTES},
    model::{FailureKind, SkipReason, Status},
    v3::Event,
};

use crate::{
    EngineError,
    expr::{Condition, EvalContext},
    retry::{RetryBudget, RetryDecision},
    workflow::{CompiledJob, DynamicJobTemplate},
};

use super::{DagJobSpec, DagPlan};

/// Auditable result of expanding a dynamic matrix template from a static parent job's output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicExpansionOutcome {
    /// Monotonic [`Event::GraphExpanded`] ready for `RunState::apply` and live SSE broadcast.
    pub event: Event,
    /// Newly compiled concrete jobs ready to be executed by `server` or `hub`.
    pub compiled_jobs: BTreeMap<String, CompiledJob>,
    /// Lowercase 64-hex SHA-256 digest of the canonical payload that produced this expansion.
    pub payload_sha256: String,
}

/// Configuration for [`DagScheduler`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchedulerOptions {
    /// Maximum number of concurrently running jobs (`>= 1`).
    pub max_workers: u16,
    /// Stop starting normal jobs after the first terminal job failure (`always()` jobs still run).
    pub fail_fast: bool,
    /// Run-wide retry budget across all jobs.
    pub retry_budget: RetryBudget,
    /// Environment values exposed to `env.<KEY>` expressions.
    pub env: BTreeMap<String, String>,
    /// Workflow variables exposed to `vars.<KEY>` expressions.
    pub vars: BTreeMap<String, String>,
    /// Trigger or webhook event fields exposed to `event.<KEY>` expressions.
    pub event: BTreeMap<String, String>,
    /// Optional allowlist of selected job IDs (for `--rerun-failed`). Excluded jobs are skipped
    /// with [`SkipReason::Filtered`].
    pub selected_jobs: Option<BTreeSet<String>>,
    /// Jobs excluded by deterministic sharding (`--shard`), skipped with
    /// [`SkipReason::ShardExcluded`].
    pub shard_excluded_jobs: BTreeSet<String>,
}

impl Default for SchedulerOptions {
    fn default() -> Self {
        Self {
            max_workers: 1,
            fail_fast: false,
            retry_budget: RetryBudget::unlimited(),
            env: BTreeMap::new(),
            vars: BTreeMap::new(),
            event: BTreeMap::new(),
            selected_jobs: None,
            shard_excluded_jobs: BTreeSet::new(),
        }
    }
}

/// Action emitted by [`DagScheduler::poll`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScheduleAction {
    /// Dispatch `job_id` at 1-based `attempt`.
    Start {
        /// Job identifier to execute.
        job_id: String,
        /// 1-based attempt number (`1` for initial execution).
        attempt: u16,
    },
    /// Skip `job_id` with a structured [`SkipReason`].
    Skip {
        /// Job identifier to mark skipped.
        job_id: String,
        /// Structured reason why the job was skipped.
        reason: SkipReason,
    },
}

/// Outcome reported back to [`DagScheduler::record_outcome`] when a job attempt finishes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobOutcome {
    /// Terminal status of the attempt (`Passed`, `Failed`, `Skipped`, or `Cancelled`).
    pub status: Status,
    /// Optional failure classification when `status == Status::Failed`.
    pub failure_kind: Option<FailureKind>,
    /// Redacted key/value outputs produced by the job for downstream `needs.<id>.outputs.<key>`.
    pub outputs: BTreeMap<String, String>,
}

impl JobOutcome {
    /// Successful job outcome with no outputs.
    pub fn passed() -> Self {
        Self {
            status: Status::Passed,
            failure_kind: None,
            outputs: BTreeMap::new(),
        }
    }

    /// Failed job outcome with a [`FailureKind`].
    pub fn failed(kind: FailureKind) -> Self {
        Self {
            status: Status::Failed,
            failure_kind: Some(kind),
            outputs: BTreeMap::new(),
        }
    }

    /// Cancelled job outcome.
    pub fn cancelled() -> Self {
        Self {
            status: Status::Cancelled,
            failure_kind: None,
            outputs: BTreeMap::new(),
        }
    }

    /// Attaches key/value outputs to this job outcome.
    pub fn with_outputs(mut self, outputs: BTreeMap<String, String>) -> Self {
        self.outputs = outputs;
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JobRuntimeState {
    Pending,
    Running { attempt: u16 },
    WaitingRetry { next_attempt: u16 },
    Terminal(Status),
}

/// Deterministic state machine coordinating DAG job dependencies, conditions, fail-fast, and retries.
#[derive(Clone, Debug)]
pub struct DagScheduler {
    plan: DagPlan,
    options: SchedulerOptions,
    states: BTreeMap<String, JobRuntimeState>,
    outputs: BTreeMap<String, BTreeMap<String, String>>,
    failed_matrix_groups: BTreeSet<String>,
    dynamic_expansions: usize,
    cancelled: bool,
    any_failed: bool,
}

impl DagScheduler {
    /// Initializes a scheduler with all jobs in `Pending` state.
    pub fn new(plan: DagPlan, mut options: SchedulerOptions) -> Self {
        options.max_workers = options.max_workers.max(1);
        let states = plan
            .topological_order()
            .iter()
            .map(|id| (id.clone(), JobRuntimeState::Pending))
            .collect();
        Self {
            plan,
            options,
            states,
            outputs: BTreeMap::new(),
            failed_matrix_groups: BTreeSet::new(),
            dynamic_expansions: 0,
            cancelled: false,
            any_failed: false,
        }
    }

    /// Expands a validated [`DynamicJobTemplate`] using the JSON payload emitted by static
    /// `parent_job_id`, monotonically appending the resulting jobs into the live DAG and
    /// returning the auditable [`DynamicExpansionOutcome`].
    pub fn expand_from_output(
        &mut self,
        parent_job_id: &str,
        template: &DynamicJobTemplate,
        raw_json: &str,
    ) -> Result<DynamicExpansionOutcome, EngineError> {
        if self.dynamic_expansions >= MAX_DYNAMIC_EXPANSIONS_PER_RUN {
            return Err(EngineError::new(format!(
                "Run exceeds maximum of {MAX_DYNAMIC_EXPANSIONS_PER_RUN} dynamic expansions"
            )));
        }
        if parent_job_id != template.source_job_id {
            return Err(EngineError::new(format!(
                "Dynamic template {:?} expects parent job {:?}, got {parent_job_id:?}",
                template.template_id, template.source_job_id
            )));
        }

        let batch = template.expand_payload(raw_json)?;
        let new_ids: Vec<String> = batch.dag_specs.iter().map(|s| s.id.clone()).collect();
        let event = self.plan.append_dynamic_column(
            parent_job_id,
            &batch.payload_sha256,
            batch.column_title,
            batch.dag_specs,
        )?;

        for job_id in &new_ids {
            self.states.insert(job_id.clone(), JobRuntimeState::Pending);
        }
        if let Some(selected) = self.options.selected_jobs.as_mut()
            && selected.contains(parent_job_id)
        {
            for job_id in &new_ids {
                selected.insert(job_id.clone());
            }
        }
        self.dynamic_expansions += 1;

        Ok(DynamicExpansionOutcome {
            event,
            compiled_jobs: batch.compiled_jobs,
            payload_sha256: batch.payload_sha256,
        })
    }

    /// Returns the underlying [`DagPlan`].
    pub fn plan(&self) -> &DagPlan {
        &self.plan
    }

    /// Marks the run as cancelled. Running jobs should drain; pending non-`always()` jobs will be skipped.
    pub fn mark_cancelled(&mut self) {
        self.cancelled = true;
    }

    /// Returns `true` when cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled
    }

    /// Returns `true` when at least one job finished terminally as [`Status::Failed`].
    pub fn has_failed(&self) -> bool {
        self.any_failed
    }

    /// Returns the recorded outputs for `job_id`, if any.
    pub fn job_outputs(&self, job_id: &str) -> Option<&BTreeMap<String, String>> {
        self.outputs.get(job_id)
    }

    /// Returns an [`EvalContext`] populated with upstream dependency results/outputs for `job_id`.
    pub fn eval_context_for(&self, job_id: &str) -> EvalContext {
        let mut dependency_results = BTreeMap::new();
        let mut dependency_outputs = BTreeMap::new();
        let mut matrix = BTreeMap::new();
        if let Some(spec) = self.plan.job(job_id) {
            matrix = spec.matrix_values.clone();
            for dep in &spec.needs {
                if let Some(JobRuntimeState::Terminal(status)) = self.states.get(dep) {
                    dependency_results.insert(dep.clone(), *status);
                }
                if let Some(out) = self.outputs.get(dep) {
                    dependency_outputs.insert(dep.clone(), out.clone());
                }
            }
        }
        EvalContext {
            dependency_results,
            dependency_outputs,
            env: self.options.env.clone(),
            vars: self.options.vars.clone(),
            matrix,
            event: self.options.event.clone(),
            run_cancelled: self.cancelled,
            any_prior_failed: self.any_failed,
        }
    }

    /// Advances the scheduler, resolving all newly skippable and ready-to-start jobs.
    pub fn poll(&mut self) -> Vec<ScheduleAction> {
        let mut actions = Vec::new();
        let order_len = self.plan.topological_order().len();

        // First cascade all skips to a fixed point so downstream `always()` jobs become ready immediately.
        loop {
            let mut progressed = false;
            for idx in 0..order_len {
                let skip = {
                    let Some(job_id) = self.plan.topological_order().get(idx) else {
                        continue;
                    };
                    if self.states.get(job_id) != Some(&JobRuntimeState::Pending) {
                        continue;
                    }
                    let Some(spec) = self.plan.job(job_id) else {
                        continue;
                    };
                    if !self.all_dependencies_terminal(&spec.needs) {
                        continue;
                    }
                    self.skip_reason_for(spec)
                        .map(|reason| (job_id.clone(), reason))
                };
                if let Some((job_id, reason)) = skip {
                    self.states
                        .insert(job_id.clone(), JobRuntimeState::Terminal(Status::Skipped));
                    actions.push(ScheduleAction::Skip { job_id, reason });
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }

        // Now start eligible ready jobs up to max_workers and per-matrix-group max_parallel.
        let mut active = self.active_count();
        let limit = usize::from(self.options.max_workers);
        let mut active_by_group = self.active_matrix_group_counts();
        for idx in 0..order_len {
            if active >= limit {
                break;
            }
            let start = {
                let Some(job_id) = self.plan.topological_order().get(idx) else {
                    continue;
                };
                if self.states.get(job_id) != Some(&JobRuntimeState::Pending) {
                    continue;
                }
                let Some(spec) = self.plan.job(job_id) else {
                    continue;
                };
                if !self.all_dependencies_terminal(&spec.needs) {
                    continue;
                }
                if let (Some(group), Some(group_cap)) =
                    (&spec.matrix_group, spec.matrix_max_parallel)
                {
                    let current_group_active =
                        active_by_group.get(group.as_str()).copied().unwrap_or(0);
                    if current_group_active >= usize::from(group_cap.max(1)) {
                        continue;
                    }
                }
                Some((job_id.clone(), spec.matrix_group.clone()))
            };
            if let Some((job_id, matrix_group)) = start {
                self.states
                    .insert(job_id.clone(), JobRuntimeState::Running { attempt: 1 });
                active += 1;
                if let Some(group) = matrix_group {
                    *active_by_group.entry(group).or_insert(0) += 1;
                }
                actions.push(ScheduleAction::Start { job_id, attempt: 1 });
            }
        }

        actions
    }

    /// Records the outcome of a running job attempt.
    ///
    /// Returns `Ok(Some(RetryDecision))` when the job failed and should be retried after `delay_ms`
    /// (in which case the caller must invoke [`Self::begin_retry`] after waiting), or `Ok(None)`
    /// when the job has reached its final terminal status.
    pub fn record_outcome(
        &mut self,
        job_id: &str,
        outcome: JobOutcome,
    ) -> Result<Option<RetryDecision>, EngineError> {
        let Some(&JobRuntimeState::Running { attempt }) = self.states.get(job_id) else {
            return Err(EngineError::new(format!(
                "Cannot record outcome for job {job_id:?} because it is not running"
            )));
        };
        if !matches!(
            outcome.status,
            Status::Passed | Status::Failed | Status::Skipped | Status::Cancelled
        ) {
            return Err(EngineError::new(format!(
                "Job {job_id:?} outcome must be terminal, got {:?}",
                outcome.status
            )));
        }
        validate_job_outputs(job_id, &outcome.outputs)?;

        let spec = self
            .plan
            .job(job_id)
            .ok_or_else(|| EngineError::new(format!("Unknown job {job_id:?}")))?;

        if outcome.status == Status::Failed && !self.cancelled {
            let kind = outcome.failure_kind.unwrap_or(FailureKind::Execution);
            if spec.retry.should_retry(attempt, kind) && self.options.retry_budget.try_consume() {
                let next_attempt = attempt.saturating_add(1);
                let delay_ms = spec.retry.delay_ms(attempt);
                self.states.insert(
                    job_id.to_owned(),
                    JobRuntimeState::WaitingRetry { next_attempt },
                );
                return Ok(Some(RetryDecision {
                    next_attempt,
                    delay_ms,
                }));
            }
        }

        self.states
            .insert(job_id.to_owned(), JobRuntimeState::Terminal(outcome.status));
        if !outcome.outputs.is_empty() {
            self.outputs.insert(job_id.to_owned(), outcome.outputs);
        }
        if outcome.status == Status::Failed {
            self.any_failed = true;
            if let Some(group) = &spec.matrix_group {
                self.failed_matrix_groups.insert(group.clone());
            }
        }
        Ok(None)
    }

    /// Transitions a job in `WaitingRetry` state back into `Running` for its next attempt.
    ///
    /// Returns `Ok(Some(attempt))` if the retry should start, or `Ok(None)` if cancellation
    /// arrived during the backoff window (marking the job terminally `Failed`).
    pub fn begin_retry(&mut self, job_id: &str) -> Result<Option<u16>, EngineError> {
        let Some(&JobRuntimeState::WaitingRetry { next_attempt }) = self.states.get(job_id) else {
            return Err(EngineError::new(format!(
                "Job {job_id:?} is not waiting for retry"
            )));
        };
        if self.cancelled {
            self.states
                .insert(job_id.to_owned(), JobRuntimeState::Terminal(Status::Failed));
            self.any_failed = true;
            return Ok(None);
        }
        self.states.insert(
            job_id.to_owned(),
            JobRuntimeState::Running {
                attempt: next_attempt,
            },
        );
        Ok(Some(next_attempt))
    }

    /// Returns `true` once every job in the DAG has reached a terminal status.
    pub fn is_complete(&self) -> bool {
        self.states
            .values()
            .all(|state| matches!(state, JobRuntimeState::Terminal(_)))
    }

    /// Computes the overall run status once complete.
    pub fn overall_status(&self) -> Status {
        if !self.is_complete() {
            return Status::Running;
        }
        if self.cancelled {
            return Status::Cancelled;
        }
        if self.any_failed {
            Status::Failed
        } else {
            Status::Passed
        }
    }

    fn active_count(&self) -> usize {
        self.states
            .values()
            .filter(|state| {
                matches!(
                    state,
                    JobRuntimeState::Running { .. } | JobRuntimeState::WaitingRetry { .. }
                )
            })
            .count()
    }

    fn active_matrix_group_counts(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for (job_id, state) in &self.states {
            if matches!(
                state,
                JobRuntimeState::Running { .. } | JobRuntimeState::WaitingRetry { .. }
            ) && let Some(group) = self
                .plan
                .job(job_id)
                .and_then(|spec| spec.matrix_group.as_ref())
            {
                *counts.entry(group.clone()).or_insert(0) += 1;
            }
        }
        counts
    }

    fn all_dependencies_terminal(&self, needs: &[String]) -> bool {
        needs
            .iter()
            .all(|dep| matches!(self.states.get(dep), Some(JobRuntimeState::Terminal(_))))
    }

    fn skip_reason_for(&self, spec: &DagJobSpec) -> Option<SkipReason> {
        if self.options.shard_excluded_jobs.contains(&spec.id) {
            return Some(SkipReason::ShardExcluded);
        }
        if let Some(selected) = &self.options.selected_jobs
            && !selected.contains(&spec.id)
        {
            return Some(SkipReason::Filtered);
        }

        let condition = spec.condition.clone().unwrap_or_else(Condition::success);
        let ctx = self.eval_context_for(&spec.id);

        let matrix_group_aborted = spec.matrix_fail_fast.unwrap_or(false)
            && spec
                .matrix_group
                .as_ref()
                .is_some_and(|group| self.failed_matrix_groups.contains(group));

        if (self.options.fail_fast && self.any_failed || matrix_group_aborted)
            && !condition.runs_on_abort()
        {
            return Some(SkipReason::FailFast);
        }
        if self.cancelled && !condition.runs_on_abort() {
            return Some(SkipReason::FailFast);
        }
        if condition.evaluate(&ctx) {
            return None;
        }
        if condition.is_default_success()
            && ctx
                .dependency_results
                .values()
                .any(|&status| status != Status::Passed)
        {
            Some(SkipReason::DependencyFailed)
        } else {
            Some(SkipReason::ConditionFalse)
        }
    }
}

fn validate_job_outputs(
    job_id: &str,
    outputs: &BTreeMap<String, String>,
) -> Result<(), EngineError> {
    if outputs.len() > MAX_JOB_OUTPUTS {
        return Err(EngineError::new(format!(
            "Job {job_id:?} outputs exceed maximum of {MAX_JOB_OUTPUTS} entries"
        )));
    }
    for (key, value) in outputs {
        if key.is_empty()
            || key.len() > 64
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(EngineError::new(format!(
                "Invalid output key {key:?} on job {job_id:?}"
            )));
        }
        if value.len() > MAX_OUTPUT_VALUE_BYTES {
            return Err(EngineError::new(format!(
                "Output {key:?} on job {job_id:?} exceeds maximum of {MAX_OUTPUT_VALUE_BYTES} bytes"
            )));
        }
    }
    Ok(())
}
