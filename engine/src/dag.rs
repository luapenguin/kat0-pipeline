// SPDX-License-Identifier: AGPL-3.0-only

//! Deterministic, I/O-free DAG planner and scheduler state machine.
//!
//! Compiles arbitrary acyclic job dependency graphs (`needs`) into topologically layered
//! [`kat0_pipeline_protocol::model::Definition`] columns and drives execution with bounded
//! worker concurrency, conditional expressions, fail-fast propagation, job outputs, and retries.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use kat0_pipeline_protocol::{
    limits::{
        MAX_COLUMNS, MAX_DYNAMIC_EXPANSIONS_PER_RUN, MAX_JOB_OUTPUTS, MAX_JOBS,
        MAX_OUTPUT_VALUE_BYTES,
    },
    model::{Case, Column, Definition, FailureKind, Job, JobOrigin, SkipReason, Status, Step},
    v3::Event,
};

use crate::{
    EngineError,
    expr::{Condition, EvalContext},
    retry::{RetryBudget, RetryDecision, RetryPolicy},
    workflow::{CompiledJob, DynamicJobTemplate},
};

/// Declarative specification of a single job node in a DAG.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DagJobSpec {
    /// Unique ASCII job identifier (`[A-Za-z0-9_-]`).
    pub id: String,
    /// Human-readable display title.
    pub title: String,
    /// Optional preferred stage heading for this job's topological column.
    pub stage: Option<String>,
    /// Whether the job counts as a test job in report summaries and tabs.
    pub is_test: bool,
    /// Upstream job IDs that must finish before this job is evaluated.
    pub needs: Vec<String>,
    /// Optional conditional expression (defaults to `success()`).
    pub condition: Option<Condition>,
    /// Automatic retry policy applied when this job fails.
    pub retry: RetryPolicy,
    /// Predeclared direct steps inside this job.
    pub steps: Vec<Step>,
    /// Predeclared nested test cases inside this job.
    pub cases: Vec<Case>,
    /// Optional logical matrix group identifier shared across jobs expanded from one matrix.
    pub matrix_group: Option<String>,
    /// Optional matrix axis values for jobs expanded from a matrix.
    pub matrix_values: BTreeMap<String, String>,
    /// Optional concurrency limit scoped to this job's [`Self::matrix_group`].
    pub matrix_max_parallel: Option<u16>,
    /// Optional group-scoped fail-fast override for this job's [`Self::matrix_group`].
    pub matrix_fail_fast: Option<bool>,
    /// Provenance metadata (`Static` by default; `Dynamic` for runtime-expanded jobs).
    pub origin: JobOrigin,
}

impl DagJobSpec {
    /// Constructs a new test job specification with default `success()` condition and no retries.
    pub fn new(id: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            stage: None,
            is_test: true,
            needs: Vec::new(),
            condition: None,
            retry: RetryPolicy::none(),
            steps: Vec::new(),
            cases: Vec::new(),
            matrix_group: None,
            matrix_values: BTreeMap::new(),
            matrix_max_parallel: None,
            matrix_fail_fast: None,
            origin: JobOrigin::Static,
        }
    }
}

/// Validated, topologically sorted DAG plan ready for scheduling and visualization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DagPlan {
    definition: Definition,
    jobs: BTreeMap<String, DagJobSpec>,
    topological_order: Vec<String>,
}

impl DagPlan {
    /// Validates acyclicity, quotas, dependencies, and retry policies, and computes the
    /// longest-path column layout for [`Definition`].
    pub fn compile(
        title: impl Into<String>,
        description: impl Into<String>,
        jobs: Vec<DagJobSpec>,
    ) -> Result<Self, EngineError> {
        if jobs.is_empty() {
            return Err(EngineError::new("DAG plan requires at least one job"));
        }
        if jobs.len() > MAX_JOBS {
            return Err(EngineError::new(format!(
                "DAG plan exceeds maximum of {MAX_JOBS} jobs"
            )));
        }

        let mut index_by_id: BTreeMap<String, usize> = BTreeMap::new();
        for (idx, job) in jobs.iter().enumerate() {
            if index_by_id.insert(job.id.clone(), idx).is_some() {
                return Err(EngineError::new(format!(
                    "Duplicate job ID in DAG: {:?}",
                    job.id
                )));
            }
            job.retry.validate()?;
        }

        // Validate edges and build adjacency lists + in-degrees.
        let count = jobs.len();
        let mut indegree = vec![0usize; count];
        let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); count];
        for (idx, job) in jobs.iter().enumerate() {
            let mut seen_needs = BTreeSet::new();
            for dep in &job.needs {
                if dep == &job.id {
                    return Err(EngineError::new(format!(
                        "Job {:?} cannot depend on itself",
                        job.id
                    )));
                }
                if !seen_needs.insert(dep.as_str()) {
                    return Err(EngineError::new(format!(
                        "Duplicate dependency {:?} declared on job {:?}",
                        dep, job.id
                    )));
                }
                let Some(&dep_idx) = index_by_id.get(dep) else {
                    return Err(EngineError::new(format!(
                        "Job {:?} depends on unknown job {:?}",
                        job.id, dep
                    )));
                };
                if let Some(children) = dependents.get_mut(dep_idx) {
                    children.push(idx);
                }
                if let Some(deg) = indegree.get_mut(idx) {
                    *deg += 1;
                }
            }
        }

        // Kahn's topological sort preserving declaration order for ties.
        let mut ready = VecDeque::new();
        for (idx, &deg) in indegree.iter().enumerate() {
            if deg == 0 {
                ready.push_back(idx);
            }
        }
        let mut topo_indices = Vec::with_capacity(count);
        while let Some(current) = ready.pop_front() {
            topo_indices.push(current);
            if let Some(children) = dependents.get(current) {
                for &child in children {
                    if let Some(deg) = indegree.get_mut(child) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            ready.push_back(child);
                        }
                    }
                }
            }
        }

        if topo_indices.len() != count {
            let cyclic: Vec<&str> = jobs
                .iter()
                .enumerate()
                .filter(|(idx, _)| indegree.get(*idx).copied().unwrap_or(0) > 0)
                .map(|(_, job)| job.id.as_str())
                .collect();
            return Err(EngineError::new(format!(
                "Dependency cycle detected involving jobs: {}",
                cyclic.join(", ")
            )));
        }

        // Compute longest-path layer depth so every dependency sits in a strictly earlier column.
        let mut layer = vec![0usize; count];
        let mut max_layer = 0usize;
        for &idx in &topo_indices {
            let depth = jobs
                .get(idx)
                .map(|job| {
                    job.needs
                        .iter()
                        .filter_map(|dep| {
                            index_by_id
                                .get(dep)
                                .and_then(|&dep_idx| layer.get(dep_idx).map(|&d| d + 1))
                        })
                        .max()
                        .unwrap_or(0)
                })
                .unwrap_or(0);
            if let Some(slot) = layer.get_mut(idx) {
                *slot = depth;
            }
            max_layer = max_layer.max(depth);
        }

        let column_count = max_layer + 1;
        if column_count > MAX_COLUMNS {
            return Err(EngineError::new(format!(
                "DAG depth ({column_count} stages) exceeds maximum of {MAX_COLUMNS} columns"
            )));
        }

        #[derive(Default)]
        struct StageBucket {
            title: Option<String>,
            jobs: Vec<Job>,
        }

        let mut buckets: Vec<StageBucket> =
            (0..column_count).map(|_| StageBucket::default()).collect();
        for (idx, job) in jobs.iter().enumerate() {
            let Some(bucket) = layer
                .get(idx)
                .copied()
                .and_then(|bucket_idx| buckets.get_mut(bucket_idx))
            else {
                continue;
            };
            if bucket.title.is_none()
                && let Some(stage) = &job.stage
            {
                bucket.title = Some(stage.clone());
            }
            bucket.jobs.push(Job {
                id: job.id.clone(),
                title: job.title.clone(),
                is_test: job.is_test,
                dependencies: job.needs.clone(),
                steps: job.steps.clone(),
                cases: job.cases.clone(),
                matrix_group: job.matrix_group.clone(),
                matrix_values: job.matrix_values.clone(),
                origin: job.origin.clone(),
            });
        }

        let columns = buckets
            .into_iter()
            .enumerate()
            .map(|(idx, bucket)| Column {
                title: bucket.title.unwrap_or_else(|| format!("Stage {}", idx + 1)),
                jobs: bucket.jobs,
            })
            .collect();

        let definition = Definition {
            title: title.into(),
            description: description.into(),
            columns,
        };
        definition.validate()?;

        let topological_order = topo_indices
            .into_iter()
            .filter_map(|idx| jobs.get(idx).map(|job| job.id.clone()))
            .collect();
        let job_map = jobs.into_iter().map(|job| (job.id.clone(), job)).collect();

        Ok(Self {
            definition,
            jobs: job_map,
            topological_order,
        })
    }

    /// Returns the validated protocol [`Definition`] generated from this DAG.
    pub fn definition(&self) -> &Definition {
        &self.definition
    }

    /// Returns job IDs in deterministic topological execution order.
    pub fn topological_order(&self) -> &[String] {
        &self.topological_order
    }

    /// Looks up a job specification by ID.
    pub fn job(&self, id: &str) -> Option<&DagJobSpec> {
        self.jobs.get(id)
    }

    /// Creates a new [`DagScheduler`] state machine for executing this plan.
    pub fn scheduler(&self, options: SchedulerOptions) -> DagScheduler {
        DagScheduler::new(self.clone(), options)
    }

    /// Monotonically appends a new topological stage column of dynamically expanded jobs derived
    /// from static `parent_job_id`, validating acyclicity, quotas, ID uniqueness, and depth `<= 1`.
    pub fn append_dynamic_column(
        &mut self,
        parent_job_id: &str,
        payload_sha256: &str,
        column_title: String,
        new_specs: Vec<DagJobSpec>,
    ) -> Result<Event, EngineError> {
        if new_specs.is_empty() {
            return Err(EngineError::new(
                "Dynamic graph expansion must append at least one job",
            ));
        }
        let Some(parent_spec) = self.jobs.get(parent_job_id) else {
            return Err(EngineError::new(format!(
                "Dynamic expansion parent job {parent_job_id:?} does not exist in DAG"
            )));
        };
        if !parent_spec.origin.is_static() {
            return Err(EngineError::new(format!(
                "Dynamic expansion parent job {parent_job_id:?} is already dynamic (maximum depth is 1)"
            )));
        }
        if self.definition.columns.len() >= MAX_COLUMNS {
            return Err(EngineError::new(format!(
                "Dynamic expansion exceeds maximum of {MAX_COLUMNS} stage columns"
            )));
        }
        if self.jobs.len().saturating_add(new_specs.len()) > MAX_JOBS {
            return Err(EngineError::new(format!(
                "Dynamic expansion exceeds maximum of {MAX_JOBS} total jobs"
            )));
        }

        let expected_origin = JobOrigin::Dynamic {
            parent_job_id: parent_job_id.to_owned(),
            payload_sha256: payload_sha256.to_owned(),
        };

        let mut seen_new_ids = BTreeSet::new();
        let mut protocol_jobs = Vec::with_capacity(new_specs.len());
        for spec in &new_specs {
            spec.retry.validate()?;
            if self.jobs.contains_key(&spec.id) || !seen_new_ids.insert(spec.id.as_str()) {
                return Err(EngineError::new(format!(
                    "Duplicate or existing job ID in dynamic expansion: {:?}",
                    spec.id
                )));
            }
            if spec.origin != expected_origin {
                return Err(EngineError::new(format!(
                    "Dynamic job {:?} origin metadata does not match parent {parent_job_id:?} and payload SHA-256",
                    spec.id
                )));
            }
            let mut seen_needs = BTreeSet::new();
            for dep in &spec.needs {
                if !seen_needs.insert(dep.as_str()) {
                    return Err(EngineError::new(format!(
                        "Duplicate dependency {dep:?} on dynamic job {:?}",
                        spec.id
                    )));
                }
                if !self.jobs.contains_key(dep) {
                    return Err(EngineError::new(format!(
                        "Dynamic job {:?} depends on unknown or same-stage job {dep:?}",
                        spec.id
                    )));
                }
            }
            protocol_jobs.push(Job {
                id: spec.id.clone(),
                title: spec.title.clone(),
                is_test: spec.is_test,
                dependencies: spec.needs.clone(),
                steps: spec.steps.clone(),
                cases: spec.cases.clone(),
                matrix_group: spec.matrix_group.clone(),
                matrix_values: spec.matrix_values.clone(),
                origin: spec.origin.clone(),
            });
        }

        let added_column = Column {
            title: column_title,
            jobs: protocol_jobs,
        };
        let mut candidate_def = self.definition.clone();
        candidate_def.columns.push(added_column.clone());
        candidate_def.validate()?;

        self.definition = candidate_def;
        for spec in new_specs {
            self.topological_order.push(spec.id.clone());
            self.jobs.insert(spec.id.clone(), spec);
        }

        Ok(Event::GraphExpanded {
            parent_job_id: parent_job_id.to_owned(),
            payload_sha256: payload_sha256.to_owned(),
            added_columns: vec![added_column],
            added_jobs: Vec::new(),
        })
    }
}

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
        let order = self.plan.topological_order().to_vec();

        // First cascade all skips to a fixed point so downstream `always()` jobs become ready immediately.
        loop {
            let mut progressed = false;
            for job_id in &order {
                if self.states.get(job_id) != Some(&JobRuntimeState::Pending) {
                    continue;
                }
                let Some(spec) = self.plan.job(job_id) else {
                    continue;
                };
                if !self.all_dependencies_terminal(&spec.needs) {
                    continue;
                }
                if let Some(reason) = self.skip_reason_for(spec) {
                    self.states
                        .insert(job_id.clone(), JobRuntimeState::Terminal(Status::Skipped));
                    actions.push(ScheduleAction::Skip {
                        job_id: job_id.clone(),
                        reason,
                    });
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
        for job_id in &order {
            if active >= limit {
                break;
            }
            if self.states.get(job_id) != Some(&JobRuntimeState::Pending) {
                continue;
            }
            let Some(spec) = self.plan.job(job_id) else {
                continue;
            };
            if !self.all_dependencies_terminal(&spec.needs) {
                continue;
            }
            if let (Some(group), Some(group_cap)) = (&spec.matrix_group, spec.matrix_max_parallel) {
                let current_group_active =
                    active_by_group.get(group.as_str()).copied().unwrap_or(0);
                if current_group_active >= usize::from(group_cap.max(1)) {
                    continue;
                }
            }
            self.states
                .insert(job_id.clone(), JobRuntimeState::Running { attempt: 1 });
            active += 1;
            if let Some(group) = &spec.matrix_group {
                *active_by_group.entry(group.clone()).or_insert(0) += 1;
            }
            actions.push(ScheduleAction::Start {
                job_id: job_id.clone(),
                attempt: 1,
            });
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

#[cfg(test)]
mod tests {
    use super::*;

    fn job(id: &str, needs: &[&str]) -> DagJobSpec {
        let mut spec = DagJobSpec::new(id, id);
        spec.needs = needs.iter().map(|s| (*s).to_owned()).collect();
        spec
    }

    #[test]
    fn compiles_diamond_dag_into_strictly_layered_columns_and_rejects_cycles() {
        let plan = DagPlan::compile(
            "Diamond",
            "Auto-layered DAG",
            vec![
                job("prep", &[]),
                job("lint", &["prep"]),
                job("unit", &["prep"]),
                job("deploy", &["lint", "unit"]),
            ],
        )
        .unwrap();

        assert_eq!(plan.definition().columns.len(), 3);
        assert_eq!(plan.definition().columns[0].jobs[0].id, "prep");
        assert_eq!(plan.definition().columns[1].jobs.len(), 2);
        assert_eq!(plan.definition().columns[2].jobs[0].id, "deploy");

        // Cycle must be rejected with clear error.
        let cyclic = DagPlan::compile("Cycle", "Broken", vec![job("a", &["b"]), job("b", &["a"])]);
        assert!(cyclic.is_err());
        assert!(cyclic.unwrap_err().to_string().contains("cycle"));

        // Self-dependency rejected.
        assert!(DagPlan::compile("Self", "Broken", vec![job("a", &["a"])]).is_err());

        // Missing dependency rejected.
        assert!(DagPlan::compile("Missing", "Broken", vec![job("a", &["ghost"])]).is_err());
    }

    #[test]
    fn schedules_dependencies_conditions_outputs_retries_and_always_cleanup() {
        let mut build = job("build", &[]);
        build.retry = RetryPolicy::fixed(1, 50).with_retry_on([FailureKind::Timeout]);

        let mut deploy_staging = job("deploy-staging", &["build"]);
        deploy_staging.condition =
            Some(Condition::parse("needs.build.outputs.target == 'staging'").unwrap());

        let mut deploy_prod = job("deploy-prod", &["build"]);
        deploy_prod.condition =
            Some(Condition::parse("needs.build.outputs.target == 'prod'").unwrap());

        let mut cleanup = job("cleanup", &["deploy-staging", "deploy-prod"]);
        cleanup.is_test = false;
        cleanup.condition = Some(Condition::always());

        let plan = DagPlan::compile(
            "Release",
            "Conditional DAG with retries",
            vec![build, deploy_staging, deploy_prod, cleanup],
        )
        .unwrap();

        let mut sched = plan.scheduler(SchedulerOptions {
            max_workers: 2,
            ..SchedulerOptions::default()
        });

        assert_eq!(
            sched.poll(),
            vec![ScheduleAction::Start {
                job_id: "build".into(),
                attempt: 1,
            }]
        );

        // Attempt 1 fails with Timeout -> approved for retry.
        let decision = sched
            .record_outcome("build", JobOutcome::failed(FailureKind::Timeout))
            .unwrap()
            .expect("should retry timeout");
        assert_eq!(
            decision,
            RetryDecision {
                next_attempt: 2,
                delay_ms: 50,
            }
        );
        assert_eq!(sched.begin_retry("build").unwrap(), Some(2));

        // Attempt 2 passes and publishes target=staging.
        assert_eq!(
            sched
                .record_outcome(
                    "build",
                    JobOutcome::passed()
                        .with_outputs(BTreeMap::from([("target".into(), "staging".into())]))
                )
                .unwrap(),
            None
        );

        // Poll skips deploy-prod (ConditionFalse) and starts deploy-staging.
        assert_eq!(
            sched.poll(),
            vec![
                ScheduleAction::Skip {
                    job_id: "deploy-prod".into(),
                    reason: SkipReason::ConditionFalse,
                },
                ScheduleAction::Start {
                    job_id: "deploy-staging".into(),
                    attempt: 1,
                },
            ]
        );

        // Even if deploy-staging fails, cleanup with always() still runs!
        assert_eq!(
            sched
                .record_outcome("deploy-staging", JobOutcome::failed(FailureKind::Execution))
                .unwrap(),
            None
        );
        assert_eq!(
            sched.poll(),
            vec![ScheduleAction::Start {
                job_id: "cleanup".into(),
                attempt: 1,
            }]
        );
        sched
            .record_outcome("cleanup", JobOutcome::passed())
            .unwrap();
        assert!(sched.is_complete());
        assert_eq!(sched.overall_status(), Status::Failed);
    }

    #[test]
    fn property_random_dags_never_violate_dependency_order_or_deadlock() {
        let mut rng = 0x5EED_CAFE_1234_5678u64;
        let mut next_u64 = || {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
            rng
        };

        for trial in 0..80 {
            let n = (next_u64() % 12 + 2) as usize;
            let mut specs = Vec::with_capacity(n);
            for i in 0..n {
                let mut spec = job(&format!("j{i}"), &[]);
                for prev in 0..i {
                    if next_u64() % 3 == 0 {
                        spec.needs.push(format!("j{prev}"));
                    }
                }
                if i == n - 1 && trial % 2 == 0 {
                    spec.condition = Some(Condition::always());
                }
                if next_u64() % 4 == 0 {
                    spec.retry = RetryPolicy::fixed(1, 0);
                }
                specs.push(spec);
            }

            let plan = DagPlan::compile("Prop", "Random DAG", specs.clone()).unwrap();
            let fail_fast = trial % 3 == 0;
            let max_workers = (next_u64() % 4 + 1) as u16;
            let mut sched = plan.scheduler(SchedulerOptions {
                max_workers,
                fail_fast,
                ..SchedulerOptions::default()
            });

            let mut completed = BTreeSet::new();
            let mut running = Vec::new();
            let mut steps = 0usize;
            while !sched.is_complete() {
                steps += 1;
                assert!(steps < 500, "Scheduler deadlocked on trial {trial}");
                for action in sched.poll() {
                    match action {
                        ScheduleAction::Start { job_id, .. } => {
                            let spec = plan.job(&job_id).unwrap();
                            for dep in &spec.needs {
                                assert!(
                                    completed.contains(dep),
                                    "Job {job_id} started before dependency {dep} completed"
                                );
                            }
                            running.push(job_id);
                        }
                        ScheduleAction::Skip { job_id, .. } => {
                            completed.insert(job_id);
                        }
                    }
                }
                if let Some(active_id) = running.pop() {
                    let fails = next_u64() % 4 == 0;
                    let outcome = if fails {
                        JobOutcome::failed(FailureKind::Timeout)
                    } else {
                        JobOutcome::passed()
                    };
                    if let Some(_retry) = sched.record_outcome(&active_id, outcome).unwrap() {
                        let _ = sched.begin_retry(&active_id).unwrap();
                        running.push(active_id);
                    } else {
                        completed.insert(active_id);
                    }
                }
            }
            assert_eq!(completed.len(), n);
        }
    }
}
