// SPDX-License-Identifier: AGPL-3.0-only

//! Deterministic, I/O-free DAG planner and scheduler state machine.
//!
//! Compiles arbitrary acyclic job dependency graphs (`needs`) into topologically layered
//! [`kat0_pipeline_protocol::model::Definition`] columns and drives execution with bounded
//! worker concurrency, conditional expressions, fail-fast propagation, job outputs, and retries.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use kat0_pipeline_protocol::{
    limits::{MAX_COLUMNS, MAX_JOBS},
    model::{Case, Column, Definition, Job, JobOrigin, Step},
    v3::Event,
};

use crate::{EngineError, expr::Condition, retry::RetryPolicy};

mod scheduler;

#[cfg(test)]
mod tests;

pub use scheduler::{
    DagScheduler, DynamicExpansionOutcome, JobOutcome, ScheduleAction, SchedulerOptions,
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
