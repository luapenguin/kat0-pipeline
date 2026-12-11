// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use serde::{Deserialize, Serialize};

use crate::limits::{
    MAX_CASES_PER_JOB, MAX_COLUMNS, MAX_ID_BYTES, MAX_JOBS, MAX_MATRIX_AXES, MAX_MATRIX_KEY_BYTES,
    MAX_MATRIX_VALUE_BYTES, MAX_STEPS_PER_CONTAINER, MAX_TOTAL_CASES, MAX_TOTAL_STEPS,
};

/// The flow's presentation order and dependencies, supplied by its caller.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    /// Display title for the pipeline run.
    pub title: String,
    /// Short human-readable description shown below the title.
    pub description: String,
    /// Ordered stage columns rendered left-to-right.
    pub columns: Vec<Column>,
}

/// A stage column grouping one or more [`Job`] nodes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Column {
    /// Stage display heading.
    pub title: String,
    /// Jobs belonging to this stage.
    pub jobs: Vec<Job>,
}

/// Provenance of a [`Job`] node within a pipeline [`Definition`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[non_exhaustive]
pub enum JobOrigin {
    /// Job declared statically before the pipeline run began (default).
    #[default]
    Static,
    /// Job expanded dynamically at runtime from a static parent job's validated output.
    Dynamic {
        /// Identifier of the static parent job whose output triggered this expansion.
        parent_job_id: String,
        /// Lowercase 64-hex SHA-256 digest of the canonical payload that triggered this expansion.
        payload_sha256: String,
    },
}

impl JobOrigin {
    /// Returns `true` when this job was declared statically.
    pub fn is_static(&self) -> bool {
        matches!(self, Self::Static)
    }

    /// Returns `true` when this job was expanded dynamically at runtime.
    pub fn is_dynamic(&self) -> bool {
        matches!(self, Self::Dynamic { .. })
    }
}

/// A single node within a pipeline stage column.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    /// Unique ASCII identifier (`[A-Za-z0-9_-]`).
    pub id: String,
    /// Display title rendered on the job card.
    pub title: String,
    /// Whether the job belongs in the Jobs, Failed Jobs and Tests views.
    pub is_test: bool,
    /// Job IDs from earlier stages that this job depends on.
    pub dependencies: Vec<String>,
    /// Optional direct steps belonging to this job.
    #[serde(default)]
    pub steps: Vec<Step>,
    /// Optional nested test cases belonging to this job.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cases: Vec<Case>,
    /// Optional logical matrix group identifier shared by jobs expanded from one matrix template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matrix_group: Option<String>,
    /// Optional matrix axis key/value assignments for jobs expanded from a matrix.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub matrix_values: BTreeMap<String, String>,
    /// Provenance metadata (`static` by default; `dynamic` for runtime-expanded branches).
    #[serde(default, skip_serializing_if = "JobOrigin::is_static")]
    pub origin: JobOrigin,
}

/// A nested test case belonging to a [`Job`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    /// Unique ASCII identifier within its parent job.
    pub id: String,
    /// Display title for the test case.
    pub title: String,
    /// Steps recorded inside this test case.
    #[serde(default)]
    pub steps: Vec<Step>,
}

/// An atomic execution step within a [`Job`] or [`Case`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// Unique ASCII identifier within its parent job or case.
    pub id: String,
    /// Display title for the step.
    pub title: String,
}

impl Definition {
    /// Iterates over every [`Job`] in column-then-job definition order.
    pub fn jobs(&self) -> impl Iterator<Item = &Job> {
        self.columns.iter().flat_map(|column| &column.jobs)
    }

    /// Number of test items shown in the Tests tab: counts individual cases when present,
    /// skipping empty test-job containers (`cases` and `steps` both empty) when the pipeline
    /// declares nested cases, or counting one entry per test job in flat job-only suites.
    pub fn test_case_count(&self) -> usize {
        let has_nested_cases = self.jobs().any(|job| job.is_test && !job.cases.is_empty());
        self.jobs()
            .filter(|job| job.is_test)
            .map(|job| {
                if !job.cases.is_empty() {
                    job.cases.len()
                } else if has_nested_cases && job.steps.is_empty() {
                    0
                } else {
                    1
                }
            })
            .sum()
    }

    /// Validates stage structure, quotas, unique ASCII identifiers, and acyclic stage-ordered dependencies.
    pub fn validate(&self) -> Result<(), DefinitionError> {
        if self.columns.is_empty() || self.columns.iter().any(|column| column.jobs.is_empty()) {
            return Err(DefinitionError(
                "Pipeline definition requires at least one column with jobs".into(),
            ));
        }
        if self.columns.len() > MAX_COLUMNS {
            return Err(DefinitionError(format!(
                "Pipeline definition exceeds maximum of {MAX_COLUMNS} columns"
            )));
        }
        let mut job_columns = BTreeMap::new();
        let mut job_is_static = BTreeMap::new();
        let mut total_cases = 0usize;
        let mut total_steps = 0usize;
        for (index, column) in self.columns.iter().enumerate() {
            for job in &column.jobs {
                if !valid_id(&job.id) || job_columns.insert(job.id.as_str(), index).is_some() {
                    return Err(DefinitionError(format!(
                        "Invalid or duplicate job ID: {:?}",
                        job.id
                    )));
                }
                job_is_static.insert(job.id.as_str(), job.origin.is_static());
                if job_columns.len() > MAX_JOBS {
                    return Err(DefinitionError(format!(
                        "Pipeline definition exceeds maximum of {MAX_JOBS} jobs"
                    )));
                }
                validate_matrix_metadata(&job.id, job.matrix_group.as_deref(), &job.matrix_values)?;
                validate_step_ids(&job.id, &job.steps)?;
                total_steps = total_steps.saturating_add(job.steps.len());
                if total_steps > MAX_TOTAL_STEPS {
                    return Err(DefinitionError(format!(
                        "Pipeline definition exceeds maximum of {MAX_TOTAL_STEPS} total steps"
                    )));
                }
                if job.cases.len() > MAX_CASES_PER_JOB {
                    return Err(DefinitionError(format!(
                        "Job {:?} exceeds maximum of {MAX_CASES_PER_JOB} cases",
                        job.id
                    )));
                }
                total_cases = total_cases.saturating_add(job.cases.len());
                if total_cases > MAX_TOTAL_CASES {
                    return Err(DefinitionError(format!(
                        "Pipeline definition exceeds maximum of {MAX_TOTAL_CASES} total cases"
                    )));
                }
                let mut case_ids = BTreeSet::new();
                for case in &job.cases {
                    if !valid_id(&case.id) || !case_ids.insert(case.id.as_str()) {
                        return Err(DefinitionError(format!(
                            "Invalid or duplicate case ID in {:?}: {:?}",
                            job.id, case.id
                        )));
                    }
                    validate_step_ids(&case.id, &case.steps)?;
                    total_steps = total_steps.saturating_add(case.steps.len());
                    if total_steps > MAX_TOTAL_STEPS {
                        return Err(DefinitionError(format!(
                            "Pipeline definition exceeds maximum of {MAX_TOTAL_STEPS} total steps"
                        )));
                    }
                }
            }
        }
        for (index, column) in self.columns.iter().enumerate() {
            for job in &column.jobs {
                if let JobOrigin::Dynamic {
                    parent_job_id,
                    payload_sha256,
                } = &job.origin
                {
                    if !valid_id(parent_job_id) || !valid_sha256_hex(payload_sha256) {
                        return Err(DefinitionError(format!(
                            "Invalid dynamic origin metadata on job {:?}",
                            job.id
                        )));
                    }
                    let Some(&parent_col) = job_columns.get(parent_job_id.as_str()) else {
                        return Err(DefinitionError(format!(
                            "Dynamic job {:?} references unknown parent_job_id {:?}",
                            job.id, parent_job_id
                        )));
                    };
                    if parent_col >= index {
                        return Err(DefinitionError(format!(
                            "Dynamic job {:?} must appear in a later stage than parent_job_id {:?}",
                            job.id, parent_job_id
                        )));
                    }
                    if !job_is_static
                        .get(parent_job_id.as_str())
                        .copied()
                        .unwrap_or(false)
                    {
                        return Err(DefinitionError(format!(
                            "Dynamic job {:?} exceeds maximum dynamic expansion depth (parent {:?} is itself dynamic)",
                            job.id, parent_job_id
                        )));
                    }
                }
                let mut seen = BTreeSet::new();
                for dependency in &job.dependencies {
                    if !seen.insert(dependency)
                        || !job_columns
                            .get(dependency.as_str())
                            .is_some_and(|&source| source < index)
                    {
                        return Err(DefinitionError(format!(
                            "Dependency {:?} of {:?} must refer uniquely to a job in an earlier stage",
                            dependency, job.id
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    /// Returns `true` when `next` is identical to `self` or a strictly monotonic (append-only)
    /// dynamic extension of `self` where all original columns and jobs remain unchanged.
    pub fn is_monotonic_extension(&self, next: &Self) -> bool {
        if self.title != next.title
            || self.description != next.description
            || next.columns.len() < self.columns.len()
        {
            return false;
        }
        for (orig_col, next_col) in self.columns.iter().zip(&next.columns) {
            if orig_col.title != next_col.title || next_col.jobs.len() < orig_col.jobs.len() {
                return false;
            }
            let Some((prefix, suffix)) = next_col.jobs.split_at_checked(orig_col.jobs.len()) else {
                return false;
            };
            if prefix != orig_col.jobs.as_slice() {
                return false;
            }
            if suffix.iter().any(|job| !job.origin.is_dynamic()) {
                return false;
            }
        }
        if let Some(extra_cols) = next.columns.get(self.columns.len()..) {
            for extra_col in extra_cols {
                if extra_col.jobs.iter().any(|job| !job.origin.is_dynamic()) {
                    return false;
                }
            }
        }
        next.validate().is_ok()
    }
}

pub(crate) fn valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_step_ids(owner: &str, steps: &[Step]) -> Result<(), DefinitionError> {
    if steps.len() > MAX_STEPS_PER_CONTAINER {
        return Err(DefinitionError(format!(
            "Container {owner:?} exceeds maximum of {MAX_STEPS_PER_CONTAINER} steps"
        )));
    }
    let mut step_ids = BTreeSet::new();
    for step in steps {
        if !valid_id(&step.id) || !step_ids.insert(step.id.as_str()) {
            return Err(DefinitionError(format!(
                "Invalid or duplicate step ID in {:?}: {:?}",
                owner, step.id
            )));
        }
    }
    Ok(())
}

pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn validate_matrix_metadata(
    job_id: &str,
    matrix_group: Option<&str>,
    matrix_values: &BTreeMap<String, String>,
) -> Result<(), DefinitionError> {
    if let Some(group) = matrix_group
        && (!valid_id(group) || group.len() > MAX_ID_BYTES)
    {
        return Err(DefinitionError(format!(
            "Invalid matrix_group {group:?} on job {job_id:?}"
        )));
    }
    if matrix_values.len() > MAX_MATRIX_AXES {
        return Err(DefinitionError(format!(
            "Job {job_id:?} exceeds maximum of {MAX_MATRIX_AXES} matrix axes"
        )));
    }
    for (key, value) in matrix_values {
        if !valid_id(key) || key.len() > MAX_MATRIX_KEY_BYTES {
            return Err(DefinitionError(format!(
                "Invalid matrix axis key {key:?} on job {job_id:?}"
            )));
        }
        if value.trim().is_empty()
            || value.len() > MAX_MATRIX_VALUE_BYTES
            || value.chars().any(char::is_control)
        {
            return Err(DefinitionError(format!(
                "Invalid matrix axis value for {key:?} on job {job_id:?}"
            )));
        }
    }
    Ok(())
}

/// Error returned when a [`Definition`] violates structural, ID, or dependency invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionError(String);

impl fmt::Display for DefinitionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for DefinitionError {}
