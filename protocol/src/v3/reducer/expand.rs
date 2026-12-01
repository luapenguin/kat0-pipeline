// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, HashSet};

use crate::{
    limits::{
        MAX_CASES_PER_JOB, MAX_COLUMNS, MAX_DYNAMIC_EXPANSIONS_PER_RUN, MAX_ID_BYTES, MAX_JOBS,
        MAX_STEPS_PER_CONTAINER, MAX_TITLE_BYTES, MAX_TOTAL_CASES, MAX_TOTAL_STEPS,
    },
    model::{Column, Job, JobOrigin, JobState, valid_id, valid_sha256_hex},
    v2::validate_label,
};

use super::{ProtocolError, RunState, StepScope};

impl RunState {
    pub(super) fn apply_graph_expanded(
        &mut self,
        parent_job_id: &str,
        payload_sha256: &str,
        added_columns: Vec<Column>,
        added_jobs: Vec<Job>,
    ) -> Result<(), ProtocolError> {
        if self.dynamic_expansions >= MAX_DYNAMIC_EXPANSIONS_PER_RUN {
            return Err(ProtocolError::new(format!(
                "Run exceeds maximum of {MAX_DYNAMIC_EXPANSIONS_PER_RUN} dynamic graph expansions"
            )));
        }
        if !valid_id(parent_job_id) || parent_job_id.len() > MAX_ID_BYTES {
            return Err(ProtocolError::new(format!(
                "Invalid parent_job_id in graph_expanded: {parent_job_id:?}"
            )));
        }
        if !valid_sha256_hex(payload_sha256) {
            return Err(ProtocolError::new(format!(
                "Invalid payload_sha256 in graph_expanded: {payload_sha256:?}"
            )));
        }
        let Some(&(parent_col_idx, parent_job_idx)) = self.job_locations.get(parent_job_id) else {
            return Err(ProtocolError::new(format!(
                "Unknown parent_job_id in graph_expanded: {parent_job_id:?}"
            )));
        };
        let parent_is_static = self
            .snapshot
            .definition()
            .columns
            .get(parent_col_idx)
            .and_then(|col| col.jobs.get(parent_job_idx))
            .is_some_and(|job| job.origin.is_static());
        if !parent_is_static {
            return Err(ProtocolError::new(format!(
                "Dynamic expansion parent {parent_job_id:?} is already dynamic (maximum expansion depth is 1)"
            )));
        }

        let expected_origin = JobOrigin::Dynamic {
            parent_job_id: parent_job_id.to_owned(),
            payload_sha256: payload_sha256.to_owned(),
        };

        let mut added_job_count = 0usize;
        let mut added_case_count = 0usize;
        let mut added_step_count = 0usize;
        let mut seen_new_ids: HashSet<String> = HashSet::new();

        for col in &added_columns {
            if col.title.trim().is_empty()
                || col.title.len() > MAX_TITLE_BYTES
                || col.title.chars().any(char::is_control)
            {
                return Err(ProtocolError::new(format!(
                    "Invalid dynamic column title: {:?}",
                    col.title
                )));
            }
            if col.jobs.is_empty() {
                return Err(ProtocolError::new(
                    "graph_expanded cannot append an empty column",
                ));
            }
            for job in &col.jobs {
                validate_dynamic_job(
                    job,
                    &expected_origin,
                    &self.job_locations,
                    &mut seen_new_ids,
                    &mut added_case_count,
                    &mut added_step_count,
                )?;
                added_job_count += 1;
            }
        }
        for job in &added_jobs {
            validate_dynamic_job(
                job,
                &expected_origin,
                &self.job_locations,
                &mut seen_new_ids,
                &mut added_case_count,
                &mut added_step_count,
            )?;
            added_job_count += 1;
        }
        if added_job_count == 0 {
            return Err(ProtocolError::new(
                "graph_expanded must append at least one dynamic job",
            ));
        }
        if self.job_locations.len().saturating_add(added_job_count) > MAX_JOBS {
            return Err(ProtocolError::new(format!(
                "graph_expanded exceeds maximum of {MAX_JOBS} total jobs"
            )));
        }
        if self.total_cases.saturating_add(added_case_count) > MAX_TOTAL_CASES {
            return Err(ProtocolError::new(format!(
                "graph_expanded exceeds maximum of {MAX_TOTAL_CASES} total cases"
            )));
        }
        if self.total_steps.saturating_add(added_step_count) > MAX_TOTAL_STEPS {
            return Err(ProtocolError::new(format!(
                "graph_expanded exceeds maximum of {MAX_TOTAL_STEPS} total steps"
            )));
        }

        // Construct candidate appended Definition transactionally before mutating RunState.
        let mut candidate_def = self.snapshot.definition().clone();
        let mut inserted_jobs: Vec<(usize, usize, Job)> = Vec::with_capacity(added_job_count);

        for col in added_columns {
            if candidate_def.columns.len() >= MAX_COLUMNS {
                return Err(ProtocolError::new(format!(
                    "graph_expanded exceeds maximum of {MAX_COLUMNS} columns"
                )));
            }
            let col_idx = candidate_def.columns.len();
            for (job_idx, job) in col.jobs.iter().enumerate() {
                inserted_jobs.push((col_idx, job_idx, job.clone()));
            }
            candidate_def.columns.push(col);
        }

        if !added_jobs.is_empty() {
            let next_col_idx = parent_col_idx + 1;
            let fits_next_col = next_col_idx < candidate_def.columns.len()
                && added_jobs.iter().all(|job| {
                    job.dependencies.iter().all(|dep| {
                        self.job_locations
                            .get(dep)
                            .is_some_and(|&(dep_col, _)| dep_col < next_col_idx)
                    })
                });
            if fits_next_col {
                let target_col = &mut candidate_def.columns[next_col_idx];
                for job in added_jobs {
                    let job_idx = target_col.jobs.len();
                    inserted_jobs.push((next_col_idx, job_idx, job.clone()));
                    target_col.jobs.push(job);
                }
            } else {
                if candidate_def.columns.len() >= MAX_COLUMNS {
                    return Err(ProtocolError::new(format!(
                        "graph_expanded exceeds maximum of {MAX_COLUMNS} columns"
                    )));
                }
                let col_idx = candidate_def.columns.len();
                for (job_idx, job) in added_jobs.iter().enumerate() {
                    inserted_jobs.push((col_idx, job_idx, job.clone()));
                }
                candidate_def.columns.push(Column {
                    title: "Dynamic".to_owned(),
                    jobs: added_jobs,
                });
            }
        }

        // Full structural validation guarantees acyclicity, earlier-column deps, and depth <= 1.
        candidate_def.validate()?;

        // Commit validated expansion atomically.
        *self.snapshot.definition_mut() = candidate_def;
        for (col_idx, job_idx, job) in inserted_jobs {
            self.job_locations
                .insert(job.id.clone(), (col_idx, job_idx));
            let job_scope = StepScope {
                job_id: job.id.clone(),
                case_id: None,
            };
            for (step_idx, step) in job.steps.iter().enumerate() {
                self.step_locations
                    .insert((job_scope.clone(), step.id.clone()), step_idx);
            }
            for (case_idx, case) in job.cases.iter().enumerate() {
                self.case_locations
                    .insert((job.id.clone(), case.id.clone()), case_idx);
                let case_scope = StepScope {
                    job_id: job.id.clone(),
                    case_id: Some(case.id.clone()),
                };
                for (step_idx, step) in case.steps.iter().enumerate() {
                    self.step_locations
                        .insert((case_scope.clone(), step.id.clone()), step_idx);
                }
            }
            let job_state = JobState::pending_for(&job);
            self.snapshot.jobs_mut().insert(job.id, job_state);
        }
        self.total_cases += added_case_count;
        self.total_steps += added_step_count;
        self.dynamic_expansions += 1;
        Ok(())
    }
}

fn validate_dynamic_job(
    job: &Job,
    expected_origin: &JobOrigin,
    existing: &HashMap<String, (usize, usize)>,
    seen: &mut HashSet<String>,
    cases_acc: &mut usize,
    steps_acc: &mut usize,
) -> Result<(), ProtocolError> {
    if !valid_id(&job.id) || job.id.len() > MAX_ID_BYTES {
        return Err(ProtocolError::new(format!(
            "Invalid dynamic job ID: {:?}",
            job.id
        )));
    }
    if existing.contains_key(&job.id) || !seen.insert(job.id.clone()) {
        return Err(ProtocolError::new(format!(
            "Duplicate or existing job ID in graph_expanded: {:?}",
            job.id
        )));
    }
    validate_label(&job.id, &job.title)?;
    if &job.origin != expected_origin {
        return Err(ProtocolError::new(format!(
            "Dynamic job {:?} origin must match graph_expanded parent_job_id and payload_sha256",
            job.id
        )));
    }
    if job.steps.len() > MAX_STEPS_PER_CONTAINER {
        return Err(ProtocolError::new(format!(
            "Dynamic job {:?} exceeds maximum of {MAX_STEPS_PER_CONTAINER} steps",
            job.id
        )));
    }
    for step in &job.steps {
        if !valid_id(&step.id) || step.id.len() > MAX_ID_BYTES {
            return Err(ProtocolError::new(format!(
                "Invalid step ID {:?} in dynamic job {:?}",
                step.id, job.id
            )));
        }
        validate_label(&step.id, &step.title)?;
    }
    if job.cases.len() > MAX_CASES_PER_JOB {
        return Err(ProtocolError::new(format!(
            "Dynamic job {:?} exceeds maximum of {MAX_CASES_PER_JOB} cases",
            job.id
        )));
    }
    *cases_acc = cases_acc.saturating_add(job.cases.len());
    *steps_acc = steps_acc.saturating_add(job.steps.len());
    for case in &job.cases {
        if !valid_id(&case.id) || case.id.len() > MAX_ID_BYTES {
            return Err(ProtocolError::new(format!(
                "Invalid case ID {:?} in dynamic job {:?}",
                case.id, job.id
            )));
        }
        validate_label(&case.id, &case.title)?;
        if case.steps.len() > MAX_STEPS_PER_CONTAINER {
            return Err(ProtocolError::new(format!(
                "Dynamic case {:?} exceeds maximum of {MAX_STEPS_PER_CONTAINER} steps",
                case.id
            )));
        }
        for step in &case.steps {
            if !valid_id(&step.id) || step.id.len() > MAX_ID_BYTES {
                return Err(ProtocolError::new(format!(
                    "Invalid step ID {:?} in dynamic case {:?}",
                    step.id, case.id
                )));
            }
            validate_label(&step.id, &step.title)?;
        }
        *steps_acc = steps_acc.saturating_add(case.steps.len());
    }
    Ok(())
}
