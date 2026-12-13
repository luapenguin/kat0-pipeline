// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;

use crate::{
    limits::{
        MAX_ATTACHMENTS_PER_ITEM, MAX_CASES_PER_JOB, MAX_ID_BYTES, MAX_RETRIES_PER_ITEM,
        MAX_STEPS_PER_CONTAINER, MAX_TOTAL_ATTACHMENTS, MAX_TOTAL_CASES, MAX_TOTAL_STEPS,
    },
    model::{
        Attachment, AttachmentRecord, AttemptRecord, Case, CaseState, FailureKind, Row, SkipReason,
        Status, Step, valid_id,
    },
    v2::{validate_attachment, validate_label},
};

use super::{
    super::event::{RunOutcome, TerminalStatus},
    ProtocolError, RecordedFailure, RunState, StepScope,
};

pub(super) struct StepFinishParams<'a> {
    pub(super) job_id: &'a str,
    pub(super) case_id: Option<&'a str>,
    pub(super) step_id: &'a str,
    pub(super) status: TerminalStatus,
    pub(super) at_ms: u64,
    pub(super) kind: Option<FailureKind>,
    pub(super) reason: Option<SkipReason>,
}

impl RunState {
    pub(super) fn start_job(
        &mut self,
        job_id: &str,
        at_ms: u64,
        attempt: Option<u16>,
    ) -> Result<(), ProtocolError> {
        self.ensure_clock_non_decreasing(at_ms)?;
        validate_attempt(attempt)?;
        let &(col_idx, job_idx) = self
            .job_locations
            .get(job_id)
            .ok_or_else(|| ProtocolError::new(format!("Unknown job: {job_id:?}")))?;
        let job_def = self
            .snapshot
            .definition()
            .columns
            .get(col_idx)
            .and_then(|col| col.jobs.get(job_idx))
            .ok_or_else(|| ProtocolError::new(format!("Unknown job: {job_id:?}")))?;
        for dependency in &job_def.dependencies {
            let status = self
                .snapshot
                .job_status(dependency)
                .ok_or_else(|| ProtocolError::new(format!("Unknown dependency: {dependency:?}")))?;
            if matches!(status, Status::Pending | Status::Running) {
                return Err(ProtocolError::new(format!(
                    "Job {job_id:?} cannot start before dependency {dependency:?} finishes"
                )));
            }
        }
        let prior_kind = self
            .last_failure_kind
            .get(&(job_id.to_owned(), None, None))
            .copied();
        let job = self
            .snapshot
            .jobs_mut()
            .get_mut(job_id)
            .ok_or_else(|| ProtocolError::new(format!("Unknown job: {job_id:?}")))?;
        let is_retry = start_or_retry_row(&mut job.row, attempt, at_ms, prior_kind, job_id)?;
        if is_retry {
            for step_row in job.steps.values_mut() {
                *step_row = Row::pending();
            }
            for case in job.cases.values_mut() {
                case.row = Row::pending();
                for step_row in case.steps.values_mut() {
                    *step_row = Row::pending();
                }
            }
            self.last_step_index
                .retain(|scope, _| scope.job_id != job_id);
            self.running_steps.retain(|scope| scope.job_id != job_id);
            self.failed_jobs.remove(job_id);
            self.failed_cases.retain(|(j, _)| j != job_id);
            self.failures.retain(|failure| failure.job_id != job_id);
            self.last_failure_kind.retain(|(j, _, _), _| j != job_id);
        }
        self.snapshot.elapsed_ms = at_ms;
        Ok(())
    }

    pub(super) fn start_case(
        &mut self,
        job_id: &str,
        case_id: &str,
        title: Option<String>,
        at_ms: u64,
        attempt: Option<u16>,
    ) -> Result<(), ProtocolError> {
        self.ensure_clock_non_decreasing(at_ms)?;
        validate_attempt(attempt)?;
        validate_identifier(case_id, "case")?;
        let &(col_idx, job_idx) = self
            .job_locations
            .get(job_id)
            .ok_or_else(|| ProtocolError::new(format!("Unknown job: {job_id:?}")))?;
        let job_state = self
            .snapshot
            .jobs()
            .get(job_id)
            .ok_or_else(|| ProtocolError::new(format!("Unknown job: {job_id:?}")))?;
        if job_state.row.status != Status::Running {
            return Err(ProtocolError::new(format!(
                "Cannot start case {case_id:?}: job {job_id:?} is not running"
            )));
        }

        let case_key = (job_id.to_owned(), case_id.to_owned());
        if let Some(&case_idx) = self.case_locations.get(&case_key) {
            if let Some(provided_title) = title.as_deref() {
                let expected_title = self
                    .snapshot
                    .definition()
                    .columns
                    .get(col_idx)
                    .and_then(|col| col.jobs.get(job_idx))
                    .and_then(|job| job.cases.get(case_idx))
                    .map(|case| case.title.as_str())
                    .ok_or_else(|| {
                        ProtocolError::new(format!("Unknown case {case_id:?} in {job_id:?}"))
                    })?;
                if expected_title != provided_title {
                    return Err(ProtocolError::new(format!(
                        "Title for case {case_id:?} does not match definition"
                    )));
                }
            }
            let prior_kind = self
                .last_failure_kind
                .get(&(job_id.to_owned(), Some(case_id.to_owned()), None))
                .copied();
            let case_state = self
                .snapshot
                .jobs_mut()
                .get_mut(job_id)
                .and_then(|job| job.cases.get_mut(case_id))
                .ok_or_else(|| {
                    ProtocolError::new(format!("Unknown case {case_id:?} in {job_id:?}"))
                })?;
            let is_retry =
                start_or_retry_row(&mut case_state.row, attempt, at_ms, prior_kind, case_id)?;
            if is_retry {
                for step_row in case_state.steps.values_mut() {
                    *step_row = Row::pending();
                }
                let case_scope = StepScope {
                    job_id: job_id.to_owned(),
                    case_id: Some(case_id.to_owned()),
                };
                self.last_step_index.remove(&case_scope);
                self.running_steps.remove(&case_scope);
                self.failed_cases.remove(&case_key);
                self.failures.retain(|failure| {
                    !(failure.job_id == job_id && failure.case_id.as_deref() == Some(case_id))
                });
                self.last_failure_kind
                    .retain(|(j, c, _), _| !(j == job_id && c.as_deref() == Some(case_id)));
            }
        } else {
            if attempt.is_some_and(|value| value > 1) {
                return Err(ProtocolError::new(format!(
                    "Cannot start new dynamic case {case_id:?} with retry attempt > 1"
                )));
            }
            let title = title.ok_or_else(|| {
                ProtocolError::new(format!(
                    "Dynamic case {case_id:?} in {job_id:?} requires a title"
                ))
            })?;
            validate_label(case_id, &title)?;
            let job_case_count = self
                .snapshot
                .definition()
                .columns
                .get(col_idx)
                .and_then(|col| col.jobs.get(job_idx))
                .map(|job| job.cases.len())
                .ok_or_else(|| ProtocolError::new(format!("Unknown job: {job_id:?}")))?;
            if job_case_count >= MAX_CASES_PER_JOB {
                return Err(ProtocolError::new(format!(
                    "Job {job_id:?} exceeds maximum of {MAX_CASES_PER_JOB} cases"
                )));
            }
            if self.total_cases >= MAX_TOTAL_CASES {
                return Err(ProtocolError::new(format!(
                    "Pipeline run exceeds maximum of {MAX_TOTAL_CASES} total cases"
                )));
            }
            let def_job = self
                .snapshot
                .definition_mut()
                .columns
                .get_mut(col_idx)
                .and_then(|col| col.jobs.get_mut(job_idx))
                .ok_or_else(|| ProtocolError::new(format!("Unknown job: {job_id:?}")))?;
            let new_case_idx = def_job.cases.len();
            def_job.cases.push(Case {
                id: case_id.to_owned(),
                title,
                steps: Vec::new(),
            });
            let job_state = self
                .snapshot
                .jobs_mut()
                .get_mut(job_id)
                .ok_or_else(|| ProtocolError::new(format!("Unknown job: {job_id:?}")))?;
            let mut row = Row::running(at_ms);
            row.attempt = attempt;
            job_state.cases.insert(
                case_id.to_owned(),
                CaseState {
                    row,
                    steps: BTreeMap::new(),
                },
            );
            self.case_locations.insert(case_key, new_case_idx);
            self.total_cases += 1;
        }
        self.snapshot.elapsed_ms = at_ms;
        Ok(())
    }

    pub(super) fn start_step(
        &mut self,
        job_id: &str,
        case_id: Option<&str>,
        step_id: &str,
        title: Option<String>,
        at_ms: u64,
        attempt: Option<u16>,
    ) -> Result<(), ProtocolError> {
        self.ensure_clock_non_decreasing(at_ms)?;
        validate_attempt(attempt)?;
        validate_identifier(step_id, "step")?;
        self.ensure_container_running(job_id, case_id)?;

        let scope = StepScope {
            job_id: job_id.to_owned(),
            case_id: case_id.map(str::to_owned),
        };
        // Steps inside the same job or case must not overlap.
        if self.running_steps.contains(&scope) {
            return Err(ProtocolError::new(format!(
                "Another step is already running inside {job_id:?}"
            )));
        }

        let existing_index = self.find_defined_step_index(&scope, step_id);

        if let Some((index, expected_title)) = existing_index {
            if let Some(provided) = title.as_deref()
                && provided != expected_title
            {
                return Err(ProtocolError::new(format!(
                    "Title for step {step_id:?} does not match definition"
                )));
            }
            let prior_kind = self
                .last_failure_kind
                .get(&(
                    job_id.to_owned(),
                    case_id.map(str::to_owned),
                    Some(step_id.to_owned()),
                ))
                .copied();
            let last_index = self.last_step_index.get(&scope).copied();
            let row = self.step_row_mut(job_id, case_id, step_id)?;
            let retrying_latest = row.status == Status::Failed && last_index == Some(index);
            if !retrying_latest && last_index.is_some_and(|previous| index <= previous) {
                return Err(ProtocolError::new(format!(
                    "Step {step_id:?} is out of defined order"
                )));
            }
            let is_retry = start_or_retry_row(row, attempt, at_ms, prior_kind, step_id)?;
            if is_retry {
                self.failures.retain(|failure| {
                    !(failure.job_id == job_id
                        && failure.case_id.as_deref() == case_id
                        && failure.step_id.as_deref() == Some(step_id))
                });
                self.last_failure_kind.remove(&(
                    job_id.to_owned(),
                    case_id.map(str::to_owned),
                    Some(step_id.to_owned()),
                ));
            }
            self.last_step_index.insert(scope.clone(), index);
            self.running_steps.insert(scope);
        } else {
            if attempt.is_some_and(|value| value > 1) {
                return Err(ProtocolError::new(format!(
                    "Cannot start new dynamic step {step_id:?} with retry attempt > 1"
                )));
            }
            let title = title.ok_or_else(|| {
                ProtocolError::new(format!("Dynamic step {step_id:?} requires a title"))
            })?;
            validate_label(step_id, &title)?;
            let new_index = self.append_dynamic_step(&scope, step_id, title)?;
            let steps_map = self.steps_map_mut(job_id, case_id)?;
            let mut row = Row::running(at_ms);
            row.attempt = attempt;
            steps_map.insert(step_id.to_owned(), row);
            self.step_locations
                .insert((scope.clone(), step_id.to_owned()), new_index);
            self.last_step_index.insert(scope.clone(), new_index);
            self.running_steps.insert(scope);
            self.total_steps += 1;
        }

        self.snapshot.elapsed_ms = at_ms;
        Ok(())
    }

    pub(super) fn finish_step(
        &mut self,
        params: StepFinishParams<'_>,
    ) -> Result<(), ProtocolError> {
        let StepFinishParams {
            job_id,
            case_id,
            step_id,
            status,
            at_ms,
            kind,
            reason,
        } = params;
        self.ensure_clock_non_decreasing(at_ms)?;
        validate_failure_kind(status, kind)?;
        validate_skip_reason(status, reason)?;
        self.ensure_container_running(job_id, case_id)?;

        let row = self.step_row_mut(job_id, case_id, step_id)?;
        complete_row(row, status, at_ms, reason, step_id)?;
        if status != TerminalStatus::Skipped {
            self.running_steps.remove(&StepScope {
                job_id: job_id.to_owned(),
                case_id: case_id.map(str::to_owned),
            });
        }
        if status == TerminalStatus::Failed {
            let resolved_kind = kind.unwrap_or(FailureKind::Execution);
            self.last_failure_kind.insert(
                (
                    job_id.to_owned(),
                    case_id.map(str::to_owned),
                    Some(step_id.to_owned()),
                ),
                resolved_kind,
            );
            self.record_failure(RecordedFailure {
                job_id: job_id.to_owned(),
                case_id: case_id.map(str::to_owned),
                step_id: Some(step_id.to_owned()),
                kind: resolved_kind,
            });
        }
        self.snapshot.elapsed_ms = at_ms;
        Ok(())
    }

    pub(super) fn finish_case(
        &mut self,
        job_id: &str,
        case_id: &str,
        status: TerminalStatus,
        at_ms: u64,
        kind: Option<FailureKind>,
        reason: Option<SkipReason>,
    ) -> Result<(), ProtocolError> {
        self.ensure_clock_non_decreasing(at_ms)?;
        validate_failure_kind(status, kind)?;
        validate_skip_reason(status, reason)?;
        let case_scope = StepScope {
            job_id: job_id.to_owned(),
            case_id: Some(case_id.to_owned()),
        };
        if self.running_steps.contains(&case_scope) {
            return Err(ProtocolError::new(format!(
                "Case {case_id:?} still has a running step"
            )));
        }
        let job = self
            .snapshot
            .jobs_mut()
            .get_mut(job_id)
            .ok_or_else(|| ProtocolError::new(format!("Unknown job: {job_id:?}")))?;
        if job.row.status != Status::Running {
            return Err(ProtocolError::new(format!(
                "Cannot finish case {case_id:?}: job {job_id:?} is not running"
            )));
        }
        let case = job
            .cases
            .get_mut(case_id)
            .ok_or_else(|| ProtocolError::new(format!("Unknown case {case_id:?} in {job_id:?}")))?;
        if status == TerminalStatus::Passed
            && case
                .steps
                .values()
                .any(|row| matches!(row.status, Status::Failed | Status::Cancelled))
        {
            return Err(ProtocolError::new(format!(
                "Case {case_id:?} cannot pass when it has failed or cancelled steps"
            )));
        }
        complete_row(&mut case.row, status, at_ms, reason, case_id)?;
        for step_row in case.steps.values_mut() {
            step_row.status.skip_if_pending();
        }
        if status == TerminalStatus::Failed {
            let resolved_kind = kind.unwrap_or(FailureKind::Execution);
            self.last_failure_kind.insert(
                (job_id.to_owned(), Some(case_id.to_owned()), None),
                resolved_kind,
            );
            let key = (job_id.to_owned(), case_id.to_owned());
            if !self.failed_cases.contains(&key) {
                self.record_failure(RecordedFailure {
                    job_id: job_id.to_owned(),
                    case_id: Some(case_id.to_owned()),
                    step_id: None,
                    kind: resolved_kind,
                });
            }
        }
        self.snapshot.elapsed_ms = at_ms;
        Ok(())
    }

    pub(super) fn finish_job(
        &mut self,
        job_id: &str,
        status: TerminalStatus,
        at_ms: u64,
        kind: Option<FailureKind>,
        reason: Option<SkipReason>,
    ) -> Result<(), ProtocolError> {
        self.ensure_clock_non_decreasing(at_ms)?;
        validate_failure_kind(status, kind)?;
        validate_skip_reason(status, reason)?;
        let job_scope = StepScope {
            job_id: job_id.to_owned(),
            case_id: None,
        };
        let has_running_direct_step = self.running_steps.contains(&job_scope);
        let job = self
            .snapshot
            .jobs_mut()
            .get_mut(job_id)
            .ok_or_else(|| ProtocolError::new(format!("Unknown job: {job_id:?}")))?;
        let has_running_child = has_running_direct_step
            || job
                .cases
                .values()
                .any(|case| case.row.status == Status::Running);
        if has_running_child {
            return Err(ProtocolError::new(format!(
                "Job {job_id:?} still has running steps or cases"
            )));
        }
        let has_unsuccessful_child = job
            .steps
            .values()
            .any(|row| matches!(row.status, Status::Failed | Status::Cancelled))
            || job
                .cases
                .values()
                .any(|case| matches!(case.row.status, Status::Failed | Status::Cancelled));
        if status == TerminalStatus::Passed && has_unsuccessful_child {
            return Err(ProtocolError::new(format!(
                "Job {job_id:?} cannot pass when it has failed or cancelled steps or cases"
            )));
        }
        complete_row(&mut job.row, status, at_ms, reason, job_id)?;
        let inherited_reason = (status == TerminalStatus::Skipped)
            .then_some(reason)
            .flatten();
        for step_row in job.steps.values_mut() {
            if step_row.status == Status::Pending {
                step_row.status = Status::Skipped;
                step_row.skip_reason = inherited_reason;
            }
        }
        for case in job.cases.values_mut() {
            if case.row.status == Status::Pending {
                case.row.status = Status::Skipped;
                case.row.skip_reason = inherited_reason;
            }
            for step_row in case.steps.values_mut() {
                if step_row.status == Status::Pending {
                    step_row.status = Status::Skipped;
                    step_row.skip_reason = inherited_reason;
                }
            }
        }
        if status == TerminalStatus::Failed {
            let resolved_kind = kind.unwrap_or(FailureKind::Execution);
            self.last_failure_kind
                .insert((job_id.to_owned(), None, None), resolved_kind);
            if !self.failed_jobs.contains(job_id) {
                self.record_failure(RecordedFailure {
                    job_id: job_id.to_owned(),
                    case_id: None,
                    step_id: None,
                    kind: resolved_kind,
                });
            }
        }
        self.snapshot.elapsed_ms = at_ms;
        Ok(())
    }

    pub(super) fn add_attachment(
        &mut self,
        job_id: &str,
        case_id: Option<&str>,
        step_id: Option<&str>,
        attachment: Attachment,
        at_ms: u64,
    ) -> Result<(), ProtocolError> {
        self.ensure_clock_non_decreasing(at_ms)?;
        validate_attachment(&attachment)?;
        let target_exists = match case_id {
            Some(case_id) => self.snapshot.case_row(job_id, case_id, step_id).is_some(),
            None => self.snapshot.row(job_id, step_id).is_some(),
        };
        if !target_exists {
            return Err(ProtocolError::new(format!(
                "Cannot attach evidence to unknown target {job_id:?}"
            )));
        }
        if self.snapshot.attachments().len() >= MAX_TOTAL_ATTACHMENTS {
            return Err(ProtocolError::new(format!(
                "Pipeline run exceeds maximum of {MAX_TOTAL_ATTACHMENTS} attachments"
            )));
        }
        let existing_for_item = self
            .snapshot
            .attachments_for(job_id, case_id, step_id)
            .count();
        if existing_for_item >= MAX_ATTACHMENTS_PER_ITEM {
            return Err(ProtocolError::new(format!(
                "Target {job_id:?} exceeds maximum of {MAX_ATTACHMENTS_PER_ITEM} attachments"
            )));
        }
        self.snapshot.attachments_mut().push(AttachmentRecord {
            job_id: job_id.to_owned(),
            case_id: case_id.map(str::to_owned),
            step_id: step_id.map(str::to_owned),
            attachment,
        });
        self.snapshot.elapsed_ms = at_ms;
        Ok(())
    }

    pub(super) fn finish_run(
        &mut self,
        outcome: RunOutcome,
        elapsed_ms: u64,
    ) -> Result<(), ProtocolError> {
        self.ensure_clock_non_decreasing(elapsed_ms)?;
        if self
            .snapshot
            .jobs()
            .values()
            .any(|job| job.row.status == Status::Running)
        {
            return Err(ProtocolError::new(
                "Cannot finish run while jobs are still running",
            ));
        }
        if outcome == RunOutcome::Passed
            && self
                .snapshot
                .jobs()
                .values()
                .any(|job| matches!(job.row.status, Status::Failed | Status::Cancelled))
        {
            return Err(ProtocolError::new(
                "Run cannot pass when any job has failed or was cancelled",
            ));
        }
        for job in self.snapshot.jobs_mut().values_mut() {
            job.row.status.skip_if_pending();
            for step_row in job.steps.values_mut() {
                step_row.status.skip_if_pending();
            }
            for case in job.cases.values_mut() {
                case.row.status.skip_if_pending();
                for step_row in case.steps.values_mut() {
                    step_row.status.skip_if_pending();
                }
            }
        }
        self.snapshot.elapsed_ms = elapsed_ms;
        self.snapshot.status = outcome.into();
        Ok(())
    }

    fn ensure_container_running(
        &self,
        job_id: &str,
        case_id: Option<&str>,
    ) -> Result<(), ProtocolError> {
        let job = self
            .snapshot
            .jobs()
            .get(job_id)
            .ok_or_else(|| ProtocolError::new(format!("Unknown job: {job_id:?}")))?;
        if job.row.status != Status::Running {
            return Err(ProtocolError::new(format!("Job {job_id:?} is not running")));
        }
        if let Some(case_id) = case_id {
            let case = job.cases.get(case_id).ok_or_else(|| {
                ProtocolError::new(format!("Unknown case {case_id:?} in {job_id:?}"))
            })?;
            if case.row.status != Status::Running {
                return Err(ProtocolError::new(format!(
                    "Case {case_id:?} in {job_id:?} is not running"
                )));
            }
        }
        Ok(())
    }

    fn find_defined_step_index(&self, scope: &StepScope, step_id: &str) -> Option<(usize, &str)> {
        let &step_idx = self
            .step_locations
            .get(&(scope.clone(), step_id.to_owned()))?;
        let &(col_idx, job_idx) = self.job_locations.get(&scope.job_id)?;
        let job = self
            .snapshot
            .definition()
            .columns
            .get(col_idx)?
            .jobs
            .get(job_idx)?;
        let step = match scope.case_id.as_deref() {
            Some(case_id) => {
                let &case_idx = self
                    .case_locations
                    .get(&(scope.job_id.clone(), case_id.to_owned()))?;
                job.cases.get(case_idx)?.steps.get(step_idx)?
            }
            None => job.steps.get(step_idx)?,
        };
        Some((step_idx, step.title.as_str()))
    }

    fn append_dynamic_step(
        &mut self,
        scope: &StepScope,
        step_id: &str,
        title: String,
    ) -> Result<usize, ProtocolError> {
        if self.total_steps >= MAX_TOTAL_STEPS {
            return Err(ProtocolError::new(format!(
                "Pipeline run exceeds maximum of {MAX_TOTAL_STEPS} total steps"
            )));
        }
        let &(col_idx, job_idx) = self
            .job_locations
            .get(&scope.job_id)
            .ok_or_else(|| ProtocolError::new(format!("Unknown job: {:?}", scope.job_id)))?;
        let case_idx = match scope.case_id.as_deref() {
            Some(case_id) => Some(
                *self
                    .case_locations
                    .get(&(scope.job_id.clone(), case_id.to_owned()))
                    .ok_or_else(|| {
                        ProtocolError::new(format!(
                            "Unknown case {case_id:?} in {:?}",
                            scope.job_id
                        ))
                    })?,
            ),
            None => None,
        };
        let job = self
            .snapshot
            .definition_mut()
            .columns
            .get_mut(col_idx)
            .and_then(|col| col.jobs.get_mut(job_idx))
            .ok_or_else(|| ProtocolError::new(format!("Unknown job: {:?}", scope.job_id)))?;
        let steps = match case_idx {
            Some(idx) => {
                let case = job.cases.get_mut(idx).ok_or_else(|| {
                    ProtocolError::new(format!(
                        "Unknown case {:?} in {:?}",
                        scope.case_id, scope.job_id
                    ))
                })?;
                &mut case.steps
            }
            None => &mut job.steps,
        };
        if steps.len() >= MAX_STEPS_PER_CONTAINER {
            let container = scope.case_id.as_deref().unwrap_or(scope.job_id.as_str());
            return Err(ProtocolError::new(format!(
                "Container {container:?} exceeds maximum of {MAX_STEPS_PER_CONTAINER} steps"
            )));
        }
        let index = steps.len();
        steps.push(Step {
            id: step_id.to_owned(),
            title,
        });
        Ok(index)
    }

    fn steps_map_mut(
        &mut self,
        job_id: &str,
        case_id: Option<&str>,
    ) -> Result<&mut BTreeMap<String, Row>, ProtocolError> {
        let job = self
            .snapshot
            .jobs_mut()
            .get_mut(job_id)
            .ok_or_else(|| ProtocolError::new(format!("Unknown job: {job_id:?}")))?;
        match case_id {
            Some(case_id) => Ok(&mut job
                .cases
                .get_mut(case_id)
                .ok_or_else(|| {
                    ProtocolError::new(format!("Unknown case {case_id:?} in {job_id:?}"))
                })?
                .steps),
            None => Ok(&mut job.steps),
        }
    }

    fn step_row_mut(
        &mut self,
        job_id: &str,
        case_id: Option<&str>,
        step_id: &str,
    ) -> Result<&mut Row, ProtocolError> {
        self.steps_map_mut(job_id, case_id)?
            .get_mut(step_id)
            .ok_or_else(|| ProtocolError::new(format!("Unknown step: {step_id:?}")))
    }
}

fn validate_identifier(id: &str, kind: &str) -> Result<(), ProtocolError> {
    if !valid_id(id) || id.len() > MAX_ID_BYTES {
        return Err(ProtocolError::new(format!("Invalid {kind} ID: {id:?}")));
    }
    Ok(())
}

fn validate_failure_kind(
    status: TerminalStatus,
    kind: Option<FailureKind>,
) -> Result<(), ProtocolError> {
    if status != TerminalStatus::Failed && kind.is_some() {
        return Err(ProtocolError::new(
            "FailureKind is only valid when status is failed",
        ));
    }
    Ok(())
}

fn validate_skip_reason(
    status: TerminalStatus,
    reason: Option<SkipReason>,
) -> Result<(), ProtocolError> {
    if status != TerminalStatus::Skipped && reason.is_some() {
        return Err(ProtocolError::new(
            "SkipReason is only valid when status is skipped",
        ));
    }
    Ok(())
}

fn validate_attempt(attempt: Option<u16>) -> Result<(), ProtocolError> {
    let max_attempt = u16::try_from(MAX_RETRIES_PER_ITEM + 1).unwrap_or(u16::MAX);
    match attempt {
        None => Ok(()),
        Some(0) => Err(ProtocolError::new("Attempt numbers must be at least 1")),
        Some(value) if value > max_attempt => Err(ProtocolError::new(format!(
            "Attempt {value} exceeds maximum of {MAX_RETRIES_PER_ITEM} retries"
        ))),
        Some(_) => Ok(()),
    }
}

/// Starts a pending row or retries a failed row, returning `true` when transitioning into a retry.
fn start_or_retry_row(
    row: &mut Row,
    attempt: Option<u16>,
    at_ms: u64,
    prior_kind: Option<FailureKind>,
    id: &str,
) -> Result<bool, ProtocolError> {
    match row.status {
        Status::Pending => {
            if attempt.is_some_and(|value| value > 1) {
                return Err(ProtocolError::new(format!(
                    "Initial start of {id:?} cannot use retry attempt > 1"
                )));
            }
            *row = Row::running(at_ms);
            row.attempt = attempt;
            Ok(false)
        }
        Status::Failed => {
            let current = row.current_attempt();
            let expected_next = current
                .checked_add(1)
                .ok_or_else(|| ProtocolError::new(format!("Attempt counter overflow on {id:?}")))?;
            if attempt != Some(expected_next) {
                return Err(ProtocolError::new(format!(
                    "Retry of {id:?} must specify attempt {expected_next}"
                )));
            }
            if row.attempts.len() >= MAX_RETRIES_PER_ITEM {
                return Err(ProtocolError::new(format!(
                    "{id:?} exceeds maximum of {MAX_RETRIES_PER_ITEM} retries"
                )));
            }
            let started_ms = row
                .started_ms
                .ok_or_else(|| ProtocolError::new(format!("Missing started_ms on {id:?}")))?;
            let duration_ms = row
                .duration_ms
                .ok_or_else(|| ProtocolError::new(format!("Missing duration_ms on {id:?}")))?;
            let prev_end = started_ms.checked_add(duration_ms).ok_or_else(|| {
                ProtocolError::new(format!("Previous attempt timing overflow on {id:?}"))
            })?;
            if at_ms < prev_end {
                return Err(ProtocolError::new(format!(
                    "Retry of {id:?} starts before its previous attempt finished"
                )));
            }
            row.attempts.push(AttemptRecord {
                attempt: current,
                status: Status::Failed,
                started_ms,
                duration_ms,
                kind: prior_kind,
            });
            row.status = Status::Running;
            row.started_ms = Some(at_ms);
            row.duration_ms = None;
            row.attempt = Some(expected_next);
            row.skip_reason = None;
            Ok(true)
        }
        _ => Err(ProtocolError::new(format!(
            "{id:?} has already been started or finished"
        ))),
    }
}

fn complete_row(
    row: &mut Row,
    status: TerminalStatus,
    at_ms: u64,
    reason: Option<SkipReason>,
    id: &str,
) -> Result<(), ProtocolError> {
    match status {
        TerminalStatus::Skipped => {
            if row.status != Status::Pending {
                return Err(ProtocolError::new(format!(
                    "Only a pending row can be marked skipped ({id:?})"
                )));
            }
            row.status = Status::Skipped;
            row.skip_reason = reason;
            Ok(())
        }
        TerminalStatus::Passed | TerminalStatus::Failed | TerminalStatus::Cancelled => {
            if row.status != Status::Running {
                return Err(ProtocolError::new(format!(
                    "Cannot finish {id:?} because it is not running"
                )));
            }
            let started = row
                .started_ms
                .ok_or_else(|| ProtocolError::new(format!("Missing started_ms on {id:?}")))?;
            if at_ms < started {
                return Err(ProtocolError::new(format!(
                    "Finish timestamp precedes start timestamp on {id:?}"
                )));
            }
            row.status = status.into();
            row.duration_ms = Some(at_ms - started);
            Ok(())
        }
    }
}
