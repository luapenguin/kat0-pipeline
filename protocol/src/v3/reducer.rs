// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    error::Error,
    fmt,
};

use crate::{
    limits::{
        MAX_ATTACHMENTS_PER_ITEM, MAX_CASES_PER_JOB, MAX_COLUMNS, MAX_DYNAMIC_EXPANSIONS_PER_RUN,
        MAX_ID_BYTES, MAX_JOBS, MAX_PREFLIGHT_SUMMARY_FAILURES, MAX_RECORDED_FAILURES,
        MAX_RETRIES_PER_ITEM, MAX_STEPS_PER_CONTAINER, MAX_TITLE_BYTES, MAX_TOTAL_ATTACHMENTS,
        MAX_TOTAL_CASES, MAX_TOTAL_STEPS,
    },
    model::{
        Attachment, AttachmentRecord, AttemptRecord, Case, CaseState, Column, DefinitionError,
        FailureKind, Job, JobOrigin, JobState, PREFLIGHT_SUMMARY_SCHEMA_VERSION, PreflightFailure,
        PreflightSummary, Row, SkipReason, Snapshot, Status, Step, valid_id, valid_sha256_hex,
    },
    v2::{WireError, validate_attachment, validate_label, validate_snapshot},
};

use super::event::{Event, RunOutcome, SCHEMA_VERSION, TerminalStatus};

/// Error returned when decoding or applying an invalid NDJSON v3 event transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolError(String);

impl ProtocolError {
    pub(super) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for ProtocolError {}

impl From<DefinitionError> for ProtocolError {
    fn from(error: DefinitionError) -> Self {
        Self(error.to_string())
    }
}

impl From<WireError> for ProtocolError {
    fn from(error: WireError) -> Self {
        Self(error.to_string())
    }
}

impl From<serde_json::Error> for ProtocolError {
    fn from(error: serde_json::Error) -> Self {
        Self(error.to_string())
    }
}

/// Typed failure entry recorded by [`RunState`] as failed transitions arrive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedFailure {
    /// Failing job identifier.
    pub job_id: String,
    /// Optional failing case identifier.
    pub case_id: Option<String>,
    /// Optional failing step identifier.
    pub step_id: Option<String>,
    /// Typed failure category.
    pub kind: FailureKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct StepScope {
    job_id: String,
    case_id: Option<String>,
}

type FailureTarget = (String, Option<String>, Option<String>);

/// Pure in-memory reducer that validates and applies NDJSON v3 events into a [`Snapshot`].
pub struct RunState {
    snapshot: Snapshot,
    workers: u16,
    failures: Vec<RecordedFailure>,
    failed_jobs: HashSet<String>,
    failed_cases: HashSet<(String, String)>,
    last_failure_kind: HashMap<FailureTarget, FailureKind>,
    job_locations: HashMap<String, (usize, usize)>,
    case_locations: HashMap<(String, String), usize>,
    step_locations: HashMap<(StepScope, String), usize>,
    running_steps: HashSet<StepScope>,
    last_step_index: HashMap<StepScope, usize>,
    total_cases: usize,
    total_steps: usize,
    dynamic_expansions: usize,
}

impl RunState {
    /// Starts a new state machine from the required initial [`Event::RunStarted`] event.
    pub fn start(event: Event) -> Result<Self, ProtocolError> {
        let Event::RunStarted {
            schema_version,
            definition,
            workers,
        } = event
        else {
            return Err(ProtocolError::new(
                "NDJSON v3 stream must start with a run_started event",
            ));
        };
        if schema_version != SCHEMA_VERSION {
            return Err(ProtocolError::new(format!(
                "Expected NDJSON protocol v{SCHEMA_VERSION}, got v{schema_version}"
            )));
        }
        let workers = match workers {
            None => 1,
            Some(0) => {
                return Err(ProtocolError::new("Worker count must be at least 1"));
            }
            Some(count) => count,
        };
        let snapshot = Snapshot::new(definition)?;
        validate_snapshot(&snapshot)?;

        let mut job_locations = HashMap::new();
        let mut case_locations = HashMap::new();
        let mut step_locations = HashMap::new();
        let mut total_cases = 0usize;
        let mut total_steps = 0usize;
        for (col_idx, column) in snapshot.definition().columns.iter().enumerate() {
            for (job_idx, job) in column.jobs.iter().enumerate() {
                job_locations.insert(job.id.clone(), (col_idx, job_idx));
                let job_scope = StepScope {
                    job_id: job.id.clone(),
                    case_id: None,
                };
                for (step_idx, step) in job.steps.iter().enumerate() {
                    step_locations.insert((job_scope.clone(), step.id.clone()), step_idx);
                }
                total_steps += job.steps.len();
                total_cases += job.cases.len();
                for (case_idx, case) in job.cases.iter().enumerate() {
                    case_locations.insert((job.id.clone(), case.id.clone()), case_idx);
                    let case_scope = StepScope {
                        job_id: job.id.clone(),
                        case_id: Some(case.id.clone()),
                    };
                    for (step_idx, step) in case.steps.iter().enumerate() {
                        step_locations.insert((case_scope.clone(), step.id.clone()), step_idx);
                    }
                    total_steps += case.steps.len();
                }
            }
        }

        Ok(Self {
            snapshot,
            workers,
            failures: Vec::new(),
            failed_jobs: HashSet::new(),
            failed_cases: HashSet::new(),
            last_failure_kind: HashMap::new(),
            job_locations,
            case_locations,
            step_locations,
            running_steps: HashSet::new(),
            last_step_index: HashMap::new(),
            total_cases,
            total_steps,
            dynamic_expansions: 0,
        })
    }

    /// Returns a reference to the current [`Snapshot`].
    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    /// Validates and attaches redacted actionable [`crate::model::DiagnosticHint`] entries to the
    /// underlying [`Snapshot`] so live SSE, `snapshot.json`, `--json`, and offline HTML share them.
    pub fn attach_diagnostics(
        &mut self,
        diagnostics: Vec<crate::model::DiagnosticHint>,
    ) -> Result<(), ProtocolError> {
        self.snapshot
            .set_diagnostics(diagnostics)
            .map_err(|err| ProtocolError::new(err.to_string()))
    }

    /// Consumes this state machine and returns the final [`Snapshot`].
    pub fn into_snapshot(self) -> Snapshot {
        self.snapshot
    }

    /// Returns the concurrency hint reported by `run_started` (`>= 1`).
    pub fn workers(&self) -> u16 {
        self.workers
    }

    /// Returns all typed failures recorded so far in arrival order.
    pub fn failures(&self) -> &[RecordedFailure] {
        &self.failures
    }

    /// Returns `true` once the run has reached a terminal status.
    pub fn is_finished(&self) -> bool {
        self.snapshot.status.is_terminal()
    }

    /// Builds a compact, bounded [`PreflightSummary`] suitable for `--json` output and AI agents.
    pub fn preflight_summary(
        &self,
        rerun_command: Option<String>,
        snapshot_path: Option<String>,
        report_path: Option<String>,
    ) -> PreflightSummary {
        let summary = self.snapshot.summary();

        // Track which jobs and (job, case) pairs already have a more specific failure recorded
        // so the summary surfaces exact failing steps without redundant parent entries.
        let mut jobs_with_specific: HashSet<&str> = HashSet::new();
        let mut cases_with_step: HashSet<(&str, &str)> = HashSet::new();
        for entry in &self.failures {
            if entry.case_id.is_some() || entry.step_id.is_some() {
                jobs_with_specific.insert(entry.job_id.as_str());
            }
            if let (Some(case_id), Some(_)) = (entry.case_id.as_deref(), entry.step_id.as_deref()) {
                cases_with_step.insert((entry.job_id.as_str(), case_id));
            }
        }

        let mut seen: HashSet<(String, Option<String>, Option<String>)> = HashSet::new();
        let mut all_failures: Vec<PreflightFailure> = Vec::new();

        for entry in &self.failures {
            if entry.case_id.is_none()
                && entry.step_id.is_none()
                && jobs_with_specific.contains(entry.job_id.as_str())
            {
                continue;
            }
            if let Some(case_id) = entry.case_id.as_deref()
                && entry.step_id.is_none()
                && cases_with_step.contains(&(entry.job_id.as_str(), case_id))
            {
                continue;
            }
            let key = (
                entry.job_id.clone(),
                entry.case_id.clone(),
                entry.step_id.clone(),
            );
            if !seen.insert(key) {
                continue;
            }
            all_failures.push(self.build_preflight_failure(
                &entry.job_id,
                entry.case_id.as_deref(),
                entry.step_id.as_deref(),
                entry.kind,
            ));
        }

        // Fallback: include any failed job present in the snapshot that had no recorded failure.
        for job in self.snapshot.definition().jobs() {
            if self.snapshot.job_status(&job.id) == Some(Status::Failed)
                && !all_failures.iter().any(|f| f.job_id == job.id)
            {
                all_failures.push(self.build_preflight_failure(
                    &job.id,
                    None,
                    None,
                    FailureKind::Execution,
                ));
            }
        }

        let total_failures = all_failures.len();
        let failures_truncated = total_failures.saturating_sub(MAX_PREFLIGHT_SUMMARY_FAILURES);
        all_failures.truncate(MAX_PREFLIGHT_SUMMARY_FAILURES);

        let mut jobs_total = 0usize;
        let mut jobs_passed = 0usize;
        let mut jobs_failed = 0usize;
        let mut jobs_skipped = 0usize;
        let mut jobs_cancelled = 0usize;
        for job in self.snapshot.definition().jobs() {
            jobs_total += 1;
            match self.snapshot.job_status(&job.id) {
                Some(Status::Passed) => jobs_passed += 1,
                Some(Status::Failed) => jobs_failed += 1,
                Some(Status::Skipped) => jobs_skipped += 1,
                Some(Status::Cancelled) => jobs_cancelled += 1,
                _ => {}
            }
        }

        PreflightSummary {
            schema_version: PREFLIGHT_SUMMARY_SCHEMA_VERSION,
            title: self.snapshot.definition().title.clone(),
            status: self.snapshot.status,
            elapsed_ms: self.snapshot.elapsed_ms,
            jobs_total,
            jobs_passed,
            jobs_failed,
            jobs_skipped,
            jobs_cancelled,
            cases_total: summary.cases_total,
            cases_passed: summary.cases_passed,
            cases_failed: summary.cases_failed,
            cases_skipped: summary.cases_skipped,
            cases_flaky: summary.cases_flaky,
            failures: all_failures,
            failures_truncated,
            diagnostics: self.snapshot.diagnostics().to_vec(),
            rerun_command,
            snapshot_path,
            report_path,
        }
    }

    fn build_preflight_failure(
        &self,
        job_id: &str,
        case_id: Option<&str>,
        step_id: Option<&str>,
        kind: FailureKind,
    ) -> PreflightFailure {
        let job_def = self
            .snapshot
            .definition()
            .jobs()
            .find(|job| job.id == job_id);
        let job_title = job_def
            .map(|job| job.title.clone())
            .unwrap_or_else(|| job_id.to_owned());
        let case_def = case_id
            .and_then(|cid| job_def.and_then(|job| job.cases.iter().find(|case| case.id == cid)));
        let case_title = case_id.map(|cid| {
            case_def
                .map(|case| case.title.clone())
                .unwrap_or_else(|| cid.to_owned())
        });
        let step_title = step_id.map(|sid| {
            let found = match case_def {
                Some(case) => case.steps.iter().find(|step| step.id == sid),
                None => job_def.and_then(|job| job.steps.iter().find(|step| step.id == sid)),
            };
            found
                .map(|step| step.title.clone())
                .unwrap_or_else(|| sid.to_owned())
        });
        let duration_ms = match (case_id, step_id) {
            (Some(cid), sid) => self
                .snapshot
                .case_row(job_id, cid, sid)
                .and_then(|row| row.duration_ms),
            (None, sid) => self
                .snapshot
                .row(job_id, sid)
                .and_then(|row| row.duration_ms),
        };
        PreflightFailure {
            job_id: job_id.to_owned(),
            job_title,
            case_id: case_id.map(str::to_owned),
            case_title,
            step_id: step_id.map(str::to_owned),
            step_title,
            kind,
            duration_ms,
        }
    }

    /// Validates and applies a single NDJSON v3 [`Event`], returning the updated [`Snapshot`].
    pub fn apply(&mut self, event: Event) -> Result<&Snapshot, ProtocolError> {
        if self.is_finished() {
            return Err(ProtocolError::new(
                "Events are not accepted after the run has finished",
            ));
        }
        match event {
            Event::RunStarted { .. } => {
                return Err(ProtocolError::new(
                    "run_started may only appear once at the beginning of the stream",
                ));
            }
            Event::JobStarted {
                job_id,
                at_ms,
                attempt,
            } => self.start_job(&job_id, at_ms, attempt)?,
            Event::CaseStarted {
                job_id,
                case_id,
                title,
                at_ms,
                attempt,
            } => self.start_case(&job_id, &case_id, title, at_ms, attempt)?,
            Event::StepStarted {
                job_id,
                case_id,
                step_id,
                title,
                at_ms,
                attempt,
            } => self.start_step(&job_id, case_id.as_deref(), &step_id, title, at_ms, attempt)?,
            Event::StepFinished {
                job_id,
                case_id,
                step_id,
                status,
                at_ms,
                kind,
                reason,
            } => self.finish_step(
                &job_id,
                case_id.as_deref(),
                &step_id,
                status,
                at_ms,
                kind,
                reason,
            )?,
            Event::CaseFinished {
                job_id,
                case_id,
                status,
                at_ms,
                kind,
                reason,
            } => self.finish_case(&job_id, &case_id, status, at_ms, kind, reason)?,
            Event::JobFinished {
                job_id,
                status,
                at_ms,
                kind,
                reason,
            } => self.finish_job(&job_id, status, at_ms, kind, reason)?,
            Event::Tick { elapsed_ms } => {
                self.advance_clock(elapsed_ms)?;
            }
            Event::AttachmentAdded {
                job_id,
                case_id,
                step_id,
                label,
                mime_type,
                path,
                at_ms,
            } => self.add_attachment(
                &job_id,
                case_id.as_deref(),
                step_id.as_deref(),
                Attachment {
                    label,
                    mime_type,
                    path,
                },
                at_ms,
            )?,
            Event::GraphExpanded {
                parent_job_id,
                payload_sha256,
                added_columns,
                added_jobs,
            } => self.apply_graph_expanded(
                &parent_job_id,
                &payload_sha256,
                added_columns,
                added_jobs,
            )?,
            Event::RunFinished { status, elapsed_ms } => self.finish_run(status, elapsed_ms)?,
        }
        Ok(&self.snapshot)
    }

    /// Marks any remaining active rows as failed and pending rows as skipped when the
    /// producer exits without sending `run_finished`. Idempotent once terminal.
    pub fn finalize_aborted(&mut self, elapsed_ms: u64) -> &Snapshot {
        self.finalize_incomplete(elapsed_ms, Status::Failed, true)
    }

    /// Marks any remaining active rows as cancelled and pending rows as skipped when the
    /// run is cancelled before sending `run_finished`. Idempotent once terminal.
    pub fn finalize_cancelled(&mut self, elapsed_ms: u64) -> &Snapshot {
        self.finalize_incomplete(elapsed_ms, Status::Cancelled, false)
    }

    fn finalize_incomplete(
        &mut self,
        elapsed_ms: u64,
        active_terminal: Status,
        record_as_failures: bool,
    ) -> &Snapshot {
        if self.is_finished() {
            return &self.snapshot;
        }
        let elapsed = elapsed_ms.max(self.snapshot.elapsed_ms);
        self.snapshot.elapsed_ms = elapsed;
        self.snapshot.status = active_terminal;
        self.running_steps.clear();

        let job_ids: Vec<String> = self
            .snapshot
            .definition()
            .jobs()
            .map(|job| job.id.clone())
            .collect();
        let mut aborted_failures = Vec::new();
        for job_id in job_ids {
            let Some(job) = self.snapshot.jobs_mut().get_mut(&job_id) else {
                continue;
            };
            let mut recorded_inside_job = false;
            for (step_id, row) in &mut job.steps {
                if terminate_row(row, elapsed, active_terminal) {
                    recorded_inside_job = true;
                    aborted_failures.push(RecordedFailure {
                        job_id: job_id.clone(),
                        case_id: None,
                        step_id: Some(step_id.clone()),
                        kind: FailureKind::Execution,
                    });
                }
            }
            for (case_id, case_state) in &mut job.cases {
                let mut recorded_inside_case = false;
                for (step_id, row) in &mut case_state.steps {
                    if terminate_row(row, elapsed, active_terminal) {
                        recorded_inside_case = true;
                        recorded_inside_job = true;
                        aborted_failures.push(RecordedFailure {
                            job_id: job_id.clone(),
                            case_id: Some(case_id.clone()),
                            step_id: Some(step_id.clone()),
                            kind: FailureKind::Execution,
                        });
                    }
                }
                if terminate_row(&mut case_state.row, elapsed, active_terminal)
                    && !recorded_inside_case
                {
                    recorded_inside_job = true;
                    aborted_failures.push(RecordedFailure {
                        job_id: job_id.clone(),
                        case_id: Some(case_id.clone()),
                        step_id: None,
                        kind: FailureKind::Execution,
                    });
                }
            }
            if terminate_row(&mut job.row, elapsed, active_terminal) && !recorded_inside_job {
                aborted_failures.push(RecordedFailure {
                    job_id,
                    case_id: None,
                    step_id: None,
                    kind: FailureKind::Execution,
                });
            }
        }
        if record_as_failures {
            for failure in aborted_failures {
                self.record_failure(failure);
            }
        }
        &self.snapshot
    }

    fn record_failure(&mut self, failure: RecordedFailure) {
        self.failed_jobs.insert(failure.job_id.clone());
        if let Some(case_id) = &failure.case_id {
            self.failed_cases
                .insert((failure.job_id.clone(), case_id.clone()));
        }
        if self.failures.len() < MAX_RECORDED_FAILURES {
            self.failures.push(failure);
        }
    }

    fn advance_clock(&mut self, next_ms: u64) -> Result<(), ProtocolError> {
        if next_ms < self.snapshot.elapsed_ms {
            return Err(ProtocolError::new(format!(
                "Clock moved backwards from {} ms to {next_ms} ms",
                self.snapshot.elapsed_ms
            )));
        }
        self.snapshot.elapsed_ms = next_ms;
        Ok(())
    }

    fn start_job(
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
        for dependency in &self.snapshot.definition().columns[col_idx].jobs[job_idx].dependencies {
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

    fn start_case(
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
                let expected_title = self.snapshot.definition().columns[col_idx].jobs[job_idx]
                    .cases[case_idx]
                    .title
                    .as_str();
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
            let job_case_count = self.snapshot.definition().columns[col_idx].jobs[job_idx]
                .cases
                .len();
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
            let def_job = &mut self.snapshot.definition_mut().columns[col_idx].jobs[job_idx];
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

    fn start_step(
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

    #[allow(clippy::too_many_arguments)]
    fn finish_step(
        &mut self,
        job_id: &str,
        case_id: Option<&str>,
        step_id: &str,
        status: TerminalStatus,
        at_ms: u64,
        kind: Option<FailureKind>,
        reason: Option<SkipReason>,
    ) -> Result<(), ProtocolError> {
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

    fn finish_case(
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

    fn finish_job(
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

    fn add_attachment(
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

    fn apply_graph_expanded(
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

        let validate_job_entry = |job: &Job,
                                  existing: &HashMap<String, (usize, usize)>,
                                  seen: &mut HashSet<String>,
                                  cases_acc: &mut usize,
                                  steps_acc: &mut usize|
         -> Result<(), ProtocolError> {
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
            if job.origin != expected_origin {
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
        };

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
                validate_job_entry(
                    job,
                    &self.job_locations,
                    &mut seen_new_ids,
                    &mut added_case_count,
                    &mut added_step_count,
                )?;
                added_job_count += 1;
            }
        }
        for job in &added_jobs {
            validate_job_entry(
                job,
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

    fn finish_run(&mut self, outcome: RunOutcome, elapsed_ms: u64) -> Result<(), ProtocolError> {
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

    fn ensure_clock_non_decreasing(&self, at_ms: u64) -> Result<(), ProtocolError> {
        if at_ms < self.snapshot.elapsed_ms {
            return Err(ProtocolError::new(format!(
                "Clock moved backwards from {} ms to {at_ms} ms",
                self.snapshot.elapsed_ms
            )));
        }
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
        let job = &self.snapshot.definition().columns[col_idx].jobs[job_idx];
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
        let job = &mut self.snapshot.definition_mut().columns[col_idx].jobs[job_idx];
        let steps = match case_idx {
            Some(idx) => &mut job.cases[idx].steps,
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

/// Returns true when a running row transitioned to `active_terminal`.
fn terminate_row(row: &mut Row, elapsed_ms: u64, active_terminal: Status) -> bool {
    match row.status {
        Status::Running => {
            row.status = active_terminal;
            row.duration_ms = row.started_ms.map(|start| elapsed_ms.saturating_sub(start));
            true
        }
        Status::Pending => {
            row.status = Status::Skipped;
            false
        }
        Status::Passed | Status::Failed | Status::Skipped | Status::Cancelled => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        limits::{MAX_EVENT_LINE_BYTES, MAX_RUN_STARTED_LINE_BYTES},
        model::{Column, Definition, Job},
        v2::validate_snapshot,
        v3::{decode_line, encode_line},
    };

    const FIXTURE_V3: &str = include_str!("../../fixtures/web_regression_v3.ndjson");

    fn replay(ndjson: &str) -> RunState {
        let mut lines = ndjson.lines().filter(|line| !line.trim().is_empty());
        let first = decode_line(lines.next().expect("run_started line")).unwrap();
        let mut state = RunState::start(first).unwrap();
        validate_snapshot(state.snapshot()).unwrap();
        for line in lines {
            let event = decode_line(line).unwrap();
            let round_tripped = decode_line(&encode_line(&event).unwrap()).unwrap();
            assert_eq!(event, round_tripped);
            let snapshot = state.apply(event).unwrap();
            validate_snapshot(snapshot).unwrap();
        }
        state
    }

    #[test]
    fn replays_canonical_v3_fixture_with_nested_cases_dynamic_steps_and_cleanup() {
        let state = replay(FIXTURE_V3);
        assert!(state.is_finished());
        assert_eq!(state.workers(), 1);
        let snapshot = state.snapshot();
        assert_eq!(snapshot.status, Status::Failed);
        assert_eq!(snapshot.elapsed_ms, 6_400);
        assert_eq!(snapshot.definition().test_case_count(), 3);

        // Prepare and functionality passed; errors-recovery failed with cleanup step passed.
        assert_eq!(snapshot.job_status("prepare-env"), Some(Status::Passed));
        assert_eq!(snapshot.job_status("functionality"), Some(Status::Passed));
        assert_eq!(snapshot.job_status("errors-recovery"), Some(Status::Failed));
        assert_eq!(snapshot.job_status("cleanup-env"), Some(Status::Passed));
        assert_eq!(snapshot.job_status("publish-report"), Some(Status::Passed));

        // Dynamic step inside case + cleanup step after assertion failure.
        assert_eq!(
            snapshot
                .case_row("errors-recovery", "dns-races", Some("retry-write"))
                .map(|row| (row.status, row.duration_ms)),
            Some((Status::Failed, Some(600)))
        );
        assert_eq!(
            snapshot
                .case_row("errors-recovery", "dns-races", Some("close-context"))
                .map(|row| (row.status, row.duration_ms)),
            Some((Status::Passed, Some(100)))
        );
        assert_eq!(
            snapshot
                .case_row("errors-recovery", "menu-races", None)
                .map(|row| row.status),
            Some(Status::Skipped)
        );
        assert_eq!(
            state.failures(),
            &[RecordedFailure {
                job_id: "errors-recovery".into(),
                case_id: Some("dns-races".into()),
                step_id: Some("retry-write".into()),
                kind: FailureKind::Assertion,
            }]
        );
    }

    fn minimal_run_started() -> Event {
        Event::RunStarted {
            schema_version: SCHEMA_VERSION,
            workers: Some(2),
            definition: Definition {
                title: "Minimal".into(),
                description: "Reducer unit test".into(),
                columns: vec![
                    Column {
                        title: "Prepare".into(),
                        jobs: vec![Job {
                            id: "prep".into(),
                            title: "Prepare".into(),
                            is_test: false,
                            dependencies: vec![],
                            steps: vec![
                                Step {
                                    id: "s1".into(),
                                    title: "Step 1".into(),
                                },
                                Step {
                                    id: "s2".into(),
                                    title: "Step 2".into(),
                                },
                            ],
                            cases: vec![],
                            matrix_group: None,
                            matrix_values: BTreeMap::new(),
                            origin: JobOrigin::Static,
                        }],
                    },
                    Column {
                        title: "Verify".into(),
                        jobs: vec![Job {
                            id: "verify".into(),
                            title: "Verify".into(),
                            is_test: true,
                            dependencies: vec!["prep".into()],
                            steps: vec![],
                            cases: vec![Case {
                                id: "c1".into(),
                                title: "Case 1".into(),
                                steps: vec![],
                            }],
                            matrix_group: None,
                            matrix_values: BTreeMap::new(),
                            origin: JobOrigin::Static,
                        }],
                    },
                ],
            },
        }
    }

    #[test]
    fn finalize_aborted_marks_running_as_failed_and_pending_as_skipped() {
        let mut state = RunState::start(minimal_run_started()).unwrap();
        state
            .apply(Event::JobStarted {
                job_id: "prep".into(),
                at_ms: 100,
                attempt: None,
            })
            .unwrap();
        state
            .apply(Event::StepStarted {
                job_id: "prep".into(),
                case_id: None,
                step_id: "s1".into(),
                title: None,
                at_ms: 150,
                attempt: None,
            })
            .unwrap();

        let terminal = state.finalize_aborted(500).clone();
        validate_snapshot(&terminal).unwrap();
        assert_eq!(terminal.status, Status::Failed);
        assert_eq!(terminal.elapsed_ms, 500);
        assert_eq!(
            terminal.row("prep", Some("s1")),
            Some(&Row::completed(Status::Failed, 150, 350))
        );
        assert_eq!(
            terminal.row("prep", Some("s2")).map(|row| row.status),
            Some(Status::Skipped)
        );
        assert_eq!(terminal.job_status("verify"), Some(Status::Skipped));
        assert_eq!(
            terminal
                .case_row("verify", "c1", None)
                .map(|row| row.status),
            Some(Status::Skipped)
        );
        assert_eq!(
            state.failures(),
            &[RecordedFailure {
                job_id: "prep".into(),
                case_id: None,
                step_id: Some("s1".into()),
                kind: FailureKind::Execution,
            }]
        );

        // Idempotent and rejects further events once terminal.
        assert_eq!(state.finalize_aborted(900), &terminal);
        assert!(state.apply(Event::Tick { elapsed_ms: 600 }).is_err());
    }

    #[test]
    fn rejects_invalid_transitions_clock_regression_overlaps_and_oversized_lines() {
        // Non-run_started first event, wrong version, zero workers.
        assert!(RunState::start(Event::Tick { elapsed_ms: 0 }).is_err());
        assert!(
            RunState::start(Event::RunStarted {
                schema_version: 2,
                definition: match minimal_run_started() {
                    Event::RunStarted { definition, .. } => definition,
                    _ => unreachable!(),
                },
                workers: None,
            })
            .is_err()
        );
        assert!(
            RunState::start(Event::RunStarted {
                schema_version: 3,
                definition: match minimal_run_started() {
                    Event::RunStarted { definition, .. } => definition,
                    _ => unreachable!(),
                },
                workers: Some(0),
            })
            .is_err()
        );

        let mut state = RunState::start(minimal_run_started()).unwrap();
        // Dependency not finished yet.
        assert!(
            state
                .apply(Event::JobStarted {
                    job_id: "verify".into(),
                    at_ms: 10,
                    attempt: None,
                })
                .is_err()
        );
        // Second run_started rejected.
        assert!(state.apply(minimal_run_started()).is_err());

        state
            .apply(Event::JobStarted {
                job_id: "prep".into(),
                at_ms: 100,
                attempt: None,
            })
            .unwrap();
        // Clock regression rejected.
        assert!(state.apply(Event::Tick { elapsed_ms: 99 }).is_err());

        // Start s2 first (allowed, skips s1), then trying to start s1 out of order must fail.
        state
            .apply(Event::StepStarted {
                job_id: "prep".into(),
                case_id: None,
                step_id: "s2".into(),
                title: None,
                at_ms: 110,
                attempt: None,
            })
            .unwrap();
        // Overlapping step inside same job rejected.
        assert!(
            state
                .apply(Event::StepStarted {
                    job_id: "prep".into(),
                    case_id: None,
                    step_id: "s1".into(),
                    title: None,
                    at_ms: 120,
                    attempt: None,
                })
                .is_err()
        );
        // FailureKind on Passed step rejected.
        assert!(
            state
                .apply(Event::StepFinished {
                    job_id: "prep".into(),
                    case_id: None,
                    step_id: "s2".into(),
                    status: TerminalStatus::Passed,
                    at_ms: 130,
                    kind: Some(FailureKind::Timeout),
                    reason: None,
                })
                .is_err()
        );
        state
            .apply(Event::StepFinished {
                job_id: "prep".into(),
                case_id: None,
                step_id: "s2".into(),
                status: TerminalStatus::Failed,
                at_ms: 130,
                kind: Some(FailureKind::Timeout),
                reason: None,
            })
            .unwrap();
        // Out-of-order s1 after s2 rejected.
        assert!(
            state
                .apply(Event::StepStarted {
                    job_id: "prep".into(),
                    case_id: None,
                    step_id: "s1".into(),
                    title: None,
                    at_ms: 140,
                    attempt: None,
                })
                .is_err()
        );
        // Passing a job with a failed step rejected.
        assert!(
            state
                .apply(Event::JobFinished {
                    job_id: "prep".into(),
                    status: TerminalStatus::Passed,
                    at_ms: 150,
                    kind: None,
                    reason: None,
                })
                .is_err()
        );
        state
            .apply(Event::JobFinished {
                job_id: "prep".into(),
                status: TerminalStatus::Failed,
                at_ms: 150,
                kind: None,
                reason: None,
            })
            .unwrap();
        // Passing the run when a job failed rejected.
        assert!(
            state
                .apply(Event::RunFinished {
                    status: RunOutcome::Passed,
                    elapsed_ms: 160,
                })
                .is_err()
        );

        // Decode guards: empty, multiline, unknown field, oversized event.
        assert!(decode_line("").is_err());
        assert!(
            decode_line(
                "{\"type\":\"tick\",\"elapsed_ms\":1}\n{\"type\":\"tick\",\"elapsed_ms\":2}"
            )
            .is_err()
        );
        assert!(decode_line("{\"type\":\"tick\",\"elapsed_ms\":1,\"extra\":true}").is_err());
        let oversized_tick = format!(
            "{{\"type\":\"tick\",\"elapsed_ms\":1{}}}",
            " ".repeat(MAX_EVENT_LINE_BYTES)
        );
        assert!(decode_line(&oversized_tick).is_err());
        assert!(decode_line(&" ".repeat(MAX_RUN_STARTED_LINE_BYTES + 1)).is_err());
    }

    #[test]
    fn supports_parallel_jobs_dynamic_cases_and_case_level_failures() {
        let mut state = RunState::start(minimal_run_started()).unwrap();
        assert_eq!(state.workers(), 2);

        // Complete prep.
        state
            .apply(Event::JobStarted {
                job_id: "prep".into(),
                at_ms: 0,
                attempt: None,
            })
            .unwrap();
        state
            .apply(Event::JobFinished {
                job_id: "prep".into(),
                status: TerminalStatus::Passed,
                at_ms: 10,
                kind: None,
                reason: None,
            })
            .unwrap();

        // Start verify job and run a pre-declared case + a dynamically registered case concurrently.
        state
            .apply(Event::JobStarted {
                job_id: "verify".into(),
                at_ms: 20,
                attempt: None,
            })
            .unwrap();
        state
            .apply(Event::CaseStarted {
                job_id: "verify".into(),
                case_id: "c1".into(),
                title: None,
                at_ms: 25,
                attempt: None,
            })
            .unwrap();
        // Dynamic case without title must fail.
        assert!(
            state
                .apply(Event::CaseStarted {
                    job_id: "verify".into(),
                    case_id: "c2".into(),
                    title: None,
                    at_ms: 30,
                    attempt: None,
                })
                .is_err()
        );
        state
            .apply(Event::CaseStarted {
                job_id: "verify".into(),
                case_id: "c2".into(),
                title: Some("Dynamic case 2".into()),
                at_ms: 30,
                attempt: None,
            })
            .unwrap();
        state
            .apply(Event::StepStarted {
                job_id: "verify".into(),
                case_id: Some("c2".into()),
                step_id: "dyn-step".into(),
                title: Some("Dynamic step".into()),
                at_ms: 35,
                attempt: None,
            })
            .unwrap();
        state
            .apply(Event::StepFinished {
                job_id: "verify".into(),
                case_id: Some("c2".into()),
                step_id: "dyn-step".into(),
                status: TerminalStatus::Passed,
                at_ms: 55,
                kind: None,
                reason: None,
            })
            .unwrap();
        state
            .apply(Event::CaseFinished {
                job_id: "verify".into(),
                case_id: "c2".into(),
                status: TerminalStatus::Passed,
                at_ms: 60,
                kind: None,
                reason: None,
            })
            .unwrap();
        state
            .apply(Event::CaseFinished {
                job_id: "verify".into(),
                case_id: "c1".into(),
                status: TerminalStatus::Failed,
                at_ms: 80,
                kind: Some(FailureKind::Timeout),
                reason: None,
            })
            .unwrap();
        state
            .apply(Event::JobFinished {
                job_id: "verify".into(),
                status: TerminalStatus::Failed,
                at_ms: 90,
                kind: None,
                reason: None,
            })
            .unwrap();
        state
            .apply(Event::RunFinished {
                status: RunOutcome::Failed,
                elapsed_ms: 100,
            })
            .unwrap();

        assert_eq!(
            state.failures(),
            &[RecordedFailure {
                job_id: "verify".into(),
                case_id: Some("c1".into()),
                step_id: None,
                kind: FailureKind::Timeout,
            }]
        );
        let terminal = state.into_snapshot();
        validate_snapshot(&terminal).unwrap();
        assert_eq!(terminal.definition().test_case_count(), 2);
        assert_eq!(
            terminal
                .case_row("verify", "c2", Some("dyn-step"))
                .map(|row| (row.status, row.duration_ms)),
            Some((Status::Passed, Some(20)))
        );
    }

    #[test]
    fn enforces_dynamic_case_step_and_failure_quotas() {
        // 1) Dynamic cases per job and total cases quotas.
        let jobs_for_total_cases = (MAX_TOTAL_CASES / MAX_CASES_PER_JOB) + 1;
        let case_def = Definition {
            title: "Case quota".into(),
            description: "Tests dynamic case limits".into(),
            columns: vec![Column {
                title: "Verify".into(),
                jobs: (0..jobs_for_total_cases)
                    .map(|j| Job {
                        id: format!("j-{j}"),
                        title: format!("Job {j}"),
                        is_test: true,
                        dependencies: vec![],
                        steps: vec![],
                        cases: vec![],
                        matrix_group: None,
                        matrix_values: BTreeMap::new(),
                        origin: JobOrigin::Static,
                    })
                    .collect(),
            }],
        };
        let mut state = RunState::start(Event::RunStarted {
            schema_version: SCHEMA_VERSION,
            definition: case_def,
            workers: Some(1),
        })
        .unwrap();

        let mut clock = 0u64;
        for j in 0..jobs_for_total_cases {
            let job_id = format!("j-{j}");
            state
                .apply(Event::JobStarted {
                    job_id: job_id.clone(),
                    at_ms: clock,
                    attempt: None,
                })
                .unwrap();
            let is_last_job = j + 1 == jobs_for_total_cases;
            if !is_last_job {
                for c in 0..MAX_CASES_PER_JOB {
                    let case_id = format!("c-{c}");
                    state
                        .apply(Event::CaseStarted {
                            job_id: job_id.clone(),
                            case_id: case_id.clone(),
                            title: Some(format!("Case {c}")),
                            at_ms: clock,
                            attempt: None,
                        })
                        .unwrap();
                    clock += 1;
                    state
                        .apply(Event::CaseFinished {
                            job_id: job_id.clone(),
                            case_id,
                            status: TerminalStatus::Failed,
                            at_ms: clock,
                            kind: Some(FailureKind::Assertion),
                            reason: None,
                        })
                        .unwrap();
                }
                // Exceeding MAX_CASES_PER_JOB on job 0 must fail.
                if j == 0 {
                    assert!(
                        state
                            .apply(Event::CaseStarted {
                                job_id: job_id.clone(),
                                case_id: "overflow-case".into(),
                                title: Some("Overflow".into()),
                                at_ms: clock,
                                attempt: None,
                            })
                            .is_err()
                    );
                }
                state
                    .apply(Event::JobFinished {
                        job_id,
                        status: TerminalStatus::Failed,
                        at_ms: clock,
                        kind: None,
                        reason: None,
                    })
                    .unwrap();
            } else {
                // Total cases across all prior jobs already equals MAX_TOTAL_CASES.
                assert!(
                    state
                        .apply(Event::CaseStarted {
                            job_id: job_id.clone(),
                            case_id: "total-overflow".into(),
                            title: Some("Total overflow".into()),
                            at_ms: clock,
                            attempt: None,
                        })
                        .is_err()
                );
                state
                    .apply(Event::JobFinished {
                        job_id,
                        status: TerminalStatus::Passed,
                        at_ms: clock,
                        kind: None,
                        reason: None,
                    })
                    .unwrap();
            }
        }
        // Recorded failures are capped at MAX_RECORDED_FAILURES while run still fails.
        assert_eq!(state.failures().len(), MAX_RECORDED_FAILURES);
        state
            .apply(Event::RunFinished {
                status: RunOutcome::Failed,
                elapsed_ms: clock,
            })
            .unwrap();
        assert_eq!(state.snapshot().status, Status::Failed);

        // 2) Dynamic steps per container and total steps quotas.
        let jobs_for_total_steps = (MAX_TOTAL_STEPS / MAX_STEPS_PER_CONTAINER) + 1;
        let step_def = Definition {
            title: "Step quota".into(),
            description: "Tests dynamic step limits".into(),
            columns: vec![Column {
                title: "Verify".into(),
                jobs: (0..jobs_for_total_steps)
                    .map(|j| Job {
                        id: format!("j-{j}"),
                        title: format!("Job {j}"),
                        is_test: true,
                        dependencies: vec![],
                        steps: vec![],
                        cases: vec![],
                        matrix_group: None,
                        matrix_values: BTreeMap::new(),
                        origin: JobOrigin::Static,
                    })
                    .collect(),
            }],
        };
        let mut step_state = RunState::start(Event::RunStarted {
            schema_version: SCHEMA_VERSION,
            definition: step_def,
            workers: Some(1),
        })
        .unwrap();
        let mut step_clock = 0u64;
        for j in 0..jobs_for_total_steps {
            let job_id = format!("j-{j}");
            step_state
                .apply(Event::JobStarted {
                    job_id: job_id.clone(),
                    at_ms: step_clock,
                    attempt: None,
                })
                .unwrap();
            let is_last_job = j + 1 == jobs_for_total_steps;
            if !is_last_job {
                for s in 0..MAX_STEPS_PER_CONTAINER {
                    let step_id = format!("s-{s}");
                    step_state
                        .apply(Event::StepStarted {
                            job_id: job_id.clone(),
                            case_id: None,
                            step_id: step_id.clone(),
                            title: Some(format!("Step {s}")),
                            at_ms: step_clock,
                            attempt: None,
                        })
                        .unwrap();
                    step_clock += 1;
                    step_state
                        .apply(Event::StepFinished {
                            job_id: job_id.clone(),
                            case_id: None,
                            step_id,
                            status: TerminalStatus::Passed,
                            at_ms: step_clock,
                            kind: None,
                            reason: None,
                        })
                        .unwrap();
                }
                if j == 0 {
                    assert!(
                        step_state
                            .apply(Event::StepStarted {
                                job_id: job_id.clone(),
                                case_id: None,
                                step_id: "overflow-step".into(),
                                title: Some("Overflow".into()),
                                at_ms: step_clock,
                                attempt: None,
                            })
                            .is_err()
                    );
                }
                step_state
                    .apply(Event::JobFinished {
                        job_id,
                        status: TerminalStatus::Passed,
                        at_ms: step_clock,
                        kind: None,
                        reason: None,
                    })
                    .unwrap();
            } else {
                assert!(
                    step_state
                        .apply(Event::StepStarted {
                            job_id: job_id.clone(),
                            case_id: None,
                            step_id: "total-overflow-step".into(),
                            title: Some("Total overflow".into()),
                            at_ms: step_clock,
                            attempt: None,
                        })
                        .is_err()
                );
                step_state
                    .apply(Event::JobFinished {
                        job_id,
                        status: TerminalStatus::Passed,
                        at_ms: step_clock,
                        kind: None,
                        reason: None,
                    })
                    .unwrap();
            }
        }
        step_state
            .apply(Event::RunFinished {
                status: RunOutcome::Passed,
                elapsed_ms: step_clock,
            })
            .unwrap();
        assert_eq!(step_state.snapshot().status, Status::Passed);
    }

    #[test]
    fn finalize_cancelled_marks_running_as_cancelled_and_validates_in_v2() {
        let definition =
            crate::builder::PipelineBuilder::new("Cancel", "Graceful cancellation test")
                .stage("Run", |stage| {
                    stage.test_job("suite", "Suite", |job| {
                        job.case("c1", "Active case", |_| {})
                            .case("c2", "Pending case", |_| {});
                    });
                })
                .build()
                .unwrap();
        let mut state = RunState::start(Event::RunStarted {
            schema_version: SCHEMA_VERSION,
            definition,
            workers: Some(1),
        })
        .unwrap();
        state
            .apply(Event::JobStarted {
                job_id: "suite".into(),
                at_ms: 0,
                attempt: None,
            })
            .unwrap();
        state
            .apply(Event::CaseStarted {
                job_id: "suite".into(),
                case_id: "c1".into(),
                title: None,
                at_ms: 10,
                attempt: None,
            })
            .unwrap();

        let snap = state.finalize_cancelled(250).clone();
        assert_eq!(snap.status, Status::Cancelled);
        assert_eq!(snap.job_status("suite"), Some(Status::Cancelled));
        assert_eq!(
            snap.case_row("suite", "c1", None).map(|r| r.status),
            Some(Status::Cancelled)
        );
        assert_eq!(
            snap.case_row("suite", "c2", None).map(|r| r.status),
            Some(Status::Skipped)
        );
        let bytes = crate::v2::encode(&snap).unwrap();
        assert_eq!(crate::v2::decode(&bytes).unwrap(), snap);
    }

    #[test]
    fn supports_retries_flaky_detection_and_skip_reasons() {
        let mut state = RunState::start(minimal_run_started()).unwrap();
        // Step retry inside prep: s1 fails on attempt 1, passes on attempt 2.
        state
            .apply(Event::JobStarted {
                job_id: "prep".into(),
                at_ms: 0,
                attempt: None,
            })
            .unwrap();
        state
            .apply(Event::StepStarted {
                job_id: "prep".into(),
                case_id: None,
                step_id: "s1".into(),
                title: None,
                at_ms: 10,
                attempt: None,
            })
            .unwrap();
        state
            .apply(Event::StepFinished {
                job_id: "prep".into(),
                case_id: None,
                step_id: "s1".into(),
                status: TerminalStatus::Failed,
                at_ms: 30,
                kind: Some(FailureKind::Timeout),
                reason: None,
            })
            .unwrap();
        // Non-sequential retry attempt must be rejected.
        assert!(
            state
                .apply(Event::StepStarted {
                    job_id: "prep".into(),
                    case_id: None,
                    step_id: "s1".into(),
                    title: None,
                    at_ms: 35,
                    attempt: Some(3),
                })
                .is_err()
        );
        state
            .apply(Event::StepStarted {
                job_id: "prep".into(),
                case_id: None,
                step_id: "s1".into(),
                title: None,
                at_ms: 40,
                attempt: Some(2),
            })
            .unwrap();
        state
            .apply(Event::StepFinished {
                job_id: "prep".into(),
                case_id: None,
                step_id: "s1".into(),
                status: TerminalStatus::Passed,
                at_ms: 60,
                kind: None,
                reason: None,
            })
            .unwrap();
        // Skip s2 with explicit ConditionFalse reason.
        state
            .apply(Event::StepFinished {
                job_id: "prep".into(),
                case_id: None,
                step_id: "s2".into(),
                status: TerminalStatus::Skipped,
                at_ms: 65,
                kind: None,
                reason: Some(SkipReason::ConditionFalse),
            })
            .unwrap();
        state
            .apply(Event::JobFinished {
                job_id: "prep".into(),
                status: TerminalStatus::Passed,
                at_ms: 70,
                kind: None,
                reason: None,
            })
            .unwrap();

        // Case retry inside verify: c1 fails on attempt 1 and passes on attempt 2 (flaky).
        state
            .apply(Event::JobStarted {
                job_id: "verify".into(),
                at_ms: 80,
                attempt: None,
            })
            .unwrap();
        state
            .apply(Event::CaseStarted {
                job_id: "verify".into(),
                case_id: "c1".into(),
                title: None,
                at_ms: 90,
                attempt: None,
            })
            .unwrap();
        state
            .apply(Event::CaseFinished {
                job_id: "verify".into(),
                case_id: "c1".into(),
                status: TerminalStatus::Failed,
                at_ms: 120,
                kind: Some(FailureKind::Assertion),
                reason: None,
            })
            .unwrap();
        state
            .apply(Event::CaseStarted {
                job_id: "verify".into(),
                case_id: "c1".into(),
                title: None,
                at_ms: 130,
                attempt: Some(2),
            })
            .unwrap();
        state
            .apply(Event::CaseFinished {
                job_id: "verify".into(),
                case_id: "c1".into(),
                status: TerminalStatus::Passed,
                at_ms: 160,
                kind: None,
                reason: None,
            })
            .unwrap();
        state
            .apply(Event::JobFinished {
                job_id: "verify".into(),
                status: TerminalStatus::Passed,
                at_ms: 170,
                kind: None,
                reason: None,
            })
            .unwrap();
        state
            .apply(Event::RunFinished {
                status: RunOutcome::Passed,
                elapsed_ms: 180,
            })
            .unwrap();

        assert!(state.failures().is_empty());
        let snap = state.into_snapshot();
        let summary = snap.summary();
        assert_eq!(summary.cases_passed, 1);
        assert_eq!(summary.cases_flaky, 1);
        assert_eq!(summary.retries_total, 2);
        let c1 = snap.case_row("verify", "c1", None).unwrap();
        assert!(c1.is_flaky());
        assert_eq!(c1.current_attempt(), 2);
        assert_eq!(c1.attempts.len(), 1);
        assert_eq!(c1.attempts[0].kind, Some(FailureKind::Assertion));
        assert_eq!(
            snap.row("prep", Some("s2")).and_then(|r| r.skip_reason),
            Some(SkipReason::ConditionFalse)
        );
        let encoded = crate::v2::encode(&snap).unwrap();
        assert_eq!(crate::v2::decode(&encoded).unwrap(), snap);
    }

    #[test]
    fn enforces_max_retries_per_item_and_job_level_retry() {
        let mut state = RunState::start(minimal_run_started()).unwrap();
        let mut clock = 0u64;
        for attempt in 1..=(MAX_RETRIES_PER_ITEM as u16 + 1) {
            state
                .apply(Event::JobStarted {
                    job_id: "prep".into(),
                    at_ms: clock,
                    attempt: (attempt > 1).then_some(attempt),
                })
                .unwrap();
            clock += 10;
            state
                .apply(Event::JobFinished {
                    job_id: "prep".into(),
                    status: TerminalStatus::Failed,
                    at_ms: clock,
                    kind: Some(FailureKind::Execution),
                    reason: None,
                })
                .unwrap();
            clock += 5;
        }
        // Exceeding MAX_RETRIES_PER_ITEM must fail.
        assert!(
            state
                .apply(Event::JobStarted {
                    job_id: "prep".into(),
                    at_ms: clock,
                    attempt: Some(MAX_RETRIES_PER_ITEM as u16 + 2),
                })
                .is_err()
        );
        // SkipReason on a non-skipped job must fail.
        assert!(
            state
                .apply(Event::JobFinished {
                    job_id: "verify".into(),
                    status: TerminalStatus::Passed,
                    at_ms: clock,
                    kind: None,
                    reason: Some(SkipReason::DependencyFailed),
                })
                .is_err()
        );
        // Skip dependent verify job with DependencyFailed reason.
        state
            .apply(Event::JobFinished {
                job_id: "verify".into(),
                status: TerminalStatus::Skipped,
                at_ms: clock,
                kind: None,
                reason: Some(SkipReason::DependencyFailed),
            })
            .unwrap();
        state
            .apply(Event::RunFinished {
                status: RunOutcome::Failed,
                elapsed_ms: clock + 5,
            })
            .unwrap();

        let snap = state.into_snapshot();
        assert_eq!(
            snap.row("prep", None).unwrap().retry_count(),
            MAX_RETRIES_PER_ITEM
        );
        assert_eq!(
            snap.row("verify", None).unwrap().skip_reason,
            Some(SkipReason::DependencyFailed)
        );
        let bytes = crate::v2::encode(&snap).unwrap();
        assert_eq!(crate::v2::decode(&bytes).unwrap(), snap);
    }

    #[test]
    fn preflight_summary_surfaces_exact_failing_step_without_duplicate_parent() {
        let def = crate::builder::PipelineBuilder::new("Local CI", "Pre-flight")
            .stage("Verify", |stage| {
                stage.test_job("unit", "Unit tests", |job| {
                    job.step("cargo-test", "Cargo test");
                });
            })
            .build()
            .unwrap();
        let mut state = RunState::start(Event::RunStarted {
            schema_version: SCHEMA_VERSION,
            definition: def,
            workers: Some(1),
        })
        .unwrap();
        state
            .apply(Event::JobStarted {
                job_id: "unit".into(),
                at_ms: 0,
                attempt: None,
            })
            .unwrap();
        state
            .apply(Event::StepStarted {
                job_id: "unit".into(),
                case_id: None,
                step_id: "cargo-test".into(),
                title: None,
                at_ms: 5,
                attempt: None,
            })
            .unwrap();
        state
            .apply(Event::StepFinished {
                job_id: "unit".into(),
                case_id: None,
                step_id: "cargo-test".into(),
                status: TerminalStatus::Failed,
                at_ms: 45,
                kind: Some(FailureKind::Assertion),
                reason: None,
            })
            .unwrap();
        state
            .apply(Event::JobFinished {
                job_id: "unit".into(),
                status: TerminalStatus::Failed,
                at_ms: 50,
                kind: Some(FailureKind::Assertion),
                reason: None,
            })
            .unwrap();
        state
            .apply(Event::RunFinished {
                status: RunOutcome::Failed,
                elapsed_ms: 55,
            })
            .unwrap();

        let summary = state.preflight_summary(
            Some("kat0-pipeline exec --rerun-failed latest kat0-pipeline.toml".into()),
            Some("out/snapshot.json".into()),
            None,
        );
        summary.validate().unwrap();
        assert_eq!(summary.status, Status::Failed);
        assert_eq!(summary.elapsed_ms, 55);
        assert_eq!(summary.failures.len(), 1);
        assert_eq!(summary.failures[0].job_id, "unit");
        assert_eq!(summary.failures[0].step_id.as_deref(), Some("cargo-test"));
        assert_eq!(
            summary.failures[0].step_title.as_deref(),
            Some("Cargo test")
        );
        assert_eq!(summary.failures[0].kind, FailureKind::Assertion);
        assert_eq!(summary.failures[0].duration_ms, Some(40));
        assert_eq!(summary.failures_truncated, 0);
    }

    #[test]
    fn graph_expanded_monotonically_appends_dynamic_jobs_and_rejects_depth_gt_1_and_cycles() {
        let def = crate::builder::PipelineBuilder::new("Hybrid DAG", "Static base")
            .stage("Plan", |stage| {
                stage.job("plan", "Generate targets", |job| {
                    job.step("emit", "Emit matrix");
                });
            })
            .build()
            .unwrap();

        let mut state = RunState::start(Event::RunStarted {
            schema_version: SCHEMA_VERSION,
            definition: def,
            workers: Some(2),
        })
        .unwrap();

        let sha = "a".repeat(64);
        let dyn_job = |id: &str, dep: &str, parent: &str| Job {
            id: id.into(),
            title: format!("Deploy {id}"),
            is_test: true,
            dependencies: vec![dep.into()],
            steps: vec![Step {
                id: "run".into(),
                title: "Execute".into(),
            }],
            cases: vec![],
            matrix_group: Some("deploy".into()),
            matrix_values: BTreeMap::from([("region".into(), id.into())]),
            origin: JobOrigin::Dynamic {
                parent_job_id: parent.into(),
                payload_sha256: sha.clone(),
            },
        };

        // Valid monotonic expansion from static parent `plan`.
        let expand_event = Event::GraphExpanded {
            parent_job_id: "plan".into(),
            payload_sha256: sha.clone(),
            added_columns: vec![Column {
                title: "Deploy".into(),
                jobs: vec![
                    dyn_job("deploy-us", "plan", "plan"),
                    dyn_job("deploy-eu", "plan", "plan"),
                ],
            }],
            added_jobs: vec![],
        };
        let encoded = crate::v3::encode_line(&expand_event).unwrap();
        assert_eq!(crate::v3::decode_line(&encoded).unwrap(), expand_event);
        state.apply(expand_event).unwrap();
        assert_eq!(state.snapshot().definition().columns.len(), 2);
        assert_eq!(
            state.snapshot().job_status("deploy-us"),
            Some(Status::Pending)
        );

        // Reject depth > 1 (expanding from a dynamic parent `deploy-us`).
        let nested_err = state.apply(Event::GraphExpanded {
            parent_job_id: "deploy-us".into(),
            payload_sha256: sha.clone(),
            added_columns: vec![Column {
                title: "Nested".into(),
                jobs: vec![dyn_job("nested-1", "deploy-us", "deploy-us")],
            }],
            added_jobs: vec![],
        });
        assert!(nested_err.is_err());

        // Reject duplicate job ID (append-only invariant).
        let dup_err = state.apply(Event::GraphExpanded {
            parent_job_id: "plan".into(),
            payload_sha256: sha.clone(),
            added_columns: vec![],
            added_jobs: vec![dyn_job("deploy-us", "plan", "plan")],
        });
        assert!(dup_err.is_err());

        // Reject self-dependency / cycle.
        let cycle_err = state.apply(Event::GraphExpanded {
            parent_job_id: "plan".into(),
            payload_sha256: sha.clone(),
            added_columns: vec![],
            added_jobs: vec![dyn_job("self-loop", "self-loop", "plan")],
        });
        assert!(cycle_err.is_err());

        // Dynamic jobs execute normally and serialize/round-trip through v2 Snapshot.
        state
            .apply(Event::JobStarted {
                job_id: "plan".into(),
                at_ms: 0,
                attempt: None,
            })
            .unwrap();
        state
            .apply(Event::JobFinished {
                job_id: "plan".into(),
                status: TerminalStatus::Passed,
                at_ms: 10,
                kind: None,
                reason: None,
            })
            .unwrap();
        let mut clock = 15u64;
        for id in ["deploy-us", "deploy-eu"] {
            state
                .apply(Event::JobStarted {
                    job_id: id.into(),
                    at_ms: clock,
                    attempt: None,
                })
                .unwrap();
            clock += 10;
            state
                .apply(Event::JobFinished {
                    job_id: id.into(),
                    status: TerminalStatus::Passed,
                    at_ms: clock,
                    kind: None,
                    reason: None,
                })
                .unwrap();
            clock += 5;
        }
        state
            .apply(Event::RunFinished {
                status: RunOutcome::Passed,
                elapsed_ms: clock,
            })
            .unwrap();

        let v2_bytes = crate::v2::encode(state.snapshot()).unwrap();
        let decoded = crate::v2::decode(&v2_bytes).unwrap();
        assert_eq!(&decoded, state.snapshot());
    }
}
