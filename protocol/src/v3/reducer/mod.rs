// SPDX-License-Identifier: AGPL-3.0-only

mod expand;
mod summary;
mod transitions;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_quotas;

use std::{
    collections::{HashMap, HashSet},
    error::Error,
    fmt,
};

use crate::{
    limits::MAX_RECORDED_FAILURES,
    model::{Attachment, DefinitionError, FailureKind, Row, Snapshot, Status},
    v2::{WireError, validate_snapshot},
};

use super::event::{Event, SCHEMA_VERSION};

/// Error returned when decoding or applying an invalid NDJSON v3 event transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolError(String);

impl ProtocolError {
    pub(in crate::v3) fn new(message: impl Into<String>) -> Self {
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
pub(super) struct StepScope {
    pub(super) job_id: String,
    pub(super) case_id: Option<String>,
}

type FailureTarget = (String, Option<String>, Option<String>);

/// Pure in-memory reducer that validates and applies NDJSON v3 events into a [`Snapshot`].
#[derive(Debug)]
pub struct RunState {
    pub(super) snapshot: Snapshot,
    workers: u16,
    pub(super) failures: Vec<RecordedFailure>,
    pub(super) failed_jobs: HashSet<String>,
    pub(super) failed_cases: HashSet<(String, String)>,
    pub(super) last_failure_kind: HashMap<FailureTarget, FailureKind>,
    pub(super) job_locations: HashMap<String, (usize, usize)>,
    pub(super) case_locations: HashMap<(String, String), usize>,
    pub(super) step_locations: HashMap<(StepScope, String), usize>,
    pub(super) running_steps: HashSet<StepScope>,
    pub(super) last_step_index: HashMap<StepScope, usize>,
    pub(super) total_cases: usize,
    pub(super) total_steps: usize,
    pub(super) dynamic_expansions: usize,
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
            } => self.finish_step(transitions::StepFinishParams {
                job_id: &job_id,
                case_id: case_id.as_deref(),
                step_id: &step_id,
                status,
                at_ms,
                kind,
                reason,
            })?,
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

    pub(super) fn record_failure(&mut self, failure: RecordedFailure) {
        self.failed_jobs.insert(failure.job_id.clone());
        if let Some(case_id) = &failure.case_id {
            self.failed_cases
                .insert((failure.job_id.clone(), case_id.clone()));
        }
        if self.failures.len() < MAX_RECORDED_FAILURES {
            self.failures.push(failure);
        }
    }

    pub(super) fn advance_clock(&mut self, next_ms: u64) -> Result<(), ProtocolError> {
        if next_ms < self.snapshot.elapsed_ms {
            return Err(ProtocolError::new(format!(
                "Clock moved backwards from {} ms to {next_ms} ms",
                self.snapshot.elapsed_ms
            )));
        }
        self.snapshot.elapsed_ms = next_ms;
        Ok(())
    }

    pub(super) fn ensure_clock_non_decreasing(&self, at_ms: u64) -> Result<(), ProtocolError> {
        if at_ms < self.snapshot.elapsed_ms {
            return Err(ProtocolError::new(format!(
                "Clock moved backwards from {} ms to {at_ms} ms",
                self.snapshot.elapsed_ms
            )));
        }
        Ok(())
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
