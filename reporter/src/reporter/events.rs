// SPDX-License-Identifier: AGPL-3.0-only

//! Cancellation-safe lifecycle event emission (`job`, `case`, `step`, `skip`, `attach`, `finish`)
//! for [`Reporter`].

use std::{future::Future, time::Duration};

use kat0_pipeline_engine::RetryPolicy;
use kat0_pipeline_protocol::{
    model::{FailureKind, SkipReason, Snapshot},
    v3::{Event, RunOutcome, TerminalStatus},
};
use tokio::time::{self, timeout};

use crate::error::{BoxError, RunResult, classify_error, wrap_failure};

use super::{Reporter, WRITER_DRAIN_TIMEOUT};

struct StepAttemptSpec<'a> {
    job_id: &'a str,
    case_id: Option<&'a str>,
    step_id: &'a str,
    title: Option<&'a str>,
    attempt: u16,
    mark_failed_on_err: bool,
}

enum ActiveScope<'a> {
    Job {
        job_id: &'a str,
    },
    Case {
        job_id: &'a str,
        case_id: &'a str,
    },
    Step {
        job_id: &'a str,
        case_id: Option<&'a str>,
        step_id: &'a str,
    },
}

/// Cancellation-safe RAII guard ensuring an active job, case, or step emits a terminal
/// `Failed` transition if its future is cancelled (dropped) before completion.
struct ScopeGuard<'a> {
    reporter: &'a Reporter,
    scope: Option<ActiveScope<'a>>,
}

impl<'a> ScopeGuard<'a> {
    fn new(reporter: &'a Reporter, scope: ActiveScope<'a>) -> Self {
        Self {
            reporter,
            scope: Some(scope),
        }
    }

    fn disarm(&mut self) {
        self.scope = None;
    }
}

impl Drop for ScopeGuard<'_> {
    fn drop(&mut self) {
        let Some(scope) = self.scope.take() else {
            return;
        };
        self.reporter.mark_failed();
        let mut inner = self.reporter.lock_inner();
        if inner.state.is_finished() {
            return;
        }
        let at_ms = inner.now_ms();
        let event = match scope {
            ActiveScope::Job { job_id } => Event::JobFinished {
                job_id: job_id.to_owned(),
                status: TerminalStatus::Failed,
                at_ms,
                kind: Some(FailureKind::Execution),
                reason: None,
            },
            ActiveScope::Case { job_id, case_id } => Event::CaseFinished {
                job_id: job_id.to_owned(),
                case_id: case_id.to_owned(),
                status: TerminalStatus::Failed,
                at_ms,
                kind: Some(FailureKind::Execution),
                reason: None,
            },
            ActiveScope::Step {
                job_id,
                case_id,
                step_id,
            } => Event::StepFinished {
                job_id: job_id.to_owned(),
                case_id: case_id.map(str::to_owned),
                step_id: step_id.to_owned(),
                status: TerminalStatus::Failed,
                at_ms,
                kind: Some(FailureKind::Execution),
                reason: None,
            },
        };
        let _ = inner.emit(event);
    }
}

impl Reporter {
    /// Executes `action` within a cancellation-safe `job_started` / `job_finished` envelope.
    pub async fn job<T, E: Into<BoxError>>(
        &self,
        job_id: &str,
        action: impl Future<Output = Result<T, E>>,
    ) -> RunResult<T> {
        self.job_attempt_inner(job_id, 1, true, action).await
    }

    /// Executes a single explicit 1-based attempt of `job_id` (`attempt = 1` initial, `>= 2` retry).
    ///
    /// When `mark_failed_on_err` is `false`, a failed attempt still emits `job_finished(failed)`
    /// without tripping [`Self::has_failed`], allowing a subsequent retry to pass cleanly.
    pub async fn job_attempt<T, E: Into<BoxError>>(
        &self,
        job_id: &str,
        attempt: u16,
        mark_failed_on_err: bool,
        action: impl Future<Output = Result<T, E>>,
    ) -> RunResult<T> {
        self.job_attempt_inner(job_id, attempt, mark_failed_on_err, action)
            .await
    }

    /// Executes `work` inside `job_id`, automatically retrying failed attempts according to `policy`.
    pub async fn job_with_retry<T, E, F, Fut>(
        &self,
        job_id: &str,
        policy: &RetryPolicy,
        mut work: F,
    ) -> RunResult<T>
    where
        E: Into<BoxError>,
        F: FnMut(u16) -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        policy.validate()?;
        let mut attempt = 1u16;
        loop {
            match self
                .job_attempt_inner(job_id, attempt, false, work(attempt))
                .await
            {
                Ok(value) => return Ok(value),
                Err(error) => {
                    let kind = classify_error(error.as_ref());
                    if !policy.should_retry(attempt, kind) {
                        self.mark_failed();
                        return Err(error);
                    }
                    let delay = policy.delay_ms(attempt);
                    if delay > 0 {
                        time::sleep(Duration::from_millis(delay)).await;
                    }
                    attempt = attempt.saturating_add(1);
                }
            }
        }
    }

    async fn job_attempt_inner<T, E: Into<BoxError>>(
        &self,
        job_id: &str,
        attempt: u16,
        mark_failed_on_err: bool,
        action: impl Future<Output = Result<T, E>>,
    ) -> RunResult<T> {
        {
            let mut inner = self.lock_inner();
            let at_ms = inner.now_ms();
            inner.emit(Event::JobStarted {
                job_id: job_id.to_owned(),
                at_ms,
                attempt: (attempt > 1).then_some(attempt),
            })?;
        }
        let mut guard = ScopeGuard::new(self, ActiveScope::Job { job_id });
        let outcome = action.await.map_err(Into::into);
        guard.disarm();
        let (status, kind) = match &outcome {
            Ok(_) => (TerminalStatus::Passed, None),
            Err(error) => {
                if mark_failed_on_err {
                    self.mark_failed();
                }
                (TerminalStatus::Failed, Some(classify_error(error.as_ref())))
            }
        };
        {
            let mut inner = self.lock_inner();
            let at_ms = inner.now_ms();
            inner.emit(Event::JobFinished {
                job_id: job_id.to_owned(),
                status,
                at_ms,
                kind,
                reason: None,
            })?;
        }
        outcome.map_err(|source| wrap_failure(job_id, None, None, source, &self.shared.redactor))
    }

    /// Executes `action` within a cancellation-safe `case_started` / `case_finished` envelope.
    pub async fn case<T, E: Into<BoxError>>(
        &self,
        job_id: &str,
        case_id: &str,
        title: Option<&str>,
        action: impl Future<Output = Result<T, E>>,
    ) -> RunResult<T> {
        self.case_attempt_inner(job_id, case_id, title, 1, true, action)
            .await
    }

    /// Executes `work` inside `case_id`, automatically retrying failed attempts according to `policy`.
    pub async fn case_with_retry<T, E, F, Fut>(
        &self,
        job_id: &str,
        case_id: &str,
        title: Option<&str>,
        policy: &RetryPolicy,
        mut work: F,
    ) -> RunResult<T>
    where
        E: Into<BoxError>,
        F: FnMut(u16) -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        policy.validate()?;
        let mut attempt = 1u16;
        loop {
            match self
                .case_attempt_inner(job_id, case_id, title, attempt, false, work(attempt))
                .await
            {
                Ok(value) => return Ok(value),
                Err(error) => {
                    let kind = classify_error(error.as_ref());
                    if !policy.should_retry(attempt, kind) {
                        self.mark_failed();
                        return Err(error);
                    }
                    let delay = policy.delay_ms(attempt);
                    if delay > 0 {
                        time::sleep(Duration::from_millis(delay)).await;
                    }
                    attempt = attempt.saturating_add(1);
                }
            }
        }
    }

    async fn case_attempt_inner<T, E: Into<BoxError>>(
        &self,
        job_id: &str,
        case_id: &str,
        title: Option<&str>,
        attempt: u16,
        mark_failed_on_err: bool,
        action: impl Future<Output = Result<T, E>>,
    ) -> RunResult<T> {
        let sanitized_title = title.map(|raw| self.redact(raw));
        {
            let mut inner = self.lock_inner();
            let at_ms = inner.now_ms();
            inner.emit(Event::CaseStarted {
                job_id: job_id.to_owned(),
                case_id: case_id.to_owned(),
                title: sanitized_title,
                at_ms,
                attempt: (attempt > 1).then_some(attempt),
            })?;
        }
        let mut guard = ScopeGuard::new(self, ActiveScope::Case { job_id, case_id });
        let outcome = action.await.map_err(Into::into);
        guard.disarm();
        let (status, kind) = match &outcome {
            Ok(_) => (TerminalStatus::Passed, None),
            Err(error) => {
                if mark_failed_on_err {
                    self.mark_failed();
                }
                (TerminalStatus::Failed, Some(classify_error(error.as_ref())))
            }
        };
        {
            let mut inner = self.lock_inner();
            let at_ms = inner.now_ms();
            inner.emit(Event::CaseFinished {
                job_id: job_id.to_owned(),
                case_id: case_id.to_owned(),
                status,
                at_ms,
                kind,
                reason: None,
            })?;
        }
        outcome.map_err(|source| {
            wrap_failure(job_id, Some(case_id), None, source, &self.shared.redactor)
        })
    }

    /// Executes `action` within a cancellation-safe `step_started` / `step_finished` envelope.
    pub async fn step<T, E: Into<BoxError>>(
        &self,
        job_id: &str,
        case_id: Option<&str>,
        step_id: &str,
        title: Option<&str>,
        action: impl Future<Output = Result<T, E>>,
    ) -> RunResult<T> {
        self.step_attempt_inner(
            StepAttemptSpec {
                job_id,
                case_id,
                step_id,
                title,
                attempt: 1,
                mark_failed_on_err: true,
            },
            action,
        )
        .await
    }

    /// Executes `work` inside `step_id`, automatically retrying failed attempts according to `policy`.
    pub async fn step_with_retry<T, E, F, Fut>(
        &self,
        job_id: &str,
        case_id: Option<&str>,
        step_id: &str,
        title: Option<&str>,
        policy: &RetryPolicy,
        mut work: F,
    ) -> RunResult<T>
    where
        E: Into<BoxError>,
        F: FnMut(u16) -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        policy.validate()?;
        let mut attempt = 1u16;
        loop {
            match self
                .step_attempt_inner(
                    StepAttemptSpec {
                        job_id,
                        case_id,
                        step_id,
                        title,
                        attempt,
                        mark_failed_on_err: false,
                    },
                    work(attempt),
                )
                .await
            {
                Ok(value) => return Ok(value),
                Err(error) => {
                    let kind = classify_error(error.as_ref());
                    if !policy.should_retry(attempt, kind) {
                        self.mark_failed();
                        return Err(error);
                    }
                    let delay = policy.delay_ms(attempt);
                    if delay > 0 {
                        time::sleep(Duration::from_millis(delay)).await;
                    }
                    attempt = attempt.saturating_add(1);
                }
            }
        }
    }

    async fn step_attempt_inner<T, E: Into<BoxError>>(
        &self,
        spec: StepAttemptSpec<'_>,
        action: impl Future<Output = Result<T, E>>,
    ) -> RunResult<T> {
        let StepAttemptSpec {
            job_id,
            case_id,
            step_id,
            title,
            attempt,
            mark_failed_on_err,
        } = spec;
        let sanitized_title = title.map(|raw| self.redact(raw));
        {
            let mut inner = self.lock_inner();
            let at_ms = inner.now_ms();
            inner.emit(Event::StepStarted {
                job_id: job_id.to_owned(),
                case_id: case_id.map(str::to_owned),
                step_id: step_id.to_owned(),
                title: sanitized_title,
                at_ms,
                attempt: (attempt > 1).then_some(attempt),
            })?;
        }
        let mut guard = ScopeGuard::new(
            self,
            ActiveScope::Step {
                job_id,
                case_id,
                step_id,
            },
        );
        let outcome = action.await.map_err(Into::into);
        guard.disarm();
        let (status, kind) = match &outcome {
            Ok(_) => (TerminalStatus::Passed, None),
            Err(error) => {
                if mark_failed_on_err {
                    self.mark_failed();
                }
                (TerminalStatus::Failed, Some(classify_error(error.as_ref())))
            }
        };
        {
            let mut inner = self.lock_inner();
            let at_ms = inner.now_ms();
            inner.emit(Event::StepFinished {
                job_id: job_id.to_owned(),
                case_id: case_id.map(str::to_owned),
                step_id: step_id.to_owned(),
                status,
                at_ms,
                kind,
                reason: None,
            })?;
        }
        outcome.map_err(|source| {
            wrap_failure(
                job_id,
                case_id,
                Some(step_id),
                source,
                &self.shared.redactor,
            )
        })
    }

    /// Marks `job_id` as skipped.
    pub async fn skip_job(&self, job_id: &str) -> RunResult {
        self.skip_job_inner(job_id, None).await
    }

    /// Marks `job_id` as skipped with a structured [`SkipReason`].
    pub async fn skip_job_with_reason(&self, job_id: &str, reason: SkipReason) -> RunResult {
        self.skip_job_inner(job_id, Some(reason)).await
    }

    async fn skip_job_inner(&self, job_id: &str, reason: Option<SkipReason>) -> RunResult {
        let mut inner = self.lock_inner();
        let at_ms = inner.now_ms();
        inner.emit(Event::JobFinished {
            job_id: job_id.to_owned(),
            status: TerminalStatus::Skipped,
            at_ms,
            kind: None,
            reason,
        })
    }

    /// Marks `case_id` inside `job_id` as skipped.
    pub async fn skip_case(&self, job_id: &str, case_id: &str) -> RunResult {
        self.skip_case_inner(job_id, case_id, None).await
    }

    /// Marks `case_id` inside `job_id` as skipped with a structured [`SkipReason`].
    pub async fn skip_case_with_reason(
        &self,
        job_id: &str,
        case_id: &str,
        reason: SkipReason,
    ) -> RunResult {
        self.skip_case_inner(job_id, case_id, Some(reason)).await
    }

    async fn skip_case_inner(
        &self,
        job_id: &str,
        case_id: &str,
        reason: Option<SkipReason>,
    ) -> RunResult {
        let mut inner = self.lock_inner();
        let at_ms = inner.now_ms();
        inner.emit(Event::CaseFinished {
            job_id: job_id.to_owned(),
            case_id: case_id.to_owned(),
            status: TerminalStatus::Skipped,
            at_ms,
            kind: None,
            reason,
        })
    }

    /// Marks `step_id` as skipped with an optional structured [`SkipReason`].
    pub async fn skip_step_with_reason(
        &self,
        job_id: &str,
        case_id: Option<&str>,
        step_id: &str,
        reason: SkipReason,
    ) -> RunResult {
        let mut inner = self.lock_inner();
        let at_ms = inner.now_ms();
        inner.emit(Event::StepFinished {
            job_id: job_id.to_owned(),
            case_id: case_id.map(str::to_owned),
            step_id: step_id.to_owned(),
            status: TerminalStatus::Skipped,
            at_ms,
            kind: None,
            reason: Some(reason),
        })
    }

    /// Attaches validated relative evidence metadata (such as a screenshot or diff) to a job,
    /// case, or step, redacting the label with the configured [`crate::redact::Redactor`].
    pub async fn attach(
        &self,
        job_id: &str,
        case_id: Option<&str>,
        step_id: Option<&str>,
        label: &str,
        mime_type: &str,
        path: &str,
    ) -> RunResult {
        let sanitized_label = self.redact(label);
        let mut inner = self.lock_inner();
        let at_ms = inner.now_ms();
        inner.emit(Event::AttachmentAdded {
            job_id: job_id.to_owned(),
            case_id: case_id.map(str::to_owned),
            step_id: step_id.map(str::to_owned),
            label: sanitized_label,
            mime_type: mime_type.to_owned(),
            path: path.to_owned(),
            at_ms,
        })
    }

    /// Finalizes the run, flushes and closes the IPC writer task, and returns the terminal [`Snapshot`].
    pub async fn finish(&self, passed: bool) -> RunResult<Snapshot> {
        let outcome = if passed {
            RunOutcome::Passed
        } else {
            RunOutcome::Failed
        };
        self.finish_with_outcome(outcome).await
    }

    /// Finalizes the run as [`RunOutcome::Cancelled`], flushes IPC, and returns the terminal [`Snapshot`].
    pub async fn finish_cancelled(&self) -> RunResult<Snapshot> {
        self.finish_with_outcome(RunOutcome::Cancelled).await
    }

    async fn finish_with_outcome(&self, status: RunOutcome) -> RunResult<Snapshot> {
        let (wire_tx, writer_task, snapshot) = {
            let mut inner = self.lock_inner();
            if !inner.state.is_finished() {
                let elapsed_ms = inner.now_ms();
                inner.emit(Event::RunFinished { status, elapsed_ms })?;
            }
            (
                inner.wire_tx.take(),
                inner.writer_task.take(),
                inner.state.snapshot().clone(),
            )
        };
        drop(wire_tx);
        if let Some(task) = writer_task {
            let _ = timeout(WRITER_DRAIN_TIMEOUT, task).await;
        }
        Ok(snapshot)
    }
}
