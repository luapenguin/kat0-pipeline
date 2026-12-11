// SPDX-License-Identifier: AGPL-3.0-only

//! Scoped job and case reporters that bind `job_id` / `case_id` and optional step deadlines.

use std::{future::Future, time::Duration};

use kat0_pipeline_engine::RetryPolicy;
use kat0_pipeline_protocol::model::SkipReason;

use crate::{
    error::{BoxError, RunResult},
    execute,
    reporter::Reporter,
};

/// Lightweight, copyable handle bound to a single active pipeline job.
#[derive(Clone, Copy, Debug)]
pub struct JobReporter<'a> {
    reporter: &'a Reporter,
    job_id: &'a str,
    default_timeout: Option<Duration>,
}

impl<'a> JobReporter<'a> {
    pub(crate) fn new(reporter: &'a Reporter, job_id: &'a str) -> Self {
        Self {
            reporter,
            job_id,
            default_timeout: None,
        }
    }

    /// Returns the bound job identifier.
    pub fn job_id(&self) -> &'a str {
        self.job_id
    }

    /// Returns the underlying [`Reporter`].
    pub fn reporter(&self) -> &'a Reporter {
        self.reporter
    }

    /// Returns a copy of this handle that applies `timeout` by default to every step
    /// (and propagates it to child [`CaseReporter`] scopes).
    pub fn with_default_timeout(mut self, timeout: Duration) -> Self {
        self.default_timeout = Some(timeout);
        self
    }

    /// Executes a direct step inside this job, applying `default_timeout` when configured.
    pub async fn step<'t, T, E: Into<BoxError>>(
        &self,
        step_id: &str,
        title: impl Into<Option<&'t str>>,
        action: impl Future<Output = Result<T, E>>,
    ) -> RunResult<T> {
        let title = title.into();
        match self.default_timeout {
            Some(limit) => self.step_within(step_id, title, limit, action).await,
            None => {
                self.reporter
                    .step(self.job_id, None, step_id, title, action)
                    .await
            }
        }
    }

    /// Executes a direct step inside this job with an explicit timeout deadline.
    pub async fn step_within<'t, T, E: Into<BoxError>>(
        &self,
        step_id: &str,
        title: impl Into<Option<&'t str>>,
        limit: Duration,
        action: impl Future<Output = Result<T, E>>,
    ) -> RunResult<T> {
        self.reporter
            .step(
                self.job_id,
                None,
                step_id,
                title.into(),
                execute::within(limit, action),
            )
            .await
    }

    /// Executes a direct step inside this job with automatic retries according to `policy`.
    pub async fn step_with_retry<'t, T, E, F, Fut>(
        &self,
        step_id: &str,
        title: impl Into<Option<&'t str>>,
        policy: &RetryPolicy,
        mut work: F,
    ) -> RunResult<T>
    where
        E: Into<BoxError>,
        F: FnMut(u16) -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        let title = title.into();
        let default_timeout = self.default_timeout;
        self.reporter
            .step_with_retry(self.job_id, None, step_id, title, policy, |attempt| {
                let fut = work(attempt);
                async move {
                    match default_timeout {
                        Some(limit) => execute::within(limit, fut).await,
                        None => fut.await.map_err(Into::into),
                    }
                }
            })
            .await
    }

    /// Executes a nested case inside this job, passing a scoped [`CaseReporter`] to `action`.
    pub async fn with_case<'t, T, E: Into<BoxError>>(
        &self,
        case_id: &str,
        title: impl Into<Option<&'t str>>,
        action: impl AsyncFnOnce(CaseReporter<'_>) -> Result<T, E>,
    ) -> RunResult<T> {
        let case_reporter =
            CaseReporter::new(self.reporter, self.job_id, case_id, self.default_timeout);
        self.reporter
            .case(self.job_id, case_id, title.into(), action(case_reporter))
            .await
    }

    /// Executes a nested case inside this job, automatically retrying failed attempts according to `policy`.
    pub async fn with_case_retry<'c, 't, T, E, F, Fut>(
        &'c self,
        case_id: &'c str,
        title: impl Into<Option<&'t str>>,
        policy: &RetryPolicy,
        mut work: F,
    ) -> RunResult<T>
    where
        E: Into<BoxError>,
        F: FnMut(u16, CaseReporter<'c>) -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        let title = title.into();
        let case_reporter =
            CaseReporter::new(self.reporter, self.job_id, case_id, self.default_timeout);
        self.reporter
            .case_with_retry(self.job_id, case_id, title, policy, |attempt| {
                work(attempt, case_reporter)
            })
            .await
    }

    /// Marks a nested case inside this job as skipped.
    pub async fn skip_case(&self, case_id: &str) -> RunResult {
        self.reporter.skip_case(self.job_id, case_id).await
    }

    /// Marks a nested case inside this job as skipped with a structured [`SkipReason`].
    pub async fn skip_case_with_reason(&self, case_id: &str, reason: SkipReason) -> RunResult {
        self.reporter
            .skip_case_with_reason(self.job_id, case_id, reason)
            .await
    }

    /// Marks a direct step inside this job as skipped with a structured [`SkipReason`].
    pub async fn skip_step_with_reason(&self, step_id: &str, reason: SkipReason) -> RunResult {
        self.reporter
            .skip_step_with_reason(self.job_id, None, step_id, reason)
            .await
    }

    /// Attaches validated relative evidence metadata to this job.
    pub async fn attach(&self, label: &str, mime_type: &str, path: &str) -> RunResult {
        self.reporter
            .attach(self.job_id, None, None, label, mime_type, path)
            .await
    }
}

/// Lightweight, copyable handle bound to a single active test case inside a job.
#[derive(Clone, Copy, Debug)]
pub struct CaseReporter<'a> {
    reporter: &'a Reporter,
    job_id: &'a str,
    case_id: &'a str,
    default_timeout: Option<Duration>,
}

impl<'a> CaseReporter<'a> {
    pub(crate) fn new(
        reporter: &'a Reporter,
        job_id: &'a str,
        case_id: &'a str,
        default_timeout: Option<Duration>,
    ) -> Self {
        Self {
            reporter,
            job_id,
            case_id,
            default_timeout,
        }
    }

    /// Returns the bound parent job identifier.
    pub fn job_id(&self) -> &'a str {
        self.job_id
    }

    /// Returns the bound case identifier.
    pub fn case_id(&self) -> &'a str {
        self.case_id
    }

    /// Returns the underlying [`Reporter`].
    pub fn reporter(&self) -> &'a Reporter {
        self.reporter
    }

    /// Returns a copy of this handle that applies `timeout` by default to every step.
    pub fn with_default_timeout(mut self, timeout: Duration) -> Self {
        self.default_timeout = Some(timeout);
        self
    }

    /// Executes a step inside this case, applying `default_timeout` when configured.
    pub async fn step<'t, T, E: Into<BoxError>>(
        &self,
        step_id: &str,
        title: impl Into<Option<&'t str>>,
        action: impl Future<Output = Result<T, E>>,
    ) -> RunResult<T> {
        let title = title.into();
        match self.default_timeout {
            Some(limit) => self.step_within(step_id, title, limit, action).await,
            None => {
                self.reporter
                    .step(self.job_id, Some(self.case_id), step_id, title, action)
                    .await
            }
        }
    }

    /// Executes a step inside this case with an explicit timeout deadline.
    pub async fn step_within<'t, T, E: Into<BoxError>>(
        &self,
        step_id: &str,
        title: impl Into<Option<&'t str>>,
        limit: Duration,
        action: impl Future<Output = Result<T, E>>,
    ) -> RunResult<T> {
        self.reporter
            .step(
                self.job_id,
                Some(self.case_id),
                step_id,
                title.into(),
                execute::within(limit, action),
            )
            .await
    }

    /// Executes a step inside this case with automatic retries according to `policy`.
    pub async fn step_with_retry<'t, T, E, F, Fut>(
        &self,
        step_id: &str,
        title: impl Into<Option<&'t str>>,
        policy: &RetryPolicy,
        mut work: F,
    ) -> RunResult<T>
    where
        E: Into<BoxError>,
        F: FnMut(u16) -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        let title = title.into();
        let default_timeout = self.default_timeout;
        self.reporter
            .step_with_retry(
                self.job_id,
                Some(self.case_id),
                step_id,
                title,
                policy,
                |attempt| {
                    let fut = work(attempt);
                    async move {
                        match default_timeout {
                            Some(limit) => execute::within(limit, fut).await,
                            None => fut.await.map_err(Into::into),
                        }
                    }
                },
            )
            .await
    }

    /// Marks a step inside this case as skipped with a structured [`SkipReason`].
    pub async fn skip_step_with_reason(&self, step_id: &str, reason: SkipReason) -> RunResult {
        self.reporter
            .skip_step_with_reason(self.job_id, Some(self.case_id), step_id, reason)
            .await
    }

    /// Attaches validated relative evidence metadata to this case.
    pub async fn attach(&self, label: &str, mime_type: &str, path: &str) -> RunResult {
        self.reporter
            .attach(
                self.job_id,
                Some(self.case_id),
                None,
                label,
                mime_type,
                path,
            )
            .await
    }

    /// Attaches validated relative evidence metadata to a specific step inside this case.
    pub async fn attach_step(
        &self,
        step_id: &str,
        label: &str,
        mime_type: &str,
        path: &str,
    ) -> RunResult {
        self.reporter
            .attach(
                self.job_id,
                Some(self.case_id),
                Some(step_id),
                label,
                mime_type,
                path,
            )
            .await
    }
}

impl Reporter {
    /// Executes `action` within a `job_started` / `job_finished` envelope, passing a scoped
    /// [`JobReporter`] so nested cases and steps do not repeat `job_id`.
    pub async fn with_job<T, E: Into<BoxError>>(
        &self,
        job_id: &str,
        action: impl AsyncFnOnce(JobReporter<'_>) -> Result<T, E>,
    ) -> RunResult<T> {
        let scoped = JobReporter::new(self, job_id);
        self.job(job_id, action(scoped)).await
    }

    /// Executes a single explicit 1-based attempt of `job_id` with a scoped [`JobReporter`].
    pub async fn with_job_attempt<T, E: Into<BoxError>>(
        &self,
        job_id: &str,
        attempt: u16,
        mark_failed_on_err: bool,
        action: impl AsyncFnOnce(JobReporter<'_>) -> Result<T, E>,
    ) -> RunResult<T> {
        let scoped = JobReporter::new(self, job_id);
        self.job_attempt(job_id, attempt, mark_failed_on_err, action(scoped))
            .await
    }

    /// Executes `action` within a `case_started` / `case_finished` envelope, passing a scoped
    /// [`CaseReporter`] so nested steps do not repeat `job_id` and `case_id`.
    pub async fn with_case<'t, T, E: Into<BoxError>>(
        &self,
        job_id: &str,
        case_id: &str,
        title: impl Into<Option<&'t str>>,
        action: impl AsyncFnOnce(CaseReporter<'_>) -> Result<T, E>,
    ) -> RunResult<T> {
        let scoped = CaseReporter::new(self, job_id, case_id, None);
        self.case(job_id, case_id, title.into(), action(scoped))
            .await
    }
}

#[cfg(test)]
mod tests {
    use kat0_pipeline_protocol::{
        builder::PipelineBuilder,
        model::{FailureKind, Status},
    };

    use super::*;
    use crate::error::classify_error;

    fn definition() -> kat0_pipeline_protocol::model::Definition {
        PipelineBuilder::new("Scoped API", "Tests JobReporter and CaseReporter")
            .stage("Verify", |stage| {
                stage.test_job("auth", "Authentication", |job| {
                    job.case("login", "Sign in", |_| {})
                        .case("logout", "Sign out", |_| {});
                });
            })
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn scoped_job_and_case_reporters_emit_steps_and_propagate_values() {
        let reporter = Reporter::start_with_socket(definition(), 1, None)
            .await
            .unwrap();

        let answer = reporter
            .with_job("auth", async |job| {
                let value = job
                    .with_case("login", None, async |case| {
                        case.step("open", "Open login", async { Ok::<_, std::io::Error>(()) })
                            .await?;
                        case.step_within(
                            "submit",
                            Some("Submit credentials"),
                            Duration::from_secs(2),
                            async { Ok::<_, std::io::Error>(42u32) },
                        )
                        .await
                    })
                    .await?;
                job.skip_case("logout").await?;
                Ok::<_, BoxError>(value)
            })
            .await
            .unwrap();

        assert_eq!(answer, 42);
        let snapshot = reporter.finish(true).await.unwrap();
        assert_eq!(snapshot.status, Status::Passed);
        assert_eq!(
            snapshot
                .case_row("auth", "login", Some("submit"))
                .map(|row| row.status),
            Some(Status::Passed)
        );
        assert_eq!(
            snapshot
                .case_row("auth", "logout", None)
                .map(|row| row.status),
            Some(Status::Skipped)
        );
    }

    #[tokio::test]
    async fn case_and_step_attachments_record_validated_metadata_and_redact_labels() {
        let reporter = Reporter::builder(definition(), 1)
            .socket_path(None)
            .redact_secret("tok-999")
            .start()
            .await
            .unwrap();

        reporter
            .with_job("auth", async |job| {
                job.with_case("login", None, async |case| {
                    case.step("shot", "Capture view", async {
                        Ok::<_, std::io::Error>(())
                    })
                    .await?;
                    case.attach("Screenshot for tok-999", "image/png", "shots/login.png")
                        .await?;
                    case.attach_step("shot", "Diff", "image/webp", "shots/diff.webp")
                        .await?;
                    assert!(
                        case.attach("Bad", "image/svg+xml", "shots/xss.svg")
                            .await
                            .is_err()
                    );
                    assert!(
                        case.attach("Traversal", "image/png", "../etc/passwd")
                            .await
                            .is_err()
                    );
                    Ok::<_, BoxError>(())
                })
                .await
            })
            .await
            .unwrap();

        let snap = reporter.finish(true).await.unwrap();
        let case_atts: Vec<_> = snap.attachments_for("auth", Some("login"), None).collect();
        assert_eq!(case_atts.len(), 1);
        assert_eq!(case_atts[0].label, "Screenshot for [REDACTED]");
        assert_eq!(case_atts[0].path, "shots/login.png");
        let step_atts: Vec<_> = snap
            .attachments_for("auth", Some("login"), Some("shot"))
            .collect();
        assert_eq!(step_atts.len(), 1);
        assert_eq!(step_atts[0].mime_type, "image/webp");
    }

    #[tokio::test]
    async fn default_timeout_classifies_expired_steps_as_timeout() {
        let reporter = Reporter::start_with_socket(definition(), 1, None)
            .await
            .unwrap();

        let err = reporter
            .with_job("auth", async |job| {
                let job = job.with_default_timeout(Duration::from_millis(25));
                job.with_case("login", None, async |case| {
                    case.step("slow", "Wait too long", async {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        Ok::<_, std::io::Error>(())
                    })
                    .await
                })
                .await
            })
            .await
            .expect_err("step must time out");

        assert_eq!(classify_error(err.as_ref()), FailureKind::Timeout);
        let snapshot = reporter.finish(false).await.unwrap();
        assert_eq!(
            snapshot
                .case_row("auth", "login", Some("slow"))
                .map(|row| row.status),
            Some(Status::Failed)
        );
    }
}
