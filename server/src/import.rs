// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    error::Error,
    fmt,
    path::{Path, PathBuf},
};

use kat0_pipeline_protocol::model::{Snapshot, Status};

use crate::{
    RunResult,
    prepare::reserve_report,
    validate::{Failure, FailureSite, ValidationFailureKind},
    wire,
};

#[derive(Debug)]
pub(crate) struct ImportedRun {
    pub(crate) snapshot: Snapshot,
    pub(crate) report_path: PathBuf,
    pub(crate) failures: Vec<Failure>,
}

/// Validates a completed external v2 snapshot before reserving a report path. No jobs are run.
pub(crate) async fn prepare(input: &Path, output_root: &Path) -> RunResult<ImportedRun> {
    prepare_run(input, output_root).await.map_err(|source| {
        ImportError {
            path: input.to_owned(),
            source,
        }
        .into()
    })
}

#[derive(Debug)]
struct ImportError {
    path: PathBuf,
    source: Box<dyn Error + Send + Sync>,
}

impl fmt::Display for ImportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Failed to import {}: {}",
            self.path.display(),
            self.source
        )
    }
}

impl Error for ImportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.source.as_ref())
    }
}

async fn prepare_run(input: &Path, output_root: &Path) -> RunResult<ImportedRun> {
    let snapshot = wire::read(input).await?;
    if snapshot.status == Status::Running {
        return Err("Generating a report requires a finished run".into());
    }
    let failures = snapshot_failures(&snapshot);
    Ok(ImportedRun {
        snapshot,
        report_path: reserve_report(output_root).await?,
        failures,
    })
}

fn external_failure(job: &str, step: Option<&str>, kind: ValidationFailureKind) -> Failure {
    Failure {
        kind,
        site: FailureSite::Task {
            job: job.into(),
            step: step.map(str::to_owned),
        },
        cause: "External producer recorded this failure".into(),
    }
}

fn snapshot_failures(snapshot: &Snapshot) -> Vec<Failure> {
    let mut failures = Vec::new();
    for job in snapshot
        .definition()
        .jobs()
        .filter(|job| snapshot.job_status(&job.id) == Some(Status::Failed))
    {
        let before = failures.len();
        for step in &job.steps {
            if snapshot
                .row(&job.id, Some(&step.id))
                .is_some_and(|row| row.status == Status::Failed)
            {
                failures.push(external_failure(
                    &job.id,
                    Some(&step.id),
                    ValidationFailureKind::Execution,
                ));
            }
        }
        for case in &job.cases {
            if snapshot
                .case_row(&job.id, &case.id, None)
                .is_some_and(|row| row.status == Status::Failed)
            {
                let before_case = failures.len();
                for step in &case.steps {
                    if snapshot
                        .case_row(&job.id, &case.id, Some(&step.id))
                        .is_some_and(|row| row.status == Status::Failed)
                    {
                        let target = format!("{}/{}", case.id, step.id);
                        failures.push(external_failure(
                            &job.id,
                            Some(&target),
                            ValidationFailureKind::Execution,
                        ));
                    }
                }
                if failures.len() == before_case {
                    failures.push(external_failure(
                        &job.id,
                        Some(&case.id),
                        ValidationFailureKind::Execution,
                    ));
                }
            }
        }
        if failures.len() == before {
            failures.push(external_failure(
                &job.id,
                None,
                ValidationFailureKind::Execution,
            ));
        }
    }
    if snapshot.status == Status::Cancelled {
        failures.push(Failure {
            kind: ValidationFailureKind::Execution,
            site: FailureSite::Run,
            cause: "External run was cancelled".into(),
        });
    } else if snapshot.status == Status::Failed && failures.is_empty() {
        failures.push(Failure {
            kind: ValidationFailureKind::Execution,
            site: FailureSite::Run,
            cause: "External run finished with failures".into(),
        });
    }
    failures
}

#[cfg(test)]
mod tests {
    use kat0_pipeline_protocol::{limits::MAX_SNAPSHOT_BYTES, model::Row};
    use serde_json::{Value, json};
    use tokio::fs;

    use super::*;
    use crate::validate;

    fn completed_v2_snapshot() -> Value {
        json!({
            "schema_version": 2,
            "snapshot": {
                "definition": {
                    "title": "Example smoke",
                    "description": "Completed v2 snapshot",
                    "columns": [{
                        "title": "Verify",
                        "jobs": [{
                            "id": "smoke-example",
                            "title": "Example smoke",
                            "is_test": true,
                            "dependencies": [],
                            "steps": [
                                {"id": "start", "title": "Start"},
                                {"id": "check", "title": "Check"}
                            ]
                        }]
                    }]
                },
                "status": "passed",
                "elapsed_ms": 430,
                "jobs": {
                    "smoke-example": {
                        "row": {"status": "passed", "started_ms": 0, "duration_ms": 430},
                        "steps": {
                            "start": {"status": "passed", "started_ms": 0, "duration_ms": 160},
                            "check": {"status": "passed", "started_ms": 200, "duration_ms": 150}
                        }
                    }
                }
            }
        })
    }

    async fn write_result(root: &Path, result: &Value) -> PathBuf {
        let input = root.join("result.json");
        fs::write(&input, serde_json::to_vec(result).unwrap())
            .await
            .unwrap();
        input
    }

    #[tokio::test]
    async fn imports_completed_v2_rows_and_original_timings() {
        let dir = tempfile::tempdir().unwrap();
        let input = write_result(dir.path(), &completed_v2_snapshot()).await;
        let root = dir.path().join("reports");
        let first = prepare(&input, &root).await.unwrap();
        let second = prepare(&input, &root).await.unwrap();
        assert_ne!(first.report_path, second.report_path);
        assert!(!first.report_path.exists());
        assert!(first.failures.is_empty());
        let snapshot = first.snapshot;
        assert_eq!(snapshot.status, Status::Passed);
        assert_eq!(snapshot.elapsed_ms, 430);
        assert_eq!(
            snapshot.definition().jobs().next().unwrap().title,
            "Example smoke"
        );
        assert_eq!(
            snapshot.row("smoke-example", None).unwrap().duration_ms,
            Some(430)
        );
        assert_eq!(
            snapshot.row("smoke-example", Some("check")),
            Some(&Row::completed(Status::Passed, 200, 150))
        );
    }

    #[tokio::test]
    async fn imports_failed_v2_steps_without_executing_jobs() {
        let dir = tempfile::tempdir().unwrap();
        let mut doc = completed_v2_snapshot();
        doc["snapshot"]["status"] = json!("failed");
        doc["snapshot"]["jobs"]["smoke-example"]["row"]["status"] = json!("failed");
        doc["snapshot"]["jobs"]["smoke-example"]["steps"]["start"] =
            json!({"status": "failed", "started_ms": 0, "duration_ms": 160});
        doc["snapshot"]["jobs"]["smoke-example"]["steps"]["check"] = json!({"status": "skipped"});

        let input = write_result(dir.path(), &doc).await;
        let imported = prepare(&input, &dir.path().join("reports")).await.unwrap();
        assert_eq!(imported.snapshot.status, Status::Failed);
        assert_eq!(
            imported.snapshot.row("smoke-example", Some("check")),
            Some(&Row::skipped(None))
        );
        fs::write(&imported.report_path, b"<!doctype html>")
            .await
            .unwrap();
        let checked = validate::run(imported.failures, &imported.report_path, Ok(())).await;
        assert_eq!(checked.report_path, Some(imported.report_path.as_path()));
        let error = checked.result.unwrap_err();
        assert_eq!(error.failures().len(), 1);
        assert_eq!(error.failures()[0].kind, ValidationFailureKind::Execution);
        assert_eq!(
            error.failures()[0].site,
            FailureSite::Task {
                job: "smoke-example".into(),
                step: Some("start".into()),
            }
        );
    }

    #[tokio::test]
    async fn refuses_to_render_a_live_document_as_a_finished_result() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("reports");
        let input = dir.path().join("snapshot.json");
        fs::write(&input, include_bytes!("../fixtures/web_regression.json"))
            .await
            .unwrap();
        assert!(prepare(&input, &root).await.is_err());
        assert!(!root.exists());
    }

    #[tokio::test]
    async fn rejects_retired_v1_or_inconsistent_v2_data_before_creating_reports() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("reports");

        // Legacy v1 schema documents are no longer accepted.
        let legacy_v1 = json!({
            "schema_version": 1,
            "job_id": "smoke-example",
            "job_title": "Example smoke",
            "elapsed_ms": 430,
            "steps": [
                {"id": "start", "title": "Start", "result": {"status": "passed", "started_ms": 0, "duration_ms": 160}}
            ]
        });
        let input = write_result(dir.path(), &legacy_v1).await;
        assert!(prepare(&input, &root).await.is_err());
        assert!(!root.exists());

        for (pointer, invalid) in [
            ("/schema_version", json!(1)),
            ("/schema_version", json!(99)),
            ("/snapshot/status", json!("running")),
            ("/snapshot/elapsed_ms", json!(42)),
            (
                "/snapshot/jobs/smoke-example/steps/check",
                json!({"status": "passed", "started_ms": 159, "duration_ms": 150}),
            ),
            (
                "/snapshot/jobs/smoke-example/steps/check",
                json!({"status": "skipped", "duration_ms": 3}),
            ),
        ] {
            let mut doc = completed_v2_snapshot();
            *doc.pointer_mut(pointer).unwrap() = invalid;
            let input = write_result(dir.path(), &doc).await;
            assert!(prepare(&input, &root).await.is_err(), "accepted {pointer}");
            assert!(!root.exists(), "created report for invalid {pointer}");
        }
    }

    #[tokio::test]
    async fn rejects_missing_incomplete_nonregular_or_oversize_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("reports");
        let input = dir.path().join("result.json");
        assert!(prepare(&input, &root).await.is_err());
        assert!(prepare(dir.path(), &root).await.is_err());
        fs::write(&input, b"{\"schema_version\":2,").await.unwrap();
        assert!(prepare(&input, &root).await.is_err());

        // Oversized file beyond v2 limit (> 512 KiB) is rejected.
        fs::write(&input, vec![b' '; MAX_SNAPSHOT_BYTES + 1])
            .await
            .unwrap();
        assert!(prepare(&input, &root).await.is_err());
        assert!(!root.exists());
    }

    #[tokio::test]
    async fn imports_v2_nested_case_failures_with_case_and_step_location() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("reports");
        let doc = json!({
            "schema_version": 2,
            "snapshot": {
                "definition": {
                    "title": "Web regression",
                    "description": "Nested cases",
                    "columns": [{
                        "title": "Regression",
                        "jobs": [{
                            "id": "errors-recovery",
                            "title": "Errors & recovery",
                            "is_test": true,
                            "dependencies": [],
                            "steps": [],
                            "cases": [{
                                "id": "dns-races",
                                "title": "Controlled DNS write races",
                                "steps": [{
                                    "id": "retry-save",
                                    "title": "Retry save explicitly"
                                }]
                            }]
                        }]
                    }]
                },
                "status": "failed",
                "elapsed_ms": 900,
                "jobs": {
                    "errors-recovery": {
                        "row": {"status": "failed", "started_ms": 0, "duration_ms": 900},
                        "steps": {},
                        "cases": {
                            "dns-races": {
                                "row": {"status": "failed", "started_ms": 100, "duration_ms": 700},
                                "steps": {
                                    "retry-save": {"status": "failed", "started_ms": 200, "duration_ms": 400}
                                }
                            }
                        }
                    }
                }
            }
        });
        let input = write_result(dir.path(), &doc).await;
        let imported = prepare(&input, &root).await.unwrap();
        assert_eq!(imported.snapshot.status, Status::Failed);
        assert_eq!(imported.failures.len(), 1);
        assert_eq!(
            imported.failures[0].site,
            FailureSite::Task {
                job: "errors-recovery".into(),
                step: Some("dns-races/retry-save".into()),
            }
        );
    }

    #[tokio::test]
    async fn imports_v2_cancelled_snapshot_as_unsuccessful_run() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("reports");
        let doc = json!({
            "schema_version": 2,
            "snapshot": {
                "definition": {
                    "title": "Cancelled run",
                    "description": "Interrupted externally",
                    "columns": [{
                        "title": "Regression",
                        "jobs": [{
                            "id": "auth",
                            "title": "Auth",
                            "is_test": true,
                            "dependencies": [],
                            "steps": [],
                            "cases": [{
                                "id": "login",
                                "title": "Sign in",
                                "steps": []
                            }]
                        }]
                    }]
                },
                "status": "cancelled",
                "elapsed_ms": 300,
                "jobs": {
                    "auth": {
                        "row": {"status": "cancelled", "started_ms": 0, "duration_ms": 300},
                        "steps": {},
                        "cases": {
                            "login": {
                                "row": {"status": "cancelled", "started_ms": 0, "duration_ms": 300},
                                "steps": {}
                            }
                        }
                    }
                }
            }
        });
        let input = write_result(dir.path(), &doc).await;
        let imported = prepare(&input, &root).await.unwrap();
        assert_eq!(imported.snapshot.status, Status::Cancelled);
        assert_eq!(imported.snapshot.summary().cases_cancelled, 1);
        assert_eq!(imported.failures.len(), 1);
        assert_eq!(imported.failures[0].site, FailureSite::Run);
        assert!(imported.failures[0].to_string().contains("cancelled"));
    }
}
