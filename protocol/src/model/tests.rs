// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;

use crate::limits::{
    MAX_CASES_PER_JOB, MAX_COLUMNS, MAX_DIAGNOSTICS_PER_RUN, MAX_JOBS,
    MAX_PREFLIGHT_SUMMARY_FAILURES, MAX_STEPS_PER_CONTAINER, MAX_SUGGESTED_FIXES, MAX_TOTAL_CASES,
    MAX_TOTAL_STEPS,
};

use super::*;

fn definition() -> Definition {
    let job = |id: &str, dependencies: Vec<String>| Job {
        id: id.into(),
        title: id.into(),
        is_test: true,
        dependencies,
        steps: vec![Step {
            id: "check".into(),
            title: "Check".into(),
        }],
        cases: vec![],
        matrix_group: None,
        matrix_values: BTreeMap::new(),
        origin: JobOrigin::Static,
    };
    Definition {
        title: "Sample flow".into(),
        description: "A caller-defined flow".into(),
        columns: vec![
            Column {
                title: "Build".into(),
                jobs: vec![job("compile", vec![])],
            },
            Column {
                title: "Verify".into(),
                jobs: vec![job("unit-tests", vec!["compile".into()])],
            },
        ],
    }
}

#[test]
fn active_durations_advance_and_completed_durations_do_not() {
    let mut row = Row::pending();
    assert_eq!(row.duration_at(120), None);
    row.started_ms = Some(120);
    row.status = Status::Running;
    assert_eq!(row.duration_at(100), Some(0));
    assert_eq!(row.duration_at(241), Some(121));
    row.status = Status::Passed;
    row.duration_ms = Some(150);
    assert_eq!(row.duration_at(500), Some(150));
}

#[test]
fn caller_defined_snapshot_round_trips_with_stable_ids() {
    let definition = definition();
    let snapshot = Snapshot::new(definition.clone()).expect("valid definition");
    assert_eq!(snapshot.definition(), &definition);
    assert_eq!(snapshot.job_status("unit-tests"), Some(Status::Pending));
    assert!(snapshot.row("unit-tests", Some("check")).is_some());
    assert!(snapshot.row("unit-tests", Some("missing")).is_none());
    let json = serde_json::to_string(&snapshot).expect("encode snapshot");
    assert!(!json.contains("\"cases\""));
    assert_eq!(
        serde_json::from_str::<Snapshot>(&json).expect("decode snapshot"),
        snapshot
    );
}

#[test]
fn nested_cases_initialize_count_and_report_active_label() {
    let definition = Definition {
        title: "Web regression".into(),
        description: "Grouped by aspect and case".into(),
        columns: vec![Column {
            title: "Regression".into(),
            jobs: vec![Job {
                id: "errors-recovery".into(),
                title: "Errors & recovery".into(),
                is_test: true,
                dependencies: vec![],
                steps: vec![],
                cases: vec![
                    Case {
                        id: "menu-races".into(),
                        title: "Controlled Menu Builder writes".into(),
                        steps: vec![Step {
                            id: "retry-create".into(),
                            title: "Menu Create retry".into(),
                        }],
                    },
                    Case {
                        id: "dns-races".into(),
                        title: "DNS reload races".into(),
                        steps: vec![],
                    },
                ],
                matrix_group: None,
                matrix_values: BTreeMap::new(),
                origin: JobOrigin::Static,
            }],
        }],
    };
    assert_eq!(definition.test_case_count(), 2);

    let mut snapshot = Snapshot::new(definition).expect("valid nested definition");
    assert_eq!(snapshot.active_label(), None);

    let job = snapshot.jobs_mut().get_mut("errors-recovery").unwrap();
    job.row = Row::running(0);
    assert_eq!(
        snapshot.active_label().as_deref(),
        Some("Errors & recovery")
    );

    snapshot
        .jobs_mut()
        .get_mut("errors-recovery")
        .unwrap()
        .cases
        .get_mut("menu-races")
        .unwrap()
        .row = Row::running(10);
    assert_eq!(
        snapshot.active_label().as_deref(),
        Some("Controlled Menu Builder writes")
    );

    snapshot
        .jobs_mut()
        .get_mut("errors-recovery")
        .unwrap()
        .cases
        .get_mut("menu-races")
        .unwrap()
        .steps
        .insert("retry-create".into(), Row::running(20));
    assert_eq!(
        snapshot.active_label().as_deref(),
        Some("Controlled Menu Builder writes › Menu Create retry")
    );
    assert_eq!(
        snapshot
            .case_row("errors-recovery", "menu-races", Some("retry-create"))
            .map(|row| row.status),
        Some(Status::Running)
    );

    // Empty skipped test job is counted under `jobs_skipped`, not `cases_skipped`.
    let mut with_empty_aspect = Definition {
        title: "Suite".into(),
        description: "Separates skipped empty jobs from test cases".into(),
        columns: vec![Column {
            title: "Regression".into(),
            jobs: vec![
                Job {
                    id: "auth".into(),
                    title: "Auth".into(),
                    is_test: true,
                    dependencies: vec![],
                    steps: vec![],
                    cases: vec![
                        Case {
                            id: "login".into(),
                            title: "Login".into(),
                            steps: vec![],
                        },
                        Case {
                            id: "logout".into(),
                            title: "Logout".into(),
                            steps: vec![],
                        },
                    ],
                    matrix_group: None,
                    matrix_values: BTreeMap::new(),
                    origin: JobOrigin::Static,
                },
                Job {
                    id: "performance".into(),
                    title: "Performance".into(),
                    is_test: true,
                    dependencies: vec![],
                    steps: vec![],
                    cases: vec![],
                    matrix_group: None,
                    matrix_values: BTreeMap::new(),
                    origin: JobOrigin::Static,
                },
            ],
        }],
    };
    assert_eq!(with_empty_aspect.test_case_count(), 2);
    let mut snap = Snapshot::new(with_empty_aspect.clone()).unwrap();
    snap.elapsed_ms = 500;
    snap.status = Status::Passed;
    let auth = snap.jobs_mut().get_mut("auth").unwrap();
    auth.row = Row::completed(Status::Passed, 0, 500);
    auth.cases.get_mut("login").unwrap().row = Row::completed(Status::Passed, 0, 250);
    auth.cases.get_mut("logout").unwrap().row = Row::skipped(Some(SkipReason::ConditionFalse));
    snap.jobs_mut().get_mut("performance").unwrap().row = Row::skipped(Some(SkipReason::Filtered));
    assert_eq!(
        snap.summary(),
        RunSummary {
            cases_total: 2,
            cases_passed: 1,
            cases_failed: 0,
            cases_skipped: 1,
            cases_cancelled: 0,
            cases_flaky: 0,
            retries_total: 0,
            jobs_skipped: 1,
            duration_ms: 500,
        }
    );

    // Cancelled nested cases are tracked distinctly in `cases_cancelled`.
    let mut cancelled_snap = snap.clone();
    cancelled_snap.status = Status::Cancelled;
    let cancelled_auth = cancelled_snap.jobs_mut().get_mut("auth").unwrap();
    cancelled_auth.row.status = Status::Cancelled;
    cancelled_auth.cases.get_mut("logout").unwrap().row =
        Row::completed(Status::Cancelled, 250, 150);
    assert_eq!(
        cancelled_snap.summary(),
        RunSummary {
            cases_total: 2,
            cases_passed: 1,
            cases_failed: 0,
            cases_skipped: 0,
            cases_cancelled: 1,
            cases_flaky: 0,
            retries_total: 0,
            jobs_skipped: 1,
            duration_ms: 500,
        }
    );

    // Flat test job without nested cases still counts as 1 test item when executed.
    with_empty_aspect.columns[0].jobs.remove(0);
    assert_eq!(with_empty_aspect.test_case_count(), 1);
}

#[test]
fn rejects_invalid_or_duplicate_ids_and_dependencies() {
    let mut malformed = definition();
    malformed.columns[1].jobs[0].id = "invalid id".into();
    assert!(Snapshot::new(malformed).is_err());

    let mut duplicate = definition();
    duplicate.columns[1].jobs[0].id = "compile".into();
    assert!(Snapshot::new(duplicate).is_err());

    let mut duplicate_step = definition();
    let steps = &mut duplicate_step.columns[1].jobs[0].steps;
    steps.push(steps[0].clone());
    assert!(Snapshot::new(duplicate_step).is_err());

    let mut duplicate_case = definition();
    duplicate_case.columns[1].jobs[0].cases = vec![
        Case {
            id: "case-a".into(),
            title: "Case A".into(),
            steps: vec![],
        },
        Case {
            id: "case-a".into(),
            title: "Case A duplicate".into(),
            steps: vec![],
        },
    ];
    assert!(Snapshot::new(duplicate_case).is_err());

    let mut duplicate_case_step = definition();
    duplicate_case_step.columns[1].jobs[0].cases = vec![Case {
        id: "case-a".into(),
        title: "Case A".into(),
        steps: vec![
            Step {
                id: "s1".into(),
                title: "Step 1".into(),
            },
            Step {
                id: "s1".into(),
                title: "Step 1 dup".into(),
            },
        ],
    }];
    assert!(Snapshot::new(duplicate_case_step).is_err());

    let mut missing = definition();
    missing.columns[1].jobs[0].dependencies = vec!["missing".into()];
    assert!(Snapshot::new(missing).is_err());

    let mut backward = definition();
    backward.columns[0].jobs[0].dependencies = vec!["unit-tests".into()];
    assert!(Snapshot::new(backward).is_err());
}

#[test]
fn enforces_structural_quotas_in_definition_validation() {
    let single_job = |id: String| Job {
        id,
        title: "Job".into(),
        is_test: true,
        dependencies: vec![],
        steps: vec![],
        cases: vec![],
        matrix_group: None,
        matrix_values: BTreeMap::new(),
        origin: JobOrigin::Static,
    };

    // Exceeding MAX_COLUMNS.
    let too_many_columns = Definition {
        title: "Columns".into(),
        description: "Quota test".into(),
        columns: (0..=MAX_COLUMNS)
            .map(|i| Column {
                title: format!("Stage {i}"),
                jobs: vec![single_job(format!("job-{i}"))],
            })
            .collect(),
    };
    assert!(too_many_columns.validate().is_err());

    // Exceeding MAX_JOBS.
    let too_many_jobs = Definition {
        title: "Jobs".into(),
        description: "Quota test".into(),
        columns: vec![Column {
            title: "Stage".into(),
            jobs: (0..=MAX_JOBS)
                .map(|i| single_job(format!("j-{i}")))
                .collect(),
        }],
    };
    assert!(too_many_jobs.validate().is_err());

    // Exceeding MAX_CASES_PER_JOB.
    let too_many_cases_in_job = Definition {
        title: "Cases".into(),
        description: "Quota test".into(),
        columns: vec![Column {
            title: "Stage".into(),
            jobs: vec![Job {
                id: "j0".into(),
                title: "Job 0".into(),
                is_test: true,
                dependencies: vec![],
                steps: vec![],
                cases: (0..=MAX_CASES_PER_JOB)
                    .map(|i| Case {
                        id: format!("c-{i}"),
                        title: format!("Case {i}"),
                        steps: vec![],
                    })
                    .collect(),
                matrix_group: None,
                matrix_values: BTreeMap::new(),
                origin: JobOrigin::Static,
            }],
        }],
    };
    assert!(too_many_cases_in_job.validate().is_err());

    // Exceeding MAX_STEPS_PER_CONTAINER.
    let too_many_steps_in_job = Definition {
        title: "Steps".into(),
        description: "Quota test".into(),
        columns: vec![Column {
            title: "Stage".into(),
            jobs: vec![Job {
                id: "j0".into(),
                title: "Job 0".into(),
                is_test: true,
                dependencies: vec![],
                steps: (0..=MAX_STEPS_PER_CONTAINER)
                    .map(|i| Step {
                        id: format!("s-{i}"),
                        title: format!("Step {i}"),
                    })
                    .collect(),
                cases: vec![],
                matrix_group: None,
                matrix_values: BTreeMap::new(),
                origin: JobOrigin::Static,
            }],
        }],
    };
    assert!(too_many_steps_in_job.validate().is_err());

    // Exceeding MAX_TOTAL_CASES across multiple jobs (each within MAX_CASES_PER_JOB).
    let jobs_needed = (MAX_TOTAL_CASES / MAX_CASES_PER_JOB) + 1;
    let too_many_total_cases = Definition {
        title: "Total cases".into(),
        description: "Quota test".into(),
        columns: vec![Column {
            title: "Stage".into(),
            jobs: (0..jobs_needed)
                .map(|j| Job {
                    id: format!("j-{j}"),
                    title: format!("Job {j}"),
                    is_test: true,
                    dependencies: vec![],
                    steps: vec![],
                    cases: (0..MAX_CASES_PER_JOB)
                        .map(|c| Case {
                            id: format!("c-{c}"),
                            title: format!("Case {c}"),
                            steps: vec![],
                        })
                        .collect(),
                    matrix_group: None,
                    matrix_values: BTreeMap::new(),
                    origin: JobOrigin::Static,
                })
                .collect(),
        }],
    };
    assert!(too_many_total_cases.validate().is_err());

    // Exceeding MAX_TOTAL_STEPS across multiple jobs (each within MAX_STEPS_PER_CONTAINER).
    let step_jobs = (MAX_TOTAL_STEPS / MAX_STEPS_PER_CONTAINER) + 1;
    let too_many_total_steps = Definition {
        title: "Total steps".into(),
        description: "Quota test".into(),
        columns: vec![Column {
            title: "Stage".into(),
            jobs: (0..step_jobs)
                .map(|j| Job {
                    id: format!("j-{j}"),
                    title: format!("Job {j}"),
                    is_test: true,
                    dependencies: vec![],
                    steps: (0..MAX_STEPS_PER_CONTAINER)
                        .map(|s| Step {
                            id: format!("s-{s}"),
                            title: format!("Step {s}"),
                        })
                        .collect(),
                    cases: vec![],
                    matrix_group: None,
                    matrix_values: BTreeMap::new(),
                    origin: JobOrigin::Static,
                })
                .collect(),
        }],
    };
    assert!(too_many_total_steps.validate().is_err());
}

#[test]
fn from_parts_accepts_valid_snapshots_and_rejects_broken_invariants() {
    let def = definition();
    let valid = Snapshot::from_parts(
        def.clone(),
        Status::Passed,
        100,
        BTreeMap::from([
            (
                "compile".into(),
                JobState {
                    row: Row::completed(Status::Passed, 0, 40),
                    steps: BTreeMap::from([(
                        "check".into(),
                        Row::completed(Status::Passed, 0, 40),
                    )]),
                    cases: BTreeMap::new(),
                },
            ),
            (
                "unit-tests".into(),
                JobState {
                    row: Row::completed(Status::Passed, 40, 60),
                    steps: BTreeMap::from([(
                        "check".into(),
                        Row::completed(Status::Passed, 40, 60),
                    )]),
                    cases: BTreeMap::new(),
                },
            ),
        ]),
    );
    assert!(valid.is_ok());

    // Missing job state must be rejected.
    let missing_job = Snapshot::from_parts(def, Status::Passed, 100, BTreeMap::new());
    assert!(missing_job.is_err());
}

#[test]
fn preflight_summary_round_trips_and_enforces_limits_and_unknown_fields() {
    let summary = PreflightSummary {
        schema_version: PREFLIGHT_SUMMARY_SCHEMA_VERSION,
        title: "CI".into(),
        status: Status::Failed,
        elapsed_ms: 420,
        jobs_total: 2,
        jobs_passed: 1,
        jobs_failed: 1,
        jobs_skipped: 0,
        jobs_cancelled: 0,
        cases_total: 2,
        cases_passed: 1,
        cases_failed: 1,
        cases_skipped: 0,
        cases_flaky: 0,
        failures: vec![PreflightFailure {
            job_id: "unit-tests".into(),
            job_title: "Unit tests".into(),
            case_id: None,
            case_title: None,
            step_id: Some("check".into()),
            step_title: Some("Check".into()),
            kind: FailureKind::Assertion,
            duration_ms: Some(120),
        }],
        failures_truncated: 0,
        diagnostics: vec![DiagnosticHint {
            job_id: "unit-tests".into(),
            case_id: None,
            step_id: Some("check".into()),
            code: "assertion_failed".into(),
            origin: FailureOrigin::NewRegression,
            summary: "Step 'Check' failed an assertion".into(),
            probable_cause: "Previously passing test failed after recent code changes.".into(),
            suggested_fixes: vec!["Inspect the assertion diff and re-run locally.".into()],
            rerun_command: Some(
                "kat0-pipeline exec --history-db .kat0/history.db --rerun-failed latest kat0-pipeline.toml"
                    .into(),
            ),
            last_passed_git_sha: Some("0123456789abcdef0123456789abcdef01234567".into()),
            source_file: Some("src/api/auth.rs".into()),
            source_line: Some(42),
        }],
        rerun_command: Some(
            "kat0-pipeline exec --history-db .kat0/history.db --rerun-failed latest kat0-pipeline.toml"
                .into(),
        ),
        snapshot_path: Some("out/snapshot.json".into()),
        report_path: Some("out/index.html".into()),
    };

    let encoded = summary.encode_json().unwrap();
    assert!(!encoded.contains('\n'));
    assert_eq!(
        PreflightSummary::decode_json(encoded.as_bytes()).unwrap(),
        summary
    );

    // Reject unknown fields (deny_unknown_fields).
    let with_unknown = encoded.replace("\"elapsed_ms\":420", "\"elapsed_ms\":420,\"extra\":1");
    assert!(PreflightSummary::decode_json(with_unknown.as_bytes()).is_err());

    // Reject wrong schema version.
    let mut wrong_version = summary.clone();
    wrong_version.schema_version = 99;
    assert!(wrong_version.validate().is_err());

    // Reject exceeding MAX_PREFLIGHT_SUMMARY_FAILURES.
    let mut too_many = summary;
    too_many.failures = (0..=MAX_PREFLIGHT_SUMMARY_FAILURES)
        .map(|idx| PreflightFailure {
            job_id: format!("job-{idx}"),
            job_title: format!("Job {idx}"),
            case_id: None,
            case_title: None,
            step_id: None,
            step_title: None,
            kind: FailureKind::Execution,
            duration_ms: None,
        })
        .collect();
    assert!(too_many.validate().is_err());
}

#[test]
fn validates_diagnostic_hints_and_snapshot_bounds() {
    let def = Definition {
        title: "Diag Test".into(),
        description: "Bounds".into(),
        columns: vec![Column {
            title: "Verify".into(),
            jobs: vec![Job {
                id: "unit".into(),
                title: "Unit".into(),
                is_test: true,
                dependencies: vec![],
                steps: vec![Step {
                    id: "run".into(),
                    title: "Run".into(),
                }],
                cases: vec![],
                matrix_group: None,
                matrix_values: BTreeMap::new(),
                origin: JobOrigin::Static,
            }],
        }],
    };
    let mut snap = Snapshot::new(def).unwrap();
    let valid_hint = DiagnosticHint {
        job_id: "unit".into(),
        case_id: None,
        step_id: Some("run".into()),
        code: "step_timeout".into(),
        origin: FailureOrigin::EnvironmentIssue,
        summary: "Step 'Run' timed out".into(),
        probable_cause: "Step exceeded configured timeout.".into(),
        suggested_fixes: vec!["Increase timeout_ms or inspect deadlock.".into()],
        rerun_command: Some("kat0-pipeline exec kat0-pipeline.toml".into()),
        last_passed_git_sha: Some("abcdef123456".into()),
        source_file: Some("tests/integration/api.rs".into()),
        source_line: Some(88),
    };
    snap.set_diagnostics(vec![valid_hint.clone()]).unwrap();
    assert_eq!(snap.diagnostics().len(), 1);
    assert_eq!(snap.diagnostics_for("unit").count(), 1);

    // Backward-compatible deserialization omitting optional git_sha/source fields.
    let legacy_json = serde_json::json!({
        "job_id": "unit",
        "code": "step_timeout",
        "origin": "environment_issue",
        "summary": "Timed out",
        "probable_cause": "Timeout fired"
    });
    let parsed: DiagnosticHint = serde_json::from_value(legacy_json).unwrap();
    parsed.validate().unwrap();
    assert_eq!(parsed.last_passed_git_sha, None);
    assert_eq!(parsed.source_file, None);
    assert_eq!(parsed.source_line, None);

    // Invalid git_sha, source_file traversal/absolute/URL, and invalid source_line rejected.
    let mut bad_sha = valid_hint.clone();
    bad_sha.last_passed_git_sha = Some("not-hex!".into());
    assert!(bad_sha.validate().is_err());

    for bad_file in [
        "",
        "/etc/passwd",
        "../secret.rs",
        "a/../b.rs",
        "a\\b.rs",
        "https://evil.example/a.rs",
    ] {
        let mut bad_src = valid_hint.clone();
        bad_src.source_file = Some(bad_file.into());
        assert!(bad_src.validate().is_err(), "accepted {bad_file}");
    }

    let mut zero_line = valid_hint.clone();
    zero_line.source_line = Some(0);
    assert!(zero_line.validate().is_err());

    let mut line_without_file = valid_hint.clone();
    line_without_file.source_file = None;
    line_without_file.source_line = Some(10);
    assert!(line_without_file.validate().is_err());

    // Unknown job rejected.
    let mut unknown_job = valid_hint.clone();
    unknown_job.job_id = "missing".into();
    assert!(snap.set_diagnostics(vec![unknown_job]).is_err());

    // Exceeding MAX_SUGGESTED_FIXES rejected.
    let mut too_many_fixes = valid_hint.clone();
    too_many_fixes.suggested_fixes = (0..=MAX_SUGGESTED_FIXES)
        .map(|i| format!("Fix {i}"))
        .collect();
    assert!(too_many_fixes.validate().is_err());

    // Control chars rejected.
    let mut bad_ctrl = valid_hint.clone();
    bad_ctrl.summary = "bad\nline".into();
    assert!(bad_ctrl.validate().is_err());

    // Exceeding MAX_DIAGNOSTICS_PER_RUN rejected.
    let overflow: Vec<_> = (0..=MAX_DIAGNOSTICS_PER_RUN)
        .map(|_| valid_hint.clone())
        .collect();
    assert!(snap.set_diagnostics(overflow).is_err());
}
