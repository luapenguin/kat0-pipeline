// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;

use crate::{
    limits::{MAX_EVENT_LINE_BYTES, MAX_RUN_STARTED_LINE_BYTES},
    model::{Case, Column, Definition, FailureKind, Job, JobOrigin, Row, Status, Step},
    v2::validate_snapshot,
    v3::{
        decode_line, encode_line,
        event::{Event, RunOutcome, SCHEMA_VERSION, TerminalStatus},
    },
};

use super::{RecordedFailure, RunState};

const FIXTURE_V3: &str = include_str!("../../../fixtures/web_regression_v3.ndjson");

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

pub(super) fn minimal_run_started() -> Event {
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
                _ => panic!("expected RunStarted event"),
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
                _ => panic!("expected RunStarted event"),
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
        decode_line("{\"type\":\"tick\",\"elapsed_ms\":1}\n{\"type\":\"tick\",\"elapsed_ms\":2}")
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
fn finalize_cancelled_marks_running_as_cancelled_and_validates_in_v2() {
    let definition = crate::builder::PipelineBuilder::new("Cancel", "Graceful cancellation test")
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
