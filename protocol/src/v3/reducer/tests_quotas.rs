// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;

use crate::{
    limits::{
        MAX_CASES_PER_JOB, MAX_RECORDED_FAILURES, MAX_RETRIES_PER_ITEM, MAX_STEPS_PER_CONTAINER,
        MAX_TOTAL_CASES, MAX_TOTAL_STEPS,
    },
    model::{Column, Definition, FailureKind, Job, JobOrigin, SkipReason, Status},
    v3::event::{Event, RunOutcome, SCHEMA_VERSION, TerminalStatus},
};

use super::{RunState, tests::minimal_run_started};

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
