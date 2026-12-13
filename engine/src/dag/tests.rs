// SPDX-License-Identifier: AGPL-3.0-only

use kat0_pipeline_protocol::model::{FailureKind, SkipReason, Status};

use crate::retry::RetryDecision;

use super::*;

fn job(id: &str, needs: &[&str]) -> DagJobSpec {
    let mut spec = DagJobSpec::new(id, id);
    spec.needs = needs.iter().map(|s| (*s).to_owned()).collect();
    spec
}

#[test]
fn compiles_diamond_dag_into_strictly_layered_columns_and_rejects_cycles() {
    let plan = DagPlan::compile(
        "Diamond",
        "Auto-layered DAG",
        vec![
            job("prep", &[]),
            job("lint", &["prep"]),
            job("unit", &["prep"]),
            job("deploy", &["lint", "unit"]),
        ],
    )
    .unwrap();

    assert_eq!(plan.definition().columns.len(), 3);
    assert_eq!(plan.definition().columns[0].jobs[0].id, "prep");
    assert_eq!(plan.definition().columns[1].jobs.len(), 2);
    assert_eq!(plan.definition().columns[2].jobs[0].id, "deploy");

    // Cycle must be rejected with clear error.
    let cyclic = DagPlan::compile("Cycle", "Broken", vec![job("a", &["b"]), job("b", &["a"])]);
    assert!(cyclic.is_err());
    assert!(cyclic.unwrap_err().to_string().contains("cycle"));

    // Self-dependency rejected.
    assert!(DagPlan::compile("Self", "Broken", vec![job("a", &["a"])]).is_err());

    // Missing dependency rejected.
    assert!(DagPlan::compile("Missing", "Broken", vec![job("a", &["ghost"])]).is_err());
}

#[test]
fn schedules_dependencies_conditions_outputs_retries_and_always_cleanup() {
    let mut build = job("build", &[]);
    build.retry = RetryPolicy::fixed(1, 50).with_retry_on([FailureKind::Timeout]);

    let mut deploy_staging = job("deploy-staging", &["build"]);
    deploy_staging.condition =
        Some(Condition::parse("needs.build.outputs.target == 'staging'").unwrap());

    let mut deploy_prod = job("deploy-prod", &["build"]);
    deploy_prod.condition = Some(Condition::parse("needs.build.outputs.target == 'prod'").unwrap());

    let mut cleanup = job("cleanup", &["deploy-staging", "deploy-prod"]);
    cleanup.is_test = false;
    cleanup.condition = Some(Condition::always());

    let plan = DagPlan::compile(
        "Release",
        "Conditional DAG with retries",
        vec![build, deploy_staging, deploy_prod, cleanup],
    )
    .unwrap();

    let mut sched = plan.scheduler(SchedulerOptions {
        max_workers: 2,
        ..SchedulerOptions::default()
    });

    assert_eq!(
        sched.poll(),
        vec![ScheduleAction::Start {
            job_id: "build".into(),
            attempt: 1,
        }]
    );

    // Attempt 1 fails with Timeout -> approved for retry.
    let decision = sched
        .record_outcome("build", JobOutcome::failed(FailureKind::Timeout))
        .unwrap()
        .expect("should retry timeout");
    assert_eq!(
        decision,
        RetryDecision {
            next_attempt: 2,
            delay_ms: 50,
        }
    );
    assert_eq!(sched.begin_retry("build").unwrap(), Some(2));

    // Attempt 2 passes and publishes target=staging.
    assert_eq!(
        sched
            .record_outcome(
                "build",
                JobOutcome::passed()
                    .with_outputs(BTreeMap::from([("target".into(), "staging".into())]))
            )
            .unwrap(),
        None
    );

    // Poll skips deploy-prod (ConditionFalse) and starts deploy-staging.
    assert_eq!(
        sched.poll(),
        vec![
            ScheduleAction::Skip {
                job_id: "deploy-prod".into(),
                reason: SkipReason::ConditionFalse,
            },
            ScheduleAction::Start {
                job_id: "deploy-staging".into(),
                attempt: 1,
            },
        ]
    );

    // Even if deploy-staging fails, cleanup with always() still runs!
    assert_eq!(
        sched
            .record_outcome("deploy-staging", JobOutcome::failed(FailureKind::Execution))
            .unwrap(),
        None
    );
    assert_eq!(
        sched.poll(),
        vec![ScheduleAction::Start {
            job_id: "cleanup".into(),
            attempt: 1,
        }]
    );
    sched
        .record_outcome("cleanup", JobOutcome::passed())
        .unwrap();
    assert!(sched.is_complete());
    assert_eq!(sched.overall_status(), Status::Failed);
}

#[test]
fn property_random_dags_never_violate_dependency_order_or_deadlock() {
    let mut rng = 0x5EED_CAFE_1234_5678u64;
    let mut next_u64 = || {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
        rng
    };

    for trial in 0..80 {
        let n = (next_u64() % 12 + 2) as usize;
        let mut specs = Vec::with_capacity(n);
        for i in 0..n {
            let mut spec = job(&format!("j{i}"), &[]);
            for prev in 0..i {
                if next_u64() % 3 == 0 {
                    spec.needs.push(format!("j{prev}"));
                }
            }
            if i == n - 1 && trial % 2 == 0 {
                spec.condition = Some(Condition::always());
            }
            if next_u64() % 4 == 0 {
                spec.retry = RetryPolicy::fixed(1, 0);
            }
            specs.push(spec);
        }

        let plan = DagPlan::compile("Prop", "Random DAG", specs.clone()).unwrap();
        let fail_fast = trial % 3 == 0;
        let max_workers = (next_u64() % 4 + 1) as u16;
        let mut sched = plan.scheduler(SchedulerOptions {
            max_workers,
            fail_fast,
            ..SchedulerOptions::default()
        });

        let mut completed = BTreeSet::new();
        let mut running = Vec::new();
        let mut steps = 0usize;
        while !sched.is_complete() {
            steps += 1;
            assert!(steps < 500, "Scheduler deadlocked on trial {trial}");
            for action in sched.poll() {
                match action {
                    ScheduleAction::Start { job_id, .. } => {
                        let spec = plan.job(&job_id).unwrap();
                        for dep in &spec.needs {
                            assert!(
                                completed.contains(dep),
                                "Job {job_id} started before dependency {dep} completed"
                            );
                        }
                        running.push(job_id);
                    }
                    ScheduleAction::Skip { job_id, .. } => {
                        completed.insert(job_id);
                    }
                }
            }
            if let Some(active_id) = running.pop() {
                let fails = next_u64() % 4 == 0;
                let outcome = if fails {
                    JobOutcome::failed(FailureKind::Timeout)
                } else {
                    JobOutcome::passed()
                };
                if let Some(_retry) = sched.record_outcome(&active_id, outcome).unwrap() {
                    let _ = sched.begin_retry(&active_id).unwrap();
                    running.push(active_id);
                } else {
                    completed.insert(active_id);
                }
            }
        }
        assert_eq!(completed.len(), n);
    }
}
