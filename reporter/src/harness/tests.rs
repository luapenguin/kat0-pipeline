// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    ffi::OsString,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use kat0_pipeline_engine::{ShardSpec, ShardStrategy};
use kat0_pipeline_protocol::model::Status;

use super::*;
use crate::error::TypedFailure;

#[test]
fn parses_harness_args_and_rejects_invalid_flags() {
    let os = |items: &[&str]| items.iter().map(OsString::from).collect::<Vec<_>>();
    let parsed = HarnessArgs::parse(&os(&[
        "--filter",
        "auth",
        "--filter",
        "orgs",
        "--fail-fast",
        "--workers",
        "4",
        "--report-dir",
        "/tmp/rep",
    ]))
    .unwrap();
    assert_eq!(parsed.filters, vec!["auth", "orgs"]);
    assert!(parsed.fail_fast);
    assert_eq!(parsed.workers, Some(4));
    assert_eq!(parsed.report_dir, Some(PathBuf::from("/tmp/rep")));
    assert!(!parsed.list);

    assert!(HarnessArgs::parse(&os(&["--workers", "0"])).is_err());
    assert!(HarnessArgs::parse(&os(&["--retries", "99"])).is_err());
    assert!(HarnessArgs::parse(&os(&["--filter"])).is_err());
    assert!(HarnessArgs::parse(&os(&["--unknown"])).is_err());
    assert_eq!(
        HarnessArgs::parse(&os(&["--retries", "2"]))
            .unwrap()
            .retries,
        Some(2)
    );
    let sharded = HarnessArgs::parse(&os(&[
        "--shard",
        "2/4",
        "--shard-strategy",
        "duration",
        "--shard-timings",
        "/tmp/prev.json",
        "--rerun-failed",
        "/tmp/failed.json",
    ]))
    .unwrap();
    assert_eq!(sharded.shard, Some(ShardSpec::new(2, 4).unwrap()));
    assert_eq!(sharded.shard_strategy, ShardStrategy::DurationWeighted);
    assert_eq!(sharded.shard_timings, Some(PathBuf::from("/tmp/prev.json")));
    assert_eq!(
        sharded.rerun_failed,
        Some(PathBuf::from("/tmp/failed.json"))
    );
    assert!(HarnessArgs::parse(&os(&["--shard", "5/4"])).is_err());
    assert!(HarnessArgs::parse(&os(&["--shard-strategy", "bogus"])).is_err());
}

#[tokio::test]
async fn harness_supports_matrix_sharding_merge_and_rerun_failed() {
    use kat0_pipeline_engine::merge_snapshots;

    let build_harness = |fail_second: bool, executed: Arc<std::sync::Mutex<Vec<String>>>| {
        let matrix = MatrixSpec::new()
            .axis("env", ["alpha", "beta"])
            .max_parallel(2);
        PipelineHarness::<()>::new("Matrix Suite", "Sharding + rerun test")
            .socket_path(None)
            .tick_interval(None)
            .prepare("prep", "Prepare", |_| box_value(async { Ok(()) }))
            .matrix_job("api", "API", matrix, move |vals, job| {
                let env_name = vals.get("env").cloned().unwrap_or_default();
                for cid in ["c1", "c2"] {
                    let executed = Arc::clone(&executed);
                    let env_for_case = env_name.clone();
                    let should_fail = fail_second && env_for_case == "beta" && cid == "c2";
                    job.case(cid, format!("Case {cid}"), move |_, case| {
                        let executed = Arc::clone(&executed);
                        let label = format!("{env_for_case}/{cid}");
                        box_case(async move {
                            executed.lock().unwrap().push(label);
                            case.step("check", "Verify", async move {
                                if should_fail {
                                    Err(TypedFailure::assertion("beta c2 failed"))
                                } else {
                                    Ok(())
                                }
                            })
                            .await
                        })
                    });
                }
            })
            .unwrap()
    };

    // 1) Run across 2 shards and verify disjoint union covers 100% of 4 matrix cases.
    let ran_s1 = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let ran_s2 = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));

    let out_s1 = build_harness(false, Arc::clone(&ran_s1))
        .run(&HarnessArgs {
            shard: Some(ShardSpec::new(1, 2).unwrap()),
            shard_strategy: ShardStrategy::RoundRobin,
            ..Default::default()
        })
        .await
        .unwrap();
    let HarnessOutcome::Executed(snap_s1) = out_s1 else {
        panic!("expected executed");
    };

    let out_s2 = build_harness(false, Arc::clone(&ran_s2))
        .run(&HarnessArgs {
            shard: Some(ShardSpec::new(2, 2).unwrap()),
            shard_strategy: ShardStrategy::RoundRobin,
            ..Default::default()
        })
        .await
        .unwrap();
    let HarnessOutcome::Executed(snap_s2) = out_s2 else {
        panic!("expected executed");
    };

    let mut all_ran: BTreeSet<String> = ran_s1.lock().unwrap().iter().cloned().collect();
    for item in ran_s2.lock().unwrap().iter() {
        assert!(
            all_ran.insert(item.clone()),
            "duplicate across shards: {item}"
        );
    }
    assert_eq!(all_ran.len(), 4);

    // Merge both shard snapshots into a single validated v2 snapshot.
    let merged = merge_snapshots(&[snap_s1, snap_s2]).unwrap();
    assert_eq!(merged.status, Status::Passed);
    assert_eq!(merged.summary().cases_total, 4);
    assert_eq!(merged.summary().cases_passed, 4);
    assert_eq!(merged.summary().cases_skipped, 0);

    // 2) Simulate a failing run, save snapshot, and rerun only failed cases via --rerun-failed.
    let dir = tempfile::tempdir().unwrap();
    let prev_dir = dir.path().join("prev");
    let ran_initial = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let err = build_harness(true, Arc::clone(&ran_initial))
        .run(&HarnessArgs {
            report_dir: Some(prev_dir.clone()),
            ..Default::default()
        })
        .await
        .expect_err("beta/c2 must fail");
    assert!(err.to_string().contains("beta c2 failed"));
    let prev_snapshot = std::fs::read_dir(&prev_dir)
        .unwrap()
        .filter_map(|entry| entry.ok().map(|e| e.path().join("snapshot.json")))
        .find(|path| path.is_file())
        .expect("expected run-*/snapshot.json under prev_dir");

    let ran_rerun = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let rerun_out = build_harness(false, Arc::clone(&ran_rerun))
        .run(&HarnessArgs {
            rerun_failed: Some(prev_snapshot),
            ..Default::default()
        })
        .await
        .unwrap();
    let HarnessOutcome::Executed(rerun_snap) = rerun_out else {
        panic!("expected executed");
    };
    assert_eq!(rerun_snap.status, Status::Passed);
    assert_eq!(*ran_rerun.lock().unwrap(), vec!["beta/c2"]);
    assert_eq!(
        rerun_snap
            .row("api__alpha", None)
            .and_then(|r| r.skip_reason),
        Some(SkipReason::Filtered)
    );
    assert_eq!(
        rerun_snap
            .case_row("api__beta", "c1", None)
            .and_then(|r| r.skip_reason),
        Some(SkipReason::Filtered)
    );
    assert_eq!(
        rerun_snap
            .case_row("api__beta", "c2", None)
            .map(|r| r.status),
        Some(Status::Passed)
    );
}

#[tokio::test]
async fn harness_executes_dag_dependencies_conditions_and_flaky_retries() {
    let log = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let attempts = Arc::new(AtomicUsize::new(0));

    let log_seed = Arc::clone(&log);
    let log_api = Arc::clone(&log);
    let log_skipped = Arc::clone(&log);
    let attempts_api = Arc::clone(&attempts);

    let harness = PipelineHarness::<()>::new("DAG suite", "Dependencies, conditions, retries")
        .socket_path(None)
        .tick_interval(None)
        .var("env", "ci")
        .prepare("prep", "Prepare", |_| box_value(async { Ok(()) }))
        .test_job("seed", "Seed data", |job| {
            job.stage("Seed")
                .case("load", "Load fixtures", move |_, case| {
                    let log_seed = Arc::clone(&log_seed);
                    box_case(async move {
                        log_seed.lock().unwrap().push("seed".into());
                        case.step("insert", "Insert rows", async {
                            Ok::<_, std::io::Error>(())
                        })
                        .await
                    })
                });
        })
        .test_job("api", "API tests", |job| {
            job.stage("Verify")
                .needs("seed")
                .when(Condition::parse("success() && vars.env == 'ci'").unwrap())
                .case_with_retry(
                    "flaky-login",
                    "Flaky login",
                    RetryPolicy::fixed(2, 0),
                    move |_, case| {
                        let log_api = Arc::clone(&log_api);
                        let attempts_api = Arc::clone(&attempts_api);
                        box_case(async move {
                            let attempt = attempts_api.fetch_add(1, Ordering::SeqCst) + 1;
                            log_api.lock().unwrap().push(format!("api-{attempt}"));
                            if attempt == 1 {
                                case.step("call", "Call API", async {
                                    Err::<(), _>(TypedFailure::timeout("transient timeout"))
                                })
                                .await
                            } else {
                                case.step("call", "Call API", async { Ok::<_, std::io::Error>(()) })
                                    .await
                            }
                        })
                    },
                );
        })
        .test_job("prod-only", "Prod check", |job| {
            job.stage("Verify")
                .needs("seed")
                .when(Condition::parse("vars.env == 'prod'").unwrap())
                .case("check", "Never runs in ci", move |_, _case| {
                    let log_skipped = Arc::clone(&log_skipped);
                    box_case(async move {
                        log_skipped.lock().unwrap().push("prod-only".into());
                        Ok(())
                    })
                });
        });

    let outcome = harness
        .run(&HarnessArgs {
            workers: Some(2),
            ..Default::default()
        })
        .await
        .unwrap();
    let HarnessOutcome::Executed(snap) = outcome else {
        panic!("expected executed outcome");
    };
    assert_eq!(snap.status, Status::Passed);
    let events = log.lock().unwrap().clone();
    assert_eq!(events, vec!["seed", "api-1", "api-2"]);
    let summary = snap.summary();
    assert_eq!(summary.cases_passed, 2);
    assert_eq!(summary.cases_flaky, 1);
    assert_eq!(summary.cases_skipped, 1);
    assert_eq!(summary.retries_total, 1);
    assert_eq!(
        snap.row("prod-only", None).and_then(|row| row.skip_reason),
        Some(SkipReason::ConditionFalse)
    );
}

#[tokio::test]
async fn harness_runs_filter_fail_fast_and_guarantees_cleanup() {
    let cleaned = Arc::new(AtomicBool::new(false));
    let cleaned_hook = Arc::clone(&cleaned);
    let ran = Arc::new(AtomicUsize::new(0));
    let ran1 = Arc::clone(&ran);
    let ran2 = Arc::clone(&ran);
    let ran3 = Arc::clone(&ran);

    let harness = PipelineHarness::<String>::new("Harness suite", "Lifecycle test")
        .socket_path(None)
        .tick_interval(None)
        .prepare("prepare", "Prepare fixture", |job| {
            box_value(async move {
                job.step("boot", "Boot env", async { Ok::<_, std::io::Error>(()) })
                    .await?;
                Ok("ctx-ready".to_owned())
            })
        })
        .test_job("auth", "Authentication", |job| {
            job.case("c1", "Fails first", move |ctx, case| {
                let ran1 = Arc::clone(&ran1);
                box_case(async move {
                    assert_eq!(ctx, "ctx-ready");
                    ran1.fetch_add(1, Ordering::Relaxed);
                    case.step("fail", "Assert fail", async {
                        Err::<(), _>(TypedFailure::assertion("expected 200"))
                    })
                    .await
                })
            })
            .case("c2", "Skipped by fail-fast", move |_ctx, _case| {
                let ran2 = Arc::clone(&ran2);
                box_case(async move {
                    ran2.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                })
            });
        })
        .test_job("empty-perf", "Performance", |_| {})
        .test_job("other", "Other aspect", |job| {
            job.case("c3", "Never runs under fail-fast", move |_ctx, _case| {
                let ran3 = Arc::clone(&ran3);
                box_case(async move {
                    ran3.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                })
            });
        })
        .cleanup("cleanup", "Clean up", move |ctx, job| {
            let cleaned_hook = Arc::clone(&cleaned_hook);
            box_case(async move {
                assert_eq!(ctx, "ctx-ready");
                job.step("teardown", "Stop fixture", async {
                    cleaned_hook.store(true, Ordering::Release);
                    Ok::<_, std::io::Error>(())
                })
                .await
            })
        });

    // --list returns matching cases without running prepare or cleanup.
    let list_args = HarnessArgs {
        list: true,
        filters: vec!["auth".into()],
        ..Default::default()
    };
    let listed = harness.list_cases(&list_args);
    assert_eq!(listed.len(), 2);
    assert!(!cleaned.load(Ordering::Acquire));

    let dir = tempfile::tempdir().unwrap();
    let args = HarnessArgs {
        fail_fast: true,
        report_dir: Some(dir.path().to_owned()),
        ..Default::default()
    };
    let err = harness
        .run(&args)
        .await
        .expect_err("failing case must return error");
    assert!(err.to_string().contains("expected 200"));
    assert!(cleaned.load(Ordering::Acquire), "cleanup must always run");
    assert_eq!(
        ran.load(Ordering::Relaxed),
        1,
        "fail-fast must stop dispatching remaining cases"
    );
}

#[test]
fn boxed_dispatch_handles_64_large_async_cases_on_small_debug_stack() {
    let handle = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let mut harness = PipelineHarness::<()>::new("Stress", "64 boxed cases")
                    .socket_path(None)
                    .tick_interval(None)
                    .prepare("prep", "Prep", |_| box_value(async { Ok(()) }));

                harness = harness.test_job("suite", "Large suite", |job| {
                    for i in 0..64 {
                        job.case(format!("case-{i}"), format!("Case {i}"), move |_, case| {
                            box_case(async move {
                                // Large stack array inside each async future state.
                                let buf = [i as u8; 8192];
                                case.step("check", "Verify", async move {
                                    assert_eq!(buf[0], i as u8);
                                    Ok::<_, std::io::Error>(())
                                })
                                .await
                            })
                        });
                    }
                });

                let outcome = harness.run(&HarnessArgs::default()).await.unwrap();
                let HarnessOutcome::Executed(snap) = outcome else {
                    panic!("expected executed outcome");
                };
                assert_eq!(snap.status, Status::Passed);
                assert_eq!(snap.summary().cases_passed, 64);
            });
        })
        .unwrap();
    handle.join().unwrap();
}

#[tokio::test]
async fn box_case_with_and_box_value_with_propagate_results_and_errors() {
    let ok = box_case_with(|| async { Ok(()) }).await;
    assert!(ok.is_ok());

    let err = box_case_with(|| async { Err(TypedFailure::assertion("boom").boxed()) })
        .await
        .expect_err("expected boxed error");
    assert!(err.to_string().contains("boom"));

    let value = box_value_with(|| async { Ok(42usize) }).await.unwrap();
    assert_eq!(value, 42);

    let val_err = box_value_with::<usize, _, _>(|| async {
        Err(TypedFailure::startup("init failed").boxed())
    })
    .await
    .expect_err("expected value error");
    assert!(val_err.to_string().contains("init failed"));
}

#[test]
fn box_case_with_protects_large_imperative_match_on_small_debug_stack() {
    macro_rules! define_large_cases {
        ($($name:ident => $val:expr),+ $(,)?) => {
            $(
                async fn $name(expected: u8) -> RunResult {
                    let buf = [$val; 128 * 1024];
                    tokio::task::yield_now().await;
                    assert_eq!(buf[0], expected);
                    assert_eq!(buf[buf.len() - 1], expected);
                    Ok(())
                }
            )+

            #[inline(never)]
            fn dispatch_imperative(id: u8) -> BoxFuture<'static, RunResult> {
                match id {
                    $($val => box_case_with(move || $name(id)),)+
                    _ => box_case_with(|| async { Err("unknown case".into()) }),
                }
            }
        };
    }

    // 24 distinct async fns x 128 KiB = 3 MiB combined state if eagerly placed on the match
    // stack frame; runs safely on a 2 MiB debug thread stack because box_case_with builds
    // each future inside its own #[inline(never)] frame.
    define_large_cases!(
        c0 => 0, c1 => 1, c2 => 2, c3 => 3, c4 => 4, c5 => 5,
        c6 => 6, c7 => 7, c8 => 8, c9 => 9, c10 => 10, c11 => 11,
        c12 => 12, c13 => 13, c14 => 14, c15 => 15, c16 => 16, c17 => 17,
        c18 => 18, c19 => 19, c20 => 20, c21 => 21, c22 => 22, c23 => 23,
    );

    let handle = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                for id in 0..24u8 {
                    dispatch_imperative(id).await.unwrap();
                }
            });
        })
        .unwrap();
    handle.join().unwrap();
}
