// SPDX-License-Identifier: AGPL-3.0-only

use std::path::PathBuf;

use kat0_pipeline_protocol::{
    builder::PipelineBuilder,
    model::{FailureKind, Status},
    v2::validate_snapshot,
    v3::{RunOutcome, TerminalStatus, decode_line},
};
use tokio::{
    io::{AsyncBufReadExt as _, BufReader},
    task::JoinSet,
};

use crate::error::{BoxError, TypedFailure, classify_error};

use super::*;

fn assert_send_sync<T: Send + Sync + Clone + 'static>() {}

fn sample_definition() -> Definition {
    PipelineBuilder::new("Reporter test", "Streams NDJSON over local IPC")
        .stage("Verify", |stage| {
            stage.test_job("func", "Functionality", |job| {
                job.case("login", "Sign in", |_| {});
            });
        })
        .build()
        .unwrap()
}

#[cfg(unix)]
fn spawn_test_server(
    dir: &Path,
    name: &str,
    initial_read_delay: Duration,
) -> (PathBuf, JoinHandle<Vec<Event>>) {
    let sock_path = dir.join(name);
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let reader = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        if !initial_read_delay.is_zero() {
            time::sleep(initial_read_delay).await;
        }
        let mut lines = BufReader::new(stream).lines();
        let mut events = Vec::new();
        while let Some(line) = lines.next_line().await.unwrap() {
            events.push(decode_line(&line).unwrap());
        }
        events
    });
    (sock_path, reader)
}

#[cfg(windows)]
fn spawn_test_server(
    _dir: &Path,
    name: &str,
    initial_read_delay: Duration,
) -> (PathBuf, JoinHandle<Vec<Event>>) {
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::net::windows::named_pipe::ServerOptions;

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pipe_name = format!(
        r"\\.\pipe\kat0-reporter-test-{}-{seq}-{name}",
        std::process::id()
    );
    let server = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .create(&pipe_name)
        .unwrap();
    let reader = tokio::spawn(async move {
        server.connect().await.unwrap();
        if !initial_read_delay.is_zero() {
            time::sleep(initial_read_delay).await;
        }
        let mut lines = BufReader::new(server).lines();
        let mut events = Vec::new();
        while let Some(line) = lines.next_line().await.unwrap() {
            events.push(decode_line(&line).unwrap());
        }
        events
    });
    (PathBuf::from(pipe_name), reader)
}

#[test]
fn reporter_is_clone_send_sync() {
    assert_send_sync::<Reporter>();
}

#[tokio::test]
async fn streams_ndjson_v3_events_over_local_ipc_and_tracks_failure_kinds() {
    let dir = tempfile::tempdir().unwrap();
    let (sock_path, reader) = spawn_test_server(dir.path(), "events.sock", Duration::ZERO);

    let reporter = Reporter::start_with_socket(sample_definition(), 1, Some(&sock_path))
        .await
        .unwrap();
    assert!(reporter.is_orchestrated());
    let result = reporter
        .job("func", async {
            reporter
                .case("func", "login", None, async {
                    reporter
                        .step(
                            "func",
                            Some("login"),
                            "check-cookie",
                            Some("Verify HttpOnly cookie"),
                            async {
                                Err::<(), _>(TypedFailure::new(
                                    FailureKind::Assertion,
                                    "private assertion detail",
                                ))
                            },
                        )
                        .await
                })
                .await
        })
        .await;
    assert!(result.is_err());

    let snapshot = reporter.finish(false).await.unwrap();
    assert_eq!(snapshot.status, Status::Failed);
    assert_eq!(
        snapshot
            .case_row("func", "login", Some("check-cookie"))
            .map(|row| row.status),
        Some(Status::Failed)
    );

    let events = reader.await.unwrap();
    assert!(matches!(events.first(), Some(Event::RunStarted { .. })));
    assert!(matches!(
        events.last(),
        Some(Event::RunFinished {
            status: RunOutcome::Failed,
            ..
        })
    ));
    assert!(events.iter().any(|event| matches!(
        event,
        Event::StepFinished {
            step_id,
            status: TerminalStatus::Failed,
            kind: Some(FailureKind::Assertion),
            ..
        } if step_id == "check-cookie"
    )));
}

#[tokio::test]
async fn degrades_gracefully_when_ipc_socket_is_missing_or_closed() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.sock");
    let reporter = Reporter::start_with_socket(sample_definition(), 1, Some(&missing))
        .await
        .unwrap();
    assert!(!reporter.is_orchestrated());
    reporter
        .job("func", async { reporter.skip_case("func", "login").await })
        .await
        .unwrap();
    let snapshot = reporter.finish(true).await.unwrap();
    assert_eq!(snapshot.status, Status::Passed);
    assert_eq!(
        snapshot
            .case_row("func", "login", None)
            .map(|row| row.status),
        Some(Status::Skipped)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_worker_concurrent_tasks_stream_valid_events_even_with_slow_reader() {
    let dir = tempfile::tempdir().unwrap();
    // Delay reading from the IPC server to prove workers never block on socket I/O.
    let (sock_path, reader) =
        spawn_test_server(dir.path(), "concurrent.sock", Duration::from_millis(80));

    let definition = PipelineBuilder::new("Concurrent suite", "4 parallel workers")
        .stage("Parallel", |stage| {
            for worker in 1..=4 {
                stage.test_job(format!("job-{worker}"), format!("Job {worker}"), |job| {
                    job.case(format!("case-{worker}"), format!("Case {worker}"), |_| {});
                });
            }
        })
        .build()
        .unwrap();

    let reporter = Reporter::start_with_socket(definition, 4, Some(&sock_path))
        .await
        .unwrap();
    let ticker = reporter.start_ticking(Duration::from_millis(50));

    let mut workers = JoinSet::new();
    for worker in 1..=4 {
        let reporter = reporter.clone();
        workers.spawn(async move {
            let job_id = format!("job-{worker}");
            let case_id = format!("case-{worker}");
            reporter
                .job(&job_id, async {
                    reporter
                        .case(&job_id, &case_id, None, async {
                            reporter
                                .step(
                                    &job_id,
                                    Some(&case_id),
                                    "check",
                                    Some("Verify parallel step"),
                                    async {
                                        time::sleep(Duration::from_millis(20)).await;
                                        Ok::<(), std::io::Error>(())
                                    },
                                )
                                .await
                        })
                        .await
                })
                .await
        });
    }

    while let Some(result) = workers.join_next().await {
        result.unwrap().unwrap();
    }
    ticker.stop().await;

    let snapshot = reporter.finish(true).await.unwrap();
    validate_snapshot(&snapshot).unwrap();
    assert_eq!(snapshot.status, Status::Passed);
    for worker in 1..=4 {
        assert_eq!(
            snapshot.job_status(&format!("job-{worker}")),
            Some(Status::Passed)
        );
    }

    // Replay all events received on the IPC endpoint to verify strict ordering and integrity.
    let events = reader.await.unwrap();
    let mut iter = events.into_iter();
    let mut replayed = RunState::start(iter.next().unwrap()).unwrap();
    assert_eq!(replayed.workers(), 4);
    for event in iter {
        replayed.apply(event).unwrap();
    }
    assert!(replayed.is_finished());
    assert_eq!(replayed.snapshot().status, Status::Passed);
}

#[tokio::test]
async fn cancelling_nested_step_case_or_job_emits_failed_terminal_transitions() {
    let dir = tempfile::tempdir().unwrap();
    let (sock_path, reader) = spawn_test_server(dir.path(), "cancel.sock", Duration::ZERO);

    let reporter = Reporter::start_with_socket(sample_definition(), 1, Some(&sock_path))
        .await
        .unwrap();

    // Cancel a step inside an active case/job via an external timeout, then run a cleanup step.
    reporter
        .job("func", async {
            let case_result = reporter
                .case("func", "login", None, async {
                    let timed_out = timeout(
                        Duration::from_millis(20),
                        reporter.step(
                            "func",
                            Some("login"),
                            "stalled",
                            Some("Stalled step"),
                            async { std::future::pending::<Result<(), std::io::Error>>().await },
                        ),
                    )
                    .await;
                    assert!(timed_out.is_err());

                    // Subsequent cleanup step in the same case must still succeed because
                    // ScopeGuard closed "stalled" cleanly on drop.
                    reporter
                        .step(
                            "func",
                            Some("login"),
                            "cleanup",
                            Some("Cleanup after cancel"),
                            async { Ok::<(), std::io::Error>(()) },
                        )
                        .await?;

                    Err::<(), BoxError>(
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "outer timeout cancelled step",
                        )
                        .into(),
                    )
                })
                .await;
            assert!(case_result.is_err());
            case_result
        })
        .await
        .expect_err("job should fail after cancelled step");

    let snapshot = reporter.finish(false).await.unwrap();
    validate_snapshot(&snapshot).unwrap();
    assert_eq!(snapshot.status, Status::Failed);
    assert_eq!(
        snapshot
            .case_row("func", "login", Some("stalled"))
            .map(|row| row.status),
        Some(Status::Failed)
    );
    assert_eq!(
        snapshot
            .case_row("func", "login", Some("cleanup"))
            .map(|row| row.status),
        Some(Status::Passed)
    );

    // Verify the wire event stream replays cleanly with zero protocol errors.
    let events = reader.await.unwrap();
    let mut iter = events.into_iter();
    let mut replayed = RunState::start(iter.next().unwrap()).unwrap();
    for event in iter {
        replayed.apply(event).unwrap();
    }
    assert!(replayed.is_finished());
    validate_snapshot(replayed.snapshot()).unwrap();

    // Also verify full 3-level nested cancellation (job -> case -> step) unwinds in order.
    let (nested_sock, nested_reader) =
        spawn_test_server(dir.path(), "cancel-nested.sock", Duration::ZERO);
    let nested_reporter = Reporter::start_with_socket(sample_definition(), 1, Some(&nested_sock))
        .await
        .unwrap();
    let cancelled = timeout(
        Duration::from_millis(20),
        nested_reporter.job("func", async {
            nested_reporter
                .case("func", "login", None, async {
                    nested_reporter
                        .step(
                            "func",
                            Some("login"),
                            "deep-hang",
                            Some("Deep hang"),
                            async { std::future::pending::<Result<(), std::io::Error>>().await },
                        )
                        .await
                })
                .await
        }),
    )
    .await;
    assert!(cancelled.is_err());

    let nested_snapshot = nested_reporter.finish(false).await.unwrap();
    validate_snapshot(&nested_snapshot).unwrap();
    assert_eq!(nested_snapshot.status, Status::Failed);
    assert_eq!(nested_snapshot.job_status("func"), Some(Status::Failed));
    assert_eq!(
        nested_snapshot
            .case_row("func", "login", Some("deep-hang"))
            .map(|row| row.status),
        Some(Status::Failed)
    );

    let nested_events = nested_reader.await.unwrap();
    let mut nested_iter = nested_events.into_iter();
    let mut nested_replayed = RunState::start(nested_iter.next().unwrap()).unwrap();
    for event in nested_iter {
        nested_replayed.apply(event).unwrap();
    }
    assert!(nested_replayed.is_finished());
    validate_snapshot(nested_replayed.snapshot()).unwrap();
}

#[tokio::test]
async fn tick_guard_emits_monotonic_ticks_and_stops_on_drop() {
    let reporter = Reporter::start_with_socket(sample_definition(), 1, None)
        .await
        .unwrap();
    let ticker = reporter.start_ticking(Duration::from_millis(50));
    time::sleep(Duration::from_millis(120)).await;
    ticker.stop().await;
    assert!(reporter.snapshot().await.elapsed_ms >= 40);
    reporter.tick().await.unwrap();
    let final_snapshot = reporter.finish(true).await.unwrap();
    assert_eq!(final_snapshot.status, Status::Passed);
}

#[tokio::test]
async fn builder_redacts_secrets_tracks_fail_fast_and_supports_cancelled_finish() {
    let definition = PipelineBuilder::new("Suite for s3cr3t-pass", "Uses s3cr3t-pass")
        .stage("Verify", |stage| {
            stage.test_job("func", "Auth", |job| {
                job.case("login", "Sign in", |_| {});
            });
        })
        .build()
        .unwrap();

    let reporter = Reporter::builder(definition, 1)
        .socket_path(None)
        .redact_secret("s3cr3t-pass")
        .with_redactor(crate::redact::redact_common_credentials)
        .fail_fast(true)
        .start()
        .await
        .unwrap();

    assert!(reporter.fail_fast());
    assert!(!reporter.has_failed());
    assert!(!reporter.should_stop());

    let err = reporter
        .with_job("func", async |job| {
            job.with_case("login", None, async |case| {
                case.step("bad", "Try s3cr3t-pass", async {
                    Err::<(), _>(TypedFailure::assertion(
                        "auth failed with s3cr3t-pass at https://admin:pw@example.com Bearer tok123",
                    ))
                })
                .await
            })
            .await
        })
        .await
        .expect_err("step must fail");

    assert!(reporter.has_failed());
    assert!(reporter.should_stop());
    assert_eq!(classify_error(err.as_ref()), FailureKind::Assertion);
    let display = format!("{err}");
    let debug = format!("{err:?}");
    for rendered in [&display, &debug] {
        assert!(
            !rendered.contains("s3cr3t-pass"),
            "leaked secret: {rendered}"
        );
        assert!(
            !rendered.contains("admin:pw"),
            "leaked url cred: {rendered}"
        );
        assert!(!rendered.contains("tok123"), "leaked bearer: {rendered}");
    }
    assert!(display.contains("[REDACTED]"));

    let snap = reporter.finish_cancelled().await.unwrap();
    assert_eq!(snap.status, Status::Cancelled);
    let encoded = String::from_utf8(kat0_pipeline_protocol::v2::encode(&snap).unwrap()).unwrap();
    assert!(!encoded.contains("s3cr3t-pass"));
    assert!(encoded.contains("[REDACTED]"));
}
