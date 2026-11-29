// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use kat0_pipeline_daemon::{
    DaemonConfig, DaemonState, RunDispatcher, RunQueue, RunRequest, build_router,
    evaluate_cron_tick, serve,
};
use kat0_pipeline_engine::{SecretString, sign_hmac_sha256_hex};
use kat0_pipeline_protocol::limits::MAX_WEBHOOK_BODY_BYTES;
use kat0_pipeline_store::HistoryStore;
use tokio::{net::TcpListener, sync::watch};
use tower::ServiceExt as _;

#[derive(Default)]
struct RecordingDispatcher {
    requests: Mutex<Vec<RunRequest>>,
    delay: Duration,
    cancelled_count: AtomicUsize,
    finished_count: AtomicUsize,
}

impl RecordingDispatcher {
    fn with_delay(delay: Duration) -> Self {
        Self {
            requests: Mutex::new(Vec::new()),
            delay,
            cancelled_count: AtomicUsize::new(0),
            finished_count: AtomicUsize::new(0),
        }
    }
}

impl RunDispatcher for RecordingDispatcher {
    fn dispatch(
        &self,
        request: RunRequest,
        mut cancel: watch::Receiver<bool>,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>> {
        Box::pin(async move {
            if let Ok(mut guard) = self.requests.lock() {
                guard.push(request);
            }
            if !self.delay.is_zero() {
                tokio::select! {
                    () = tokio::time::sleep(self.delay) => {
                        self.finished_count.fetch_add(1, Ordering::SeqCst);
                    }
                    _ = cancel.changed() => {
                        self.cancelled_count.fetch_add(1, Ordering::SeqCst);
                    }
                }
            } else {
                self.finished_count.fetch_add(1, Ordering::SeqCst);
            }
            Ok(())
        })
    }
}

fn write_sample_workflow(dir: &std::path::Path) -> std::path::PathBuf {
    let wf = dir.join("ci.toml");
    assert!(
        std::fs::write(
            &wf,
            r#"
schema_version = 1
title = "Daemon CI"

[[triggers.schedule]]
id = "nightly"
cron = "0 3 * * *"
timezone = "UTC"
overlap = "forbid"
misfire = "coalesce"

[[triggers.schedule]]
id = "frequent"
cron = "*/5 * * * *"
timezone = "UTC"
overlap = "cancel_previous"
misfire = "skip"

[[triggers.webhooks]]
id = "gh-main"
provider = "github"
events = ["push"]
branches = ["main", "release/*"]
paths = ["src/**"]

[[triggers.webhooks]]
id = "gl-mr"
provider = "gitlab"
events = ["pull_request"]

[[triggers.webhooks]]
id = "gen-any"
provider = "generic"
events = ["webhook_custom"]

[jobs.build]
title = "Build"
if = "event.type == 'push' || event.type == 'schedule' || event.type == 'webhook_custom'"
[[jobs.build.steps]]
id = "ok"
title = "Echo"
run = "echo ok"
"#,
        )
        .is_ok()
    );
    wf
}

#[tokio::test]
async fn webhooks_enforce_hmac_replay_body_limit_rate_limit_and_routing() {
    let dir = tempfile::tempdir().unwrap();
    let wf = write_sample_workflow(dir.path());
    let db = dir.path().join("daemon.db");

    let gh_secret = SecretString::new("gh-top-secret".to_owned());
    let gl_secret = SecretString::new("gl-top-token".to_owned());
    let gen_secret = SecretString::new("gen-top-secret".to_owned());

    // 1. Unconfigured secret -> 403 Forbidden (Secure by Default).
    let cfg_no_secret = DaemonConfig::new(vec![wf.clone()], db.clone());
    let workflows = cfg_no_secret.load_workflows().unwrap();
    let history = HistoryStore::open(&db).unwrap();
    let dispatcher = Arc::new(RecordingDispatcher::default());
    let queue = Arc::new(RunQueue::start(16, 2, dispatcher.clone()));
    let state_no_secret = Arc::new(DaemonState::new(
        cfg_no_secret,
        workflows.clone(),
        history.clone(),
        queue.clone(),
    ));
    let app_no_secret = build_router(state_no_secret);

    let res = app_no_secret
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        res.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(res.headers().get("x-frame-options").unwrap(), "DENY");
    queue.drain(Duration::from_secs(2)).await;

    // 2. Configured secrets with fixed deterministic clock.
    let mut cfg = DaemonConfig::new(vec![wf], db);
    cfg.github_secret = Some(gh_secret.clone());
    cfg.gitlab_secret = Some(gl_secret.clone());
    cfg.generic_secret = Some(gen_secret.clone());
    cfg.rate_limit_per_minute = 5;

    let dispatcher = Arc::new(RecordingDispatcher::default());
    let queue = Arc::new(RunQueue::start(16, 2, dispatcher.clone()));
    let fixed_now = 1_700_000_000u64;
    let state = Arc::new(
        DaemonState::new(cfg, workflows, history, queue.clone())
            .with_clock(Arc::new(move || fixed_now)),
    );
    let app = build_router(state);

    let gh_payload = br#"{
        "ref": "refs/heads/main",
        "after": "deadbeef1234",
        "commits": [{"modified": ["src/lib.rs"]}]
    }"#;
    let gh_sig = format!("sha256={}", sign_hmac_sha256_hex(&gh_secret, gh_payload));

    // Invalid HMAC signature -> 401 Unauthorized.
    let bad_sig = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header(
                    "x-hub-signature-256",
                    "sha256=0000000000000000000000000000000000000000000000000000000000000000",
                )
                .header("x-github-event", "push")
                .header("x-github-delivery", "deliv-invalid")
                .body(Body::from(gh_payload.as_slice()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_sig.status(), StatusCode::UNAUTHORIZED);

    // Valid GitHub HMAC -> 202 Accepted and workflow queued with event.* fields.
    let ok_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header("x-hub-signature-256", &gh_sig)
                .header("x-github-event", "push")
                .header("x-github-delivery", "deliv-100")
                .body(Body::from(gh_payload.as_slice()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_res.status(), StatusCode::ACCEPTED);

    // Replay of identical delivery_id -> 409 Conflict.
    let replay_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header("x-hub-signature-256", &gh_sig)
                .header("x-github-event", "push")
                .header("x-github-delivery", "deliv-100")
                .body(Body::from(gh_payload.as_slice()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_res.status(), StatusCode::CONFLICT);

    // Oversized body (> MAX_WEBHOOK_BODY_BYTES) -> 413 Payload Too Large.
    let big_body = vec![b'a'; MAX_WEBHOOK_BODY_BYTES + 64];
    let big_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header("x-hub-signature-256", &gh_sig)
                .header("x-github-event", "push")
                .header("x-github-delivery", "deliv-big")
                .body(Body::from(big_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(big_res.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Generic webhook: stale timestamp -> 401, fresh signed timestamp -> 202.
    let gen_body = br#"{"event":"webhook_custom","fields":{"env":"staging"}}"#;
    let stale_ts = (fixed_now - 600) as i64;
    let stale_msg = [format!("{stale_ts}.").as_bytes(), gen_body.as_slice()].concat();
    let stale_sig = format!("sha256={}", sign_hmac_sha256_hex(&gen_secret, &stale_msg));
    let stale_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/generic")
                .header("x-kat0-timestamp", stale_ts.to_string())
                .header("x-kat0-signature-256", stale_sig)
                .header("x-kat0-delivery", "gen-stale")
                .body(Body::from(gen_body.as_slice()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_res.status(), StatusCode::UNAUTHORIZED);

    let fresh_ts = fixed_now as i64;
    let fresh_msg = [format!("{fresh_ts}.").as_bytes(), gen_body.as_slice()].concat();
    let fresh_sig = format!("sha256={}", sign_hmac_sha256_hex(&gen_secret, &fresh_msg));
    let fresh_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/generic")
                .header("x-kat0-timestamp", fresh_ts.to_string())
                .header("x-kat0-signature-256", fresh_sig)
                .header("x-kat0-delivery", "gen-ok-1")
                .body(Body::from(gen_body.as_slice()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fresh_res.status(), StatusCode::ACCEPTED);

    // Exhaust per-source rate limit (limit = 5 on gitlab) -> 429 Too Many Requests.
    let mut saw_429 = false;
    for idx in 0..7 {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/webhooks/gitlab")
                    .header("x-gitlab-token", "gl-top-token")
                    .header("x-gitlab-event", "Merge Request Hook")
                    .header("x-gitlab-event-uuid", format!("gl-{idx}"))
                    .header("x-forwarded-for", "198.51.100.7")
                    .body(Body::from(
                        r#"{"object_attributes":{"source_branch":"feat/x","target_branch":"main"}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        if res.status() == StatusCode::TOO_MANY_REQUESTS {
            saw_429 = true;
            break;
        }
    }
    assert!(saw_429, "expected 429 Too Many Requests after rate limit");

    queue.drain(Duration::from_secs(2)).await;

    let recorded = dispatcher.requests.lock().unwrap();
    assert!(recorded.len() >= 2);
    assert_eq!(
        recorded[0].event_fields.get("type").map(String::as_str),
        Some("push")
    );
    assert_eq!(
        recorded[0].event_fields.get("branch").map(String::as_str),
        Some("main")
    );
}

#[tokio::test]
async fn cron_enforces_persistence_overlap_and_graceful_shutdown_drain() {
    let dir = tempfile::tempdir().unwrap();
    let wf = write_sample_workflow(dir.path());
    let db = dir.path().join("cron.db");

    let cfg = DaemonConfig::new(vec![wf], db.clone());
    let workflows = cfg.load_workflows().unwrap();
    let history = HistoryStore::open(&db).unwrap();

    // Slow dispatcher so we can exercise overlap=forbid, overlap=cancel_previous, and drain.
    let dispatcher = Arc::new(RecordingDispatcher::with_delay(Duration::from_millis(250)));
    let queue = Arc::new(RunQueue::start(16, 4, dispatcher.clone()));

    // 2026-11-29 03:00:00 UTC matches both `0 3 * * *` (nightly, forbid) and `*/5 * * * *` (frequent, cancel_previous).
    let tick_0300: u64 = 1_795_921_200;
    let first = evaluate_cron_tick(&workflows, &history, &queue, tick_0300).unwrap();
    assert_eq!(first.triggered, 2);

    // Yield briefly so the worker starts executing both dispatched runs before tick_0305 cancels `frequent`.
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Re-evaluating same minute (e.g. after restart) triggers 0 duplicates because watermark was persisted!
    let dup = evaluate_cron_tick(&workflows, &history, &queue, tick_0300 + 30).unwrap();
    assert_eq!(dup.triggered, 0);

    // At 03:05 while the 03:00 `frequent` job is still sleeping (250ms), `overlap = cancel_previous`
    // cancels the prior in-flight run and enqueues the new tick.
    let tick_0305 = tick_0300 + 300;
    let cancel_tick = evaluate_cron_tick(&workflows, &history, &queue, tick_0305).unwrap();
    assert_eq!(cancel_tick.triggered, 1);

    // Also verify `overlap = forbid` skips when the prior `nightly` run is still active:
    // clear its watermark artificially to simulate a second scheduled tick arriving mid-run.
    history
        .record_cron_fired(
            &workflows[0].schedules[0].schedule_key,
            tick_0300 - 86_400,
            None,
            0,
        )
        .unwrap();
    let overlap_tick = evaluate_cron_tick(&workflows, &history, &queue, tick_0300).unwrap();
    assert_eq!(overlap_tick.skipped_overlap, 1);

    // Also test full HTTP+cron `serve()` with graceful shutdown draining active runs.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut cfg_srv = DaemonConfig::new(cfg.workflows.clone(), db);
    cfg_srv.cron_poll_interval = Duration::from_secs(60);
    cfg_srv.shutdown_grace = Duration::from_secs(5);
    let state = Arc::new(DaemonState::new(cfg_srv, workflows, history, queue));

    let drained = Arc::new(AtomicBool::new(false));
    let (shut_tx, mut shut_rx) = watch::channel(false);
    let srv_handle = tokio::spawn(serve(listener, state, async move {
        let _ = shut_rx.changed().await;
    }));

    // Verify TCP listener accepts /healthz, then trigger graceful shutdown.
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();
    assert!(resp.contains("200 OK"), "unexpected healthz: {resp}");
    assert!(resp.contains("\"status\":\"ok\""));

    let _ = shut_tx.send(true);
    srv_handle.await.unwrap().unwrap();
    drained.store(true, Ordering::SeqCst);

    assert!(drained.load(Ordering::SeqCst));
    assert!(
        dispatcher.cancelled_count.load(Ordering::SeqCst) >= 1,
        "expected overlap=cancel_previous to cancel the earlier active run"
    );
    assert!(
        dispatcher.finished_count.load(Ordering::SeqCst) >= 2,
        "expected graceful shutdown to drain active runs to completion"
    );
}

#[tokio::test]
async fn queue_backpressure_returns_503_when_saturated() {
    let dir = tempfile::tempdir().unwrap();
    let wf = write_sample_workflow(dir.path());
    let db = dir.path().join("backpressure.db");

    let mut cfg = DaemonConfig::new(vec![wf], db.clone());
    cfg.gitlab_secret = Some(SecretString::new("bp-token".to_owned()));
    cfg.max_queued_runs = 1;
    cfg.max_concurrent_runs = 1;
    cfg.rate_limit_per_minute = 100;

    let workflows = cfg.load_workflows().unwrap();
    let history = HistoryStore::open(&db).unwrap();
    let dispatcher = Arc::new(RecordingDispatcher::with_delay(Duration::from_millis(500)));
    let queue = Arc::new(RunQueue::start(1, 1, dispatcher));
    let state = Arc::new(DaemonState::new(cfg, workflows, history, queue.clone()));
    let app = build_router(state);

    let mut saw_503 = false;
    for idx in 0..5 {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/webhooks/gitlab")
                    .header("x-gitlab-token", "bp-token")
                    .header("x-gitlab-event", "Merge Request Hook")
                    .header("x-gitlab-event-uuid", format!("bp-{idx}"))
                    .body(Body::from(
                        r#"{"object_attributes":{"source_branch":"feat/bp","target_branch":"main"}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        if res.status() == StatusCode::SERVICE_UNAVAILABLE {
            saw_503 = true;
            break;
        }
    }
    assert!(
        saw_503,
        "expected 503 Service Unavailable when queue saturates"
    );
    queue.drain(Duration::from_secs(2)).await;
}
