// SPDX-License-Identifier: AGPL-3.0-only

use std::{collections::BTreeMap, path::Path};

use axum::{http::StatusCode, routing::get};
use kat0_pipeline_engine::ArtifactStore as _;
use kat0_pipeline_protocol::model::{Column, Definition, Job, JobState, Row, Snapshot, Status};
use kat0_pipeline_store::LocalCasStore;
use serde_json::{Value, json};
use tokio::{
    fs,
    io::{AsyncBufReadExt as _, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::Notify,
};

use super::*;
use crate::{
    bundle::Bundle,
    transport::sse::{ClientPool, MAX_CLIENTS, PublishedSnapshot, watch_events},
    wire,
};

async fn request(server: &LocalServer, path: &str) -> String {
    let address = server.origin().strip_prefix("http://").unwrap();
    let message = format!("GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n");
    timeout(Duration::from_secs(5), async {
        let mut client = TcpStream::connect(address).await?;
        client.write_all(message.as_bytes()).await?;
        let mut response = String::new();
        client.read_to_string(&mut response).await?;
        Ok::<_, io::Error>(response)
    })
    .await
    .unwrap()
    .unwrap()
}

async fn open_sse(server: &LocalServer) -> (String, BufReader<TcpStream>) {
    let address = server.origin().strip_prefix("http://").unwrap();
    let message = format!(
        "GET /events HTTP/1.1\r\nHost: {address}\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n"
    );
    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(message.as_bytes()).await.unwrap();
    let mut reader = BufReader::new(client);
    let mut headers = String::new();
    loop {
        let mut line = String::new();
        timeout(Duration::from_secs(5), reader.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        headers.push_str(&line);
        if line == "\r\n" || line.is_empty() {
            break;
        }
    }
    (headers, reader)
}

async fn next_sse_json(reader: &mut BufReader<TcpStream>) -> Option<Value> {
    loop {
        let mut line = String::new();
        let read = timeout(Duration::from_secs(5), reader.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        if read == 0 {
            return None;
        }
        if let Some(payload) = line.strip_prefix("data: ") {
            return Some(serde_json::from_str(payload.trim()).unwrap());
        }
    }
}

async fn replace(path: &Path, doc: &Value) {
    let staged = path.with_extension("tmp");
    fs::write(&staged, serde_json::to_vec(doc).unwrap())
        .await
        .unwrap();
    fs::rename(staged, path).await.unwrap();
}

fn minimal_snapshot(status: Status, elapsed_ms: u64) -> Snapshot {
    let definition = Definition {
        title: "Live run".into(),
        description: "SSE test".into(),
        columns: vec![Column {
            title: "Verify".into(),
            jobs: vec![Job {
                id: "check".into(),
                title: "Check".into(),
                is_test: true,
                dependencies: vec![],
                steps: vec![],
                cases: vec![],
                matrix_group: None,
                matrix_values: BTreeMap::new(),
                origin: kat0_pipeline_protocol::model::JobOrigin::Static,
            }],
        }],
    };
    let row = match status {
        Status::Running => Row::running(0),
        Status::Passed | Status::Failed => Row::completed(status, 0, elapsed_ms),
        _ => Row::pending(),
    };
    Snapshot::from_parts(
        definition,
        status,
        elapsed_ms,
        BTreeMap::from([(
            "check".into(),
            JobState {
                row,
                steps: BTreeMap::new(),
                cases: BTreeMap::new(),
            },
        )]),
    )
    .unwrap()
}

fn published(status: Status, elapsed_ms: u64) -> PublishedSnapshot {
    PublishedSnapshot::new(Arc::new(minimal_snapshot(status, elapsed_ms)))
}

#[tokio::test]
async fn live_sse_streams_watch_updates_closes_on_terminal_and_serves_late_clients() {
    let (tx, rx) = watch::channel(published(Status::Running, 100));
    let bundle = Arc::new(Bundle::for_test());
    let hash = bundle.loader_csp_hash().to_owned();
    let server = LocalServer::start(Some(&hash), move |shutdown| {
        live_routes(rx, bundle, shutdown)
    })
    .unwrap();

    let (headers, mut stream) = open_sse(&server).await;
    assert!(headers.starts_with("HTTP/1.1 200"));
    assert!(headers.lines().any(|line| {
        line.to_ascii_lowercase()
            .starts_with("content-type: text/event-stream")
    }));
    assert!(
        headers
            .lines()
            .any(|line| line.eq_ignore_ascii_case("cache-control: no-store"))
    );

    let first = next_sse_json(&mut stream).await.unwrap();
    assert_eq!(first["status"], "running");
    assert_eq!(first["elapsed_ms"], 100);

    tx.send(published(Status::Running, 250)).unwrap();
    let second = next_sse_json(&mut stream).await.unwrap();
    assert_eq!(second["elapsed_ms"], 250);

    tx.send(published(Status::Passed, 400)).unwrap();
    let terminal = next_sse_json(&mut stream).await.unwrap();
    assert_eq!(terminal["status"], "passed");
    assert_eq!(terminal["elapsed_ms"], 400);
    // Stream must close automatically after delivering the terminal frame.
    assert!(next_sse_json(&mut stream).await.is_none());

    // Late-connecting SSE client still receives the terminal frame once and closes.
    let (late_headers, mut late_stream) = open_sse(&server).await;
    assert!(late_headers.starts_with("HTTP/1.1 200"));
    let late_frame = next_sse_json(&mut late_stream).await.unwrap();
    assert_eq!(late_frame["status"], "passed");
    assert!(next_sse_json(&mut late_stream).await.is_none());

    // GET / after terminal renders data-live="false".
    let page = request(&server, "/").await;
    assert!(page.contains(r#"id="panel" data-live="false""#));

    timeout(Duration::from_secs(1), server.close())
        .await
        .expect("server closes promptly")
        .unwrap();
}

#[tokio::test]
async fn live_sse_enforces_client_cap_and_closes_promptly_on_server_shutdown() {
    let (_tx, rx) = watch::channel(published(Status::Running, 100));
    let bundle = Arc::new(Bundle::for_test());
    let hash = bundle.loader_csp_hash().to_owned();
    let server = LocalServer::start(Some(&hash), move |shutdown| {
        live_routes(rx, bundle, shutdown)
    })
    .unwrap();

    let mut streams = Vec::with_capacity(MAX_CLIENTS);
    for _ in 0..MAX_CLIENTS {
        let (headers, mut stream) = open_sse(&server).await;
        assert!(headers.starts_with("HTTP/1.1 200"));
        assert_eq!(
            next_sse_json(&mut stream).await.unwrap()["status"],
            "running"
        );
        streams.push(stream);
    }

    // Next SSE client exceeds MAX_CLIENTS and gets 503.
    let overflow = request(&server, "/events").await;
    assert!(overflow.starts_with("HTTP/1.1 503"));

    // Dropping one client frees its slot via RAII guard.
    streams.pop();
    let mut replacement = None;
    for _ in 0..20 {
        let (headers, stream) = open_sse(&server).await;
        if headers.starts_with("HTTP/1.1 200") {
            replacement = Some(stream);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut replacement = replacement.expect("dropping a client should free an SSE slot");
    assert_eq!(
        next_sse_json(&mut replacement).await.unwrap()["status"],
        "running"
    );
    streams.push(replacement);

    // LocalServer::close() must terminate all active SSE streams well under 1 second.
    timeout(Duration::from_secs(1), server.close())
        .await
        .expect("close must terminate open SSE streams promptly")
        .unwrap();
    for mut stream in streams {
        assert!(next_sse_json(&mut stream).await.is_none());
    }
}

#[tokio::test]
async fn watch_events_returns_204_once_shutdown_is_triggered() {
    let (_tx, rx) = watch::channel(published(Status::Running, 100));
    let (stop_tx, stop_rx) = watch::channel(true);
    let _keep = stop_tx;
    let response = watch_events(rx, ShutdownSignal(stop_rx), &ClientPool::default());
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn serves_dynamic_panel_and_file_updates_only_with_initial_definition() {
    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("state.json");
    let bytes = include_bytes!("../../../fixtures/web_regression.json");
    let mut doc: Value = serde_json::from_slice(bytes).unwrap();
    fs::write(&path, bytes).await.unwrap();
    let initial = wire::decode(bytes).unwrap();
    let bundle = Arc::new(Bundle::for_test());
    let mut shutdown_observer = None;
    let server = LocalServer::start(Some(bundle.loader_csp_hash()), |shutdown| {
        shutdown_observer = Some(shutdown.clone());
        file_routes(path.clone(), initial.clone(), Arc::clone(&bundle), shutdown)
    })
    .unwrap();
    let shutdown_observer = shutdown_observer.expect("builder should receive ShutdownSignal");
    assert!(!shutdown_observer.is_triggered());
    assert!(Arc::strong_count(&bundle) >= 2);
    assert!(server.origin().starts_with("http://127.0.0.1:"));

    let response = request(&server, "/").await;
    assert!(response.starts_with("HTTP/1.1 200"));
    assert!(
        response
            .lines()
            .any(|line| line.eq_ignore_ascii_case("cache-control: no-store"))
    );
    let body = response.split_once("\r\n\r\n").unwrap().1;
    assert!(body.contains(r#"id="panel" data-live="true""#));
    assert!(body.contains(r#""elapsed_ms":48300"#));

    assert!(
        request(&server, "/demo/counter")
            .await
            .starts_with("HTTP/1.1 404")
    );

    let read = async || {
        let response = request(&server, "/snapshot").await;
        assert!(response.starts_with("HTTP/1.1 200"));
        assert!(
            response
                .lines()
                .any(|line| line.eq_ignore_ascii_case("cache-control: no-store"))
        );
        serde_json::from_str::<Value>(response.split_once("\r\n\r\n").unwrap().1).unwrap()
    };
    assert_eq!(read().await, doc["snapshot"]);

    let (sse_headers, mut sse_stream) = open_sse(&server).await;
    assert!(sse_headers.starts_with("HTTP/1.1 200"));
    assert_eq!(
        next_sse_json(&mut sse_stream).await.unwrap()["elapsed_ms"],
        48_300
    );

    doc["snapshot"]["elapsed_ms"] = json!(48_500);
    replace(&path, &doc).await;
    assert_eq!(read().await, doc["snapshot"]);
    assert_eq!(
        next_sse_json(&mut sse_stream).await.unwrap()["elapsed_ms"],
        48_500
    );
    let updated_page = request(&server, "/").await;
    assert!(updated_page.contains(r#""elapsed_ms":48500"#));
    assert!(updated_page.contains(r#"id="panel" data-live="true""#));

    // Transition to a terminal snapshot and verify GET / switches data-live to false
    // and SSE delivers the final frame and closes.
    let mut terminal = doc.clone();
    terminal["snapshot"]["status"] = json!("failed");
    terminal["snapshot"]["elapsed_ms"] = json!(50_000);
    for (job_id, job) in terminal["snapshot"]["jobs"].as_object_mut().unwrap() {
        let row = job["row"].as_object_mut().unwrap();
        match row["status"].as_str().unwrap() {
            "pending" => {
                row["status"] = json!("skipped");
                for step in job["steps"].as_object_mut().unwrap().values_mut() {
                    step["status"] = json!("skipped");
                }
            }
            "running" => {
                let start = row["started_ms"].as_u64().unwrap();
                row["status"] = json!("failed");
                row["duration_ms"] = json!(50_000 - start);
                for step in job["steps"].as_object_mut().unwrap().values_mut() {
                    match step["status"].as_str().unwrap() {
                        "running" => {
                            let step_start = step["started_ms"].as_u64().unwrap();
                            step["status"] = json!("failed");
                            step["duration_ms"] = json!(50_000 - step_start);
                        }
                        "pending" => {
                            step["status"] = json!("skipped");
                        }
                        _ => {}
                    }
                }
            }
            _ => {
                let _ = job_id;
            }
        }
    }
    replace(&path, &terminal).await;
    let sse_terminal = next_sse_json(&mut sse_stream).await.unwrap();
    assert_eq!(sse_terminal["status"], "failed");
    assert_eq!(sse_terminal["elapsed_ms"], 50_000);
    assert!(next_sse_json(&mut sse_stream).await.is_none());

    let terminal_page = request(&server, "/").await;
    assert!(terminal_page.starts_with("HTTP/1.1 200"));
    assert!(terminal_page.contains(r#"id="panel" data-live="false""#));
    assert!(terminal_page.contains(r#""elapsed_ms":50000"#));

    let mut wrong = doc.clone();
    wrong["snapshot"]["definition"]["title"] = json!("Different execution");
    replace(&path, &wrong).await;
    assert!(
        request(&server, "/snapshot")
            .await
            .starts_with("HTTP/1.1 503")
    );
    fs::write(&path, b"{}").await.unwrap();
    assert!(
        request(&server, "/snapshot")
            .await
            .starts_with("HTTP/1.1 503")
    );
    replace(&path, &doc).await;
    assert_eq!(read().await, doc["snapshot"]);
    server.close().await.unwrap();
    // Verify deterministic teardown (ShutdownSignal triggered + Router/FileState dropped with
    // TcpListener) without probing the freed ephemeral port, which another parallel test can
    // rebind immediately.
    assert!(shutdown_observer.is_triggered());
    assert_eq!(Arc::strong_count(&bundle), 1);
}

#[tokio::test]
async fn close_notifies_long_lived_handlers_before_timeout() {
    let entered = Arc::new(Notify::new());
    let entered_handler = Arc::clone(&entered);
    let server = LocalServer::start(None, move |shutdown| {
        Router::new().route(
            "/hold",
            get(move || {
                let entered = Arc::clone(&entered_handler);
                let mut shutdown = shutdown.clone();
                async move {
                    assert!(!shutdown.is_triggered());
                    entered.notify_one();
                    shutdown.triggered().await;
                    assert!(shutdown.is_triggered());
                    StatusCode::NO_CONTENT
                }
            }),
        )
    })
    .unwrap();

    let address = server.origin().strip_prefix("http://").unwrap().to_owned();
    let client = tokio::spawn(async move {
        let mut stream = TcpStream::connect(&address).await.unwrap();
        let message = format!("GET /hold HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n");
        stream.write_all(message.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response
    });

    timeout(Duration::from_secs(2), entered.notified())
        .await
        .expect("handler should receive request");
    timeout(Duration::from_secs(2), server.close())
        .await
        .expect("close should finish promptly via ShutdownSignal")
        .unwrap();
    let response = client.await.unwrap();
    assert!(response.starts_with("HTTP/1.1 204"));
}

async fn raw_request(server: &LocalServer, raw_http: &str) -> String {
    let address = server.origin().strip_prefix("http://").unwrap();
    timeout(Duration::from_secs(5), async {
        let mut client = TcpStream::connect(address).await?;
        client.write_all(raw_http.as_bytes()).await?;
        let mut response = String::new();
        client.read_to_string(&mut response).await?;
        Ok::<_, io::Error>(response)
    })
    .await
    .unwrap()
    .unwrap()
}

#[tokio::test]
async fn enforces_security_headers_host_validation_and_fetch_metadata() {
    let (_tx, rx) = watch::channel(published(Status::Running, 100));
    let bundle = Arc::new(Bundle::for_test());
    let expected_hash = bundle.loader_csp_hash().to_owned();
    let server = LocalServer::start(Some(&expected_hash), move |shutdown| {
        live_routes(rx, bundle, shutdown)
    })
    .unwrap();
    let host = server.origin().strip_prefix("http://").unwrap();

    // Valid request carries full security header baseline with hash-pinned script CSP.
    let ok = request(&server, "/").await;
    assert!(ok.starts_with("HTTP/1.1 200"));
    let lower = ok.to_ascii_lowercase();
    assert!(lower.contains("cache-control: no-store"));
    assert!(lower.contains("x-content-type-options: nosniff"));
    assert!(lower.contains("x-frame-options: deny"));
    assert!(lower.contains("referrer-policy: no-referrer"));
    assert!(lower.contains("content-security-policy: default-src 'none'"));
    assert!(ok.contains(&format!(
        "script-src {expected_hash} 'self' 'wasm-unsafe-eval'"
    )));
    assert!(!ok.contains("data: 'wasm-unsafe-eval'"));
    assert!(!lower.contains("script-src 'unsafe-inline'"));
    assert!(!lower.contains("style-src 'unsafe-inline'"));
    assert!(!lower.contains("style-src-elem 'unsafe-inline'"));
    assert!(
        lower.contains("style-src data:; style-src-elem data:; style-src-attr 'unsafe-inline'")
    );

    // Live HTTP serves panel JS and WASM via 'self' endpoints.
    let panel_js = request(&server, "/assets/panel.js").await;
    assert!(panel_js.starts_with("HTTP/1.1 200"));
    assert!(
        panel_js
            .to_ascii_lowercase()
            .contains("content-type: text/javascript")
    );
    assert!(panel_js.ends_with("js"));

    let panel_wasm = request(&server, "/assets/panel.wasm").await;
    assert!(panel_wasm.starts_with("HTTP/1.1 200"));
    assert!(
        panel_wasm
            .to_ascii_lowercase()
            .contains("content-type: application/wasm")
    );

    // Mismatched Host header (DNS rebinding) is rejected with 421.
    let rebind = raw_request(
        &server,
        "GET / HTTP/1.1\r\nHost: evil.example:1234\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(rebind.starts_with("HTTP/1.1 421"));
    assert!(
        rebind
            .to_ascii_lowercase()
            .contains("x-frame-options: deny")
    );

    // Cross-site and same-site browser fetches to /snapshot or /events are rejected with 403.
    for site in ["cross-site", "same-site"] {
        for path in [
            "/snapshot",
            "/events",
            "/assets/panel.js",
            "/assets/panel.wasm",
        ] {
            let blocked = raw_request(
                &server,
                &format!(
                    "GET {path} HTTP/1.1\r\nHost: {host}\r\nSec-Fetch-Site: {site}\r\nConnection: close\r\n\r\n"
                ),
            )
            .await;
            assert!(
                blocked.starts_with("HTTP/1.1 403"),
                "expected 403 for {site} {path}, got: {blocked}"
            );
        }
    }

    // Same-origin fetch to /snapshot succeeds.
    let same_origin = raw_request(
        &server,
        &format!(
            "GET /snapshot HTTP/1.1\r\nHost: {host}\r\nSec-Fetch-Site: same-origin\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(same_origin.starts_with("HTTP/1.1 200"));

    server.close().await.unwrap();

    // A server started without a panel bundle denies inline scripts completely.
    let strict =
        LocalServer::start(None, |_| Router::new().route("/", get(|| async { "ok" }))).unwrap();
    let strict_resp = request(&strict, "/").await;
    assert!(strict_resp.starts_with("HTTP/1.1 200"));
    assert!(
        strict_resp
            .to_ascii_lowercase()
            .contains("script-src 'none'")
    );
    strict.close().await.unwrap();
}

#[tokio::test]
async fn artifact_download_endpoint_enforces_attachment_disposition_nosniff_and_validation() {
    let store_dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        LocalCasStore::open(
            store_dir.path(),
            kat0_pipeline_engine::ArtifactQuota::default(),
        )
        .unwrap(),
    );
    let desc = store
        .put_bytes(
            kat0_pipeline_engine::ArtifactPutRequest {
                run_id: "run-http",
                job_id: "build",
                name: "trace.zip",
                original_rel_path: "traces/trace.zip",
                created_at_ms: 1_000,
                ttl_secs: None,
            },
            b"PK\x03\x04payload",
        )
        .unwrap();
    let other_desc = store
        .put_bytes(
            kat0_pipeline_engine::ArtifactPutRequest {
                run_id: "run-other",
                job_id: "build",
                name: "secret.log",
                original_rel_path: "logs/secret.log",
                created_at_ms: 1_100,
                ttl_secs: None,
            },
            b"other-run-artifact",
        )
        .unwrap();

    let (_tx, rx) = watch::channel(published(Status::Running, 50));
    let bundle = Arc::new(Bundle::for_test());
    let hash = bundle.loader_csp_hash().to_owned();
    let scoped = RunArtifactStore::new(store, "run-http");
    let server = LocalServer::start(Some(&hash), move |shutdown| {
        live_routes_with_artifacts(rx, bundle, shutdown, Some(scoped))
    })
    .unwrap();

    let ok_resp = request(&server, &format!("/artifacts/{}/trace.zip", desc.sha256)).await;
    assert!(ok_resp.starts_with("HTTP/1.1 200"), "got: {ok_resp}");
    let lower = ok_resp.to_ascii_lowercase();
    assert!(lower.contains("content-type: application/octet-stream"));
    assert!(lower.contains("content-disposition: attachment; filename=\"trace.zip\""));
    assert!(lower.contains("x-content-type-options: nosniff"));
    assert!(ok_resp.ends_with("PK\x03\x04payload"));

    // Valid SHA-256 belonging to the active run requested under a different filename must 404.
    let wrong_name_resp =
        request(&server, &format!("/artifacts/{}/spoofed.exe", desc.sha256)).await;
    assert!(
        wrong_name_resp.starts_with("HTTP/1.1 404"),
        "expected 404 for mismatched artifact filename, got: {wrong_name_resp}"
    );

    // Blob belonging to another run in the same CAS is NOT served (least privilege).
    let other_run_resp = request(
        &server,
        &format!("/artifacts/{}/secret.log", other_desc.sha256),
    )
    .await;
    assert!(
        other_run_resp.starts_with("HTTP/1.1 404"),
        "expected 404 for cross-run blob, got: {other_run_resp}"
    );

    // Invalid digest or filename rejected with 400.
    let bad_sha = request(&server, "/artifacts/not-a-sha/trace.zip").await;
    assert!(bad_sha.starts_with("HTTP/1.1 400"), "got: {bad_sha}");
    let bad_name = request(&server, &format!("/artifacts/{}/.hidden", desc.sha256)).await;
    assert!(bad_name.starts_with("HTTP/1.1 400"), "got: {bad_name}");

    // Cross-site fetch to /artifacts/ is rejected with 403.
    let host = server.origin().strip_prefix("http://").unwrap();
    let mut client = TcpStream::connect(host).await.unwrap();
    let cross = format!(
        "GET /artifacts/{}/trace.zip HTTP/1.1\r\nHost: {host}\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n",
        desc.sha256
    );
    client.write_all(cross.as_bytes()).await.unwrap();
    let mut cross_resp = String::new();
    client.read_to_string(&mut cross_resp).await.unwrap();
    assert!(cross_resp.starts_with("HTTP/1.1 403"), "got: {cross_resp}");

    server.close().await.unwrap();
}

#[tokio::test]
async fn artifact_download_runs_off_executor_without_blocking_snapshot_endpoint() {
    let store_dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        LocalCasStore::open(
            store_dir.path(),
            kat0_pipeline_engine::ArtifactQuota::default(),
        )
        .unwrap(),
    );
    let payload = vec![0x5Au8; 1024 * 1024];
    let desc = store
        .put_bytes(
            kat0_pipeline_engine::ArtifactPutRequest {
                run_id: "run-concurrent",
                job_id: "build",
                name: "bundle.bin",
                original_rel_path: "dist/bundle.bin",
                created_at_ms: 2_000,
                ttl_secs: None,
            },
            &payload,
        )
        .unwrap();

    let (_tx, rx) = watch::channel(published(Status::Running, 50));
    let bundle = Arc::new(Bundle::for_test());
    let hash = bundle.loader_csp_hash().to_owned();
    let scoped = RunArtifactStore::new(store, "run-concurrent");
    let server = LocalServer::start(Some(&hash), move |shutdown| {
        live_routes_with_artifacts(rx, bundle, shutdown, Some(scoped))
    })
    .unwrap();

    let artifact_path = format!("/artifacts/{}/bundle.bin", desc.sha256);
    let (artifact_resp, snapshot_resp) = tokio::join!(
        request(&server, &artifact_path),
        request(&server, "/snapshot")
    );
    assert!(artifact_resp.starts_with("HTTP/1.1 200"));
    assert!(artifact_resp.ends_with(&"Z".repeat(64)));
    assert!(snapshot_resp.starts_with("HTTP/1.1 200"));

    let missing_sha = "0".repeat(64);
    let missing_resp = request(&server, &format!("/artifacts/{missing_sha}/bundle.bin")).await;
    assert!(missing_resp.starts_with("HTTP/1.1 404"));

    server.close().await.unwrap();
}

#[tokio::test]
async fn rejects_non_utf8_sec_fetch_site_header_on_protected_endpoints() {
    let (_tx, rx) = watch::channel(published(Status::Running, 50));
    let bundle = Arc::new(Bundle::for_test());
    let hash = bundle.loader_csp_hash().to_owned();
    let server = LocalServer::start(Some(&hash), move |shutdown| {
        live_routes(rx, bundle, shutdown)
    })
    .unwrap();

    let host = server.origin().strip_prefix("http://").unwrap();
    for path in [
        "/events",
        "/snapshot",
        "/assets/panel.js",
        "/assets/panel.wasm",
    ] {
        let mut client = TcpStream::connect(host).await.unwrap();
        let mut raw_req =
            format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nSec-Fetch-Site: ").into_bytes();
        raw_req.extend_from_slice(&[0xff, 0xfe]);
        raw_req.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
        client.write_all(&raw_req).await.unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "expected 403 for non-UTF-8 Sec-Fetch-Site on {path}, got: {resp}"
        );
    }

    server.close().await.unwrap();
}

#[tokio::test]
async fn artifact_download_rejects_tampered_blob_with_empty_404_and_streams_multi_chunk_payload() {
    let store_dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        LocalCasStore::open(
            store_dir.path(),
            kat0_pipeline_engine::ArtifactQuota::default(),
        )
        .unwrap(),
    );
    // Multi-chunk (> 3 * 64 KiB) deterministic payload verifying streaming across chunk boundaries.
    let payload: Vec<u8> = (0..(200 * 1024))
        .map(|idx| b'a' + (idx % 26) as u8)
        .collect();
    let desc = store
        .put_bytes(
            kat0_pipeline_engine::ArtifactPutRequest {
                run_id: "run-stream",
                job_id: "build",
                name: "multi.bin",
                original_rel_path: "dist/multi.bin",
                created_at_ms: 3_000,
                ttl_secs: None,
            },
            &payload,
        )
        .unwrap();

    let (_tx, rx) = watch::channel(published(Status::Running, 50));
    let bundle = Arc::new(Bundle::for_test());
    let hash = bundle.loader_csp_hash().to_owned();
    let scoped = RunArtifactStore::new(Arc::clone(&store), "run-stream");
    let server = LocalServer::start(Some(&hash), move |shutdown| {
        live_routes_with_artifacts(rx, bundle, shutdown, Some(scoped))
    })
    .unwrap();

    // 1. Intact multi-chunk blob streams byte-for-byte with matching Content-Length.
    let path = format!("/artifacts/{}/multi.bin", desc.sha256);
    let ok_resp = request(&server, &path).await;
    let (headers, body) = ok_resp.split_once("\r\n\r\n").unwrap();
    assert!(headers.starts_with("HTTP/1.1 200"), "got: {headers}");
    assert!(
        headers
            .to_ascii_lowercase()
            .contains(&format!("content-length: {}", payload.len())),
        "missing content-length header: {headers}"
    );
    assert_eq!(body.as_bytes(), payload.as_slice());

    // 2. Tamper 1 byte in the on-disk CAS blob: pass-1 SHA-256 verification must fail before any
    //    body bytes are emitted and respond with HTTP 404 and an empty (0-byte) body.
    let blob_path = store_dir
        .path()
        .join("blobs")
        .join(desc.sha256.get(..2).unwrap())
        .join(&desc.sha256);
    let mut tampered = std::fs::read(&blob_path).unwrap();
    tampered[0] ^= 0x01;
    std::fs::write(&blob_path, &tampered).unwrap();

    let tampered_resp = request(&server, &path).await;
    let (tampered_headers, tampered_body) = tampered_resp.split_once("\r\n\r\n").unwrap();
    assert!(
        tampered_headers.starts_with("HTTP/1.1 404"),
        "expected 404 for tampered blob, got: {tampered_headers}"
    );
    assert!(
        tampered_body.is_empty(),
        "expected 0-byte body on tampered 404 response, got {} bytes",
        tampered_body.len()
    );

    server.close().await.unwrap();
}

#[tokio::test]
async fn file_routes_accepts_monotonic_dynamic_expansion_and_rejects_incompatible_rewrite() {
    use kat0_pipeline_protocol::{model::JobOrigin, v2};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snapshot.json");
    let initial = minimal_snapshot(Status::Running, 10);
    let initial_val: Value = serde_json::from_slice(&v2::encode(&initial).unwrap()).unwrap();
    replace(&path, &initial_val).await;

    let bundle = Arc::new(Bundle::for_test());
    let hash = bundle.loader_csp_hash().to_owned();
    let path_for_routes = path.clone();
    let initial_for_routes = initial.clone();
    let server = LocalServer::start(Some(&hash), move |shutdown| {
        file_routes(path_for_routes, initial_for_routes, bundle, shutdown)
    })
    .unwrap();

    // 1. Expand the snapshot monotonically with a dynamically added job (`origin: dynamic`)
    //    in a later stage column than its `parent_job_id`.
    let mut expanded_def = initial.definition().clone();
    expanded_def.columns.push(Column {
        title: "Dynamic".into(),
        jobs: vec![Job {
            id: "dyn_pkg_a".into(),
            title: "Dynamic pkg A".into(),
            is_test: true,
            dependencies: vec!["check".into()],
            steps: vec![],
            cases: vec![],
            matrix_group: Some("dyn".into()),
            matrix_values: BTreeMap::from([("pkg".into(), "a".into())]),
            origin: JobOrigin::Dynamic {
                parent_job_id: "check".into(),
                payload_sha256: "a".repeat(64),
            },
        }],
    });
    let mut expanded_jobs = initial.jobs().clone();
    expanded_jobs.insert(
        "dyn_pkg_a".into(),
        JobState {
            row: Row::running(15),
            steps: BTreeMap::new(),
            cases: BTreeMap::new(),
        },
    );
    let expanded = Snapshot::from_parts(expanded_def, Status::Running, 25, expanded_jobs).unwrap();
    let expanded_val: Value = serde_json::from_slice(&v2::encode(&expanded).unwrap()).unwrap();
    replace(&path, &expanded_val).await;

    let snap_resp = request(&server, "/snapshot").await;
    assert!(
        snap_resp.starts_with("HTTP/1.1 200"),
        "monotonically expanded snapshot must return 200, got: {snap_resp}"
    );
    assert!(
        snap_resp.contains("dyn_pkg_a"),
        "GET /snapshot must include dynamic job: {snap_resp}"
    );

    let page_resp = request(&server, "/").await;
    assert!(
        page_resp.starts_with("HTTP/1.1 200"),
        "GET / must return 200, got: {page_resp}"
    );
    assert!(
        page_resp.contains("dyn_pkg_a"),
        "GET / must render expanded snapshot with dynamic job"
    );

    // 2. Incompatible rewrite (changed definition title) must still return 503.
    let mut bad_def = initial.definition().clone();
    bad_def.title = "Unrelated workflow".into();
    let incompatible =
        Snapshot::from_parts(bad_def, Status::Running, 30, initial.jobs().clone()).unwrap();
    let incompatible_val: Value =
        serde_json::from_slice(&v2::encode(&incompatible).unwrap()).unwrap();
    replace(&path, &incompatible_val).await;

    let bad_resp = request(&server, "/snapshot").await;
    assert!(
        bad_resp.starts_with("HTTP/1.1 503"),
        "incompatible title rewrite must still return 503, got: {bad_resp}"
    );

    server.close().await.unwrap();
}
