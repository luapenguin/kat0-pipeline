// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

#[cfg(unix)]
use kat0_pipeline_engine::MAX_ADAPTER_MESSAGE_BYTES;
use kat0_pipeline_engine::{ExternalAdapterConfig, SecretRedactor};
use kat0_pipeline_protocol::model::FailureKind as ProtocolFailureKind;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    sync::watch,
};

use crate::exec::{StepErrorNotes, StepRunOutcome};

use super::{
    AdapterRunContext,
    external::{append_sanitized_outputs, strip_verbatim_drive_str},
    http::{ParsedHttpUrl, parse_http_url, sanitize_url_for_log},
    run_adapter_step,
};

#[test]
fn parses_valid_http_probe_urls_and_rejects_malformed_or_injection() {
    assert_eq!(
        parse_http_url("http://127.0.0.1:8080/healthz?ok=1").unwrap(),
        ParsedHttpUrl {
            connect_addr: "127.0.0.1:8080".into(),
            host_header: "127.0.0.1:8080".into(),
            path_and_query: "/healthz?ok=1".into(),
        }
    );
    assert_eq!(
        parse_http_url("http://localhost").unwrap(),
        ParsedHttpUrl {
            connect_addr: "localhost:80".into(),
            host_header: "localhost".into(),
            path_and_query: "/".into(),
        }
    );
    assert_eq!(
        parse_http_url("http://127.0.0.1:8080/healthz?ok=1#section").unwrap(),
        ParsedHttpUrl {
            connect_addr: "127.0.0.1:8080".into(),
            host_header: "127.0.0.1:8080".into(),
            path_and_query: "/healthz?ok=1".into(),
        }
    );
    assert_eq!(
        parse_http_url("http://localhost#top").unwrap(),
        ParsedHttpUrl {
            connect_addr: "localhost:80".into(),
            host_header: "localhost".into(),
            path_and_query: "/".into(),
        }
    );
    assert!(parse_http_url("https://example.com").is_err());
    assert!(parse_http_url("http://127.0.0.1:8080/a\r\nX-Inject: 1").is_err());
    assert!(parse_http_url("http://user@127.0.0.1:8080/").is_err());
    assert!(parse_http_url("http://127.0.0.1:0/").is_err());
}

#[test]
fn strips_windows_verbatim_prefix_only_for_local_drive_paths() {
    assert_eq!(
        strip_verbatim_drive_str(r"\\?\C:\Users\runner\tools\adapter.cmd"),
        Some(r"C:\Users\runner\tools\adapter.cmd")
    );
    assert_eq!(
        strip_verbatim_drive_str(r"\\?\UNC\server\share\a.cmd"),
        None
    );
    assert_eq!(strip_verbatim_drive_str("/tmp/tools/adapter.sh"), None);
}

#[tokio::test]
async fn http_adapter_records_diagnostic_errors_for_invalid_startup_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let output_path = dir.path().join("output.env");
    let env = BTreeMap::new();
    let adapters = BTreeMap::new();
    let (_tx, mut cancel_rx) = watch::channel(false);
    let redactor = Arc::new(Mutex::new(SecretRedactor::new()));

    for (inputs, expected_snippet) in [
        (BTreeMap::new(), "requires a `url` input"),
        (
            BTreeMap::from([
                ("url".to_owned(), "http://127.0.0.1:8080/ok".to_owned()),
                ("method".to_owned(), "DELETE".to_owned()),
            ]),
            "unsupported method",
        ),
        (
            BTreeMap::from([
                ("url".to_owned(), "http://127.0.0.1:8080/ok".to_owned()),
                ("expect_status".to_owned(), "999".to_owned()),
            ]),
            "invalid expect_status",
        ),
    ] {
        let notes = Mutex::new(StepErrorNotes::new());
        let ctx = AdapterRunContext {
            job_id: "j1",
            step_id: "s1",
            cwd: dir.path(),
            workspace_root: dir.path(),
            output_path: &output_path,
            env: &env,
            timeout_ms: Some(1_000),
            shutdown_grace: Duration::from_millis(100),
            external_adapters: &adapters,
            redactor: &redactor,
            scrub_stdio: false,
            route_stdout_to_stderr: false,
            step_error_notes: &notes,
        };
        let outcome = run_adapter_step("http", &inputs, &ctx, &mut cancel_rx).await;
        assert!(matches!(
            outcome,
            StepRunOutcome::Failed(ProtocolFailureKind::Startup)
        ));
        let recorded = notes
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            recorded.contains(expected_snippet),
            "expected diagnostic containing {expected_snippet:?}, got: {recorded:?}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn external_adapter_rejects_oversized_stdout_without_deadlock_and_respects_timeout() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path();
    let tools = ws.join("tools");
    std::fs::create_dir_all(&tools).unwrap();

    // 1. Adapter that floods stdout past MAX_ADAPTER_MESSAGE_BYTES without waiting on stdin.
    let flood_bin = tools.join("flood.sh");
    let flood_bytes = MAX_ADAPTER_MESSAGE_BYTES + 4096;
    std::fs::write(
        &flood_bin,
        format!("#!/bin/sh\nhead -c {flood_bytes} /dev/zero | tr '\\0' 'A'\n"),
    )
    .unwrap();
    std::fs::set_permissions(&flood_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let flood_sha =
        kat0_pipeline_engine::sha256::hex_prefix(&std::fs::read(&flood_bin).unwrap(), 32);

    let flood_cfg = ExternalAdapterConfig {
        path: "tools/flood.sh".to_owned(),
        sha256: flood_sha,
        capabilities: std::collections::BTreeSet::new(),
    };
    let mut adapters = BTreeMap::new();
    adapters.insert("flood".to_owned(), flood_cfg);

    // 2. Adapter that ignores stdin and sleeps indefinitely; timeout_ms must abort it.
    let hang_bin = tools.join("hang.sh");
    std::fs::write(&hang_bin, "#!/bin/sh\nsleep 30\n").unwrap();
    std::fs::set_permissions(&hang_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let hang_sha = kat0_pipeline_engine::sha256::hex_prefix(&std::fs::read(&hang_bin).unwrap(), 32);
    adapters.insert(
        "hang".to_owned(),
        ExternalAdapterConfig {
            path: "tools/hang.sh".to_owned(),
            sha256: hang_sha,
            capabilities: std::collections::BTreeSet::new(),
        },
    );

    let output_path = ws.join("output.env");
    let env = BTreeMap::new();
    let (_tx, mut cancel_rx) = watch::channel(false);
    let redactor = Arc::new(Mutex::new(SecretRedactor::new()));
    let notes = Mutex::new(StepErrorNotes::new());

    let flood_ctx = AdapterRunContext {
        job_id: "j1",
        step_id: "s1",
        cwd: ws,
        workspace_root: ws,
        output_path: &output_path,
        env: &env,
        timeout_ms: Some(10_000),
        shutdown_grace: Duration::from_millis(200),
        external_adapters: &adapters,
        redactor: &redactor,
        scrub_stdio: false,
        route_stdout_to_stderr: false,
        step_error_notes: &notes,
    };
    let started = std::time::Instant::now();
    let outcome = run_adapter_step("flood", &BTreeMap::new(), &flood_ctx, &mut cancel_rx).await;
    assert!(
        matches!(
            outcome,
            StepRunOutcome::Failed(ProtocolFailureKind::Execution)
        ),
        "oversized stdout should fail with Execution without waiting for timeout"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "oversized stdout handler took too long ({:?}), possible pipe deadlock",
        started.elapsed()
    );

    let hang_ctx = AdapterRunContext {
        timeout_ms: Some(150),
        ..flood_ctx
    };
    let started_hang = std::time::Instant::now();
    let outcome_hang = run_adapter_step("hang", &BTreeMap::new(), &hang_ctx, &mut cancel_rx).await;
    assert!(
        matches!(
            outcome_hang,
            StepRunOutcome::Failed(ProtocolFailureKind::Timeout)
        ),
        "stalled adapter must fail with Timeout"
    );
    assert!(
        started_hang.elapsed() < Duration::from_secs(3),
        "stalled adapter exceeded timeout window ({:?})",
        started_hang.elapsed()
    );
}

#[tokio::test]
async fn http_post_probe_emits_content_length_zero_and_sanitizes_logged_url() {
    assert_eq!(
        sanitize_url_for_log("http://127.0.0.1:8080/hook?token=secret123#frag"),
        "http://127.0.0.1:8080/hook"
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut req_buf = vec![0u8; 2048];
        let n = stream.read(&mut req_buf).await.unwrap();
        let req = String::from_utf8_lossy(&req_buf[..n]).into_owned();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        req
    });

    let dir = tempfile::tempdir().unwrap();
    let output_path = dir.path().join("output.env");
    let env = BTreeMap::new();
    let adapters = BTreeMap::new();
    let redactor = Arc::new(Mutex::new(SecretRedactor::new()));
    let notes = Mutex::new(StepErrorNotes::new());
    let ctx = AdapterRunContext {
        job_id: "j1",
        step_id: "s1",
        cwd: dir.path(),
        workspace_root: dir.path(),
        output_path: &output_path,
        env: &env,
        timeout_ms: Some(3_000),
        shutdown_grace: Duration::from_millis(100),
        external_adapters: &adapters,
        redactor: &redactor,
        scrub_stdio: false,
        route_stdout_to_stderr: false,
        step_error_notes: &notes,
    };
    let mut inputs = BTreeMap::new();
    inputs.insert("url".to_owned(), format!("http://{addr}/notify?key=secret"));
    inputs.insert("method".to_owned(), "POST".to_owned());
    inputs.insert("expect_status".to_owned(), "200".to_owned());
    inputs.insert("expect_body_contains".to_owned(), "ok".to_owned());

    let (_tx, mut cancel_rx) = watch::channel(false);
    let outcome = run_adapter_step("http", &inputs, &ctx, &mut cancel_rx).await;
    assert!(matches!(outcome, StepRunOutcome::Passed));

    let received = server_task.await.unwrap();
    assert!(
        received.contains("POST /notify?key=secret HTTP/1.1\r\n"),
        "unexpected HTTP request line: {received:?}"
    );
    assert!(
        received.contains("Content-Length: 0\r\n"),
        "POST probe must emit Content-Length: 0 header: {received:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn external_adapter_isolates_host_env_and_runs_from_private_verified_copy() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path();
    let tools = ws.join("tools");
    std::fs::create_dir_all(&tools).unwrap();

    let env_dump = dir.path().join("adapter-env.txt");
    let adapter_bin = tools.join("inspect.sh");
    let script = format!(
        "#!/bin/sh\n\
         IFS= read -r _req\n\
         printf 'ARGV0=%s\\n' \"$0\" > '{}'\n\
         env >> '{}'\n\
         printf '{{\"schema_version\":1,\"status\":\"passed\"}}\\n'\n",
        env_dump.display(),
        env_dump.display()
    );
    std::fs::write(&adapter_bin, &script).unwrap();
    std::fs::set_permissions(&adapter_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let sha = kat0_pipeline_engine::sha256::hex_prefix(script.as_bytes(), 32);

    let mut adapters = BTreeMap::new();
    adapters.insert(
        "inspect".to_owned(),
        ExternalAdapterConfig {
            path: "tools/inspect.sh".to_owned(),
            sha256: sha,
            capabilities: std::collections::BTreeSet::new(),
        },
    );
    let output_path = ws.join("output.env");
    let mut declared_env = BTreeMap::new();
    declared_env.insert(
        "DECLARED_ADAPTER_VAR".to_owned(),
        "allowed-value".to_owned(),
    );
    declared_env.insert(
        kat0_pipeline_store::VAULT_KEY_ENV.to_owned(),
        "must-not-leak".to_owned(),
    );
    let redactor = Arc::new(Mutex::new(SecretRedactor::new()));
    let notes = Mutex::new(StepErrorNotes::new());
    let ctx = AdapterRunContext {
        job_id: "j1",
        step_id: "s1",
        cwd: ws,
        workspace_root: ws,
        output_path: &output_path,
        env: &declared_env,
        timeout_ms: Some(5_000),
        shutdown_grace: Duration::from_millis(200),
        external_adapters: &adapters,
        redactor: &redactor,
        scrub_stdio: false,
        route_stdout_to_stderr: false,
        step_error_notes: &notes,
    };
    let (_tx, mut cancel_rx) = watch::channel(false);
    let outcome = run_adapter_step("inspect", &BTreeMap::new(), &ctx, &mut cancel_rx).await;
    assert!(matches!(outcome, StepRunOutcome::Passed));

    let dumped = std::fs::read_to_string(&env_dump).unwrap();
    // Private staged copy must NOT be the mutable workspace path (eliminates TOCTOU).
    assert!(
        !dumped.contains(&format!("ARGV0={}", adapter_bin.display())),
        "adapter must execute from private verified staging copy, got: {dumped}"
    );
    assert!(
        dumped.contains("DECLARED_ADAPTER_VAR=allowed-value"),
        "explicitly declared env must be forwarded: {dumped}"
    );
    assert!(
        !dumped.contains(kat0_pipeline_store::VAULT_KEY_ENV),
        "vault master key must never be forwarded: {dumped}"
    );
    // Cargo sets CARGO_MANIFEST_DIR on every `cargo test` process; env_clear() must strip it.
    assert!(
        !dumped.contains("CARGO_MANIFEST_DIR="),
        "unlisted host env variable must be stripped by env_clear(): {dumped}"
    );
}

#[tokio::test]
async fn append_sanitized_outputs_counts_skipped_and_builtin_spawn_failure_records_note() {
    let dir = tempfile::tempdir().unwrap();
    let output_path = dir.path().join("output.env");

    let mut raw_outputs = BTreeMap::new();
    raw_outputs.insert("VALID_KEY".to_owned(), "good-value".to_owned());
    raw_outputs.insert("BAD KEY".to_owned(), "dropped".to_owned());
    raw_outputs.insert("CTRL_VAL".to_owned(), "line1\nline2".to_owned());

    let skipped = append_sanitized_outputs(&output_path, &raw_outputs)
        .await
        .unwrap();
    assert_eq!(skipped, 2);
    let written = std::fs::read_to_string(&output_path).unwrap();
    assert_eq!(written, "VALID_KEY=good-value\n");

    // Trigger spawn failure via non-existent `cwd` and verify step_error_notes records it.
    let missing_cwd = dir.path().join("does-not-exist-secret-cwd-4455");
    let env = BTreeMap::new();
    let adapters = BTreeMap::new();
    let mut sec_redactor = SecretRedactor::new();
    sec_redactor.register(&kat0_pipeline_engine::SecretString::new("secret-cwd-4455"));
    let redactor = Arc::new(Mutex::new(sec_redactor));
    let notes = Mutex::new(StepErrorNotes::new());
    let ctx = AdapterRunContext {
        job_id: "j_spawn",
        step_id: "s_spawn",
        cwd: &missing_cwd,
        workspace_root: dir.path(),
        output_path: &output_path,
        env: &env,
        timeout_ms: Some(2_000),
        shutdown_grace: Duration::from_millis(100),
        external_adapters: &adapters,
        redactor: &redactor,
        scrub_stdio: true,
        route_stdout_to_stderr: false,
        step_error_notes: &notes,
    };
    let mut inputs = BTreeMap::new();
    inputs.insert("run".to_owned(), "echo hi".to_owned());
    let (_tx, mut cancel_rx) = watch::channel(false);
    let outcome = run_adapter_step("exec", &inputs, &ctx, &mut cancel_rx).await;
    assert!(matches!(
        outcome,
        StepRunOutcome::Failed(ProtocolFailureKind::Startup)
    ));
    let recorded = notes
        .lock()
        .unwrap()
        .get(&("j_spawn".to_owned(), Some("s_spawn".to_owned())))
        .cloned()
        .expect("spawn failure should record a diagnostic step error note");
    assert!(
        !recorded.contains("secret-cwd-4455"),
        "spawn error note must be redacted: {recorded}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn external_adapter_fails_when_output_path_is_unwritable_and_redacts_stderr_note() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path();
    let tools = ws.join("tools");
    std::fs::create_dir_all(&tools).unwrap();

    let secret = "external-adapter-secret-9988";
    let adapter_bin = tools.join("emit.sh");
    let script = "#!/bin/sh\n\
         IFS= read -r _req\n\
         printf 'stderr-secret=%s\\n' \"$API_TOKEN\" >&2\n\
         printf '{\"schema_version\":1,\"status\":\"passed\",\"outputs\":{\"KEY\":\"val\"}}\\n'\n";
    std::fs::write(&adapter_bin, script).unwrap();
    std::fs::set_permissions(&adapter_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let sha = kat0_pipeline_engine::sha256::hex_prefix(script.as_bytes(), 32);

    let mut adapters = BTreeMap::new();
    adapters.insert(
        "emit".to_owned(),
        ExternalAdapterConfig {
            path: "tools/emit.sh".to_owned(),
            sha256: sha,
            capabilities: std::collections::BTreeSet::new(),
        },
    );
    // Point `output_path` at an existing directory so `OpenOptions::open` fails deterministically.
    let unwritable_output = ws.join("output-is-a-dir");
    std::fs::create_dir_all(&unwritable_output).unwrap();

    let mut env = BTreeMap::new();
    env.insert("API_TOKEN".to_owned(), secret.to_owned());
    let mut sec_redactor = SecretRedactor::new();
    sec_redactor.register(&kat0_pipeline_engine::SecretString::new(secret));
    let redactor = Arc::new(Mutex::new(sec_redactor));
    let notes = Mutex::new(StepErrorNotes::new());
    let ctx = AdapterRunContext {
        job_id: "j_ext",
        step_id: "s_ext",
        cwd: ws,
        workspace_root: ws,
        output_path: &unwritable_output,
        env: &env,
        timeout_ms: Some(5_000),
        shutdown_grace: Duration::from_millis(200),
        external_adapters: &adapters,
        redactor: &redactor,
        scrub_stdio: true,
        route_stdout_to_stderr: true,
        step_error_notes: &notes,
    };
    let (_tx, mut cancel_rx) = watch::channel(false);
    let outcome = run_adapter_step("emit", &BTreeMap::new(), &ctx, &mut cancel_rx).await;
    assert!(
        matches!(
            outcome,
            StepRunOutcome::Failed(ProtocolFailureKind::Execution)
        ),
        "unwritable output_path must fail the step with Execution"
    );
    let recorded = notes
        .lock()
        .unwrap()
        .get(&("j_ext".to_owned(), Some("s_ext".to_owned())))
        .cloned()
        .expect("output persistence error should record a diagnostic note");
    assert!(
        recorded.contains("Failed to persist outputs"),
        "unexpected diagnostic note: {recorded}"
    );
    assert!(
        !recorded.contains(secret),
        "secret must never leak into step error note: {recorded}"
    );
}
