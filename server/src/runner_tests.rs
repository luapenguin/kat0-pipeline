// SPDX-License-Identifier: AGPL-3.0-only

use kat0_pipeline_protocol::v2::decode;
use tokio::fs;

use super::*;

const FIXTURE_V3: &str = include_str!("../fixtures/web_regression_v3.ndjson");

#[cfg(windows)]
const PYTHON_BIN: &str = "python";
#[cfg(not(windows))]
const PYTHON_BIN: &str = "python3";

fn python_sender_script(lines: &[&str], exit_code: i32, emit_stdout_noise: bool) -> String {
    let payload = serde_json::to_string(lines).unwrap();
    let noise = if emit_stdout_noise {
        "print('arbitrary stdout noise from cargo/tests', flush=True)\n\
         print('stderr diagnostic line', file=sys.stderr, flush=True)\n"
    } else {
        ""
    };
    format!(
        "import json, os, socket, sys, time\n\
         {noise}\
         endpoint = os.environ['{EVENTS_SOCK_ENV}']\n\
         lines = json.loads({payload:?})\n\
         if os.name == 'nt':\n    \
             deadline = time.monotonic() + 5.0\n    \
             while True:\n        \
                 try:\n            \
                     pipe = open(endpoint, 'wb', buffering=0)\n            \
                     break\n        \
                 except OSError:\n            \
                     if time.monotonic() >= deadline:\n                \
                         raise\n            \
                     time.sleep(0.01)\n    \
             with pipe:\n        \
                 for line in lines:\n            \
                     pipe.write((line + '\\n').encode('utf-8'))\n\
         else:\n    \
             sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n    \
             sock.connect(endpoint)\n    \
             for line in lines:\n        \
                 sock.sendall((line + '\\n').encode('utf-8'))\n    \
             sock.close()\n\
         sys.exit({exit_code})\n"
    )
}

#[tokio::test]
async fn terminal_mode_runs_with_no_html_and_ignores_child_stdout_noise() {
    let root = tempfile::tempdir().unwrap();
    let lines = [
        r#"{"type":"run_started","schema_version":3,"workers":1,"definition":{"title":"Pass","description":"Happy path","columns":[{"title":"Verify","jobs":[{"id":"job-1","title":"Check","is_test":true,"dependencies":[],"steps":[]}]}]}}"#,
        r#"{"type":"job_started","job_id":"job-1","at_ms":0}"#,
        r#"{"type":"step_started","job_id":"job-1","step_id":"s1","title":"Run check","at_ms":10}"#,
        r#"{"type":"step_finished","job_id":"job-1","step_id":"s1","status":"passed","at_ms":60}"#,
        r#"{"type":"job_finished","job_id":"job-1","status":"passed","at_ms":70}"#,
        r#"{"type":"run_finished","status":"passed","elapsed_ms":80}"#,
    ];
    let script = python_sender_script(&lines, 0, true);
    let mut options = RunOptions::new(
        PYTHON_BIN.into(),
        vec!["-c".into(), script.into()],
        root.path().to_owned(),
    );
    options.ui = UiMode::Terminal;
    options.write_html = false;
    options.open_browser = false;

    execute(options).await.unwrap();
    let mut entries = fs::read_dir(root.path()).await.unwrap();
    let run_dir = entries.next_entry().await.unwrap().unwrap().path();
    assert!(!run_dir.join("index.html").exists());
    let snapshot = decode(&fs::read(run_dir.join("snapshot.json")).await.unwrap()).unwrap();
    assert_eq!(snapshot.status, Status::Passed);
    assert_eq!(snapshot.elapsed_ms, 80);
}

#[tokio::test]
async fn browser_mode_publishes_html_and_preserves_typed_failure_on_failed_run() {
    let root = tempfile::tempdir().unwrap();
    let mut lines: Vec<&str> = FIXTURE_V3
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    // Inject a malformed line mid-stream to verify protocol error resilience.
    lines.insert(3, "{not-valid-json");
    let script = python_sender_script(&lines, 1, true);
    let mut options = RunOptions::new(
        PYTHON_BIN.into(),
        vec!["-c".into(), script.into()],
        root.path().to_owned(),
    );
    options.ui = UiMode::Browser;
    options.write_html = true;
    options.open_browser = false;
    options.browser_grace = Duration::from_millis(20);
    options.bundle = Some(Arc::new(Bundle::for_test()));

    let error = execute(options)
        .await
        .expect_err("failed fixture must return error");
    let display = error.to_string();
    assert!(display.contains("Assertion failed"));
    assert!(display.contains("errors-recovery"));
    assert!(display.contains("dns-races/retry-write"));

    // Even on failure, both snapshot.json and standalone index.html must be published.
    let mut entries = fs::read_dir(root.path()).await.unwrap();
    let run_dir = entries.next_entry().await.unwrap().unwrap().path();
    assert!(run_dir.join("index.html").is_file());
    let snapshot = decode(&fs::read(run_dir.join("snapshot.json")).await.unwrap()).unwrap();
    assert_eq!(snapshot.status, Status::Failed);
}

#[tokio::test]
async fn abrupt_child_exit_finalizes_aborted_snapshot_and_saves_html() {
    let root = tempfile::tempdir().unwrap();
    let lines = [
        r#"{"type":"run_started","schema_version":3,"definition":{"title":"Crash","description":"Abrupt exit","columns":[{"title":"Verify","jobs":[{"id":"job-1","title":"Check","is_test":true,"dependencies":[],"steps":[{"id":"s1","title":"Step 1"},{"id":"s2","title":"Step 2"}]}]}]}}"#,
        r#"{"type":"job_started","job_id":"job-1","at_ms":0}"#,
        r#"{"type":"step_started","job_id":"job-1","step_id":"s1","at_ms":5}"#,
    ];
    let script = python_sender_script(&lines, 2, false);
    let mut options = RunOptions::new(
        PYTHON_BIN.into(),
        vec!["-c".into(), script.into()],
        root.path().to_owned(),
    );
    options.ui = UiMode::Terminal;
    options.write_html = true;
    options.open_browser = false;
    options.bundle = Some(Arc::new(Bundle::for_test()));

    assert!(execute(options).await.is_err());

    let mut entries = fs::read_dir(root.path()).await.unwrap();
    let run_dir = entries.next_entry().await.unwrap().unwrap().path();
    assert!(run_dir.join("index.html").is_file());
    let snapshot = decode(&fs::read(run_dir.join("snapshot.json")).await.unwrap()).unwrap();
    assert_eq!(snapshot.status, Status::Failed);
    assert_eq!(
        snapshot.row("job-1", Some("s1")).map(|row| row.status),
        Some(Status::Failed)
    );
    assert_eq!(
        snapshot.row("job-1", Some("s2")).map(|row| row.status),
        Some(Status::Skipped)
    );
}

#[tokio::test]
async fn closes_browser_cleanly_when_report_root_cannot_be_reserved() {
    let scratch = tempfile::tempdir().unwrap();
    let blocked_root = scratch.path().join("not-a-dir");
    fs::write(&blocked_root, b"existing file").await.unwrap();
    let lines = [
        r#"{"type":"run_started","schema_version":3,"workers":1,"definition":{"title":"Pass","description":"Blocked report root","columns":[{"title":"Verify","jobs":[{"id":"job-1","title":"Check","is_test":true,"dependencies":[],"steps":[]}]}]}}"#,
        r#"{"type":"job_started","job_id":"job-1","at_ms":0}"#,
        r#"{"type":"job_finished","job_id":"job-1","status":"passed","at_ms":10}"#,
        r#"{"type":"run_finished","status":"passed","elapsed_ms":10}"#,
    ];
    let script = python_sender_script(&lines, 0, false);
    let mut options = RunOptions::new(
        PYTHON_BIN.into(),
        vec!["-c".into(), script.into()],
        blocked_root.clone(),
    );
    options.ui = UiMode::Browser;
    options.write_html = true;
    options.open_browser = false;
    options.browser_grace = Duration::from_secs(5);
    options.bundle = Some(Arc::new(Bundle::for_test()));

    // Should fail promptly (closing browser with Duration::ZERO instead of waiting 5s grace).
    let result = tokio::time::timeout(Duration::from_secs(3), execute(options))
        .await
        .expect("must close browser promptly on reserve failure");
    assert!(result.is_err());
    assert_eq!(fs::read(&blocked_root).await.unwrap(), b"existing file");
}

#[tokio::test]
async fn flat_output_dir_writes_directly_without_nesting_and_refuses_non_empty_dir() {
    let scratch = tempfile::tempdir().unwrap();
    let flat = scratch.path().join("flat-report");
    let lines = [
        r#"{"type":"run_started","schema_version":3,"workers":1,"definition":{"title":"Flat","description":"Direct output","columns":[{"title":"Verify","jobs":[{"id":"job-1","title":"Check","is_test":true,"dependencies":[],"steps":[]}]}]}}"#,
        r#"{"type":"job_started","job_id":"job-1","at_ms":0}"#,
        r#"{"type":"job_finished","job_id":"job-1","status":"passed","at_ms":15}"#,
        r#"{"type":"run_finished","status":"passed","elapsed_ms":15}"#,
    ];
    let script = python_sender_script(&lines, 0, false);
    let mut options = RunOptions::with_output(
        PYTHON_BIN.into(),
        vec!["-c".into(), script.clone().into()],
        OutputTarget::FlatDir(flat.clone()),
    );
    options.ui = UiMode::Terminal;
    options.write_html = true;
    options.open_browser = false;
    options.bundle = Some(Arc::new(Bundle::for_test()));

    execute(options).await.unwrap();
    assert!(flat.join("index.html").is_file());
    assert!(flat.join("snapshot.json").is_file());
    let snap = decode(&fs::read(flat.join("snapshot.json")).await.unwrap()).unwrap();
    assert_eq!(snap.status, Status::Passed);

    // Re-running into the now non-empty flat directory must fail before overwriting.
    let mut rerun = RunOptions::with_output(
        PYTHON_BIN.into(),
        vec!["-c".into(), script.into()],
        OutputTarget::FlatDir(flat.clone()),
    );
    rerun.bundle = Some(Arc::new(Bundle::for_test()));
    assert!(execute(rerun).await.is_err());
}

#[tokio::test]
async fn existing_junit_file_fails_fast_before_spawning_child() {
    let scratch = tempfile::tempdir().unwrap();
    let junit_path = scratch.path().join("existing.xml");
    fs::write(&junit_path, b"<existing/>").await.unwrap();
    let marker = scratch.path().join("child-ran");
    let script = format!(
        "with open({marker:?}, 'w') as fh:\n    fh.write('ran')\n",
        marker = marker.to_str().unwrap()
    );
    let mut options = RunOptions::new(
        PYTHON_BIN.into(),
        vec!["-c".into(), script.into()],
        scratch.path().join("reports"),
    );
    options.write_html = false;
    options.junit_path = Some(junit_path.clone());

    assert!(execute(options).await.is_err());
    assert!(
        !marker.exists(),
        "child command must not run when --junit target already exists"
    );
    assert_eq!(fs::read(&junit_path).await.unwrap(), b"<existing/>");
}

#[tokio::test]
async fn fail_fast_sets_env_var_for_child_process() {
    let scratch = tempfile::tempdir().unwrap();
    let lines = [
        r#"{"type":"run_started","schema_version":3,"workers":1,"definition":{"title":"FF","description":"Fail fast","columns":[{"title":"Verify","jobs":[{"id":"j1","title":"J1","is_test":true,"dependencies":[],"steps":[]}]}]}}"#,
        r#"{"type":"job_started","job_id":"j1","at_ms":0}"#,
        r#"{"type":"job_finished","job_id":"j1","status":"passed","at_ms":5}"#,
        r#"{"type":"run_finished","status":"passed","elapsed_ms":5}"#,
    ];
    let script = format!(
        "import os\nassert os.environ.get('{FAIL_FAST_ENV}') == '1', 'missing fail-fast env'\n{}",
        python_sender_script(&lines, 0, false)
    );
    let mut options = RunOptions::new(
        PYTHON_BIN.into(),
        vec!["-c".into(), script.into()],
        scratch.path().to_owned(),
    );
    options.write_html = false;
    options.fail_fast = true;
    execute(options).await.unwrap();
}

#[tokio::test]
async fn shard_and_rerun_failed_propagate_env_vars_to_child() {
    use kat0_pipeline_protocol::{
        builder::PipelineBuilder,
        model::{JobState, Row},
    };

    let scratch = tempfile::tempdir().unwrap();
    let prev_def = PipelineBuilder::new("Prev", "Failed snapshot")
        .stage("Verify", |s| {
            s.test_job("j1", "J1", |_| {});
            s.test_job("j2", "J2", |_| {});
        })
        .build()
        .unwrap();
    let prev_snap = Snapshot::from_parts(
        prev_def,
        Status::Failed,
        10,
        std::collections::BTreeMap::from([
            (
                "j1".into(),
                JobState {
                    row: Row::completed(Status::Passed, 0, 5),
                    steps: Default::default(),
                    cases: Default::default(),
                },
            ),
            (
                "j2".into(),
                JobState {
                    row: Row::completed(Status::Failed, 5, 5),
                    steps: Default::default(),
                    cases: Default::default(),
                },
            ),
        ]),
    )
    .unwrap();
    let prev_path = scratch.path().join("prev.json");
    fs::write(&prev_path, v2::encode(&prev_snap).unwrap())
        .await
        .unwrap();

    let lines = [
        r#"{"type":"run_started","schema_version":3,"workers":1,"definition":{"title":"Env","description":"Shard+Rerun","columns":[{"title":"Verify","jobs":[{"id":"j1","title":"J1","is_test":true,"dependencies":[],"steps":[]},{"id":"j2","title":"J2","is_test":true,"dependencies":[],"steps":[]}]}]}}"#,
        r#"{"type":"job_finished","job_id":"j1","status":"skipped","at_ms":0,"reason":"filtered"}"#,
        r#"{"type":"job_started","job_id":"j2","at_ms":0}"#,
        r#"{"type":"job_finished","job_id":"j2","status":"passed","at_ms":5}"#,
        r#"{"type":"run_finished","status":"passed","elapsed_ms":5}"#,
    ];
    let script = format!(
        "import json, os\nassert os.environ.get('{SHARD_ENV}') == '2/4', 'missing shard env'\nsel_path = os.environ.get('{SELECTION_FILE_ENV}')\nassert sel_path and os.path.isfile(sel_path), 'missing selection file'\nwith open(sel_path) as fh:\n    sel = json.load(fh)\nassert sel['selected_jobs'] == ['j2'], f'unexpected selection: {{sel}}'\n{}",
        python_sender_script(&lines, 0, false)
    );
    let mut options = RunOptions::new(
        PYTHON_BIN.into(),
        vec!["-c".into(), script.into()],
        scratch.path().join("reports"),
    );
    options.write_html = false;
    options.shard = Some(ShardSpec::new(2, 4).unwrap());
    options.rerun_failed = Some(prev_path);
    execute(options).await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn graceful_terminate_delivers_sigterm_and_allows_child_cleanup() {
    let scratch = tempfile::tempdir().unwrap();
    let ready = scratch.path().join("ready");
    let cleaned = scratch.path().join("cleaned");
    let script = format!(
        "import signal, sys, time\n\
         done = False\n\
         def on_term(_signum, _frame):\n    \
             global done\n    \
             with open({cleaned:?}, 'w') as fh:\n        \
                 fh.write('cleanup-ran')\n    \
             done = True\n\
         signal.signal(signal.SIGTERM, on_term)\n\
         with open({ready:?}, 'w') as fh:\n    \
             fh.write('ready')\n\
         while not done:\n    \
             time.sleep(0.02)\n\
         sys.exit(0)\n",
        cleaned = cleaned.to_str().unwrap(),
        ready = ready.to_str().unwrap(),
    );
    let mut command = Command::new(PYTHON_BIN);
    command.args(["-c", &script]);
    signal::configure_child_command(&mut command);
    let mut child = command.spawn().unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    while !ready.exists() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(ready.exists(), "child never became ready");
    assert!(signal::send_graceful_terminate(&child));
    let status = tokio::time::timeout(Duration::from_secs(3), child.wait())
        .await
        .expect("child must exit cleanly after SIGTERM")
        .unwrap();
    assert!(status.success());
    assert_eq!(fs::read_to_string(&cleaned).await.unwrap(), "cleanup-ran");
}

#[tokio::test]
async fn redacted_secrets_never_leak_into_errors_snapshot_html_or_junit() {
    use kat0_pipeline_protocol::builder::PipelineBuilder;
    use kat0_pipeline_reporter::{Reporter, TypedFailure, redact_common_credentials};

    let raw_secret = "s3cr3t-api-key-98765";
    let raw_db_creds = "admin:p@ssword";
    let raw_bearer = "eyJheader.payload.sig999";

    let definition = PipelineBuilder::new(
        format!("Suite using {raw_secret}"),
        format!("Connects via postgres://{raw_db_creds}@db.internal:5432/app"),
    )
    .stage("Tests", |stage| {
        stage.test_job("auth", format!("Auth ({raw_secret})"), |_| {});
    })
    .build()
    .unwrap();

    let (socket, mut rx) = EventSocket::bind().unwrap();
    let reporter = Reporter::builder(definition, 1)
        .socket_path(Some(socket.path()))
        .redact_secret(raw_secret)
        .with_redactor(redact_common_credentials)
        .start()
        .await
        .unwrap();

    let failure = reporter
        .with_job("auth", async |job| {
            job.with_case(
                "login",
                Some(format!("Login with Bearer {raw_bearer}").as_str()),
                async |case| {
                    case.attach(
                        &format!("Token {raw_secret} / Bearer {raw_bearer}"),
                        "image/png",
                        "evidence/login.png",
                    )
                    .await?;
                    case.step(
                        "verify",
                        Some(format!("Verify {raw_secret}").as_str()),
                        async {
                            Err::<(), _>(TypedFailure::assertion(format!(
                                "failed with {raw_secret} at postgres://{raw_db_creds}@db:5432 Bearer {raw_bearer}"
                            )))
                        },
                    )
                    .await
                },
            )
            .await
        })
        .await
        .expect_err("step must fail");
    let _ = reporter.finish(false).await.unwrap();

    socket.close().await;
    let mut session = RunSession {
        state: None,
        terminal: None,
        browser: None,
        browser_dirty: false,
        bundle: None,
        uses_browser: false,
        open_browser: false,
    };
    session.drain(&mut rx);
    let state = session.state.expect("run_started received over IPC");

    let scratch = tempfile::tempdir().unwrap();
    let snapshot_path = scratch.path().join("snapshot.json");
    let html_path = scratch.path().join("index.html");
    let junit_path = scratch.path().join("results.xml");

    write_snapshot_atomic(&snapshot_path, state.snapshot())
        .await
        .unwrap();
    Bundle::embedded()
        .unwrap()
        .save(state.snapshot(), &html_path)
        .await
        .unwrap();
    let junit_xml = junit::render(state.snapshot(), state.failures());
    junit::write_atomic(&junit_path, &junit_xml).await.unwrap();

    let outputs = [
        ("error", failure.to_string()),
        (
            "snapshot.json",
            fs::read_to_string(&snapshot_path).await.unwrap(),
        ),
        ("index.html", fs::read_to_string(&html_path).await.unwrap()),
        (
            "results.xml",
            fs::read_to_string(&junit_path).await.unwrap(),
        ),
    ];
    for (name, content) in &outputs {
        for secret in [raw_secret, raw_db_creds, raw_bearer] {
            assert!(
                !content.contains(secret),
                "secret {secret:?} leaked into {name}"
            );
        }
        assert!(
            content.contains("[REDACTED]"),
            "expected [REDACTED] marker in {name}"
        );
    }
}

#[test]
fn next_run_id_is_unique_within_same_millisecond() {
    let a = next_run_id(1_700_000_000_000);
    let b = next_run_id(1_700_000_000_000);
    assert_ne!(a, b);
    let pid_segment = format!("-{}-", std::process::id());
    assert!(a.contains(&pid_segment), "missing pid in {a}");
    assert!(b.contains(&pid_segment), "missing pid in {b}");
}

#[test]
fn format_bounded_warning_strips_controls_and_truncates_on_utf8_boundary() {
    let sanitized = format_bounded_warning("line1\nline2\r\tline3", 64);
    assert_eq!(sanitized, "line1 line2  line3");

    let long_utf8 = "é".repeat(200);
    let bounded = format_bounded_warning(&long_utf8, 20);
    assert!(
        bounded.len() <= 20,
        "bounded warning exceeded cap: {bounded}"
    );
    assert!(bounded.ends_with("..."), "expected ellipsis in {bounded}");
}

#[tokio::test]
async fn load_recent_diagnostic_history_returns_empty_and_emits_bounded_warning_on_error() {
    let empty = load_recent_diagnostic_history(None, 20).await;
    assert!(empty.jobs.is_empty());
    assert!(empty.cases.is_empty());

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("history.db");
    let store = HistoryStore::open(&db_path).unwrap();
    let mut warnings = Vec::new();
    let loaded = load_recent_diagnostic_history_with_sink(Some(&store), 20, |msg| {
        warnings.push(msg.to_owned());
    })
    .await;
    assert!(loaded.jobs.is_empty());
    assert!(loaded.cases.is_empty());
    assert!(warnings.is_empty());

    // Simulate external schema damage (dropping job_runs) so recent_diagnostic_context returns Err.
    let status = tokio::process::Command::new(PYTHON_BIN)
        .args([
            "-c",
            "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute('DROP TABLE job_runs'); c.commit(); c.close()",
        ])
        .arg(&db_path)
        .status()
        .await
        .unwrap();
    assert!(status.success(), "python3 sqlite3 DROP TABLE failed");

    let fallback = load_recent_diagnostic_history_with_sink(Some(&store), 20, |msg| {
        warnings.push(msg.to_owned());
    })
    .await;
    assert!(fallback.jobs.is_empty());
    assert!(fallback.cases.is_empty());
    assert_eq!(warnings.len(), 1);
    assert!(
        warnings[0].len() <= MAX_DIAGNOSTIC_WARNING_BYTES,
        "warning must be bounded: {:?}",
        warnings[0]
    );
    assert!(
        warnings[0].contains("job_runs"),
        "expected SQLite table error in warning, got: {:?}",
        warnings[0]
    );
}
