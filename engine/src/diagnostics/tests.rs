// SPDX-License-Identifier: AGPL-3.0-only

use kat0_pipeline_protocol::{
    model::{Column, Definition, Job, JobOrigin, Step},
    v3::{Event, RunState, SCHEMA_VERSION, TerminalStatus},
};

use super::*;

fn failed_run_state(kind: FailureKind) -> RunState {
    let def = Definition {
        title: "Diag Suite".into(),
        description: "Unit test".into(),
        columns: vec![Column {
            title: "Verify".into(),
            jobs: vec![Job {
                id: "api".into(),
                title: "API Tests".into(),
                is_test: true,
                dependencies: vec![],
                steps: vec![Step {
                    id: "run".into(),
                    title: "Run API".into(),
                }],
                cases: vec![],
                matrix_group: None,
                matrix_values: BTreeMap::new(),
                origin: JobOrigin::Static,
            }],
        }],
    };
    let mut state = RunState::start(Event::RunStarted {
        schema_version: SCHEMA_VERSION,
        definition: def,
        workers: Some(1),
    })
    .unwrap();
    state
        .apply(Event::JobStarted {
            job_id: "api".into(),
            at_ms: 0,
            attempt: None,
        })
        .unwrap();
    state
        .apply(Event::StepStarted {
            job_id: "api".into(),
            case_id: None,
            step_id: "run".into(),
            title: None,
            at_ms: 1,
            attempt: None,
        })
        .unwrap();
    state
        .apply(Event::StepFinished {
            job_id: "api".into(),
            case_id: None,
            step_id: "run".into(),
            status: TerminalStatus::Failed,
            at_ms: 50,
            kind: Some(kind),
            reason: None,
        })
        .unwrap();
    state
        .apply(Event::JobFinished {
            job_id: "api".into(),
            status: TerminalStatus::Failed,
            at_ms: 55,
            kind: Some(kind),
            reason: None,
        })
        .unwrap();
    state
}

#[test]
fn classifies_all_failure_origins_and_deterministic_rules() {
    let state = failed_run_state(FailureKind::Assertion);

    // 1. NewRegression when previous run passed (with git_sha correlation & source location).
    let mut reg_ctx = DiagnosticContext {
        rerun_command: Some("kat0-pipeline exec --rerun-failed latest ci.toml".into()),
        current_git_sha: Some("deadbeef1234567890abcdef1234567890abcdef".into()),
        ..DiagnosticContext::default()
    };
    reg_ctx.history.jobs.insert(
        "api".into(),
        DiagnosticHistoryItem {
            recent_statuses: vec![Status::Passed, Status::Passed],
            flaky_passes: 0,
            last_passed_run_id: Some("run-41".into()),
            last_passed_git_sha: Some("0123456789abcdef0123456789abcdef01234567".into()),
        },
    );
    reg_ctx.step_meta.insert(
        ("api".into(), Some("run".into())),
        StepFailureMetadata {
            error_excerpt: Some(
                "thread 'api::login' panicked at src/api/auth.rs:42:9:\nassertion failed".into(),
            ),
            ..StepFailureMetadata::default()
        },
    );
    let reg_hints = diagnose_failures(state.snapshot(), state.failures(), &reg_ctx);
    assert_eq!(reg_hints.len(), 1);
    assert_eq!(reg_hints[0].origin, FailureOrigin::NewRegression);
    assert_eq!(reg_hints[0].code, "assertion_failed");
    assert!(reg_hints[0].probable_cause.contains("run-41"));
    assert!(reg_hints[0].probable_cause.contains("01234567"));
    assert!(reg_hints[0].probable_cause.contains("deadbeef"));
    assert_eq!(
        reg_hints[0].last_passed_git_sha.as_deref(),
        Some("0123456789abcdef0123456789abcdef01234567")
    );
    assert_eq!(reg_hints[0].source_file.as_deref(), Some("src/api/auth.rs"));
    assert_eq!(reg_hints[0].source_line, Some(42));
    reg_hints[0].validate().unwrap();

    // 2. KnownFlaky when history shows oscillations or flaky retry passes.
    let mut flaky_ctx = DiagnosticContext::default();
    flaky_ctx.history.jobs.insert(
        "api".into(),
        DiagnosticHistoryItem {
            recent_statuses: vec![Status::Passed, Status::Failed, Status::Passed],
            flaky_passes: 1,
            last_passed_run_id: Some("run-40".into()),
            last_passed_git_sha: None,
        },
    );
    let flaky_hints = diagnose_failures(state.snapshot(), state.failures(), &flaky_ctx);
    assert_eq!(flaky_hints[0].origin, FailureOrigin::KnownFlaky);

    // 3. PersistentFailure when failing consecutively.
    let mut persist_ctx = DiagnosticContext::default();
    persist_ctx.history.jobs.insert(
        "api".into(),
        DiagnosticHistoryItem {
            recent_statuses: vec![Status::Failed, Status::Failed],
            flaky_passes: 0,
            last_passed_run_id: None,
            last_passed_git_sha: None,
        },
    );
    let persist_hints = diagnose_failures(state.snapshot(), state.failures(), &persist_ctx);
    assert_eq!(persist_hints[0].origin, FailureOrigin::PersistentFailure);
    assert!(persist_hints[0].probable_cause.contains("2 consecutive"));

    // 4. EnvironmentIssue rules: timeout, port_in_use, missing_binary, digest_mismatch,
    //    sandbox_runtime_error, and non_portable_shell.
    let timeout_state = failed_run_state(FailureKind::Timeout);
    let mut timeout_ctx = DiagnosticContext::default();
    timeout_ctx.step_meta.insert(
        ("api".into(), Some("run".into())),
        StepFailureMetadata {
            timeout_ms: Some(5_000),
            ..StepFailureMetadata::default()
        },
    );
    let timeout_hints = diagnose_failures(
        timeout_state.snapshot(),
        timeout_state.failures(),
        &timeout_ctx,
    );
    assert_eq!(timeout_hints[0].origin, FailureOrigin::EnvironmentIssue);
    assert_eq!(timeout_hints[0].code, "step_timeout");
    assert!(timeout_hints[0].summary.contains("5000 ms"));

    for (excerpt, expected_code) in [
        (
            "Error: listen EADDRINUSE: address already in use 127.0.0.1:8080",
            "port_in_use",
        ),
        (
            "SHA256 digest mismatch for workflows.lock entry",
            "digest_mismatch",
        ),
        (
            "Cannot connect to the Docker daemon at unix:///var/run/docker.sock",
            "sandbox_runtime_error",
        ),
        ("sh: 1: pytest: command not found", "missing_binary"),
        (
            "'printf' is not recognized as an internal or external command",
            "non_portable_shell",
        ),
    ] {
        let exec_state = failed_run_state(FailureKind::Execution);
        let mut env_ctx = DiagnosticContext::default();
        env_ctx.step_meta.insert(
            ("api".into(), Some("run".into())),
            StepFailureMetadata {
                error_excerpt: Some(excerpt.into()),
                ..StepFailureMetadata::default()
            },
        );
        let hints = diagnose_failures(exec_state.snapshot(), exec_state.failures(), &env_ctx);
        assert_eq!(hints[0].origin, FailureOrigin::EnvironmentIssue);
        assert_eq!(hints[0].code, expected_code, "excerpt={excerpt}");
        hints[0].validate().unwrap();
    }
}

#[test]
fn redact_diagnostics_scrubs_every_field_and_never_leaks_secrets() {
    let mut redactor = SecretRedactor::new();
    redactor.register(&crate::SecretString::new("super-secret-token-999"));

    let raw = DiagnosticHint {
        job_id: "api".into(),
        case_id: None,
        step_id: Some("run".into()),
        code: "execution_failed".into(),
        origin: FailureOrigin::EnvironmentIssue,
        summary: "Failed calling endpoint with super-secret-token-999".into(),
        probable_cause: "Header Bearer super-secret-token-999 was rejected".into(),
        suggested_fixes: vec!["Rotate super-secret-token-999 in vault".into()],
        rerun_command: Some("TOKEN=super-secret-token-999 kat0-pipeline exec ci.toml".into()),
        last_passed_git_sha: Some("abcdef0123456789".into()),
        source_file: Some("src/secret-super-secret-token-999/mod.rs".into()),
        source_line: Some(12),
    };

    let scrubbed = redact_diagnostics(&[raw], &redactor);
    assert_eq!(scrubbed.len(), 1);
    let json = serde_json::to_string(&scrubbed).unwrap();
    assert!(!json.contains("super-secret-token-999"));
    assert!(json.contains("[REDACTED]"));
    scrubbed[0].validate().unwrap();
}

#[test]
fn extracts_source_locations_across_ecosystems_and_rejects_unsafe_paths() {
    assert_eq!(
        extract_source_location(
            "error[E0308]: mismatched types\n  --> crates/core/src/lib.rs:88:14"
        ),
        Some(("crates/core/src/lib.rs".into(), 88))
    );
    assert_eq!(
        extract_source_location("thread 't' panicked at ./src/main.rs:19:5:\nboom"),
        Some(("src/main.rs".into(), 19))
    );
    assert_eq!(
        extract_source_location("  File \"tests/test_auth.py\", line 104, in test_login"),
        Some(("tests/test_auth.py".into(), 104))
    );
    assert_eq!(
        extract_source_location("❯ tests/login.test.ts:27:11"),
        Some(("tests/login.test.ts".into(), 27))
    );
    assert_eq!(
        extract_source_location("    at Object.<anonymous> (src/ui/app.spec.tsx:63:4)"),
        Some(("src/ui/app.spec.tsx".into(), 63))
    );
    // Rejects absolute paths, traversal, URLs, and IP:port pairs.
    assert_eq!(
        extract_source_location("Error: listen EADDRINUSE 127.0.0.1:8080"),
        None
    );
    assert_eq!(extract_source_location("--> /etc/passwd:12:1"), None);
    assert_eq!(
        extract_source_location("--> ../escape/src/lib.rs:12:1"),
        None
    );
    assert_eq!(
        extract_source_location("see https://example.com/src/app.ts:44"),
        None
    );
}

#[test]
fn adversarial_fuzz_corpus_never_panics_breaks_bounds_or_leaks_secrets() {
    use crate::{
        Condition, DynamicMatrixPayload, IngestFormat, IngestOptions, SandboxSpec, WorkflowDoc,
        ingest_report, validate_output_entry,
    };
    use kat0_pipeline_protocol::{model::PreflightSummary, v2, v3::decode_line};

    let secret = "FUZZ_CORPUS_SECRET_987654321";
    let mut redactor = SecretRedactor::new();
    redactor.register(&crate::SecretString::new(secret));

    let long_utf8 = "🔥".repeat(400);
    let deep_expr = format!("{}true{}", "(".repeat(64), ")".repeat(64));
    let corpus: &[&str] = &[
        "",
        "\0\r\n\t",
        &long_utf8,
        &deep_expr,
        "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><testsuite/>",
        r#"{"include":[{"pkg":"a"}],"run":"rm -rf /"}"#,
        r#"{"schema_version":2,"extra":1}"#,
        r#"{"type":"graph_expanded","parent_job_id":"../etc","payload_sha256":"bad","added_columns":[],"added_jobs":[]}"#,
        "backend = \"podman\"\nimage = \"--privileged\"\n",
        "schema_version = 1\ntitle = \"X\"\n[jobs.a]\ntitle = \"A\"\nsteps = [{ id = \"s\", title = \"S\", run = 'printf \"x=1\" >> \"$KAT0_PIPELINE_OUTPUT\"' }]\n",
        "bad\nline=injected",
        "key=val\0nul",
    ];

    for sample in corpus {
        let bytes = sample.as_bytes();
        let _ = v2::decode(bytes);
        let _ = decode_line(sample);
        let _ = PreflightSummary::decode_json(bytes);
        let _ = Condition::parse(sample);
        let _ = DynamicMatrixPayload::parse_json(sample);
        let _ = toml::from_str::<SandboxSpec>(sample);
        let _ = validate_output_entry(sample, sample);
        for fmt in [
            IngestFormat::JunitXml,
            IngestFormat::NextestJson,
            IngestFormat::PytestJson,
            IngestFormat::VitestJson,
        ] {
            let _ = ingest_report(fmt, bytes, &IngestOptions::default());
        }
        if let Ok(doc) = WorkflowDoc::parse_toml(sample)
            && let Ok(compiled) = doc.compile()
        {
            let _ = compiled.check_portability();
        }

        // Oversized + multi-byte + control-char + secret-bearing diagnostic hint must always
        // sanitize cleanly to valid protocol bounds with zero leaked secret.
        let raw_hint = DiagnosticHint {
            job_id: "api".into(),
            case_id: None,
            step_id: Some("run".into()),
            code: "execution_failed".into(),
            origin: FailureOrigin::EnvironmentIssue,
            summary: format!("{sample}\n{secret}\t{long_utf8}"),
            probable_cause: format!("{long_utf8} {secret} \r\n {sample}"),
            suggested_fixes: vec![format!("Fix {secret} {long_utf8}")],
            rerun_command: Some(format!("TOKEN={secret} {long_utf8}")),
            last_passed_git_sha: Some(format!("{sample}{secret}")),
            source_file: Some(format!("src/{secret}/test.rs")),
            source_line: Some(7),
        };
        let scrubbed = redact_diagnostic_hint(&raw_hint, &redactor);
        scrubbed.validate().unwrap();
        let encoded = serde_json::to_string(&scrubbed).unwrap();
        assert!(!encoded.contains(secret));
    }
}
