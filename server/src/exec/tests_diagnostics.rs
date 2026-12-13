// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    fs as std_fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use kat0_pipeline_engine::{ArtifactQuota, SecretRedactor, SecretString};
use kat0_pipeline_protocol::{
    model::{
        FailureKind as ProtocolFailureKind, FailureOrigin, JobOrigin, PreflightSummary, Status,
    },
    v2,
    v3::{Event, RunOutcome, RunState, SCHEMA_VERSION, TerminalStatus},
};
use kat0_pipeline_store::{EncryptedVaultProvider, HistoryStore, LocalCasStore};

use crate::{
    bundle::Bundle, prepare::OutputTarget, sandbox::ProcessSandboxRunner,
    ui::terminal::TerminalPresenter,
};

use super::{ExecOptions, diagnostics::build_redacted_preflight_json, execute};

#[tokio::test]
async fn exec_records_history_supports_rerun_latest_and_never_leaks_vault_secrets() {
    use kat0_pipeline_engine::analyze_flaky_history;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("history.db");
    let vault_path = dir.path().join("vault.enc");
    let master_key = SecretString::new("test-vault-master-key-etapa4");
    let secret_val = "kat0_super_secret_vault_value_987654321";
    let undeclared_val = "kat0_undeclared_secret_never_exposed_42";

    {
        let mut vault =
            EncryptedVaultProvider::open_with_iterations(&vault_path, master_key.clone(), 10_000)
                .unwrap();
        vault
            .set_secret("DEPLOY_TOKEN", SecretString::new(secret_val))
            .unwrap();
        vault
            .set_secret("OTHER_SECRET", SecretString::new(undeclared_val))
            .unwrap();
    }

    let fail_flag = dir.path().join("fail_second.flag");
    std_fs::write(&fail_flag, "1").unwrap();

    #[cfg(not(windows))]
    let (secret_cmd, flaky_cmd) = {
        let flag = fail_flag.to_str().unwrap().replace('\\', "/");
        (
            r#"test -n "$DEPLOY_TOKEN" && test -z "${OTHER_SECRET:-}" && echo "stdout:$DEPLOY_TOKEN" && echo "stderr:$DEPLOY_TOKEN" >&2 && echo "leaked=$DEPLOY_TOKEN" >> "$KAT0_PIPELINE_OUTPUT""#.to_owned(),
            format!("if [ -f '{flag}' ]; then exit 1; else exit 0; fi"),
        )
    };
    #[cfg(windows)]
    let (secret_cmd, flaky_cmd) = {
        let flag = fail_flag.display().to_string();
        (
            "(if not defined DEPLOY_TOKEN exit /b 1) && (if defined OTHER_SECRET exit /b 1) && echo stdout:%DEPLOY_TOKEN% && echo stderr:%DEPLOY_TOKEN% 1>&2 && echo leaked=%DEPLOY_TOKEN%>>\"%KAT0_PIPELINE_OUTPUT%\"".to_owned(),
            format!("if exist \"{flag}\" (exit /b 1) else (exit /b 0)"),
        )
    };

    let workflow_toml = format!(
        r#"
schema_version = 1
title = "History and Vault Security"
description = "Verifies SQLite history, rerun latest, and zero secret leaks"
workers = 2

[jobs.deploy]
title = "Deploy with secret"
stage = "Deploy"
secrets = ["DEPLOY_TOKEN"]
steps = [
  {{ id = "use_secret", title = "Use secret", run = {secret_cmd:?} }},
]

[jobs.verify_redacted]
title = "Verify output scrubbed"
stage = "Verify"
needs = ["deploy"]
if = "needs.deploy.outputs.leaked == '[REDACTED]'"
steps = [
  {{ id = "check", title = "Check", run = {flaky_cmd:?} }},
]
"#
    );
    let workflow_path = dir.path().join("kat0-pipeline.toml");
    std_fs::write(&workflow_path, workflow_toml).unwrap();

    let report1 = dir.path().join("report-1");
    let junit1 = dir.path().join("junit-1.xml");
    let mut opts1 = ExecOptions::with_output(
        workflow_path.clone(),
        OutputTarget::FlatDir(report1.clone()),
    );
    opts1.write_html = true;
    opts1.bundle = Some(Arc::new(Bundle::for_test()));
    opts1.junit_path = Some(junit1.clone());
    opts1.history_db = Some(db_path.clone());
    opts1.vault_path = Some(vault_path.clone());
    opts1.vault_key = Some(master_key.clone());
    assert!(execute(opts1).await.is_err());

    for artifact_path in [
        report1.join("snapshot.json"),
        report1.join("index.html"),
        junit1,
        db_path.clone(),
    ] {
        let raw_bytes = std_fs::read(&artifact_path).unwrap();
        let text = String::from_utf8_lossy(&raw_bytes);
        assert!(
            !text.contains(secret_val),
            "SECRET LEAKED into {}",
            artifact_path.display()
        );
        assert!(
            !text.contains(undeclared_val),
            "UNDECLARED SECRET LEAKED into {}",
            artifact_path.display()
        );
    }

    let store = HistoryStore::open(&db_path).unwrap();
    let latest = store.latest_run().unwrap().unwrap();
    assert_eq!(latest.status, Status::Failed);
    let detail = store.get_run(&latest.run_id).unwrap().unwrap();
    assert_eq!(detail.secret_audits.len(), 1);
    assert_eq!(detail.secret_audits[0].secret_name, "DEPLOY_TOKEN");
    assert_eq!(detail.secret_audits[0].provider, "vault");

    std_fs::remove_file(&fail_flag).unwrap();
    let report2 = dir.path().join("report-2");
    let mut opts2 = ExecOptions::with_output(workflow_path, OutputTarget::FlatDir(report2.clone()));
    opts2.write_html = false;
    opts2.history_db = Some(db_path);
    opts2.vault_path = Some(vault_path);
    opts2.vault_key = Some(master_key);
    opts2.rerun_failed = Some(PathBuf::from("latest"));
    execute(opts2).await.unwrap();

    let runs = store
        .list_runs(&kat0_pipeline_engine::HistoryFilter::default())
        .unwrap();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0].status, Status::Passed);
    assert_eq!(
        runs[0].parent_run_id.as_deref(),
        Some(latest.run_id.as_str())
    );

    let diff = store.diff_runs(&runs[1].run_id, &runs[0].run_id).unwrap();
    assert_eq!(diff.fixes.len(), 1);
    assert_eq!(diff.fixes[0].job_id, "verify_redacted");

    let obs = store.recent_case_observations(20).unwrap();
    let flaky_report = analyze_flaky_history(&obs, 20, 0.15, None).unwrap();
    assert!(
        flaky_report
            .flaky_cases
            .iter()
            .any(|c| c.job_id == "verify_redacted" && c.flake_score >= 0.5)
    );
}

#[test]
fn preflight_json_redacts_secrets_and_includes_rerun_latest_command() {
    let secret_val = "s3cr3t-tok3n-\"quoted\"-998877";
    let def = kat0_pipeline_protocol::builder::PipelineBuilder::new(
        format!("Verify {secret_val}"),
        "Pre-flight",
    )
    .stage("Test", |stage| {
        stage.test_job("api", "API suite", |job| {
            job.step("auth", format!("Check {secret_val}"));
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
            job_id: "api".into(),
            at_ms: 0,
            attempt: None,
        })
        .unwrap();
    state
        .apply(Event::StepStarted {
            job_id: "api".into(),
            case_id: None,
            step_id: "auth".into(),
            title: None,
            at_ms: 10,
            attempt: None,
        })
        .unwrap();
    state
        .apply(Event::StepFinished {
            job_id: "api".into(),
            case_id: None,
            step_id: "auth".into(),
            status: TerminalStatus::Failed,
            at_ms: 95,
            kind: Some(ProtocolFailureKind::Assertion),
            reason: None,
        })
        .unwrap();
    state
        .apply(Event::JobFinished {
            job_id: "api".into(),
            status: TerminalStatus::Failed,
            at_ms: 100,
            kind: Some(ProtocolFailureKind::Assertion),
            reason: None,
        })
        .unwrap();
    state
        .apply(Event::RunFinished {
            status: RunOutcome::Failed,
            elapsed_ms: 105,
        })
        .unwrap();

    let mut redactor_inner = SecretRedactor::new();
    redactor_inner.register(&SecretString::new(secret_val.to_owned()));
    let redactor = Arc::new(Mutex::new(redactor_inner));

    let json = build_redacted_preflight_json(
        &state,
        Path::new("kat0-pipeline.toml"),
        Some(Path::new(".kat0/history.db")),
        Path::new("out/snapshot.json"),
        Some(Path::new("out/index.html")),
        &redactor,
    )
    .unwrap();

    assert!(
        !json.contains(secret_val),
        "secret leaked into --json preflight summary: {json}"
    );
    let decoded = PreflightSummary::decode_json(json.as_bytes()).unwrap();
    assert_eq!(decoded.status, Status::Failed);
    assert_eq!(decoded.failures.len(), 1);
    assert_eq!(decoded.failures[0].step_id.as_deref(), Some("auth"));
    assert_eq!(decoded.failures[0].kind, ProtocolFailureKind::Assertion);
    assert_eq!(decoded.failures[0].duration_ms, Some(85));
    assert!(
        decoded
            .rerun_command
            .as_deref()
            .unwrap()
            .contains("--rerun-failed latest")
    );
}

#[cfg(unix)]
#[tokio::test]
async fn exec_enforces_strict_digests_and_extracts_only_declared_sandbox_artifacts() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("workspace");
    let cas_dir = dir.path().join("cas");
    let report_dir = dir.path().join("report");
    std_fs::create_dir_all(&ws).unwrap();

    let unpinned_wf = ws.join("unpinned.toml");
    std_fs::write(
        &unpinned_wf,
        r#"
schema_version = 1
title = "Strict Digest Check"

[sandbox]
backend = "podman"
image = "docker.io/library/alpine:3.21"

[jobs.verify]
title = "Verify"
steps = [{ id = "s1", title = "Step", command = ["echo", "ok"] }]
"#,
    )
    .unwrap();
    let mut strict_opts = ExecOptions::with_output(
        unpinned_wf,
        OutputTarget::FlatDir(dir.path().join("strict-out")),
    );
    strict_opts.write_html = false;
    strict_opts.strict_digests = true;
    let err = execute(strict_opts).await.unwrap_err();
    assert!(
        err.to_string().contains("--strict-digests"),
        "unexpected strict_digests error: {err}"
    );

    let digest = format!("sha256:{}", "d".repeat(64));
    let pinned_wf = ws.join("pinned.toml");
    std_fs::write(
        &pinned_wf,
        format!(
            r#"
schema_version = 1
title = "Pinned Ephemeral Sandbox"

[sandbox]
backend = "podman"
oci_runtime = "krun"
image = "docker.io/library/alpine:3.21"
image_digest = "{digest}"
network = "none"
read_only_workspace = true
ephemeral = true

[jobs.build]
title = "Sandboxed build"
artifacts.upload = [{{ name = "dist-report", path = "out/result.txt" }}]
steps = [{{ id = "run", title = "Build in sandbox", command = ["sh", "-c", "true"] }}]
"#
        ),
    )
    .unwrap();

    let fake_oci = dir.path().join("fake-oci.sh");
    std_fs::write(
        &fake_oci,
        r#"#!/bin/sh
set -eu
out_host=""
art_host=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-v" ]; then
    shift
    case "$1" in
      *:/kat0-out:rw) out_host="${1%:/kat0-out:rw}" ;;
      *:/kat0-artifacts:rw) art_host="${1%:/kat0-artifacts:rw}" ;;
    esac
  fi
  shift
done
printf 'built=yes\n' > "${out_host}/output.env"
mkdir -p "${art_host}/out"
printf 'clean-artifact-payload\n' > "${art_host}/out/result.txt"
"#,
    )
    .unwrap();
    std_fs::set_permissions(&fake_oci, std_fs::Permissions::from_mode(0o755)).unwrap();

    let mut opts = ExecOptions::with_output(pinned_wf, OutputTarget::FlatDir(report_dir.clone()));
    opts.write_html = false;
    opts.strict_digests = true;
    opts.artifact_store = Some(cas_dir.clone());
    opts.sandbox_runner = Some(Arc::new(ProcessSandboxRunner::with_program_override(
        fake_oci,
    )));

    execute(opts).await.unwrap();

    let snap = v2::decode(&std_fs::read(report_dir.join("snapshot.json")).unwrap()).unwrap();
    assert_eq!(snap.status, Status::Passed);
    assert!(
        !ws.join("out").exists(),
        "workspace must remain residue-free"
    );

    let cas = LocalCasStore::open(&cas_dir, ArtifactQuota::default()).unwrap();
    let expected_sha = kat0_pipeline_engine::sha256::hex_prefix(b"clean-artifact-payload\n", 32);
    let stored_bytes =
        <LocalCasStore as kat0_pipeline_engine::ArtifactStore>::get_bytes(&cas, &expected_sha)
            .unwrap();
    assert_eq!(stored_bytes, b"clean-artifact-payload\n");
}

#[tokio::test]
async fn exec_expands_dynamic_matrix_from_output_records_origin_and_rejects_hostile_payload() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("ws");
    std_fs::create_dir_all(ws.join(".kat0")).unwrap();
    std_fs::create_dir_all(ws.join("workflows")).unwrap();

    let child_toml = r#"
schema_version = 1
title = "Pkg Check"

[jobs.verify]
title = "Verify ${{ matrix.pkg }}"
stage = "Dynamic Check"
steps = [{ id = "v", title = "Check ${{ matrix.pkg }}", run = "echo ok-${{ matrix.pkg }}" }]
"#;
    std_fs::write(ws.join("workflows/pkg.toml"), child_toml).unwrap();
    let child_sha = kat0_pipeline_engine::sha256::hex_prefix(child_toml.as_bytes(), 32);
    std_fs::write(
        ws.join(".kat0/workflows.lock"),
        format!(
            "schema_version = 1\n[workflows.\"workflows/pkg.toml\"]\nsha256 = \"{child_sha}\"\n"
        ),
    )
    .unwrap();

    let raw_payload = r#"{"include":[{"pkg":"alpha"},{"pkg":"beta"}]}"#;
    let expected_payload_sha = kat0_pipeline_engine::sha256::hex_prefix(raw_payload.as_bytes(), 32);
    let wf_path = ws.join("kat0-pipeline.toml");
    std_fs::write(
        &wf_path,
        format!(
            r#"
schema_version = 1
title = "Hybrid Dynamic DAG"
description = "Static planner -> dynamic matrix + locked child workflow"

[jobs.plan]
title = "Plan Targets"
stage = "Plan"
is_test = false
steps = [
  {{ id = "emit", title = "Emit matrix", command = ["kat0-pipeline", "output", "set", "matrix", {raw_payload:?}] }}
]

[jobs.test_pkg]
title = "Test ${{{{ matrix.pkg }}}}"
stage = "Dynamic Test"
needs = ["plan"]
steps = [
  {{ id = "run", title = "Echo ${{{{ matrix.pkg }}}}", run = "echo testing-${{{{ matrix.pkg }}}}" }}
]
[jobs.test_pkg.matrix]
from_output = "needs.plan.outputs.matrix"
max_parallel = 2

[jobs.child_pkg]
title = "Child ${{{{ matrix.pkg }}}}"
stage = "Dynamic Child"
needs = ["plan"]
uses = "./workflows/pkg.toml"
[jobs.child_pkg.matrix]
from_output = "needs.plan.outputs.matrix"
"#
        ),
    )
    .unwrap();

    let report_dir = dir.path().join("report");
    let history_db = dir.path().join("history.db");
    let mut opts = ExecOptions::with_output(wf_path, OutputTarget::FlatDir(report_dir.clone()));
    opts.history_db = Some(history_db.clone());
    opts.write_html = true;
    opts.bundle = Some(Arc::new(Bundle::embedded().unwrap()));

    execute(opts).await.unwrap();

    let snap = v2::decode(&std_fs::read(report_dir.join("snapshot.json")).unwrap()).unwrap();
    assert_eq!(snap.status, Status::Passed);
    assert_eq!(snap.definition().jobs().count(), 5);
    let dyn_jobs: Vec<_> = snap
        .definition()
        .jobs()
        .filter(|j| j.origin.is_dynamic())
        .collect();
    assert_eq!(dyn_jobs.len(), 4);
    for job in &dyn_jobs {
        assert_eq!(
            job.origin,
            JobOrigin::Dynamic {
                parent_job_id: "plan".into(),
                payload_sha256: expected_payload_sha.clone(),
            }
        );
    }

    let store = HistoryStore::open(&history_db).unwrap();
    let latest = store.latest_run().unwrap().unwrap();
    let detail = store.get_run(&latest.run_id).unwrap().unwrap();
    let sqlite_dyn: Vec<_> = detail
        .jobs
        .iter()
        .filter(|j| j.origin.is_dynamic())
        .collect();
    assert_eq!(sqlite_dyn.len(), 4);
    for rec in &sqlite_dyn {
        assert_eq!(
            rec.origin,
            JobOrigin::Dynamic {
                parent_job_id: "plan".into(),
                payload_sha256: expected_payload_sha.clone(),
            }
        );
    }

    let html = std_fs::read_to_string(report_dir.join("index.html")).unwrap();
    assert!(html.contains(&expected_payload_sha));
    assert!(html.contains("\"parent_job_id\":\"plan\""));

    let hostile_payload = r#"{"include":[{"pkg":"a"}],"run":"rm -rf /"}"#;
    let hostile_wf = ws.join("hostile.toml");
    std_fs::write(
        &hostile_wf,
        format!(
            r#"
schema_version = 1
title = "Hostile Dynamic"

[jobs.plan]
title = "Plan"
stage = "Plan"
steps = [
  {{ id = "emit", title = "Emit bad JSON", command = ["kat0-pipeline", "output", "set", "matrix", {hostile_payload:?}] }}
]

[jobs.test_pkg]
title = "Test ${{{{ matrix.pkg }}}}"
stage = "Dynamic"
needs = ["plan"]
steps = [{{ id = "r", title = "Run", run = "echo ${{{{ matrix.pkg }}}}" }}]
[jobs.test_pkg.matrix]
from_output = "needs.plan.outputs.matrix"
"#
        ),
    )
    .unwrap();
    let mut bad_opts = ExecOptions::with_output(
        hostile_wf,
        OutputTarget::FlatDir(dir.path().join("bad-out")),
    );
    bad_opts.write_html = false;
    assert!(execute(bad_opts).await.is_err());
}

#[tokio::test]
async fn exec_captures_real_stderr_for_env_and_sandbox_diagnostics_with_secret_redaction() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("ws");
    std_fs::create_dir_all(&ws).unwrap();
    let vault_path = dir.path().join("secrets.vault");
    let vault_key = SecretString::new("etapa13-stderr-vault-key-0123456789");
    let secret_val = "stderr-secret-must-never-leak-4242";
    {
        let mut vault =
            EncryptedVaultProvider::open_with_iterations(&vault_path, vault_key.clone(), 10_000)
                .unwrap();
        vault
            .set_secret("API_KEY", SecretString::new(secret_val))
            .unwrap();
    }

    // 1. Real stderr containing "Address already in use" + secret -> triggers `port_in_use`, zero leaks.
    #[cfg(not(windows))]
    let port_cmd =
        "echo \"Error: Address already in use on 127.0.0.1:8080 token=$API_KEY\" >&2; exit 1";
    #[cfg(windows)]
    let port_cmd =
        "echo Error: Address already in use on 127.0.0.1:8080 token=%API_KEY% 1>&2 & exit /b 1";

    let port_wf = ws.join("port.toml");
    std_fs::write(
        &port_wf,
        format!(
            r#"
schema_version = 1
title = "Port Collision"

[jobs.srv]
title = "Start server"
secrets = ["API_KEY"]
steps = [{{ id = "boot", title = "Boot", run = {port_cmd:?} }}]
"#
        ),
    )
    .unwrap();
    let port_out = dir.path().join("port-out");
    let mut port_opts = ExecOptions::with_output(port_wf, OutputTarget::FlatDir(port_out.clone()));
    port_opts.vault_path = Some(vault_path.clone());
    port_opts.vault_key = Some(vault_key.clone());
    port_opts.json_output = true;
    port_opts.write_html = true;
    port_opts.bundle = Some(Arc::new(Bundle::for_test()));
    assert!(execute(port_opts).await.is_err());

    let port_snap_raw = std_fs::read_to_string(port_out.join("snapshot.json")).unwrap();
    assert!(!port_snap_raw.contains(secret_val));
    let port_snap = v2::decode(port_snap_raw.as_bytes()).unwrap();
    assert_eq!(port_snap.diagnostics().len(), 1);
    assert_eq!(port_snap.diagnostics()[0].code, "port_in_use");
    assert_eq!(
        port_snap.diagnostics()[0].origin,
        FailureOrigin::EnvironmentIssue
    );
    let port_html = std_fs::read_to_string(port_out.join("index.html")).unwrap();
    assert!(port_html.contains("\"port_in_use\""));
    assert!(!port_html.contains(secret_val));

    // 2. Real stderr containing "command not found" -> triggers `missing_binary`.
    #[cfg(not(windows))]
    let missing_cmd =
        "echo \"sh: 1: definitely_missing_tool_xyz: command not found\" >&2; exit 127";
    #[cfg(windows)]
    let missing_cmd =
        "echo sh: 1: definitely_missing_tool_xyz: command not found 1>&2 & exit /b 127";

    let missing_wf = ws.join("missing.toml");
    std_fs::write(
        &missing_wf,
        format!(
            r#"
schema_version = 1
title = "Missing Binary"

[jobs.cli]
title = "Run tool"
steps = [{{ id = "invoke", title = "Invoke", run = {missing_cmd:?} }}]
"#
        ),
    )
    .unwrap();
    let missing_out = dir.path().join("missing-out");
    let mut missing_opts =
        ExecOptions::with_output(missing_wf, OutputTarget::FlatDir(missing_out.clone()));
    missing_opts.write_html = false;
    assert!(execute(missing_opts).await.is_err());
    let missing_snap =
        v2::decode(&std_fs::read(missing_out.join("snapshot.json")).unwrap()).unwrap();
    assert_eq!(missing_snap.diagnostics().len(), 1);
    assert_eq!(missing_snap.diagnostics()[0].code, "missing_binary");

    // 3. Real sandbox stderr failure with secret -> triggers `sandbox_runtime_error` with zero leaks.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        let fake_docker = dir.path().join("fake-docker-fail.sh");
        std_fs::write(
            &fake_docker,
            "#!/bin/sh\necho \"Cannot connect to the Docker daemon token=$API_KEY\" >&2\nexit 1\n",
        )
        .unwrap();
        std_fs::set_permissions(&fake_docker, std_fs::Permissions::from_mode(0o755)).unwrap();

        let sb_wf = ws.join("sandbox.toml");
        std_fs::write(
            &sb_wf,
            r#"
schema_version = 1
title = "Sandbox Failure"

[sandbox]
backend = "docker"
image = "docker.io/library/alpine:3.21"

[jobs.iso]
title = "Isolated"
secrets = ["API_KEY"]
steps = [{ id = "run", title = "Run", command = ["echo", "hi"] }]
"#,
        )
        .unwrap();
        let sb_out = dir.path().join("sb-out");
        let mut sb_opts = ExecOptions::with_output(sb_wf, OutputTarget::FlatDir(sb_out.clone()));
        sb_opts.vault_path = Some(vault_path);
        sb_opts.vault_key = Some(vault_key);
        sb_opts.write_html = false;
        sb_opts.sandbox_runner = Some(Arc::new(ProcessSandboxRunner::with_program_override(
            fake_docker,
        )));
        assert!(execute(sb_opts).await.is_err());

        let sb_raw = std_fs::read_to_string(sb_out.join("snapshot.json")).unwrap();
        assert!(!sb_raw.contains(secret_val));
        let sb_snap = v2::decode(sb_raw.as_bytes()).unwrap();
        assert_eq!(sb_snap.diagnostics().len(), 1);
        assert_eq!(sb_snap.diagnostics()[0].code, "sandbox_runtime_error");
        assert_eq!(
            sb_snap.diagnostics()[0].origin,
            FailureOrigin::EnvironmentIssue
        );
    }
}

#[tokio::test]
async fn exec_correlates_git_sha_regression_and_extracts_source_location_into_html_and_terminal() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("repo");
    std_fs::create_dir_all(ws.join("src")).unwrap();
    let history_db = dir.path().join("history.db");

    let run_git = |args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .current_dir(&ws)
            .args(args)
            .env("GIT_AUTHOR_NAME", "kat0")
            .env("GIT_AUTHOR_EMAIL", "kat0@example.com")
            .env("GIT_COMMITTER_NAME", "kat0")
            .env("GIT_COMMITTER_EMAIL", "kat0@example.com")
            .output()
            .expect("git must be available");
        assert!(out.status.success(), "git {args:?} failed");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };

    std_fs::write(ws.join("src/lib.rs"), "pub fn ok() -> bool { true }\n").unwrap();
    let wf_path = ws.join("ci.toml");
    std_fs::write(
        &wf_path,
        r#"
schema_version = 1
title = "Git SHA Regression"

[jobs.api]
title = "API"
steps = [{ id = "run", title = "Check API", run = "exit 0" }]
"#,
    )
    .unwrap();
    run_git(&["init", "-q"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "green commit"]);
    let sha_green = run_git(&["rev-parse", "HEAD"]);

    let mut ok_opts = ExecOptions::with_output(
        wf_path.clone(),
        OutputTarget::FlatDir(dir.path().join("run-1")),
    );
    ok_opts.history_db = Some(history_db.clone());
    ok_opts.write_html = false;
    execute(ok_opts).await.unwrap();

    // Commit 2 breaks `api` and prints a Rust panic source location on stderr.
    #[cfg(not(windows))]
    let fail_cmd = "echo \"thread 'api::check' panicked at src/lib.rs:42:9:\" >&2; exit 1";
    #[cfg(windows)]
    let fail_cmd = "echo thread 'api::check' panicked at src/lib.rs:42:9: 1>&2 & exit /b 1";

    std_fs::write(ws.join("src/lib.rs"), "pub fn ok() -> bool { false }\n").unwrap();
    std_fs::write(
        &wf_path,
        format!(
            r#"
schema_version = 1
title = "Git SHA Regression"

[jobs.api]
title = "API"
steps = [{{ id = "run", title = "Check API", run = {fail_cmd:?} }}]
"#
        ),
    )
    .unwrap();
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "breaking commit"]);
    let sha_red = run_git(&["rev-parse", "HEAD"]);
    assert_ne!(sha_green, sha_red);

    let report_dir = dir.path().join("run-2");
    let mut fail_opts =
        ExecOptions::with_output(wf_path, OutputTarget::FlatDir(report_dir.clone()));
    fail_opts.history_db = Some(history_db);
    fail_opts.write_html = true;
    fail_opts.bundle = Some(Arc::new(Bundle::embedded().unwrap()));
    assert!(execute(fail_opts).await.is_err());

    let snap = v2::decode(&std_fs::read(report_dir.join("snapshot.json")).unwrap()).unwrap();
    assert_eq!(snap.status, Status::Failed);
    assert_eq!(snap.diagnostics().len(), 1);
    let hint = &snap.diagnostics()[0];
    assert_eq!(hint.origin, FailureOrigin::NewRegression);
    assert_eq!(
        hint.last_passed_git_sha.as_deref(),
        Some(sha_green.as_str())
    );
    assert_eq!(hint.source_file.as_deref(), Some("src/lib.rs"));
    assert_eq!(hint.source_line, Some(42));
    assert!(hint.probable_cause.contains(&sha_green[..8]));
    assert!(hint.probable_cause.contains(&sha_red[..8]));

    // Verify terminal presenter renders Location and Last green commit cleanly.
    let mut term_buf = Vec::new();
    let mut state = RunState::start(Event::RunStarted {
        schema_version: SCHEMA_VERSION,
        definition: snap.definition().clone(),
        workers: Some(1),
    })
    .unwrap();
    state
        .attach_diagnostics(snap.diagnostics().to_vec())
        .unwrap();
    let mut presenter = TerminalPresenter::with_width(&mut term_buf, false, 100);
    presenter.on_finish(&state, None);
    let rendered = String::from_utf8(term_buf).unwrap();
    assert!(rendered.contains("Location: src/lib.rs:42"), "{rendered}");
    assert!(
        rendered.contains(&format!("Last green: {}", &sha_green[..8])),
        "{rendered}"
    );

    // Offline HTML embeds both source_file/source_line and last_passed_git_sha.
    let html = std_fs::read_to_string(report_dir.join("index.html")).unwrap();
    assert!(html.contains("\"source_file\":\"src/lib.rs\""));
    assert!(html.contains("\"source_line\":42"));
    assert!(html.contains(&sha_green));
}

#[test]
fn poisoned_redactor_mutex_recovers_fail_closed_and_keeps_redacting() {
    use kat0_pipeline_protocol::builder::PipelineBuilder;

    let redactor = Arc::new(Mutex::new(SecretRedactor::new()));
    redactor
        .lock()
        .unwrap()
        .register(&SecretString::new("alpha-secret-token-99"));

    // Deliberately poison the mutex from another thread.
    let poison_handle = Arc::clone(&redactor);
    let _ = std::thread::spawn(move || {
        let _guard = poison_handle.lock().unwrap();
        panic!("intentional panic to poison SecretRedactor mutex");
    })
    .join();
    assert!(
        redactor.lock().is_err(),
        "mutex must be poisoned before recovery check"
    );

    // Registering a new secret and scrubbing through `lock_recover` must stay fail-closed.
    super::diagnostics::lock_recover(&redactor)
        .register(&SecretString::new("beta-secret-token-88"));
    let scrubbed = super::diagnostics::scrub_with_redactor(
        &redactor,
        "exposed alpha-secret-token-99 and beta-secret-token-88",
    );
    assert!(
        !scrubbed.contains("alpha-secret-token-99"),
        "pre-existing secret leaked after mutex poison: {scrubbed}"
    );
    assert!(
        !scrubbed.contains("beta-secret-token-88"),
        "newly registered secret leaked after mutex poison: {scrubbed}"
    );

    // Preflight JSON builder must also redact through the poisoned mutex.
    let def = PipelineBuilder::new("Poison alpha-secret-token-99", "Check beta-secret-token-88")
        .stage("Test", |stage| {
            stage.test_job("api", "API beta-secret-token-88", |job| {
                job.step("auth", "Check alpha-secret-token-99");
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
        .apply(Event::RunFinished {
            status: RunOutcome::Passed,
            elapsed_ms: 10,
        })
        .unwrap();
    let json = build_redacted_preflight_json(
        &state,
        Path::new("kat0-pipeline.toml"),
        None,
        Path::new("out/snapshot.json"),
        None,
        &redactor,
    )
    .unwrap();
    assert!(!json.contains("alpha-secret-token-99"), "{json}");
    assert!(!json.contains("beta-secret-token-88"), "{json}");
}

#[tokio::test]
async fn pump_redacted_chunks_handles_2mib_unterminated_stream_and_boundary_secret() {
    use std::io::Cursor;

    let secret = "boundary-secret-token-crossing-64k-12345";
    let mut inner = SecretRedactor::new();
    inner.register(&SecretString::new(secret));
    assert_eq!(inner.max_secret_len(), secret.len());
    let redactor = Arc::new(Mutex::new(inner));

    // Build a 2 MiB single unterminated stream (zero `\n` bytes) with:
    // - the secret straddling the 64 KiB read chunk boundary (65_536 - 12..+28)
    // - a 4-byte UTF-8 emoji straddling the 128 KiB boundary (131_072 - 2..+2)
    // - a second copy of the secret near the very end of the 2 MiB stream
    let total_len = 2 * 1024 * 1024;
    let mut payload = vec![b'x'; total_len];
    let boundary_start = 65_536 - 12;
    payload[boundary_start..boundary_start + secret.len()].copy_from_slice(secret.as_bytes());
    let emoji = "🦀".as_bytes();
    let emoji_start = 131_072 - 2;
    payload[emoji_start..emoji_start + emoji.len()].copy_from_slice(emoji);
    let tail_start = total_len - secret.len() - 5;
    payload[tail_start..tail_start + secret.len()].copy_from_slice(secret.as_bytes());

    let mut chunks = Vec::new();
    let mut max_chunk_len = 0usize;
    super::step::pump_redacted_chunks(Cursor::new(payload), Arc::clone(&redactor), |chunk| {
        max_chunk_len = max_chunk_len.max(chunk.len());
        chunks.push(chunk);
    })
    .await;

    assert!(
        chunks.len() >= 16,
        "2 MiB unterminated stream must be flushed incrementally, got {} chunks",
        chunks.len()
    );
    assert!(
        max_chunk_len <= 64 * 1024 + 128,
        "emitted chunk exceeded bounded cap: {max_chunk_len} bytes"
    );

    let reassembled = chunks.concat();
    assert!(
        !reassembled.contains(secret),
        "secret straddling 64 KiB boundary leaked!"
    );
    assert_eq!(
        reassembled.matches("[REDACTED]").count(),
        2,
        "expected both boundary and tail secret occurrences to be redacted"
    );
    assert!(
        reassembled.contains('🦀'),
        "multi-byte UTF-8 character across chunk boundary was corrupted"
    );
    assert!(
        !reassembled.contains('\u{FFFD}'),
        "unexpected UTF-8 replacement character in valid UTF-8 stream"
    );
}
