// SPDX-License-Identifier: AGPL-3.0-only

use std::fs as std_fs;

use kat0_pipeline_engine::{ShardSpec, ShardStrategy};
use kat0_pipeline_protocol::{
    model::{SkipReason, Status},
    v2,
};

use crate::{prepare::OutputTarget, ui::UiMode};

use super::{ExecOptions, execute};

#[tokio::test]
async fn exec_runs_declarative_toml_dag_with_outputs_conditions_and_retries() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("flaky.marker");
    let workflow_path = dir.path().join("kat0-pipeline.toml");
    let report_dir = dir.path().join("report");
    let junit_path = dir.path().join("junit.xml");

    #[cfg(not(windows))]
    let (emit_cmd, flaky_cmd) = {
        let marker_str = marker.to_str().unwrap().replace('\\', "/");
        (
            r#"echo target=staging >> "$KAT0_PIPELINE_OUTPUT""#.to_owned(),
            format!("if [ -f '{marker_str}' ]; then exit 0; else touch '{marker_str}'; exit 1; fi"),
        )
    };
    #[cfg(windows)]
    let (emit_cmd, flaky_cmd) = {
        let win_marker = marker.display().to_string();
        (
            "echo target=staging>>\"%KAT0_PIPELINE_OUTPUT%\"".to_owned(),
            format!(
                "if exist \"{win_marker}\" (exit 0) else (type nul > \"{win_marker}\" & exit 1)"
            ),
        )
    };
    let toml_body = format!(
        r#"
schema_version = 1
title = "Declarative DAG"
description = "Tests outputs, conditions, and retries"
workers = 2

[jobs.build]
title = "Build"
stage = "Build"
is_test = false
steps = [
  {{ id = "emit", title = "Emit output", run = {emit_cmd:?} }},
]

[jobs.flaky_test]
title = "Flaky check"
stage = "Verify"
needs = ["build"]
if = "needs.build.outputs.target == 'staging'"
retries = {{ max = 2, backoff_ms = 10 }}
steps = [
  {{ id = "check", title = "Pass on second attempt", run = {flaky_cmd:?} }},
]

[jobs.skipped_prod]
title = "Prod deploy"
stage = "Verify"
needs = ["build"]
if = "needs.build.outputs.target == 'prod'"
steps = [
  {{ id = "deploy", title = "Never runs", run = "exit 1" }},
]
"#
    );
    std::fs::write(&workflow_path, toml_body).unwrap();

    let mut opts =
        ExecOptions::with_output(workflow_path, OutputTarget::FlatDir(report_dir.clone()));
    opts.ui = UiMode::Terminal;
    opts.write_html = false;
    opts.junit_path = Some(junit_path.clone());

    execute(opts).await.unwrap();

    let snap_bytes = std::fs::read(report_dir.join("snapshot.json")).unwrap();
    let snapshot = v2::decode(&snap_bytes).unwrap();
    assert_eq!(snapshot.status, Status::Passed);
    assert_eq!(snapshot.job_status("build"), Some(Status::Passed));
    assert_eq!(snapshot.job_status("flaky_test"), Some(Status::Passed));
    assert!(snapshot.row("flaky_test", None).unwrap().is_flaky());
    assert_eq!(snapshot.job_status("skipped_prod"), Some(Status::Skipped));
    assert_eq!(
        snapshot.row("skipped_prod", None).unwrap().skip_reason,
        Some(SkipReason::ConditionFalse)
    );
    let summary = snapshot.summary();
    assert_eq!(summary.cases_passed, 1);
    assert_eq!(summary.cases_flaky, 1);
    assert_eq!(summary.cases_skipped, 1);

    let xml = std::fs::read_to_string(&junit_path).unwrap();
    assert!(xml.contains("<flakyFailure"));
    assert!(xml.contains("<skipped message=\"condition false\"/>"));
}

#[tokio::test]
async fn exec_supports_matrix_sharding_merge_and_rerun_failed() {
    use kat0_pipeline_engine::merge_snapshots;

    let dir = tempfile::tempdir().unwrap();
    let workflow_path = dir.path().join("matrix.toml");
    let fail_flag = dir.path().join("fail_beta.flag");
    std::fs::write(&fail_flag, b"fail").unwrap();

    #[cfg(not(windows))]
    let step_cmd = {
        let flag = fail_flag.to_str().unwrap().replace('\\', "/");
        format!(
            "if [ \"${{{{ matrix.env }}}}\" = \"beta\" ] && [ -f '{flag}' ]; then exit 1; else exit 0; fi"
        )
    };
    #[cfg(windows)]
    let step_cmd = {
        let flag = fail_flag.display().to_string();
        format!("if \"${{{{ matrix.env }}}}\"==\"beta\" (if exist \"{flag}\" exit 1) & exit 0")
    };

    let toml_body = format!(
        r#"
schema_version = 1
title = "Matrix Sharded Workflow"
description = "Tests matrix + shard + merge + rerun-failed"
workers = 2

[jobs.prepare]
title = "Prepare"
stage = "Prepare"
is_test = false
steps = [{{ id = "init", title = "Init", run = "echo init" }}]

[jobs.check]
title = "Check ${{{{ matrix.env }}}}"
stage = "Verify"
needs = ["prepare"]
steps = [{{ id = "run", title = "Run ${{{{ matrix.env }}}}", run = {step_cmd:?} }}]

[jobs.check.matrix]
max_parallel = 2

[jobs.check.matrix.axes]
env = ["alpha", "beta", "gamma"]

[jobs.cleanup]
title = "Cleanup"
stage = "Cleanup"
is_test = false
needs = ["check"]
if = "always()"
steps = [{{ id = "clean", title = "Clean", run = "echo clean" }}]
"#
    );
    std::fs::write(&workflow_path, toml_body).unwrap();

    let shard1_dir = dir.path().join("shard1");
    let shard2_dir = dir.path().join("shard2");

    let mut opts1 = ExecOptions::with_output(
        workflow_path.clone(),
        OutputTarget::FlatDir(shard1_dir.clone()),
    );
    opts1.write_html = false;
    opts1.shard = Some(ShardSpec::new(1, 2).unwrap());
    opts1.shard_strategy = ShardStrategy::RoundRobin;
    let _ = execute(opts1).await;

    let mut opts2 = ExecOptions::with_output(
        workflow_path.clone(),
        OutputTarget::FlatDir(shard2_dir.clone()),
    );
    opts2.write_html = false;
    opts2.shard = Some(ShardSpec::new(2, 2).unwrap());
    opts2.shard_strategy = ShardStrategy::RoundRobin;
    let _ = execute(opts2).await;

    let s1 = v2::decode(&std::fs::read(shard1_dir.join("snapshot.json")).unwrap()).unwrap();
    let s2 = v2::decode(&std::fs::read(shard2_dir.join("snapshot.json")).unwrap()).unwrap();
    let merged = merge_snapshots(&[s1, s2]).unwrap();
    assert_eq!(merged.status, Status::Failed);
    assert_eq!(merged.summary().cases_total, 3);
    assert_eq!(merged.summary().cases_passed, 2);
    assert_eq!(merged.summary().cases_failed, 1);
    assert_eq!(merged.summary().cases_skipped, 0);

    let merged_path = dir.path().join("merged.json");
    std::fs::write(&merged_path, v2::encode(&merged).unwrap()).unwrap();

    std::fs::remove_file(&fail_flag).unwrap();
    let rerun_dir = dir.path().join("rerun");
    let mut rerun_opts =
        ExecOptions::with_output(workflow_path, OutputTarget::FlatDir(rerun_dir.clone()));
    rerun_opts.write_html = false;
    rerun_opts.rerun_failed = Some(merged_path);
    execute(rerun_opts).await.unwrap();

    let rerun_snap = v2::decode(&std::fs::read(rerun_dir.join("snapshot.json")).unwrap()).unwrap();
    assert_eq!(rerun_snap.status, Status::Passed);
    assert_eq!(rerun_snap.job_status("prepare"), Some(Status::Passed));
    assert_eq!(rerun_snap.job_status("check__beta"), Some(Status::Passed));
    assert_eq!(rerun_snap.job_status("cleanup"), Some(Status::Passed));
    assert_eq!(
        rerun_snap
            .row("check__alpha", None)
            .and_then(|r| r.skip_reason),
        Some(SkipReason::Filtered)
    );
    assert_eq!(
        rerun_snap
            .row("check__gamma", None)
            .and_then(|r| r.skip_reason),
        Some(SkipReason::Filtered)
    );
}

#[tokio::test]
async fn exec_resolves_reusable_workflows_with_lockfile_and_artifact_cas_handoff() {
    let dir = tempfile::tempdir().unwrap();
    let workflows_dir = dir.path().join("workflows");
    std_fs::create_dir_all(&workflows_dir).unwrap();
    std_fs::create_dir_all(dir.path().join(".kat0")).unwrap();

    #[cfg(not(windows))]
    let write_cmd = "mkdir -p dist && printf 'artifact-%s' '${{ inputs.tag }}' > dist/out.txt";
    #[cfg(windows)]
    let write_cmd = "mkdir dist && >dist\\out.txt echo artifact-${{ inputs.tag }}";

    let reusable_body = format!(
        r#"
schema_version = 1
title = "Reusable Producer"
description = "Writes a tagged artifact"

[inputs.tag]
type = "string"
required = true

[jobs.produce]
title = "Produce ${{{{ inputs.tag }}}}"
stage = "Build"
is_test = false
steps = [
  {{ id = "gen", title = "Generate", run = {write_cmd:?} }},
]
[jobs.produce.artifacts]
upload = [{{ name = "bundle", path = "dist/out.txt", retention_days = 1 }}]
"#
    );
    let reusable_path = workflows_dir.join("produce.toml");
    std_fs::write(&reusable_path, &reusable_body).unwrap();

    let digest = kat0_pipeline_engine::sha256::hex_prefix(reusable_body.as_bytes(), 32);
    let lockfile_body = format!(
        "schema_version = 1\n\n[workflows.\"workflows/produce.toml\"]\nsha256 = \"{digest}\"\n"
    );
    let lockfile_path = dir.path().join(".kat0").join("workflows.lock");
    std_fs::write(&lockfile_path, &lockfile_body).unwrap();

    #[cfg(not(windows))]
    let verify_cmd = "grep -qx 'artifact-v5' in/out.txt";
    #[cfg(windows)]
    let verify_cmd = "findstr /X /C:\"artifact-v5\" in\\out.txt >nul";

    let root_toml = format!(
        r#"
schema_version = 1
title = "Root Pipeline"
description = "Reusable workflow + CAS artifact handoff"
workers = 2

[jobs.prep]
uses = "./workflows/produce.toml"
with = {{ tag = "v5" }}

[jobs.verify]
title = "Verify downloaded artifact"
stage = "Verify"
needs = ["prep"]
steps = [
  {{ id = "check", title = "Verify content", run = {verify_cmd:?} }},
]
[jobs.verify.artifacts]
download = [{{ from_job = "prep__produce", name = "bundle", into = "in/out.txt" }}]
"#
    );
    let workflow_path = dir.path().join("kat0-pipeline.toml");
    std_fs::write(&workflow_path, root_toml).unwrap();

    let cas_dir = dir.path().join("cas-store");
    let report_dir = dir.path().join("report");
    let mut opts = ExecOptions::with_output(
        workflow_path.clone(),
        OutputTarget::FlatDir(report_dir.clone()),
    );
    opts.write_html = false;
    opts.artifact_store = Some(cas_dir);
    execute(opts).await.unwrap();

    let snap = v2::decode(&std_fs::read(report_dir.join("snapshot.json")).unwrap()).unwrap();
    assert_eq!(snap.status, Status::Passed);
    assert_eq!(snap.job_status("prep__produce"), Some(Status::Passed));
    assert_eq!(snap.job_status("verify"), Some(Status::Passed));
    assert_eq!(
        std_fs::read_to_string(dir.path().join("in/out.txt"))
            .unwrap()
            .trim_end_matches(['\r', '\n']),
        "artifact-v5"
    );

    let bad_lock = "schema_version = 1\n\n[workflows.\"workflows/produce.toml\"]\nsha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\n";
    std_fs::write(&lockfile_path, bad_lock).unwrap();
    let bad_report = dir.path().join("report-bad-lock");
    let mut bad_opts = ExecOptions::with_output(workflow_path, OutputTarget::FlatDir(bad_report));
    bad_opts.write_html = false;
    assert!(execute(bad_opts).await.is_err());
}

#[tokio::test]
async fn exec_runs_http_adapter_and_pinned_external_adapter_with_sha256_enforcement() {
    use axum::{Router, routing::get};

    let server = crate::transport::http::LocalServer::start(None, |_| {
        Router::new().route("/health", get(|| async { "service-ready" }))
    })
    .unwrap();
    let health_url = format!("{}/health", server.origin());

    let dir = tempfile::tempdir().unwrap();
    let tools_dir = dir.path().join("tools");
    std_fs::create_dir_all(&tools_dir).unwrap();

    #[cfg(not(windows))]
    let (adapter_rel, adapter_bytes) = {
        let script = "#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{\"schema_version\":1,\"status\":\"passed\",\"outputs\":{\"greeting\":\"hello-adapter\"}}'\n";
        ("tools/kat0-adapter-echo.sh", script.as_bytes().to_vec())
    };
    #[cfg(windows)]
    let (adapter_rel, adapter_bytes) = {
        let script = "@echo off\r\nset /p _req=\r\necho {\"schema_version\":1,\"status\":\"passed\",\"outputs\":{\"greeting\":\"hello-adapter\"}}\r\n";
        ("tools/kat0-adapter-echo.cmd", script.as_bytes().to_vec())
    };
    let adapter_path = dir.path().join(adapter_rel);
    std_fs::write(&adapter_path, &adapter_bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std_fs::set_permissions(&adapter_path, std_fs::Permissions::from_mode(0o755)).unwrap();
    }
    let adapter_sha = kat0_pipeline_engine::sha256::hex_prefix(&adapter_bytes, 32);

    let workflow_toml = format!(
        r#"
schema_version = 1
title = "Adapter Suite"
description = "HTTP probe + pinned external adapter"

[adapters.echo_ext]
path = {adapter_rel:?}
sha256 = {adapter_sha:?}
capabilities = ["exec_process"]

[jobs.probe_and_ext]
title = "Probe and External"
stage = "Verify"
steps = [
  {{ id = "http_ok", title = "HTTP 200", adapter = "http", with = {{ url = {health_url:?}, expect_status = "200", expect_body_contains = "service-ready" }} }},
  {{ id = "ext_ok", title = "External echo", adapter = "echo_ext", with = {{ mode = "test" }} }},
]

[jobs.after]
title = "Consume output"
stage = "Done"
needs = ["probe_and_ext"]
if = "needs.probe_and_ext.outputs.greeting == 'hello-adapter'"
steps = [
  {{ id = "ok", title = "OK", adapter = "exec", with = {{ run = "echo ok" }} }},
]
"#
    );
    let workflow_path = dir.path().join("kat0-pipeline.toml");
    std_fs::write(&workflow_path, workflow_toml).unwrap();

    let report_dir = dir.path().join("report-ok");
    let mut opts = ExecOptions::with_output(
        workflow_path.clone(),
        OutputTarget::FlatDir(report_dir.clone()),
    );
    opts.write_html = false;
    execute(opts).await.unwrap();

    let snap = v2::decode(&std_fs::read(report_dir.join("snapshot.json")).unwrap()).unwrap();
    assert_eq!(snap.status, Status::Passed);
    assert_eq!(snap.job_status("probe_and_ext"), Some(Status::Passed));
    assert_eq!(snap.job_status("after"), Some(Status::Passed));

    let mut tampered = adapter_bytes;
    tampered.extend_from_slice(b"\n# tampered\n");
    std_fs::write(&adapter_path, &tampered).unwrap();
    let bad_report = dir.path().join("report-tampered");
    let mut bad_opts =
        ExecOptions::with_output(workflow_path, OutputTarget::FlatDir(bad_report.clone()));
    bad_opts.write_html = false;
    assert!(execute(bad_opts).await.is_err());
    let bad_snap = v2::decode(&std_fs::read(bad_report.join("snapshot.json")).unwrap()).unwrap();
    assert_eq!(bad_snap.status, Status::Failed);
    assert_eq!(bad_snap.job_status("probe_and_ext"), Some(Status::Failed));

    server.close().await.unwrap();
}

#[tokio::test]
async fn exec_changed_since_preserves_transitive_needs_and_skips_unrelated_jobs() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let run_git = |args: &[&str]| {
        let status = std::process::Command::new("git")
            .current_dir(root)
            .args(args)
            .env("GIT_AUTHOR_NAME", "kat0")
            .env("GIT_AUTHOR_EMAIL", "kat0@example.com")
            .env("GIT_COMMITTER_NAME", "kat0")
            .env("GIT_COMMITTER_EMAIL", "kat0@example.com")
            .status()
            .expect("git must be available");
        assert!(status.success(), "git {args:?} failed");
    };

    std_fs::create_dir_all(root.join("crates/core")).unwrap();
    std_fs::create_dir_all(root.join("crates/web")).unwrap();
    std_fs::create_dir_all(root.join("docs")).unwrap();
    std_fs::write(root.join("crates/core/lib.rs"), "pub fn a() {}\n").unwrap();
    std_fs::write(root.join("crates/web/app.rs"), "pub fn b() {}\n").unwrap();
    std_fs::write(root.join("docs/guide.md"), "# Guide\n").unwrap();

    let workflow_path = root.join("kat0-pipeline.toml");
    std_fs::write(
        &workflow_path,
        r#"
schema_version = 1
title = "Impact DAG"
description = "Test --changed-since transitive needs"

[jobs.setup]
title = "Setup"
paths = ["Cargo.toml"]
steps = [{ id = "prep", title = "Prep", run = "echo setup" }]

[jobs.core]
title = "Core"
needs = ["setup"]
paths = ["crates/core/**"]
steps = [{ id = "core-step", title = "Core check", run = "echo core" }]

[jobs.web]
title = "Web"
needs = ["core"]
paths = ["crates/web/**"]
steps = [{ id = "web-step", title = "Web check", run = "echo web" }]

[jobs.docs]
title = "Docs"
paths = ["docs/**"]
steps = [{ id = "docs-step", title = "Docs check", run = "echo docs" }]
"#,
    )
    .unwrap();

    run_git(&["init", "-q"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "initial"]);

    std_fs::write(
        root.join("crates/web/app.rs"),
        "pub fn b() { /* changed */ }\n",
    )
    .unwrap();

    let out_dir = tempfile::tempdir().unwrap();
    let report_dir = out_dir.path().join("report");
    let mut opts =
        ExecOptions::with_output(workflow_path, OutputTarget::FlatDir(report_dir.clone()));
    opts.write_html = false;
    opts.changed_since = Some("HEAD".to_owned());

    execute(opts).await.unwrap();

    let snap_bytes = std_fs::read(report_dir.join("snapshot.json")).unwrap();
    let snapshot = v2::decode(&snap_bytes).unwrap();
    assert_eq!(snapshot.status, Status::Passed);
    assert_eq!(snapshot.job_status("setup"), Some(Status::Passed));
    assert_eq!(snapshot.job_status("core"), Some(Status::Passed));
    assert_eq!(snapshot.job_status("web"), Some(Status::Passed));
    assert_eq!(snapshot.job_status("docs"), Some(Status::Skipped));
}
