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

#[test]
fn resolve_workspace_root_validates_containment_symlinks_and_returns_absolute_root() {
    use super::workflow::resolve_workspace_root;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let wf_dir = root.join("workflows");
    std_fs::create_dir_all(&wf_dir).unwrap();
    let root_wf = root.join("release.toml");
    let sub_wf = wf_dir.join("release-verify.toml");
    std_fs::write(&root_wf, "schema_version = 1\n").unwrap();
    std_fs::write(&sub_wf, "schema_version = 1\n").unwrap();

    // Default mode (no explicit root) returns an absolute root and the real filename.
    let (resolved_default, default_rel) = resolve_workspace_root(&root_wf, None).unwrap();
    assert!(resolved_default.is_absolute());
    assert_eq!(default_rel, "release.toml");

    // Explicit ancestor root resolves POSIX relative path and returns an absolute root.
    let (resolved_explicit, explicit_rel) = resolve_workspace_root(&sub_wf, Some(root)).unwrap();
    assert!(resolved_explicit.is_absolute());
    assert_eq!(explicit_rel, "workflows/release-verify.toml");

    // Rejects workflow outside explicit workspace root.
    let outside_err = resolve_workspace_root(&root_wf, Some(&wf_dir)).unwrap_err();
    assert!(
        outside_err
            .to_string()
            .contains("must reside within workspace root"),
        "unexpected error: {outside_err}"
    );

    // Rejects non-existent root and file-as-root.
    assert!(resolve_workspace_root(&root_wf, Some(&root.join("missing"))).is_err());
    assert!(resolve_workspace_root(&root_wf, Some(&root_wf)).is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let link_root = root.join("root-link");
        symlink(root, &link_root).unwrap();
        let link_root_err = resolve_workspace_root(&root_wf, Some(&link_root)).unwrap_err();
        assert!(
            link_root_err.to_string().contains("must not be a symlink"),
            "unexpected error: {link_root_err}"
        );

        let link_wf = wf_dir.join("link.toml");
        symlink(&sub_wf, &link_wf).unwrap();
        let link_wf_err = resolve_workspace_root(&link_wf, Some(root)).unwrap_err();
        assert!(
            link_wf_err.to_string().contains("symlink"),
            "unexpected error: {link_wf_err}"
        );

        let link_dir = root.join("linked-workflows");
        symlink(&wf_dir, &link_dir).unwrap();
        let link_dir_wf = link_dir.join("release-verify.toml");
        let link_dir_err = resolve_workspace_root(&link_dir_wf, Some(root)).unwrap_err();
        assert!(
            link_dir_err.to_string().contains("symlink"),
            "unexpected error: {link_dir_err}"
        );
    }
}

#[test]
fn resolve_argv_program_resolves_relative_paths_with_separators_against_absolute_cwd() {
    use std::path::{Path, PathBuf};

    use super::step::resolve_argv_program;

    let dir = tempfile::tempdir().unwrap();
    let abs_root = std::path::absolute(dir.path()).unwrap();
    let working_dir = abs_root.join("server");

    let rel_target = resolve_argv_program("target/debug/xtask", &abs_root);
    assert!(rel_target.is_absolute());
    assert_eq!(rel_target, abs_root.join("target/debug/xtask"));

    let rel_working = resolve_argv_program("./scripts/tool", &working_dir);
    assert!(rel_working.is_absolute());
    assert_eq!(rel_working, working_dir.join("./scripts/tool"));

    let rel_backslash = resolve_argv_program(r"scripts\tool.exe", &working_dir);
    assert!(rel_backslash.is_absolute());
    assert_eq!(rel_backslash, working_dir.join(r"scripts\tool.exe"));

    // Bare executable names stay bare for PATH lookup.
    assert_eq!(
        resolve_argv_program("cargo", &working_dir),
        PathBuf::from("cargo")
    );

    // Already-absolute executable paths are preserved verbatim.
    let abs_bin = abs_root.join("bin").join("mytool");
    let abs_str = abs_bin.to_str().unwrap();
    assert_eq!(resolve_argv_program(abs_str, &working_dir), abs_bin);
    assert!(Path::new(abs_str).is_absolute());
}

#[tokio::test]
async fn exec_detects_direct_cycle_using_real_root_filename_without_workspace_root_flag() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let wf_dir = root.join("workflows");
    std_fs::create_dir_all(&wf_dir).unwrap();

    let release_wf = root.join("release.toml");
    std_fs::write(
        &release_wf,
        r#"
schema_version = 1
title = "Release Cycle Root"

[jobs.sub]
title = "Sub"
uses = "./workflows/sub.toml"
"#,
    )
    .unwrap();
    std_fs::write(
        wf_dir.join("sub.toml"),
        r#"
schema_version = 1
title = "Sub Cycle"

[jobs.back]
title = "Back to release"
uses = "../release.toml"
"#,
    )
    .unwrap();

    let report_dir = dir.path().join("report");
    let mut opts = ExecOptions::with_output(release_wf, OutputTarget::FlatDir(report_dir));
    opts.write_html = false;

    let err = execute(opts).await.unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("cycle") && msg.contains("release.toml -> workflows/sub.toml -> release.toml"),
        "expected direct cycle with real root filename, got: {msg}"
    );
}

#[tokio::test]
async fn exec_resolves_relative_program_with_working_dir_and_executes_it() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let tool_dir = root.join("sub").join("scripts");
    std_fs::create_dir_all(&tool_dir).unwrap();

    #[cfg(not(windows))]
    let (script_rel, script_path) = {
        use std::os::unix::fs::PermissionsExt as _;

        let p = tool_dir.join("emit.sh");
        std_fs::write(
            &p,
            "#!/bin/sh\nset -eu\nprintf '%s\\n%s\\n' \"$0\" \"$(pwd)\" > \"$1\"\nprintf 'ok=yes\\n' >> \"$KAT0_PIPELINE_OUTPUT\"\n",
        )
        .unwrap();
        let mut perms = std_fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o755);
        std_fs::set_permissions(&p, perms).unwrap();
        ("./scripts/emit.sh", p)
    };
    #[cfg(windows)]
    let (script_rel, script_path) = {
        let p = tool_dir.join("emit.cmd");
        std_fs::write(
            &p,
            "@echo off\r\necho %~f0>\"%~1\"\r\necho %CD%>>\"%~1\"\r\necho ok=yes>>\"%KAT0_PIPELINE_OUTPUT%\"\r\n",
        )
        .unwrap();
        ("scripts\\emit.cmd", p)
    };
    assert!(script_path.is_file());

    let workflow_path = root.join("kat0-pipeline.toml");
    let expected_sub = std_fs::canonicalize(root.join("sub")).unwrap();
    let out_file = root.join("captured.txt");
    let out_file_arg = out_file.to_str().unwrap();

    let wf_body = format!(
        r#"
schema_version = 1
title = "Relative Program With Working Dir"

[jobs.run_tool]
title = "Run relative helper inside working_dir"
working_dir = "sub"
steps = [
  {{ id = "run", title = "Invoke relative script", command = [{script_rel:?}, {out_file_arg:?}] }},
]

[jobs.check_output]
title = "Verify downstream condition sees output"
needs = ["run_tool"]
if = "needs.run_tool.outputs.ok == 'yes'"
steps = [
  {{ id = "ok", title = "Confirm passed", run = "echo ok" }},
]
"#
    );
    std_fs::write(&workflow_path, wf_body).unwrap();

    let report_dir = dir.path().join("report");
    let mut opts =
        ExecOptions::with_output(workflow_path, OutputTarget::FlatDir(report_dir.clone()));
    opts.write_html = false;

    execute(opts).await.unwrap();

    let snap_bytes = std_fs::read(report_dir.join("snapshot.json")).unwrap();
    let snapshot = v2::decode(&snap_bytes).unwrap();
    assert_eq!(snapshot.job_status("check_output"), Some(Status::Passed));

    let captured = std_fs::read_to_string(&out_file).unwrap();
    let lines: Vec<&str> = captured.lines().map(str::trim).collect();
    assert_eq!(lines.len(), 2, "unexpected captured output: {captured:?}");
    let resolved_argv0 = std::path::Path::new(lines[0]);
    let observed_cwd = std_fs::canonicalize(lines[1]).unwrap();
    assert!(
        resolved_argv0.is_absolute(),
        "expected absolute resolved program path, got {:?}",
        lines[0]
    );
    assert_eq!(observed_cwd, expected_sub);
}

#[tokio::test]
async fn read_job_outputs_parses_regular_file_and_drops_oversized_file() {
    use kat0_pipeline_protocol::limits::{MAX_JOB_OUTPUTS, MAX_OUTPUT_VALUE_BYTES};

    let dir = tempfile::tempdir().unwrap();
    let valid_path = dir.path().join("valid.env");
    std_fs::write(&valid_path, "KEY_A=hello\nKEY_B=world\n").unwrap();
    let parsed = super::step::read_job_outputs(&valid_path).await.unwrap();
    assert_eq!(parsed.get("KEY_A").map(String::as_str), Some("hello"));
    assert_eq!(parsed.get("KEY_B").map(String::as_str), Some("world"));

    // Oversized file must be rejected cleanly without unbounded allocation.
    let max_bytes = MAX_JOB_OUTPUTS * (MAX_OUTPUT_VALUE_BYTES + 128);
    let big_path = dir.path().join("oversized.env");
    std_fs::write(&big_path, vec![b'A'; max_bytes + 1024]).unwrap();
    let dropped = super::step::read_job_outputs(&big_path).await.unwrap();
    assert!(
        dropped.is_empty(),
        "oversized output file should return empty map without OOM"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn read_job_outputs_rejects_symlink_and_fifo_without_blocking() {
    use std::{os::unix::fs::symlink, time::Duration};

    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let secret_file = outside.path().join("host_secret.env");
    std_fs::write(&secret_file, "HOST_SECRET=do-not-read-me\n").unwrap();

    // 1. Symlink pointing outside the staging directory must be rejected via O_NOFOLLOW.
    let link_path = dir.path().join("output.env");
    symlink(&secret_file, &link_path).unwrap();
    let link_res = super::step::read_job_outputs(&link_path).await;
    assert!(
        link_res.is_err(),
        "symlink output.env must be rejected, got {link_res:?}"
    );

    // 2. Named pipe (FIFO) with no writer must fail immediately instead of hanging forever.
    let fifo_path = dir.path().join("fifo.env");
    let mkfifo_status = std::process::Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("mkfifo should be available on Unix");
    assert!(mkfifo_status.success(), "mkfifo failed");

    let fifo_res = tokio::time::timeout(
        Duration::from_secs(2),
        super::step::read_job_outputs(&fifo_path),
    )
    .await
    .expect("read_job_outputs must not block on a FIFO");
    let err = fifo_res.expect_err("FIFO output.env must be rejected as non-regular file");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn resolve_job_working_dir_validates_confinement_and_rejects_escapes() {
    let ws = tempfile::tempdir().unwrap();
    let sub = ws.path().join("packages/app");
    std_fs::create_dir_all(&sub).unwrap();
    let regular_file = ws.path().join("README.md");
    std_fs::write(&regular_file, "hello").unwrap();

    let ok = super::job::resolve_job_working_dir(ws.path(), "packages/app").unwrap();
    assert_eq!(
        std_fs::canonicalize(ok).unwrap(),
        std_fs::canonicalize(&sub).unwrap()
    );

    assert!(super::job::resolve_job_working_dir(ws.path(), "../escape").is_err());
    assert!(super::job::resolve_job_working_dir(ws.path(), "missing/dir").is_err());
    assert!(super::job::resolve_job_working_dir(ws.path(), "README.md").is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        let link = ws.path().join("escape_link");
        symlink(outside.path(), &link).unwrap();
        assert!(super::job::resolve_job_working_dir(ws.path(), "escape_link").is_err());

        std_fs::create_dir_all(outside.path().join("nested")).unwrap();
        assert!(super::job::resolve_job_working_dir(ws.path(), "escape_link/nested").is_err());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn exec_rejects_symlink_working_dir_escape_and_blocks_artifact_download() {
    use std::os::unix::fs::symlink;

    let outer = tempfile::tempdir().unwrap();
    let outside = outer.path().join("outside");
    let ws = outer.path().join("workspace");
    std_fs::create_dir_all(&outside).unwrap();
    std_fs::create_dir_all(&ws).unwrap();

    // Symlink inside workspace pointing outside.
    symlink(&outside, ws.join("escape_sub")).unwrap();
    std_fs::write(ws.join("payload.txt"), "artifact-body").unwrap();

    let wf_path = ws.join("kat0-pipeline.toml");
    std_fs::write(
        &wf_path,
        r#"
schema_version = 1
title = "Working Dir Symlink Escape"

[jobs.producer]
title = "Upload artifact"
steps = [
  { id = "prep", title = "Confirm payload", run = "test -f payload.txt" },
]
[jobs.producer.artifacts]
upload = [{ name = "bundle", path = "payload.txt" }]

[jobs.consumer]
title = "Attempt working_dir symlink escape"
needs = ["producer"]
working_dir = "escape_sub"
steps = [
  { id = "touch", title = "Must not run", run = "touch ran.marker" },
]
[jobs.consumer.artifacts]
download = [{ from_job = "producer", name = "bundle", into = "loot.txt" }]
"#,
    )
    .unwrap();

    let report_dir = outer.path().join("report");
    let cas_dir = outer.path().join("cas");
    let mut opts = ExecOptions::with_output(wf_path, OutputTarget::FlatDir(report_dir.clone()));
    opts.workspace_root = Some(ws.clone());
    opts.artifact_store = Some(cas_dir);
    opts.write_html = false;

    assert!(
        execute(opts).await.is_err(),
        "workflow with symlink working_dir must fail"
    );

    let snap = v2::decode(&std_fs::read(report_dir.join("snapshot.json")).unwrap()).unwrap();
    assert_eq!(snap.job_status("producer"), Some(Status::Passed));
    assert_eq!(snap.job_status("consumer"), Some(Status::Failed));
    assert!(
        !outside.join("loot.txt").exists(),
        "artifact must never be downloaded outside workspace via symlink working_dir"
    );
    assert!(
        !outside.join("ran.marker").exists(),
        "step must never execute inside symlink working_dir outside workspace"
    );
}
