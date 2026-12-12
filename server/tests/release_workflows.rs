// SPDX-License-Identifier: AGPL-3.0-only

//! Contract tests for release workflows and `--workspace-root` execution parity.

use std::{
    error::Error,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn kat0_bin() -> &'static str {
    env!("CARGO_BIN_EXE_kat0-pipeline")
}

fn path_utf8(path: &Path) -> TestResult<&str> {
    path.to_str()
        .ok_or_else(|| format!("Path is not valid UTF-8: {}", path.display()).into())
}

fn write_probe_script(path: &Path) -> TestResult {
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt as _;

        fs::write(
            path,
            "#!/bin/sh\nset -eu\nprintf '%s\\n%s\\n' \"$0\" \"$(pwd)\" > \"$1\"\nprintf 'ok=yes\\n' >> \"$KAT0_PIPELINE_OUTPUT\"\n",
        )?;
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms)?;
    }
    #[cfg(windows)]
    {
        fs::write(
            path,
            "@echo off\r\necho %~f0>\"%~1\"\r\necho %CD%>>\"%~1\"\r\necho ok=yes>>\"%KAT0_PIPELINE_OUTPUT%\"\r\n",
        )?;
    }
    Ok(())
}

fn read_probe_lines(file: &Path) -> TestResult<(PathBuf, PathBuf)> {
    let raw = fs::read_to_string(file)?;
    let lines: Vec<&str> = raw.lines().map(str::trim).collect();
    if lines.len() != 2 {
        return Err(format!("expected 2 lines in {file:?}, got {raw:?}").into());
    }
    Ok((PathBuf::from(lines[0]), PathBuf::from(lines[1])))
}

/// Contract Test 7 (PR 1A):
/// A sub-workflow under `workflows/` executed standalone with `--workspace-root .` and the same
/// sub-workflow expanded via `uses` from the repository root must observe the exact same absolute
/// working directory, resolve relative executable paths with separators to absolute paths, honor
/// `working_dir`, and resolve `.kat0/workflows.lock` from the workspace root in both `exec` and
/// `check`.
#[test]
fn contract_7_workspace_root_parity_between_uses_and_standalone_exec() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let workflows_dir = root.join("workflows");
    let scripts_dir = root.join("scripts");
    let sub_scripts_dir = root.join("sub").join("scripts");
    fs::create_dir_all(&workflows_dir)?;
    fs::create_dir_all(&scripts_dir)?;
    fs::create_dir_all(&sub_scripts_dir)?;

    #[cfg(not(windows))]
    let (root_script_rel, sub_script_rel) = ("scripts/probe.sh", "./scripts/probe.sh");
    #[cfg(windows)]
    let (root_script_rel, sub_script_rel) = (r"scripts\probe.cmd", r"scripts\probe.cmd");

    write_probe_script(&root.join(root_script_rel))?;
    write_probe_script(&root.join("sub").join("scripts").join(if cfg!(windows) {
        "probe.cmd"
    } else {
        "probe.sh"
    }))?;

    let root_capture_file = root.join("capture-root.txt");
    let sub_capture_file = root.join("capture-sub.txt");
    let root_capture_arg = path_utf8(&root_capture_file)?;
    let sub_capture_arg = path_utf8(&sub_capture_file)?;

    let sub_workflow_body = format!(
        r#"
schema_version = 1
title = "Reusable Sub Workflow"

[jobs.probe_root]
title = "Probe root cwd and relative program"
steps = [
  {{ id = "probe", title = "Run relative root probe", command = [{root_script_rel:?}, {root_capture_arg:?}] }},
]

[jobs.probe_sub]
title = "Probe working_dir and relative program"
working_dir = "sub"
steps = [
  {{ id = "probe-sub", title = "Run relative sub probe", command = [{sub_script_rel:?}, {sub_capture_arg:?}] }},
]

[jobs.verify_outputs]
title = "Confirm both probes succeeded"
needs = ["probe_root", "probe_sub"]
if = "needs.probe_root.outputs.ok == 'yes' && needs.probe_sub.outputs.ok == 'yes'"
steps = [
  {{ id = "done", title = "Emit confirmation", run = "echo parity-ok" }},
]
"#
    );
    fs::write(workflows_dir.join("sub.toml"), &sub_workflow_body)?;

    // Root workflow composing `workflows/sub.toml` via `uses` (local mode).
    fs::write(
        root.join("release.toml"),
        r#"
schema_version = 1
title = "Local Release Root"

[jobs.verify]
title = "Verify via uses"
uses = "./workflows/sub.toml"
"#,
    )?;

    // Pin `workflows/sub.toml` in `.kat0/workflows.lock` at repo root to confirm both modes
    // resolve the same lockfile when `--workspace-root .` is passed.
    let kat0_dir = root.join(".kat0");
    fs::create_dir_all(&kat0_dir)?;
    let sub_sha = kat0_pipeline_engine::sha256::hex_prefix(sub_workflow_body.as_bytes(), 32);
    fs::write(
        kat0_dir.join("workflows.lock"),
        format!(
            "schema_version = 1\n\n[workflows.\"workflows/sub.toml\"]\nsha256 = \"{sub_sha}\"\n"
        ),
    )?;

    // 1. Local mode (`uses` from repo root).
    let local_out = root.join("out-local");
    let local_run = Command::new(kat0_bin())
        .current_dir(root)
        .args([
            "exec",
            "--no-html",
            "--output-dir",
            path_utf8(&local_out)?,
            "release.toml",
        ])
        .output()?;
    assert!(
        local_run.status.success(),
        "local exec failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&local_run.stdout),
        String::from_utf8_lossy(&local_run.stderr)
    );
    let (local_root_argv0, local_root_cwd) = read_probe_lines(&root_capture_file)?;
    let (local_sub_argv0, local_sub_cwd) = read_probe_lines(&sub_capture_file)?;

    // 2. CI standalone mode (`--workspace-root . workflows/sub.toml`).
    fs::remove_file(&root_capture_file)?;
    fs::remove_file(&sub_capture_file)?;
    let ci_out = root.join("out-ci");
    let ci_run = Command::new(kat0_bin())
        .current_dir(root)
        .args([
            "exec",
            "--workspace-root",
            ".",
            "--no-html",
            "--output-dir",
            path_utf8(&ci_out)?,
            "workflows/sub.toml",
        ])
        .output()?;
    assert!(
        ci_run.status.success(),
        "CI standalone exec failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci_run.stdout),
        String::from_utf8_lossy(&ci_run.stderr)
    );
    let (ci_root_argv0, ci_root_cwd) = read_probe_lines(&root_capture_file)?;
    let (ci_sub_argv0, ci_sub_cwd) = read_probe_lines(&sub_capture_file)?;

    let expected_root = fs::canonicalize(root)?;
    let expected_sub = fs::canonicalize(root.join("sub"))?;

    // Parity of working directory between `uses` and `--workspace-root .`.
    assert_eq!(fs::canonicalize(&local_root_cwd)?, expected_root);
    assert_eq!(fs::canonicalize(&ci_root_cwd)?, expected_root);
    assert_eq!(fs::canonicalize(&local_sub_cwd)?, expected_sub);
    assert_eq!(fs::canonicalize(&ci_sub_cwd)?, expected_sub);

    // Resolved relative executables are always absolute paths.
    assert!(
        local_root_argv0.is_absolute(),
        "local root argv0 not absolute: {local_root_argv0:?}"
    );
    assert!(
        ci_root_argv0.is_absolute(),
        "CI root argv0 not absolute: {ci_root_argv0:?}"
    );
    assert!(
        local_sub_argv0.is_absolute(),
        "local sub argv0 not absolute: {local_sub_argv0:?}"
    );
    assert!(
        ci_sub_argv0.is_absolute(),
        "CI sub argv0 not absolute: {ci_sub_argv0:?}"
    );

    // 3. `kat0-pipeline check --workspace-root . workflows/sub.toml` succeeds.
    let check_ok = Command::new(kat0_bin())
        .current_dir(root)
        .args(["check", "--workspace-root", ".", "workflows/sub.toml"])
        .output()?;
    assert!(
        check_ok.status.success(),
        "check --workspace-root failed: {}",
        String::from_utf8_lossy(&check_ok.stderr)
    );

    // 4. Negative check: workflow outside `--workspace-root` is rejected by both `exec` and `check`.
    let bad_check = Command::new(kat0_bin())
        .current_dir(root)
        .args(["check", "--workspace-root", "workflows", "release.toml"])
        .output()?;
    assert!(
        !bad_check.status.success(),
        "check must reject workflow outside --workspace-root"
    );

    let bad_out = root.join("out-bad");
    let bad_exec = Command::new(kat0_bin())
        .current_dir(root)
        .args([
            "exec",
            "--workspace-root",
            "workflows",
            "--no-html",
            "--output-dir",
            path_utf8(&bad_out)?,
            "release.toml",
        ])
        .output()?;
    assert!(
        !bad_exec.status.success(),
        "exec must reject workflow outside --workspace-root"
    );
    Ok(())
}
