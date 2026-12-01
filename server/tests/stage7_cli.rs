// SPDX-License-Identifier: AGPL-3.0-only

use std::{fs, process::Command};

use kat0_pipeline_protocol::model::{PreflightSummary, Status};

fn kat0_bin() -> &'static str {
    env!("CARGO_BIN_EXE_kat0-pipeline")
}

#[test]
fn cli_init_export_ci_and_check_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // 1. `init` creates a valid workflow and refuses to clobber on retry without --force.
    let init_ok = Command::new(kat0_bin())
        .current_dir(root)
        .args(["init", "--template", "rust"])
        .output()
        .unwrap();
    assert!(
        init_ok.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_ok.stderr)
    );
    assert!(root.join("kat0-pipeline.toml").is_file());

    let init_clobber = Command::new(kat0_bin())
        .current_dir(root)
        .args(["init", "--template", "playwright-e2e"])
        .output()
        .unwrap();
    assert!(
        !init_clobber.status.success(),
        "init should refuse to overwrite existing file without --force"
    );

    // 2. `export-ci --github` generates workflow and `--github --check` verifies sync.
    let gh_export = Command::new(kat0_bin())
        .current_dir(root)
        .args(["export-ci", "--github", "--shards", "2"])
        .output()
        .unwrap();
    assert!(
        gh_export.status.success(),
        "export-ci --github failed: {}",
        String::from_utf8_lossy(&gh_export.stderr)
    );
    let gh_path = root.join(".github/workflows/kat0-pipeline.yml");
    assert!(gh_path.is_file());

    let gh_check = Command::new(kat0_bin())
        .current_dir(root)
        .args(["export-ci", "--github", "--shards", "2", "--check"])
        .output()
        .unwrap();
    assert!(
        gh_check.status.success(),
        "export-ci --github --check failed: {}",
        String::from_utf8_lossy(&gh_check.stderr)
    );

    // Drifted YAML must fail `--check`.
    let mut drifted = fs::read_to_string(&gh_path).unwrap();
    drifted.push_str("# manual edit\n");
    fs::write(&gh_path, drifted).unwrap();
    let gh_drift = Command::new(kat0_bin())
        .current_dir(root)
        .args(["export-ci", "--github", "--shards", "2", "--check"])
        .output()
        .unwrap();
    assert!(!gh_drift.status.success());

    // 3. `export-ci --gitlab` and `--gitlab --check`.
    let gl_export = Command::new(kat0_bin())
        .current_dir(root)
        .args(["export-ci", "--gitlab"])
        .output()
        .unwrap();
    assert!(
        gl_export.status.success(),
        "export-ci --gitlab failed: {}",
        String::from_utf8_lossy(&gl_export.stderr)
    );
    let gl_check = Command::new(kat0_bin())
        .current_dir(root)
        .args(["export-ci", "--gitlab", "--check"])
        .output()
        .unwrap();
    assert!(
        gl_check.status.success(),
        "export-ci --gitlab --check failed: {}",
        String::from_utf8_lossy(&gl_check.stderr)
    );

    // 4. Multi-OS `export-ci --github --os linux,windows,macos --strict-digests` round-trip.
    let multi_out = root.join(".github/workflows/kat0-multi-os.yml");
    let multi_export = Command::new(kat0_bin())
        .current_dir(root)
        .args([
            "export-ci",
            "--github",
            "--os",
            "linux,windows,macos",
            "--strict-digests",
            "--out",
            multi_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        multi_export.status.success(),
        "multi-os export-ci failed: {}",
        String::from_utf8_lossy(&multi_export.stderr)
    );
    let multi_yaml = fs::read_to_string(&multi_out).unwrap();
    assert!(multi_yaml.contains("os: [ubuntu-latest, windows-latest, macos-latest]"));
    assert!(multi_yaml.contains("--strict-digests"));
    assert!(multi_yaml.contains("kat0-pipeline check --strict-portable"));
    assert!(multi_yaml.contains("Get-FileHash"));
    assert!(multi_yaml.contains("shasum -a 256 -c -"));

    let multi_check = Command::new(kat0_bin())
        .current_dir(root)
        .args([
            "export-ci",
            "--github",
            "--os",
            "linux,windows,macos",
            "--strict-digests",
            "--out",
            multi_out.to_str().unwrap(),
            "--check",
        ])
        .output()
        .unwrap();
    assert!(
        multi_check.status.success(),
        "multi-os export-ci --check failed: {}",
        String::from_utf8_lossy(&multi_check.stderr)
    );
}

#[test]
fn cli_exec_json_keeps_stdout_strictly_valid_json_and_redacts_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let workflow_path = root.join("kat0-pipeline.toml");
    let report_dir = root.join("report");
    let history_db = root.join("history.db");

    fs::write(
        &workflow_path,
        r#"
schema_version = 1
title = "Agent Pre-Flight"
description = "Compact JSON test"

[jobs.check]
title = "Check step"
secrets = ["API_SECRET"]
steps = [
  { id = "noisy-fail", title = "Noisy failing step", run = "echo child-stdout-noise && exit 1" },
]
"#,
    )
    .unwrap();

    let output = Command::new(kat0_bin())
        .current_dir(root)
        .env("API_SECRET", "super-secret-value-42")
        .args([
            "exec",
            "--json",
            "--no-html",
            "--history-db",
            history_db.to_str().unwrap(),
            "--output-dir",
            report_dir.to_str().unwrap(),
            workflow_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    // Exit status must be non-zero because the step failed.
    assert!(!output.status.success());

    // Stdout must contain ONLY a single valid compact PreflightSummary JSON line.
    let stdout = String::from_utf8(output.stdout).unwrap();
    let trimmed = stdout.trim();
    assert!(
        !trimmed.contains("super-secret-value-42"),
        "secret leaked to stdout"
    );
    assert!(
        !trimmed.contains("child-stdout-noise"),
        "child step stdout polluted --json stdout: {trimmed}"
    );
    let summary = PreflightSummary::decode_json(trimmed.as_bytes()).unwrap_or_else(|err| {
        panic!("stdout was not valid PreflightSummary JSON: {err}\n{trimmed}")
    });
    assert_eq!(summary.status, Status::Failed);
    assert_eq!(summary.failures.len(), 1);
    assert_eq!(summary.failures[0].job_id, "check");
    assert_eq!(summary.failures[0].step_id.as_deref(), Some("noisy-fail"));
    assert!(
        summary
            .rerun_command
            .as_deref()
            .unwrap()
            .contains("--rerun-failed latest")
    );
}

#[test]
fn cli_ingest_translates_junit_xml_to_ndjson_stdout() {
    let dir = tempfile::tempdir().unwrap();
    let junit_path = dir.path().join("report.xml");
    fs::write(
        &junit_path,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="unit" tests="1">
  <testcase classname="unit" name="passes_cleanly" time="0.025"/>
</testsuite>"#,
    )
    .unwrap();

    let output = Command::new(kat0_bin())
        .args([
            "ingest",
            "--format",
            "junit",
            "--stdout",
            junit_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "ingest failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("\"type\":\"run_started\""));
    assert!(stdout.contains("\"type\":\"run_finished\""));
}

#[test]
fn cli_check_strict_portable_and_output_set_work_cross_platform() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // 1. `output set --file` writes validated KEY=VALUE without shell redirection.
    let out_file = root.join("output.env");
    let out_ok = Command::new(kat0_bin())
        .args([
            "output",
            "set",
            "--file",
            out_file.to_str().unwrap(),
            "matrix",
            r#"{"include":[{"pkg":"alpha"}]}"#,
        ])
        .output()
        .unwrap();
    assert!(
        out_ok.status.success(),
        "output set failed: {}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    assert_eq!(
        fs::read_to_string(&out_file).unwrap().trim(),
        r#"matrix={"include":[{"pkg":"alpha"}]}"#
    );

    // 2. Portable workflow using `kat0-pipeline output set` passes `check --strict-portable --json`.
    let portable_wf = root.join("portable.toml");
    fs::write(
        &portable_wf,
        r#"
schema_version = 1
title = "Portable Workflow"

[jobs.plan]
title = "Plan"
steps = [
  { id = "emit", title = "Emit", command = ["kat0-pipeline", "output", "set", "matrix", "{\"include\":[{\"pkg\":\"a\"}]}"] }
]
"#,
    )
    .unwrap();
    let check_ok = Command::new(kat0_bin())
        .args([
            "check",
            "--strict-portable",
            "--json",
            portable_wf.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        check_ok.status.success(),
        "portable check failed: {}",
        String::from_utf8_lossy(&check_ok.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&check_ok.stdout).expect("valid JSON check report");
    assert_eq!(report["ok"], true);
    assert_eq!(report["portability_issues"].as_array().unwrap().len(), 0);

    // 3. Non-portable native shell workflow fails `check --strict-portable`.
    let non_portable_wf = root.join("non-portable.toml");
    fs::write(
        &non_portable_wf,
        r#"
schema_version = 1
title = "Non-portable Workflow"

[jobs.plan]
title = "Plan"
steps = [
  { id = "emit", title = "Emit", run = 'printf "a=1\n" >> "$KAT0_PIPELINE_OUTPUT"' }
]
"#,
    )
    .unwrap();
    let check_fail = Command::new(kat0_bin())
        .args([
            "check",
            "--strict-portable",
            "--json",
            non_portable_wf.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!check_fail.status.success());
    let bad_report: serde_json::Value =
        serde_json::from_slice(&check_fail.stdout).expect("valid JSON check report");
    assert_eq!(bad_report["ok"], false);
    assert_eq!(
        bad_report["portability_issues"][0]["code"],
        "output_shell_redirection"
    );
}
