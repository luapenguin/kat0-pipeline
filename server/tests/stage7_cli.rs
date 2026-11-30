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
