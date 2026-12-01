// SPDX-License-Identifier: AGPL-3.0-only

//! Real OCI sandbox end-to-end integration tests (`docker` / `podman`) verifying read-only
//! workspace isolation, `--network=none`, `/kat0-out/output.env`, CAS artifact extraction from
//! `/kat0-artifacts`, real `stderr` diagnostics, and **zero residual containers** across success,
//! failure, and `SIGINT` cancellation.
//!
//! Activated in CI (and locally when a container engine is running) by setting
//! `KAT0_REAL_OCI_TEST=docker` (or `podman`), optionally with `KAT0_REAL_OCI_IMAGE`.
//! When `KAT0_REAL_OCI_TEST` is unset (offline sandboxes, MSRV checks, Windows unit jobs), the
//! test exits early cleanly without `#[ignore]`.

#![forbid(unsafe_code)]

#[cfg(unix)]
mod unix_real_oci {
    use std::{
        fs,
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };

    use kat0_pipeline_protocol::model::{PreflightSummary, Status};

    fn list_containers(cli: &str, include_stopped: bool) -> Result<Vec<String>, String> {
        let mut cmd = Command::new(cli);
        cmd.arg("ps");
        if include_stopped {
            cmd.arg("-a");
        }
        let output = cmd
            .args(["--format", "{{.Names}}"])
            .output()
            .map_err(|err| format!("failed to query `{cli} ps`: {err}"))?;
        if !output.status.success() {
            return Err(format!(
                "`{cli} ps` failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(ToOwned::to_owned)
            .collect())
    }

    #[test]
    fn real_oci_sandbox_exec_outputs_artifacts_failure_and_zero_residue() {
        let Ok(cli) = std::env::var("KAT0_REAL_OCI_TEST") else {
            eprintln!(
                "Skipping real OCI sandbox integration test (set KAT0_REAL_OCI_TEST=docker|podman to run)"
            );
            return;
        };
        let cli = cli.trim().to_owned();
        assert!(
            matches!(cli.as_str(), "docker" | "podman"),
            "KAT0_REAL_OCI_TEST must be 'docker' or 'podman', got {cli:?}"
        );
        let image = std::env::var("KAT0_REAL_OCI_IMAGE")
            .unwrap_or_else(|_| "docker.io/library/alpine:3.21".to_owned());

        let info = Command::new(&cli)
            .arg("info")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .status()
            .expect("failed to execute container engine CLI");
        assert!(
            info.success(),
            "Container engine `{cli} info` failed; ensure the daemon/runtime is running"
        );

        let bin = env!("CARGO_BIN_EXE_kat0-pipeline");
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let cas = dir.path().join("cas");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&cas).unwrap();

        // 1. Success path: read-only workspace, `--network=none`, `/kat0-out/output.env`, and
        //    CAS artifact upload from `/kat0-artifacts` -> downstream download verification.
        let ok_workflow = ws.join("ok.toml");
        fs::write(
            &ok_workflow,
            format!(
                r#"schema_version = 1
title = "Real OCI Success"

[sandbox]
backend = "oci"
engine_cli = "{cli}"
image = "{image}"
network = "none"
read_only_workspace = true
ephemeral = true

[jobs.oci_build]
title = "Build in OCI"
[[jobs.oci_build.steps]]
id = "produce"
title = "Verify read-only workspace and write output + artifact"
run = """
if touch /workspace/should-not-write 2>/dev/null; then
  echo "workspace was unexpectedly writable" >&2
  exit 1
fi
printf 'greeting=hello-from-oci\n' > "$KAT0_PIPELINE_OUTPUT"
printf 'artifact-payload-v14' > "$KAT0_PIPELINE_ARTIFACTS_DIR/build.txt"
"""
[[jobs.oci_build.artifacts.upload]]
name = "build-art"
path = "build.txt"

[jobs.oci_verify]
title = "Verify artifact handoff"
needs = ["oci_build"]
if = "needs.oci_build.outputs.greeting == 'hello-from-oci'"
[[jobs.oci_verify.artifacts.download]]
from_job = "oci_build"
name = "build-art"
into = "downloaded/build.txt"
[[jobs.oci_verify.steps]]
id = "check"
title = "Verify downloaded artifact content"
run = "grep -qx 'artifact-payload-v14' downloaded/build.txt"
"#
            ),
        )
        .unwrap();

        let ok_out = dir.path().join("report-ok");
        let output_ok = Command::new(bin)
            .args([
                "exec",
                "--json",
                "--no-html",
                "--artifact-store",
                cas.to_str().unwrap(),
                "--output-dir",
                ok_out.to_str().unwrap(),
                ok_workflow.to_str().unwrap(),
            ])
            .env("PIPELINE_NO_OPEN", "1")
            .output()
            .unwrap();
        assert!(
            output_ok.status.success(),
            "OCI success workflow failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&output_ok.stdout),
            String::from_utf8_lossy(&output_ok.stderr)
        );
        let summary_ok = PreflightSummary::decode_json(&output_ok.stdout).unwrap();
        assert_eq!(summary_ok.status, Status::Passed);
        let leftovers_ok: Vec<String> = list_containers(&cli, true)
            .unwrap()
            .into_iter()
            .filter(|name| name.contains("oci_build") || name.contains("oci_verify"))
            .collect();
        assert!(
            leftovers_ok.is_empty(),
            "Residual OCI containers found after success: {leftovers_ok:?}"
        );

        // 2. Failure path: captures real stderr + source location and leaves ZERO containers.
        let fail_workflow = ws.join("fail.toml");
        fs::write(
            &fail_workflow,
            format!(
                r#"schema_version = 1
title = "Real OCI Failure"

[sandbox]
backend = "oci"
engine_cli = "{cli}"
image = "{image}"
network = "none"
read_only_workspace = true
ephemeral = true

[jobs.oci_fail_job]
title = "Failing OCI Job"
[[jobs.oci_fail_job.steps]]
id = "boom"
title = "Emit stderr and exit 1"
run = "printf 'thread main panicked at src/oci_check.rs:19:5\\n' >&2; exit 1"
"#
            ),
        )
        .unwrap();

        let fail_out = dir.path().join("report-fail");
        let output_fail = Command::new(bin)
            .args([
                "exec",
                "--json",
                "--no-html",
                "--output-dir",
                fail_out.to_str().unwrap(),
                fail_workflow.to_str().unwrap(),
            ])
            .env("PIPELINE_NO_OPEN", "1")
            .output()
            .unwrap();
        assert!(
            !output_fail.status.success(),
            "OCI failing workflow unexpectedly succeeded"
        );
        let summary_fail = PreflightSummary::decode_json(&output_fail.stdout).unwrap();
        assert_eq!(summary_fail.status, Status::Failed);
        assert!(
            summary_fail
                .diagnostics
                .iter()
                .any(|h| h.source_file.as_deref() == Some("src/oci_check.rs")
                    && h.source_line == Some(19)),
            "Expected source_file:source_line from real OCI stderr, got: {:?}",
            summary_fail.diagnostics
        );
        let leftovers_fail: Vec<String> = list_containers(&cli, true)
            .unwrap()
            .into_iter()
            .filter(|name| name.contains("oci_fail_job"))
            .collect();
        assert!(
            leftovers_fail.is_empty(),
            "Residual OCI containers found after failure: {leftovers_fail:?}"
        );

        // 3. Cancellation path (`SIGINT`): terminates container and leaves ZERO containers.
        let cancel_workflow = ws.join("cancel.toml");
        fs::write(
            &cancel_workflow,
            format!(
                r#"schema_version = 1
title = "Real OCI Cancel"

[sandbox]
backend = "oci"
engine_cli = "{cli}"
image = "{image}"
network = "none"
read_only_workspace = true
ephemeral = true

[jobs.oci_cancel_job]
title = "Long OCI Job"
[[jobs.oci_cancel_job.steps]]
id = "wait"
title = "Sleep inside OCI"
run = "sleep 30"
"#
            ),
        )
        .unwrap();

        let cancel_out = dir.path().join("report-cancel");
        let mut child = Command::new(bin)
            .args([
                "exec",
                "--no-html",
                "--shutdown-grace-ms",
                "3000",
                "--output-dir",
                cancel_out.to_str().unwrap(),
                cancel_workflow.to_str().unwrap(),
            ])
            .env("PIPELINE_NO_OPEN", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(15);
        let mut observed_container: Option<String> = None;
        while Instant::now() < deadline {
            if let Some(found) = list_containers(&cli, false)
                .unwrap()
                .into_iter()
                .find(|name| name.contains("oci_cancel_job"))
            {
                observed_container = Some(found);
                break;
            }
            thread::sleep(Duration::from_millis(150));
        }
        assert!(
            observed_container.is_some(),
            "Timed out waiting for real OCI container for oci_cancel_job to start"
        );

        let kill_status = Command::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status()
            .expect("failed to send SIGINT");
        assert!(kill_status.success(), "kill -INT failed");

        let exit_status = child.wait().unwrap();
        assert!(
            !exit_status.success(),
            "Cancelled OCI workflow unexpectedly succeeded"
        );

        // Allow brief daemon reaping window before asserting zero residual containers.
        let cleanup_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let leftovers: Vec<String> = list_containers(&cli, true)
                .unwrap()
                .into_iter()
                .filter(|name| name.contains("oci_cancel_job"))
                .collect();
            if leftovers.is_empty() {
                break;
            }
            assert!(
                Instant::now() < cleanup_deadline,
                "Residual OCI containers found after SIGINT cancellation: {leftovers:?}"
            );
            thread::sleep(Duration::from_millis(150));
        }
    }
}
