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

    fn list_networks(cli: &str) -> Result<Vec<String>, String> {
        let output = Command::new(cli)
            .args(["network", "ls", "--format", "{{.Name}}"])
            .output()
            .map_err(|err| format!("failed to query `{cli} network ls`: {err}"))?;
        if !output.status.success() {
            return Err(format!(
                "`{cli} network ls` failed: {}",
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

    #[test]
    fn real_oci_service_containers_parity_and_zero_residue() {
        let Ok(cli) = std::env::var("KAT0_REAL_OCI_TEST") else {
            eprintln!(
                "Skipping real OCI service container integration test (set KAT0_REAL_OCI_TEST=docker|podman to run)"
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

        let bin = env!("CARGO_BIN_EXE_kat0-pipeline");
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        // Single declarative `kat0-pipeline.toml` proving both:
        // 1. Native job reaching the ephemeral service over loopback (`127.0.0.1:<ephemeral>`).
        // 2. OCI sandboxed job reaching the same service over the isolated per-job bridge network
        //    (`echo:8080`).
        let svc_workflow = ws.join("services.toml");
        fs::write(
            &svc_workflow,
            format!(
                r#"schema_version = 1
title = "Real Ephemeral Service Containers"

[jobs.svc_native]
title = "Native step consuming ephemeral service"
[jobs.svc_native.services.echo]
image = "{image}"
engine_cli = "{cli}"
ports = [8080]
command = ["sh", "-c", "while true; do printf 'HTTP/1.1 200 OK\\r\\nContent-Length: 29\\r\\nConnection: close\\r\\n\\r\\nhello-from-ephemeral-service\\n' | nc -l -p 8080 >/dev/null 2>&1; done"]
startup_timeout_ms = 20000
[jobs.svc_native.services.echo.ready_check]
tcp_port = 8080
interval_ms = 150
[[jobs.svc_native.steps]]
id = "call_native"
title = "Query service over loopback"
run = """
python3 -c 'import os, urllib.request; h = os.environ["KAT0_SERVICE_ECHO_HOST"]; p = os.environ["KAT0_SERVICE_ECHO_PORT_8080"]; assert h == "127.0.0.1", h; body = urllib.request.urlopen(f"http://{{h}}:{{p}}/ping", timeout=5).read().decode().strip(); assert body == "hello-from-ephemeral-service", body'
"""

[jobs.svc_oci]
title = "OCI sandbox step consuming ephemeral service"
needs = ["svc_native"]
[jobs.svc_oci.sandbox]
backend = "oci"
engine_cli = "{cli}"
image = "{image}"
network = "none"
read_only_workspace = true
ephemeral = true
[jobs.svc_oci.services.echo]
image = "{image}"
ports = [8080]
command = ["sh", "-c", "while true; do printf 'HTTP/1.1 200 OK\\r\\nContent-Length: 29\\r\\nConnection: close\\r\\n\\r\\nhello-from-ephemeral-service\\n' | nc -l -p 8080 >/dev/null 2>&1; done"]
startup_timeout_ms = 20000
[jobs.svc_oci.services.echo.ready_check]
tcp_port = 8080
interval_ms = 150
[[jobs.svc_oci.steps]]
id = "call_oci"
title = "Query service over isolated job network"
run = """
test "$KAT0_SERVICE_ECHO_HOST" = "echo"
test "$KAT0_SERVICE_ECHO_PORT_8080" = "8080"
wget -qO- "http://$KAT0_SERVICE_ECHO_HOST:$KAT0_SERVICE_ECHO_PORT_8080/ping" | grep -qx "hello-from-ephemeral-service"
"""
"#
            ),
        )
        .unwrap();

        // 1. `--strict-digests` must reject services missing `image_digest`.
        let strict_reject = Command::new(bin)
            .args(["check", "--strict-digests", svc_workflow.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            !strict_reject.status.success(),
            "check --strict-digests unexpectedly accepted unpinned service image"
        );

        // 2. Execute both native and OCI jobs against real ephemeral service containers.
        let report_out = dir.path().join("report-services");
        let output = Command::new(bin)
            .args([
                "exec",
                "--json",
                "--no-html",
                "--output-dir",
                report_out.to_str().unwrap(),
                svc_workflow.to_str().unwrap(),
            ])
            .env("PIPELINE_NO_OPEN", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "Real OCI service container workflow failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let summary = PreflightSummary::decode_json(&output.stdout).unwrap();
        assert_eq!(summary.status, Status::Passed);
        assert_eq!(summary.jobs_passed, 2);

        // 3. Verify ZERO residual service containers AND ZERO residual per-job networks.
        let leftover_containers: Vec<String> = list_containers(&cli, true)
            .unwrap()
            .into_iter()
            .filter(|name| name.contains("svc_native") || name.contains("svc_oci"))
            .collect();
        assert!(
            leftover_containers.is_empty(),
            "Residual OCI service containers found: {leftover_containers:?}"
        );
        let leftover_networks: Vec<String> = list_networks(&cli)
            .unwrap()
            .into_iter()
            .filter(|name| name.contains("svc_native") || name.contains("svc_oci"))
            .collect();
        assert!(
            leftover_networks.is_empty(),
            "Residual OCI service networks found: {leftover_networks:?}"
        );
    }
}
