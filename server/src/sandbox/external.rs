// SPDX-License-Identifier: AGPL-3.0-only

//! SHA-256-verified execution of pluggable external sandbox drivers (e.g. Firecracker, Cloud
//! Hypervisor, `smolvm`, `apple-container`).
//!
//! Security invariants:
//! - Driver executable and optional [`SandboxDriverManifest`] must reside inside `workspace_root`
//!   with zero symlinks and zero path traversal (`..`).
//! - Streaming SHA-256 digest of the executable is verified in constant time before `spawn()`,
//!   and any declared manifest must match both driver name and SHA-256 digest.
//! - Secret environment values travel strictly through child process `env`, never inside the
//!   bounded JSON-line `SandboxDriverRequest` (`env_keys` only) or `argv`.
//! - Guaranteed forced `cleanup` RPC invocation on failure, timeout, or cancellation.

use std::{ffi::OsStr, path::Path, process::Stdio, time::Duration};

use kat0_pipeline_engine::{
    CONTAINER_ARTIFACTS_DIR, CONTAINER_OUTPUT_FILE, ExternalSandboxDriverConfig,
    SandboxDriverAction, SandboxDriverManifest, SandboxDriverRequest, SandboxDriverResponse,
    SandboxMountRequest, SandboxNetwork, SandboxSpec, sha256::ct_eq,
};
use kat0_pipeline_protocol::{
    limits::{MAX_ARTIFACT_BYTES, MAX_SANDBOX_DRIVER_MANIFEST_BYTES},
    model::{FailureKind as ProtocolFailureKind, Status},
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    process::Command,
    sync::watch,
    time::timeout,
};

use crate::{
    confined::{
        VerifiedExecutable, decode_sha256_hex, resolve_confined_regular_file,
        spawn_verified_executable, stage_verified_executable,
    },
    exec::{StepRunOutcome, attach_redacted_stderr_pump, terminate_child},
    signal,
};

use super::{
    CLEANUP_TIMEOUT, SandboxExecContext, log_and_capture_sandbox_error, store_captured_stderr,
};

/// Resolves an external sandbox driver executable (and optional [`SandboxDriverManifest`])
/// confined inside `workspace_root`, rejecting symlinks and traversal and verifying streaming
/// SHA-256 digests in constant time before execution.
pub(crate) fn verify_pinned_sandbox_driver(
    workspace_root: &Path,
    driver_name: &str,
    config: &ExternalSandboxDriverConfig,
    spec: &SandboxSpec,
    strict_digests: bool,
) -> Result<VerifiedExecutable, String> {
    config
        .validate(driver_name)
        .map_err(|err| format!("Invalid external sandbox driver {driver_name:?}: {err}"))?;

    let verified = stage_verified_executable(
        workspace_root,
        &config.path,
        &config.sha256,
        &format!("External sandbox driver {driver_name:?}"),
        Some(MAX_ARTIFACT_BYTES),
    )?;
    let expected_bytes = verified.digest();

    if let Some(manifest_rel) = config.manifest_path.as_deref() {
        let canonical_manifest = resolve_confined_regular_file(
            workspace_root,
            manifest_rel,
            "External sandbox driver manifest",
            Some(MAX_SANDBOX_DRIVER_MANIFEST_BYTES as u64),
        )?;
        let raw = crate::fs_read::read_bounded_regular_utf8(
            &canonical_manifest,
            MAX_SANDBOX_DRIVER_MANIFEST_BYTES,
            &format!("Sandbox driver manifest {manifest_rel:?}"),
        )?;
        let manifest = if canonical_manifest
            .extension()
            .and_then(OsStr::to_str)
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            SandboxDriverManifest::parse_json(&raw)
        } else {
            SandboxDriverManifest::parse_toml(&raw)
        }
        .map_err(|err| format!("Invalid sandbox driver manifest {manifest_rel:?}: {err}"))?;

        if manifest.name != driver_name {
            return Err(format!(
                "Sandbox driver manifest name {:?} does not match declared driver {driver_name:?}",
                manifest.name
            ));
        }
        let manifest_bytes = decode_sha256_hex(&manifest.sha256).ok_or_else(|| {
            format!("Invalid SHA-256 hex digest in sandbox driver manifest {manifest_rel:?}")
        })?;
        if !ct_eq(&manifest_bytes, &expected_bytes) {
            return Err(format!(
                "Sandbox driver manifest {manifest_rel:?} SHA-256 digest mismatch against [sandbox_drivers.{driver_name}]"
            ));
        }
        if spec.network != SandboxNetwork::Host && !manifest.supports_network_none {
            return Err(format!(
                "External sandbox driver {driver_name:?} manifest does not support `network = \"none\"` isolation"
            ));
        }
        if spec.read_only_workspace && !manifest.supports_read_only_workspace {
            return Err(format!(
                "External sandbox driver {driver_name:?} manifest does not support read-only workspace mounts"
            ));
        }
        if strict_digests && !manifest.supports_strict_digests {
            return Err(format!(
                "External sandbox driver {driver_name:?} manifest does not support `--strict-digests`"
            ));
        }
    }

    Ok(verified)
}

/// Executes a single step through a SHA-256-verified external sandbox driver using bounded
/// JSON-line RPC (`SandboxDriverRequest` / `SandboxDriverResponse`), redacted `stderr` capture,
/// Unix process-group isolation, and forced `cleanup` RPC on non-passed outcomes.
pub(crate) async fn run_external_sandbox_driver(
    driver_name: &str,
    config: &ExternalSandboxDriverConfig,
    spec: &SandboxSpec,
    mount_req: &SandboxMountRequest,
    ctx: &SandboxExecContext<'_>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> StepRunOutcome {
    let ws_root = ctx.workspace_root.to_path_buf();
    let owned_name = driver_name.to_owned();
    let owned_config = config.clone();
    let owned_spec = spec.clone();
    let strict_digests = mount_req.strict_digests;
    let verified_exec = match tokio::task::spawn_blocking(move || {
        verify_pinned_sandbox_driver(
            &ws_root,
            &owned_name,
            &owned_config,
            &owned_spec,
            strict_digests,
        )
    })
    .await
    {
        Ok(Ok(verified)) => verified,
        Ok(Err(err)) => {
            let msg = format!("Refusing to execute external sandbox driver {driver_name:?}: {err}");
            log_and_capture_sandbox_error(ctx, &msg);
            return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
        }
        Err(err) => {
            let msg = format!(
                "External sandbox driver verification task failed for {driver_name:?}: {err}"
            );
            log_and_capture_sandbox_error(ctx, &msg);
            return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
        }
    };
    let binary_path = verified_exec.path();

    let request =
        match SandboxDriverRequest::from_mount_request(SandboxDriverAction::Run, spec, mount_req) {
            Ok(req) => req,
            Err(err) => {
                let msg = format!("Invalid external sandbox driver request: {err}");
                log_and_capture_sandbox_error(ctx, &msg);
                return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
            }
        };
    let request_line = match request.encode_line() {
        Ok(line) => format!("{line}\n"),
        Err(err) => {
            let msg = format!("Failed to encode external sandbox driver request: {err}");
            log_and_capture_sandbox_error(ctx, &msg);
            return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
        }
    };

    let mut cmd = Command::new(binary_path);
    signal::configure_isolated_external_command(&mut cmd);
    cmd.current_dir(ctx.workspace_root)
        .env("KAT0_PIPELINE_OUTPUT", CONTAINER_OUTPUT_FILE)
        .env("KAT0_PIPELINE_ARTIFACTS_DIR", CONTAINER_ARTIFACTS_DIR)
        .envs(&mount_req.env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    signal::scrub_child_env(&mut cmd);

    let mut child = match spawn_verified_executable(&mut cmd).await {
        Ok(child) => child,
        Err(err) => {
            let msg = format!(
                "Failed to spawn external sandbox driver {driver_name:?} ({}): {err}",
                binary_path.display()
            );
            log_and_capture_sandbox_error(ctx, &msg);
            return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
        }
    };

    let stderr_pumps = attach_redacted_stderr_pump(&mut child, ctx.redactor);

    let stdin = child.stdin.take();
    let Some(mut stdout) = child.stdout.take() else {
        drop(stdin);
        terminate_child(&mut child, ctx.shutdown_grace).await;
        let _ = stderr_pumps.finish_after_terminate().await;
        run_external_cleanup(binary_path, spec, mount_req).await;
        return StepRunOutcome::Failed(ProtocolFailureKind::Execution);
    };

    let waited = {
        let exchange = async {
            if let Some(mut stdin) = stdin {
                stdin
                    .write_all(request_line.as_bytes())
                    .await
                    .map_err(|_| ProtocolFailureKind::Execution)?;
                let _ = stdin.shutdown().await;
            }
            let max_len = MAX_SANDBOX_DRIVER_MANIFEST_BYTES + 2;
            let read_cap = max_len.saturating_add(1);
            let mut raw = Vec::new();
            let mut chunk = [0u8; 2048];
            while raw.len() < read_cap {
                let to_read = (read_cap - raw.len()).min(chunk.len());
                let Some(read_buf) = chunk.get_mut(..to_read) else {
                    break;
                };
                let n = stdout
                    .read(read_buf)
                    .await
                    .map_err(|_| ProtocolFailureKind::Execution)?;
                if n == 0 {
                    break;
                }
                if let Some(bytes) = chunk.get(..n) {
                    raw.extend_from_slice(bytes);
                }
            }
            // Reject oversized stdout immediately before `child.wait()` so a noisy driver cannot
            // deadlock on a full pipe buffer.
            if raw.len() > max_len {
                return Err(ProtocolFailureKind::Execution);
            }
            let status = child
                .wait()
                .await
                .map_err(|_| ProtocolFailureKind::Execution)?;
            let text = String::from_utf8(raw).map_err(|_| ProtocolFailureKind::Execution)?;
            let first_line = text
                .lines()
                .find(|line| !line.trim().is_empty())
                .ok_or(ProtocolFailureKind::Execution)?;
            let resp = SandboxDriverResponse::decode_line(first_line)
                .map_err(|_| ProtocolFailureKind::Execution)?;
            Ok((status.success(), resp))
        };

        tokio::select! {
            biased;
            changed = cancel_rx.changed() => {
                if changed.is_ok() && *cancel_rx.borrow() {
                    Ok(None)
                } else {
                    Err(ProtocolFailureKind::Execution)
                }
            }
            result = async {
                match ctx.timeout_ms {
                    Some(ms) => match timeout(Duration::from_millis(ms), exchange).await {
                        Ok(inner) => inner.map(Some),
                        Err(_) => Err(ProtocolFailureKind::Timeout),
                    },
                    None => exchange.await.map(Some),
                }
            } => result,
        }
    };

    drop(stdout);

    let (outcome, terminated) = match waited {
        Ok(None) => {
            terminate_child(&mut child, ctx.shutdown_grace).await;
            (StepRunOutcome::Cancelled, true)
        }
        Ok(Some((child_ok, resp))) => {
            let outcome = match resp.status {
                Status::Passed if child_ok => StepRunOutcome::Passed,
                Status::Cancelled => StepRunOutcome::Cancelled,
                _ => {
                    if let Some(msg) = resp.message.as_deref() {
                        store_captured_stderr(ctx.stderr_capture, ctx.redactor, msg);
                    }
                    StepRunOutcome::Failed(
                        resp.failure_kind.unwrap_or(ProtocolFailureKind::Execution),
                    )
                }
            };
            (outcome, false)
        }
        Err(kind) => {
            let grace = if matches!(kind, ProtocolFailureKind::Timeout) {
                Duration::from_secs(2)
            } else {
                ctx.shutdown_grace
            };
            terminate_child(&mut child, grace).await;
            (StepRunOutcome::Failed(kind), true)
        }
    };

    let captured_stderr = if terminated {
        stderr_pumps.finish_after_terminate().await
    } else {
        stderr_pumps.finish().await
    };

    if !matches!(outcome, StepRunOutcome::Passed) {
        if !captured_stderr.trim().is_empty() {
            store_captured_stderr(ctx.stderr_capture, ctx.redactor, &captured_stderr);
        }
        run_external_cleanup(binary_path, spec, mount_req).await;
    }

    outcome
}

async fn run_external_cleanup(
    binary_path: &Path,
    spec: &SandboxSpec,
    mount_req: &SandboxMountRequest,
) {
    let Ok(cleanup_req) =
        SandboxDriverRequest::from_mount_request(SandboxDriverAction::Cleanup, spec, mount_req)
    else {
        return;
    };
    let Ok(line) = cleanup_req.encode_line() else {
        return;
    };
    let mut cmd = Command::new(binary_path);
    signal::configure_isolated_external_command(&mut cmd);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    signal::scrub_child_env(&mut cmd);
    if let Ok(mut child) = spawn_verified_executable(&mut cmd).await {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(format!("{line}\n").as_bytes()).await;
            let _ = stdin.shutdown().await;
        }
        let _ = timeout(CLEANUP_TIMEOUT, child.wait()).await;
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        fs,
        sync::{Arc, Mutex},
    };

    use kat0_pipeline_engine::{
        SandboxBackend, SecretRedactor, SecretString, sha256::digest as sha256_digest,
    };

    use super::*;

    fn hex_digest(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(64);
        for b in sha256_digest(bytes) {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn external_sandbox_driver_verifies_sha256_manifest_rejects_tampering_and_cleans_up() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let drivers_dir = ws.join("drivers");
        let out_dir = dir.path().join("out");
        let art_dir = dir.path().join("art");
        let log_file = dir.path().join("driver.log");
        fs::create_dir_all(&drivers_dir).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        fs::create_dir_all(&art_dir).unwrap();

        let driver_bin = drivers_dir.join("mock-firecracker.sh");
        let script = format!(
            "#!/bin/sh\n\
             IFS= read -r req_line\n\
             printf '%s\\n' \"$req_line\" >> '{}'\n\
             case \"$req_line\" in\n\
               *'\"action\":\"cleanup\"'*)\n\
                 printf '{{\"schema_version\":1,\"status\":\"passed\"}}\\n'\n\
                 exit 0\n\
                 ;;\n\
             esac\n\
             if [ \"$DRIVER_MODE\" = \"fail\" ]; then\n\
               printf 'firecracker boot failed token=vault-secret-42\\n' >&2\n\
               printf '{{\"schema_version\":1,\"status\":\"failed\",\"failure_kind\":\"startup\",\"message\":\"vm boot error\"}}\\n'\n\
               exit 1\n\
             fi\n\
             if [ -n \"$SECRET_TOKEN\" ]; then\n\
               printf 'received_secret=yes\\n' > '{}/output.env'\n\
             fi\n\
             printf '{{\"schema_version\":1,\"status\":\"passed\",\"message\":\"ok\"}}\\n'\n\
             exit 0\n",
            log_file.display(),
            out_dir.display()
        );
        fs::write(&driver_bin, script.as_bytes()).unwrap();
        fs::set_permissions(&driver_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let real_sha = hex_digest(script.as_bytes());
        let manifest_file = drivers_dir.join("mock-firecracker.toml");
        fs::write(
            &manifest_file,
            format!(
                "schema_version = 1\n\
                 name = \"firecracker\"\n\
                 version = \"0.1.0\"\n\
                 description = \"Mock Firecracker driver\"\n\
                 sha256 = \"{real_sha}\"\n"
            ),
        )
        .unwrap();

        let cfg = ExternalSandboxDriverConfig {
            path: "drivers/mock-firecracker.sh".to_owned(),
            sha256: real_sha.clone(),
            manifest_path: Some("drivers/mock-firecracker.toml".to_owned()),
        };
        let spec = SandboxSpec {
            backend: SandboxBackend::External,
            driver: Some("firecracker".to_owned()),
            image: Some("ghcr.io/org/rootfs:1.0".to_owned()),
            image_digest: Some(format!("sha256:{}", "d".repeat(64))),
            ..SandboxSpec::default()
        };
        let req_ok = SandboxMountRequest {
            container_name: "kat0-fc-ok".to_owned(),
            workspace_host_path: ws.to_str().unwrap().to_owned(),
            output_host_dir: out_dir.to_str().unwrap().to_owned(),
            artifacts_host_dir: art_dir.to_str().unwrap().to_owned(),
            working_subdir: None,
            command_argv: vec!["cargo".to_owned(), "test".to_owned()],
            env: BTreeMap::from([
                ("DRIVER_MODE".to_owned(), "ok".to_owned()),
                ("SECRET_TOKEN".to_owned(), "vault-secret-42".to_owned()),
            ]),
            strict_digests: true,
            network_override: None,
        };

        let redactor = Arc::new(Mutex::new({
            let mut r = SecretRedactor::new();
            r.register(&SecretString::new("vault-secret-42"));
            r
        }));
        let stderr_capture = Mutex::new(None);
        let ctx = SandboxExecContext {
            workspace_root: &ws,
            timeout_ms: Some(10_000),
            shutdown_grace: Duration::from_secs(2),
            scrub_stdio: true,
            route_stdout_to_stderr: false,
            redactor: &redactor,
            stderr_capture: Some(&stderr_capture),
        };
        let (_tx, mut rx) = watch::channel(false);

        // 1. Valid SHA-256 + manifest succeeds, passes secret via env (NEVER in JSON RPC).
        let outcome =
            run_external_sandbox_driver("firecracker", &cfg, &spec, &req_ok, &ctx, &mut rx).await;
        assert!(matches!(outcome, StepRunOutcome::Passed));
        assert_eq!(
            fs::read_to_string(out_dir.join("output.env")).unwrap(),
            "received_secret=yes\n"
        );
        let log_after_ok = fs::read_to_string(&log_file).unwrap();
        assert!(
            !log_after_ok.contains("vault-secret-42"),
            "secret leaked into RPC JSON: {log_after_ok}"
        );
        assert!(log_after_ok.contains("SECRET_TOKEN"));

        // 2. Failure path captures redacted stderr AND invokes forced cleanup RPC.
        let mut req_fail = req_ok.clone();
        req_fail.container_name = "kat0-fc-fail".to_owned();
        req_fail
            .env
            .insert("DRIVER_MODE".to_owned(), "fail".to_owned());
        let outcome_fail =
            run_external_sandbox_driver("firecracker", &cfg, &spec, &req_fail, &ctx, &mut rx).await;
        assert!(matches!(
            outcome_fail,
            StepRunOutcome::Failed(ProtocolFailureKind::Startup)
        ));
        let captured = stderr_capture.lock().unwrap().clone().unwrap_or_default();
        assert!(captured.contains("firecracker boot failed"), "{captured:?}");
        assert!(
            !captured.contains("vault-secret-42"),
            "secret leaked in captured stderr: {captured:?}"
        );
        let log_after_fail = fs::read_to_string(&log_file).unwrap();
        assert!(
            log_after_fail.contains("\"action\":\"cleanup\""),
            "expected forced cleanup RPC after failure: {log_after_fail}"
        );

        // 3. Tampered SHA-256 digest is rejected BEFORE spawn (log line count unchanged).
        let lines_before = log_after_fail.lines().count();
        let bad_cfg = ExternalSandboxDriverConfig {
            sha256: "0".repeat(64),
            ..cfg.clone()
        };
        let outcome_bad =
            run_external_sandbox_driver("firecracker", &bad_cfg, &spec, &req_ok, &ctx, &mut rx)
                .await;
        assert!(matches!(
            outcome_bad,
            StepRunOutcome::Failed(ProtocolFailureKind::Startup)
        ));
        let lines_after = fs::read_to_string(&log_file).unwrap().lines().count();
        assert_eq!(
            lines_before, lines_after,
            "tampered driver binary must never be spawned"
        );

        // 4. Symlinked driver binary and symlinked manifest are rejected BEFORE spawn.
        let sym_bin = drivers_dir.join("sym-driver.sh");
        std::os::unix::fs::symlink(&driver_bin, &sym_bin).unwrap();
        let sym_cfg = ExternalSandboxDriverConfig {
            path: "drivers/sym-driver.sh".to_owned(),
            ..cfg.clone()
        };
        let err =
            verify_pinned_sandbox_driver(&ws, "firecracker", &sym_cfg, &spec, true).unwrap_err();
        assert!(err.contains("symlink"), "unexpected error: {err}");

        let sym_manifest = drivers_dir.join("sym-manifest.toml");
        std::os::unix::fs::symlink(&manifest_file, &sym_manifest).unwrap();
        let sym_manifest_cfg = ExternalSandboxDriverConfig {
            manifest_path: Some("drivers/sym-manifest.toml".to_owned()),
            ..cfg
        };
        let err_m =
            verify_pinned_sandbox_driver(&ws, "firecracker", &sym_manifest_cfg, &spec, true)
                .unwrap_err();
        assert!(err_m.contains("symlink"), "unexpected error: {err_m}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn external_sandbox_driver_rejects_oversized_stdout_without_deadlock_and_cleans_up() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let drivers_dir = ws.join("drivers");
        let out_dir = dir.path().join("out");
        let art_dir = dir.path().join("art");
        fs::create_dir_all(&drivers_dir).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        fs::create_dir_all(&art_dir).unwrap();

        let log_file = dir.path().join("cleanup.log");
        let flood_bytes = MAX_SANDBOX_DRIVER_MANIFEST_BYTES + 4096;
        let driver_bin = drivers_dir.join("flood-driver.sh");
        fs::write(
            &driver_bin,
            format!(
                r#"#!/bin/sh
set -eu
read -r line || true
case "$line" in
  *'"action":"cleanup"'*)
    printf '%s\n' "$line" >> "{log}"
    printf '{{"schema_version":1,"status":"passed"}}\n'
    exit 0
    ;;
esac
head -c {flood_bytes} /dev/zero | tr '\0' 'B'
"#,
                log = log_file.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&driver_bin, fs::Permissions::from_mode(0o755)).unwrap();
        let driver_sha =
            kat0_pipeline_engine::sha256::hex_prefix(&fs::read(&driver_bin).unwrap(), 32);

        let cfg = ExternalSandboxDriverConfig {
            path: "drivers/flood-driver.sh".to_owned(),
            sha256: driver_sha,
            manifest_path: None,
        };
        let spec = SandboxSpec {
            backend: SandboxBackend::External,
            driver: Some("flood".to_owned()),
            image: Some("alpine:3.20".to_owned()),
            ..SandboxSpec::default()
        };
        let mount_req = SandboxMountRequest {
            container_name: "kat0-flood-test".to_owned(),
            workspace_host_path: ws.display().to_string(),
            output_host_dir: out_dir.display().to_string(),
            artifacts_host_dir: art_dir.display().to_string(),
            working_subdir: None,
            command_argv: vec!["sh".to_owned(), "-c".to_owned(), "true".to_owned()],
            env: BTreeMap::new(),
            strict_digests: false,
            network_override: None,
        };

        let redactor = Arc::new(Mutex::new(SecretRedactor::new()));
        let stderr_capture = Mutex::new(None);
        let ctx = SandboxExecContext {
            workspace_root: &ws,
            timeout_ms: Some(10_000),
            shutdown_grace: Duration::from_millis(200),
            scrub_stdio: true,
            route_stdout_to_stderr: false,
            redactor: &redactor,
            stderr_capture: Some(&stderr_capture),
        };
        let (_tx, mut rx) = watch::channel(false);

        let started = std::time::Instant::now();
        let outcome =
            run_external_sandbox_driver("flood", &cfg, &spec, &mount_req, &ctx, &mut rx).await;
        assert!(
            matches!(
                outcome,
                StepRunOutcome::Failed(ProtocolFailureKind::Execution)
            ),
            "oversized driver stdout must fail with Execution without waiting for timeout"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "oversized driver stdout took too long ({:?}), possible pipe deadlock",
            started.elapsed()
        );
        let log = fs::read_to_string(&log_file).unwrap();
        assert!(
            log.contains("\"action\":\"cleanup\""),
            "forced cleanup RPC must run after oversized stdout rejection: {log}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn external_sandbox_driver_isolates_host_env_and_runs_from_private_verified_copy() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let drivers_dir = ws.join("drivers");
        let out_dir = dir.path().join("out");
        let art_dir = dir.path().join("art");
        fs::create_dir_all(&drivers_dir).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        fs::create_dir_all(&art_dir).unwrap();

        let env_dump = dir.path().join("driver-env.txt");
        let driver_bin = drivers_dir.join("env-check.sh");
        let script = format!(
            "#!/bin/sh\n\
             IFS= read -r _req\n\
             printf 'ARGV0=%s\\n' \"$0\" > '{}'\n\
             env >> '{}'\n\
             printf '{{\"schema_version\":1,\"status\":\"passed\"}}\\n'\n",
            env_dump.display(),
            env_dump.display()
        );
        fs::write(&driver_bin, &script).unwrap();
        fs::set_permissions(&driver_bin, fs::Permissions::from_mode(0o755)).unwrap();
        let sha = hex_digest(script.as_bytes());

        let cfg = ExternalSandboxDriverConfig {
            path: "drivers/env-check.sh".to_owned(),
            sha256: sha,
            manifest_path: None,
        };
        let spec = SandboxSpec {
            backend: SandboxBackend::External,
            driver: Some("envcheck".to_owned()),
            image: Some("alpine:3.20".to_owned()),
            ..SandboxSpec::default()
        };
        let mut mount_env = BTreeMap::new();
        mount_env.insert("DECLARED_DRIVER_VAR".to_owned(), "ok-driver".to_owned());
        mount_env.insert(
            kat0_pipeline_store::VAULT_KEY_ENV.to_owned(),
            "must-not-leak".to_owned(),
        );
        let mount_req = SandboxMountRequest {
            container_name: "kat0-envcheck".to_owned(),
            workspace_host_path: ws.display().to_string(),
            output_host_dir: out_dir.display().to_string(),
            artifacts_host_dir: art_dir.display().to_string(),
            working_subdir: None,
            command_argv: vec!["true".to_owned()],
            env: mount_env,
            strict_digests: false,
            network_override: None,
        };
        let redactor = Arc::new(Mutex::new(SecretRedactor::new()));
        let ctx = SandboxExecContext {
            workspace_root: &ws,
            timeout_ms: Some(5_000),
            shutdown_grace: Duration::from_millis(200),
            scrub_stdio: true,
            route_stdout_to_stderr: false,
            redactor: &redactor,
            stderr_capture: None,
        };
        let (_tx, mut rx) = watch::channel(false);
        let outcome =
            run_external_sandbox_driver("envcheck", &cfg, &spec, &mount_req, &ctx, &mut rx).await;
        assert!(matches!(outcome, StepRunOutcome::Passed));

        let dumped = fs::read_to_string(&env_dump).unwrap();
        assert!(
            !dumped.contains(&format!("ARGV0={}", driver_bin.display())),
            "driver must execute from private verified staging copy, got: {dumped}"
        );
        assert!(
            dumped.contains("DECLARED_DRIVER_VAR=ok-driver"),
            "declared driver env must be forwarded: {dumped}"
        );
        assert!(
            !dumped.contains(kat0_pipeline_store::VAULT_KEY_ENV),
            "vault key must never leak into external driver: {dumped}"
        );
        assert!(
            !dumped.contains("CARGO_MANIFEST_DIR="),
            "unlisted host env variable must be stripped by env_clear(): {dumped}"
        );
    }

    #[test]
    fn verify_pinned_sandbox_driver_rejects_oversized_binary_without_copying() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path();
        let drivers_dir = ws.join("drivers");
        fs::create_dir_all(&drivers_dir).unwrap();

        let huge_bin = drivers_dir.join("huge-driver.bin");
        let file = fs::File::create(&huge_bin).unwrap();
        file.set_len(MAX_ARTIFACT_BYTES + 1).unwrap();
        drop(file);

        let cfg = ExternalSandboxDriverConfig {
            path: "drivers/huge-driver.bin".to_owned(),
            sha256: "a".repeat(64),
            manifest_path: None,
        };
        let spec = SandboxSpec {
            backend: SandboxBackend::External,
            driver: Some("huge".to_owned()),
            image: Some("alpine:3.20".to_owned()),
            ..SandboxSpec::default()
        };

        let err = verify_pinned_sandbox_driver(ws, "huge", &cfg, &spec, false)
            .expect_err("driver exceeding MAX_ARTIFACT_BYTES must be rejected");
        assert!(
            err.contains("exceeds maximum size"),
            "expected size limit error, got: {err}"
        );
    }
}
