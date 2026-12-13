// SPDX-License-Identifier: AGPL-3.0-only

//! Opt-in ephemeral sandbox runner (OCI engines via `OciDriver`, `microsandbox`, `apptainer`,
//! and SHA-256-verified external drivers) over isolated child processes with zero FFI `unsafe`,
//! guaranteed cleanup on cancellation/failure, and SHA-256 verification.

mod external;
mod services;

pub(crate) use self::{
    external::run_external_sandbox_driver,
    services::{ServiceStartError, start_job_services},
};

use std::{
    fs,
    future::Future,
    io::{self, Read as _},
    path::{Component, Path, PathBuf},
    pin::Pin,
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};

use kat0_pipeline_engine::{
    SandboxInvocationPlan, SecretRedactor,
    sha256::{Sha256, ct_eq},
};
use kat0_pipeline_protocol::model::FailureKind as ProtocolFailureKind;
use tokio::{process::Command, sync::watch, time::timeout};

use crate::{
    exec::{
        StepRunOutcome, pump_redacted_stream, pump_redacted_stream_with_capture,
        scrub_with_redactor, terminate_child,
    },
    signal,
};

pub(super) const CLEANUP_TIMEOUT: Duration = Duration::from_secs(15);
const SIF_HASH_CHUNK_BYTES: usize = 64 * 1024;

/// Runtime context supplied to [`SandboxRunner::run_step`].
pub(crate) struct SandboxExecContext<'a> {
    pub(crate) workspace_root: &'a Path,
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) shutdown_grace: Duration,
    pub(crate) scrub_stdio: bool,
    pub(crate) route_stdout_to_stderr: bool,
    pub(crate) redactor: &'a Arc<Mutex<SecretRedactor>>,
    pub(crate) stderr_capture: Option<&'a Mutex<Option<String>>>,
}

/// Pluggable execution surface for invoking a validated [`SandboxInvocationPlan`].
pub(crate) trait SandboxRunner: Send + Sync {
    /// Runs a single sandboxed step and guarantees container/microVM cleanup on completion,
    /// timeout, or cancellation.
    fn run_step<'a>(
        &'a self,
        plan: &'a SandboxInvocationPlan,
        ctx: &'a SandboxExecContext<'a>,
        cancel_rx: &'a mut watch::Receiver<bool>,
    ) -> Pin<Box<dyn Future<Output = StepRunOutcome> + Send + 'a>>;
}

/// Subprocess-based [`SandboxRunner`] enforcing Unix process-group isolation (`process_group(0)`),
/// `rustix::process` termination, `.sif` SHA-256 verification, and forced container cleanup.
#[derive(Clone, Debug, Default)]
pub(crate) struct ProcessSandboxRunner {
    #[cfg(test)]
    program_override: Option<PathBuf>,
}

impl ProcessSandboxRunner {
    /// Creates a standard subprocess sandbox runner using the executable named in the plan.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub(crate) fn with_program_override(path: PathBuf) -> Self {
        Self {
            program_override: Some(path),
        }
    }

    fn resolve_program(&self, plan_program: &str) -> PathBuf {
        #[cfg(test)]
        if let Some(override_path) = &self.program_override {
            return override_path.clone();
        }
        PathBuf::from(plan_program)
    }
}

impl SandboxRunner for ProcessSandboxRunner {
    fn run_step<'a>(
        &'a self,
        plan: &'a SandboxInvocationPlan,
        ctx: &'a SandboxExecContext<'a>,
        cancel_rx: &'a mut watch::Receiver<bool>,
    ) -> Pin<Box<dyn Future<Output = StepRunOutcome> + Send + 'a>> {
        Box::pin(async move {
            let mut effective_args = plan.args.clone();

            // Verify Apptainer `.sif` image confinement, reject symlinks, and check SHA-256 before spawn.
            if let Some((rel_sif_path, expected_hex)) = &plan.verify_sif_sha256 {
                let ws_root = ctx.workspace_root.to_path_buf();
                let rel_owned = rel_sif_path.clone();
                let expected_owned = expected_hex.clone();
                match tokio::task::spawn_blocking(move || {
                    verify_and_resolve_sif(&ws_root, &rel_owned, expected_owned.as_deref())
                })
                .await
                {
                    Ok(Ok(canonical_sif)) => {
                        let Some(sif_utf8) = canonical_sif.to_str() else {
                            let msg = format!(
                                "Apptainer .sif path is not valid UTF-8: {}",
                                canonical_sif.display()
                            );
                            eprintln!("[kat0-pipeline] {msg}");
                            store_captured_stderr(ctx.stderr_capture, ctx.redactor, &msg);
                            return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
                        };
                        if let Some(slot) = effective_args
                            .iter_mut()
                            .find(|arg| arg.as_str() == rel_sif_path)
                        {
                            *slot = sif_utf8.to_owned();
                        }
                    }
                    Ok(Err(err)) => {
                        let msg = format!("Sandbox .sif verification failed: {err}");
                        eprintln!("[kat0-pipeline] {msg}");
                        store_captured_stderr(ctx.stderr_capture, ctx.redactor, &msg);
                        return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
                    }
                    Err(err) => {
                        let msg = format!("Sandbox .sif verification task failed: {err}");
                        eprintln!("[kat0-pipeline] {msg}");
                        store_captured_stderr(ctx.stderr_capture, ctx.redactor, &msg);
                        return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
                    }
                }
            }

            let program = self.resolve_program(&plan.program);
            let mut cmd = Command::new(&program);
            cmd.args(&effective_args)
                .envs(&plan.env)
                .stdin(Stdio::null())
                .stdout(if ctx.scrub_stdio || ctx.route_stdout_to_stderr {
                    Stdio::piped()
                } else {
                    Stdio::inherit()
                })
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            signal::configure_child_command(&mut cmd);

            let mut child = match cmd.spawn() {
                Ok(child) => child,
                Err(err) => {
                    let msg = format!(
                        "Failed to spawn sandbox backend {:?} ({}): {err}",
                        plan.backend.as_str(),
                        program.display()
                    );
                    eprintln!("[kat0-pipeline] {msg}");
                    store_captured_stderr(ctx.stderr_capture, ctx.redactor, &msg);
                    return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
                }
            };

            let route_to_stderr = ctx.route_stdout_to_stderr;
            let stdout_pump = child.stdout.take().map(|out| {
                let redactor = Arc::clone(ctx.redactor);
                tokio::spawn(async move {
                    pump_redacted_stream(out, redactor, route_to_stderr).await;
                })
            });
            let stderr_pump = child.stderr.take().map(|err| {
                let redactor = Arc::clone(ctx.redactor);
                tokio::spawn(async move { pump_redacted_stream_with_capture(err, redactor).await })
            });

            let wait_step = async {
                tokio::select! {
                    biased;
                    changed = cancel_rx.changed() => {
                        if changed.is_ok() && *cancel_rx.borrow() {
                            terminate_child(&mut child, ctx.shutdown_grace).await;
                            return StepRunOutcome::Cancelled;
                        }
                        match child.wait().await {
                            Ok(status) if status.success() => StepRunOutcome::Passed,
                            _ => StepRunOutcome::Failed(ProtocolFailureKind::Execution),
                        }
                    }
                    waited = child.wait() => {
                        match waited {
                            Ok(status) if status.success() => StepRunOutcome::Passed,
                            _ => StepRunOutcome::Failed(ProtocolFailureKind::Execution),
                        }
                    }
                }
            };

            let outcome = match ctx.timeout_ms {
                Some(limit_ms) => match timeout(Duration::from_millis(limit_ms), wait_step).await {
                    Ok(outcome) => outcome,
                    Err(_) => {
                        terminate_child(&mut child, Duration::from_secs(2)).await;
                        StepRunOutcome::Failed(ProtocolFailureKind::Timeout)
                    }
                },
                None => wait_step.await,
            };

            if let Some(handle) = stdout_pump {
                let _ = handle.await;
            }
            let captured_stderr = match stderr_pump {
                Some(handle) => handle.await.unwrap_or_default(),
                None => String::new(),
            };
            if !matches!(outcome, StepRunOutcome::Passed)
                && !captured_stderr.trim().is_empty()
                && let Some(slot) = ctx.stderr_capture
                && let Ok(mut guard) = slot.lock()
            {
                *guard = Some(captured_stderr);
            }

            // Guarantee zero leftover containers/microVMs on failure, timeout, or cancellation.
            if !matches!(outcome, StepRunOutcome::Passed)
                && let Some((cleanup_prog, cleanup_args)) = &plan.cleanup_command
            {
                let cleanup_bin = self.resolve_program(cleanup_prog);
                run_forced_cleanup(&cleanup_bin, cleanup_args).await;
            }

            outcome
        })
    }
}

pub(super) fn store_captured_stderr(
    target: Option<&Mutex<Option<String>>>,
    redactor: &Arc<Mutex<SecretRedactor>>,
    raw: &str,
) {
    let Some(slot) = target else {
        return;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    let scrubbed = scrub_with_redactor(redactor, trimmed);
    if let Ok(mut guard) = slot.lock() {
        *guard = Some(scrubbed);
    }
}

async fn run_forced_cleanup(program: &Path, args: &[String]) {
    // On OCI engines (notably Podman), `rm -f` sends SIGTERM with a 10s stop timeout when PID 1
    // has no trap; sending `kill` (SIGKILL) first guarantees immediate removal.
    if args.len() == 3 && args[0] == "rm" && args[1] == "-f" {
        let mut kill_cmd = Command::new(program);
        kill_cmd
            .args(["kill", &args[2]])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        signal::configure_child_command(&mut kill_cmd);
        if let Ok(mut child) = kill_cmd.spawn() {
            let _ = timeout(Duration::from_secs(5), child.wait()).await;
        }
    }
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    signal::configure_child_command(&mut cmd);
    if let Ok(mut child) = cmd.spawn() {
        let _ = timeout(CLEANUP_TIMEOUT, child.wait()).await;
    }
}

/// Sets private `0700` permissions on a temporary sandbox staging directory on Unix.
pub(crate) fn restrict_dir_permissions(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Creates a bind-mounted exchange subdirectory (`out` / `art`) inside a private `0700` host
/// staging parent directory.
///
/// The parent directory's `0700` mode keeps the exchange directory unreachable from other local
/// host users, while setting `0777` on the child mount point allows container processes running
/// under `--cap-drop=ALL` (without `CAP_DAC_OVERRIDE`, e.g. rootful Docker UID 0 or non-root
/// image users) to write `/kat0-out/output.env` and `/kat0-artifacts/*` cleanly.
pub(crate) fn prepare_sandbox_exchange_dir(parent: &Path, name: &str) -> io::Result<PathBuf> {
    let dir = parent.join(name);
    fs::create_dir(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777))?;
    }
    Ok(dir)
}

/// Resolves an Apptainer `.sif` file confined inside `workspace_root`, rejecting symlinks and
/// traversal, and verifying its streaming SHA-256 digest when `expected_hex` is supplied.
pub(crate) fn verify_and_resolve_sif(
    workspace_root: &Path,
    rel_sif_path: &str,
    expected_hex: Option<&str>,
) -> Result<PathBuf, String> {
    let canonical_root = fs::canonicalize(workspace_root).map_err(|err| {
        format!(
            "Failed to canonicalize workspace root {}: {err}",
            workspace_root.display()
        )
    })?;

    let mut current = workspace_root.to_path_buf();
    for component in Path::new(rel_sif_path).components() {
        match component {
            Component::Normal(part) => {
                current.push(part);
                let meta = fs::symlink_metadata(&current).map_err(|err| {
                    format!("Apptainer image {rel_sif_path:?} is not accessible: {err}")
                })?;
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "Apptainer image {rel_sif_path:?} must not traverse or point to a symlink"
                    ));
                }
            }
            _ => {
                return Err(format!(
                    "Apptainer image {rel_sif_path:?} contains disallowed path component"
                ));
            }
        }
    }

    let meta = fs::symlink_metadata(&current)
        .map_err(|err| format!("Failed to inspect Apptainer image {rel_sif_path:?}: {err}"))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "Apptainer image {rel_sif_path:?} must be a regular file"
        ));
    }

    let canonical_sif = fs::canonicalize(&current)
        .map_err(|err| format!("Failed to canonicalize Apptainer image {rel_sif_path:?}: {err}"))?;
    if !canonical_sif.starts_with(&canonical_root) {
        return Err(format!(
            "Apptainer image {rel_sif_path:?} escapes workspace root"
        ));
    }

    if let Some(expected) = expected_hex {
        let actual = sha256_file(&canonical_sif)?;
        let expected_bytes = decode_sha256_hex(expected)
            .ok_or_else(|| format!("Invalid expected SHA-256 hex digest {expected:?}"))?;
        if !ct_eq(&actual, &expected_bytes) {
            return Err(format!(
                "Apptainer image {rel_sif_path:?} SHA-256 mismatch (expected {expected})"
            ));
        }
    }

    Ok(canonical_sif)
}

pub(super) fn sha256_file(path: &Path) -> Result<[u8; 32], String> {
    let mut file = fs::File::open(path).map_err(|err| {
        format!(
            "Failed to open {} for SHA-256 verification: {err}",
            path.display()
        )
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; SIF_HASH_CHUNK_BYTES];
    loop {
        let read = file.read(&mut buf).map_err(|err| {
            format!(
                "Failed reading {} for SHA-256 verification: {err}",
                path.display()
            )
        })?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hasher.finalize())
}

pub(super) fn decode_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2])?;
        let lo = hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Builds a sanitized deterministic container/microVM name (`<= 64` ASCII bytes, no leading `-`).
pub(crate) fn ephemeral_container_name(
    run_id: &str,
    job_id: &str,
    step_id: &str,
    attempt: u16,
) -> String {
    let raw = format!("kat0-{run_id}-{job_id}-{step_id}-a{attempt}");
    let mut sanitized = String::with_capacity(raw.len().min(64));
    for ch in raw.chars() {
        if sanitized.len() >= 64 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            sanitized.push(ch);
        } else {
            sanitized.push('-');
        }
    }
    if sanitized.is_empty() || sanitized.starts_with('-') {
        format!("kat0-a{attempt}")
    } else {
        sanitized
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use kat0_pipeline_engine::{
        OciDriver, OciRuntimeName, SandboxBackend, SandboxDriver as _, SandboxMountRequest,
        SandboxNetwork, SandboxSpec, SecretString, sha256::digest as sha256_digest,
    };

    use super::*;

    fn hex_digest(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(64);
        for b in sha256_digest(bytes) {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }

    #[test]
    fn verifies_apptainer_sif_sha256_and_rejects_tampering_or_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let images = dir.path().join("images");
        fs::create_dir_all(&images).unwrap();
        let sif = images.join("ci.sif");
        fs::write(&sif, b"fake-sif-image-payload").unwrap();
        let good_hex = hex_digest(b"fake-sif-image-payload");

        let resolved =
            verify_and_resolve_sif(dir.path(), "images/ci.sif", Some(&good_hex)).unwrap();
        assert_eq!(resolved, fs::canonicalize(&sif).unwrap());

        // Tampered digest fails before spawn.
        let bad_hex = "0".repeat(64);
        let err = verify_and_resolve_sif(dir.path(), "images/ci.sif", Some(&bad_hex)).unwrap_err();
        assert!(err.contains("SHA-256 mismatch"), "unexpected: {err}");

        // Traversal rejected.
        assert!(verify_and_resolve_sif(dir.path(), "../ci.sif", Some(&good_hex)).is_err());

        #[cfg(unix)]
        {
            let link = images.join("link.sif");
            std::os::unix::fs::symlink(&sif, &link).unwrap();
            let err =
                verify_and_resolve_sif(dir.path(), "images/link.sif", Some(&good_hex)).unwrap_err();
            assert!(err.contains("symlink"), "unexpected: {err}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn process_sandbox_runner_executes_and_runs_forced_cleanup_on_cancel_and_failure() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let log_file = dir.path().join("invocations.log");
        fs::create_dir_all(&ws).unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        restrict_dir_permissions(&staging).unwrap();
        let out_dir = prepare_sandbox_exchange_dir(&staging, "out").unwrap();
        let art_dir = prepare_sandbox_exchange_dir(&staging, "art").unwrap();
        assert_eq!(
            fs::metadata(&staging).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&out_dir).unwrap().permissions().mode() & 0o777,
            0o777
        );
        assert_eq!(
            fs::metadata(&art_dir).unwrap().permissions().mode() & 0o777,
            0o777
        );

        // Fake runtime script recording every invocation (both `run` and `rm -f` cleanup).
        let fake_runtime = dir.path().join("fake-podman.sh");
        let script = format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             if [ \"$1\" = \"rm\" ]; then exit 0; fi\n\
             if [ \"$FAKE_MODE\" = \"sleep\" ]; then sleep 30; exit 0; fi\n\
             if [ \"$FAKE_MODE\" = \"fail\" ]; then\n\
               printf 'cannot connect to podman daemon token=top-secret-99\\n' >&2\n\
               exit 1\n\
             fi\n\
             printf 'ok=1\\n' > '{}/output.env'\n\
             exit 0\n",
            log_file.display(),
            out_dir.display()
        );
        fs::write(&fake_runtime, script).unwrap();
        fs::set_permissions(&fake_runtime, fs::Permissions::from_mode(0o755)).unwrap();

        let runner = ProcessSandboxRunner::with_program_override(fake_runtime);
        let redactor = Arc::new(Mutex::new({
            let mut r = SecretRedactor::new();
            r.register(&SecretString::new("top-secret-99".to_owned()));
            r
        }));

        let spec = SandboxSpec {
            backend: SandboxBackend::Podman,
            oci_runtime: OciRuntimeName::parse("krun").unwrap(),
            image: Some("docker.io/library/alpine:3.21".to_owned()),
            image_digest: Some(format!("sha256:{}", "c".repeat(64))),
            network: SandboxNetwork::None,
            cpu: Some(1),
            memory_mb: Some(256),
            read_only_workspace: true,
            ephemeral: true,
            ..SandboxSpec::default()
        };

        // 1. Success path: runs, writes output, never exposes secret in argv.
        let req_ok = SandboxMountRequest {
            container_name: "kat0-test-ok".to_owned(),
            workspace_host_path: ws.to_str().unwrap().to_owned(),
            output_host_dir: out_dir.to_str().unwrap().to_owned(),
            artifacts_host_dir: art_dir.to_str().unwrap().to_owned(),
            working_subdir: None,
            command_argv: vec!["echo".to_owned(), "hi".to_owned()],
            env: BTreeMap::from([
                ("FAKE_MODE".to_owned(), "ok".to_owned()),
                ("SECRET_KEY".to_owned(), "top-secret-99".to_owned()),
            ]),
            strict_digests: true,
            network_override: None,
        };
        let plan_ok = OciDriver.build_plan(&spec, &req_ok).unwrap();
        let (_tx, mut rx) = watch::channel(false);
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
        let outcome = runner.run_step(&plan_ok, &ctx, &mut rx).await;
        assert!(matches!(outcome, StepRunOutcome::Passed));
        assert!(stderr_capture.lock().unwrap().is_none());
        assert_eq!(
            fs::read_to_string(out_dir.join("output.env")).unwrap(),
            "ok=1\n"
        );

        // 2. Failure path: triggers forced cleanup (`rm -f kat0-test-fail`) and captures redacted stderr.
        let mut req_fail = req_ok.clone();
        req_fail.container_name = "kat0-test-fail".to_owned();
        req_fail
            .env
            .insert("FAKE_MODE".to_owned(), "fail".to_owned());
        let plan_fail = OciDriver.build_plan(&spec, &req_fail).unwrap();
        let outcome_fail = runner.run_step(&plan_fail, &ctx, &mut rx).await;
        assert!(matches!(
            outcome_fail,
            StepRunOutcome::Failed(ProtocolFailureKind::Execution)
        ));
        let captured = stderr_capture.lock().unwrap().clone().unwrap_or_default();
        assert!(
            captured.contains("cannot connect to podman daemon"),
            "expected captured sandbox stderr, got: {captured:?}"
        );
        assert!(
            !captured.contains("top-secret-99"),
            "secret leaked in captured sandbox stderr: {captured:?}"
        );

        // 3. Cancellation path (`SIGINT`/cancel signal): terminates child AND invokes `rm -f`.
        let mut req_cancel = req_ok;
        req_cancel.container_name = "kat0-test-cancel".to_owned();
        req_cancel
            .env
            .insert("FAKE_MODE".to_owned(), "sleep".to_owned());
        let plan_cancel = OciDriver.build_plan(&spec, &req_cancel).unwrap();
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = cancel_tx.send(true);
        });
        let outcome_cancel = runner.run_step(&plan_cancel, &ctx, &mut cancel_rx).await;
        assert!(matches!(outcome_cancel, StepRunOutcome::Cancelled));

        let log = fs::read_to_string(&log_file).unwrap();
        assert!(
            !log.contains("top-secret-99"),
            "secret leaked in argv: {log}"
        );
        assert!(
            log.contains("rm -f kat0-test-fail"),
            "missing failure cleanup: {log}"
        );
        assert!(
            log.contains("rm -f kat0-test-cancel"),
            "missing cancel cleanup: {log}"
        );
    }

    /// Opt-in real runtime test: requires `podman` installed and an alpine image pulled/available.
    /// Run with: `cargo test --locked -p kat0-pipeline real_podman_ephemeral_sandbox -- --ignored`
    #[tokio::test]
    #[ignore = "requires local podman runtime and container image"]
    async fn real_podman_ephemeral_sandbox() {
        run_real_oci_smoke(SandboxBackend::Podman, OciRuntimeName::default()).await;
    }

    /// Opt-in real runtime test: requires `podman` + `crun-krun` + `/dev/kvm` (Linux) or HVF (macOS).
    /// Run with: `cargo test --locked -p kat0-pipeline real_podman_krun_microvm_sandbox -- --ignored`
    #[tokio::test]
    #[ignore = "requires podman with crun-krun / libkrun and hardware virtualization"]
    async fn real_podman_krun_microvm_sandbox() {
        run_real_oci_smoke(
            SandboxBackend::Podman,
            OciRuntimeName::parse("krun").unwrap(),
        )
        .await;
    }

    /// Opt-in real runtime test: requires `docker` daemon running locally.
    /// Run with: `cargo test --locked -p kat0-pipeline real_docker_ephemeral_sandbox -- --ignored`
    #[tokio::test]
    #[ignore = "requires local docker daemon and container image"]
    async fn real_docker_ephemeral_sandbox() {
        run_real_oci_smoke(SandboxBackend::Docker, OciRuntimeName::default()).await;
    }

    /// Opt-in real runtime test: requires `msb` (MicroSandbox) installed locally.
    /// Run with: `cargo test --locked -p kat0-pipeline real_microsandbox_ephemeral_smoke -- --ignored`
    #[tokio::test]
    #[ignore = "requires local microsandbox (msb) runtime"]
    async fn real_microsandbox_ephemeral_smoke() {
        run_real_oci_smoke(SandboxBackend::Microsandbox, OciRuntimeName::default()).await;
    }

    /// Opt-in real runtime test: requires `apptainer` and `KAT0_TEST_SIF` pointing to a local `.sif`.
    /// Run with: `KAT0_TEST_SIF=ci.sif cargo test --locked -p kat0-pipeline real_apptainer_ephemeral_smoke -- --ignored`
    #[tokio::test]
    #[ignore = "requires local apptainer runtime and KAT0_TEST_SIF image"]
    async fn real_apptainer_ephemeral_smoke() {
        let sif = std::env::var("KAT0_TEST_SIF").expect("set KAT0_TEST_SIF to relative .sif path");
        let dir = tempfile::tempdir().unwrap();
        let out_dir = dir.path().join("out");
        let art_dir = dir.path().join("art");
        fs::create_dir_all(&out_dir).unwrap();
        fs::create_dir_all(&art_dir).unwrap();

        let spec = SandboxSpec {
            backend: SandboxBackend::Apptainer,
            image: Some(sif),
            ..SandboxSpec::default()
        };
        let req = SandboxMountRequest {
            container_name: "kat0-real-apptainer".to_owned(),
            workspace_host_path: std::env::current_dir()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned(),
            output_host_dir: out_dir.to_str().unwrap().to_owned(),
            artifacts_host_dir: art_dir.to_str().unwrap().to_owned(),
            working_subdir: None,
            command_argv: vec!["sh".to_owned(), "-c".to_owned(), "echo ok".to_owned()],
            env: BTreeMap::new(),
            strict_digests: false,
            network_override: None,
        };
        let plan = SandboxInvocationPlan::build(&spec, &req).unwrap();
        let runner = ProcessSandboxRunner::new();
        let redactor = Arc::new(Mutex::new(SecretRedactor::new()));
        let (_tx, mut rx) = watch::channel(false);
        let ctx = SandboxExecContext {
            workspace_root: &std::env::current_dir().unwrap(),
            timeout_ms: Some(30_000),
            shutdown_grace: Duration::from_secs(5),
            scrub_stdio: false,
            route_stdout_to_stderr: false,
            redactor: &redactor,
            stderr_capture: None,
        };
        let outcome = runner.run_step(&plan, &ctx, &mut rx).await;
        assert!(matches!(outcome, StepRunOutcome::Passed));
    }

    async fn run_real_oci_smoke(backend: SandboxBackend, runtime: OciRuntimeName) {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let out_dir = dir.path().join("out");
        let art_dir = dir.path().join("art");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        fs::create_dir_all(&art_dir).unwrap();

        let spec = SandboxSpec {
            backend,
            oci_runtime: runtime,
            image: Some("docker.io/library/alpine:3.21".to_owned()),
            ..SandboxSpec::default()
        };
        let req = SandboxMountRequest {
            container_name: format!("kat0-real-{}", backend.as_str()),
            workspace_host_path: ws.to_str().unwrap().to_owned(),
            output_host_dir: out_dir.to_str().unwrap().to_owned(),
            artifacts_host_dir: art_dir.to_str().unwrap().to_owned(),
            working_subdir: None,
            command_argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "echo ok=1 > \"$KAT0_PIPELINE_OUTPUT\"".to_owned(),
            ],
            env: BTreeMap::new(),
            strict_digests: false,
            network_override: None,
        };
        let plan = SandboxInvocationPlan::build(&spec, &req).unwrap();
        let runner = ProcessSandboxRunner::new();
        let redactor = Arc::new(Mutex::new(SecretRedactor::new()));
        let (_tx, mut rx) = watch::channel(false);
        let ctx = SandboxExecContext {
            workspace_root: &ws,
            timeout_ms: Some(60_000),
            shutdown_grace: Duration::from_secs(5),
            scrub_stdio: false,
            route_stdout_to_stderr: false,
            redactor: &redactor,
            stderr_capture: None,
        };
        let outcome = runner.run_step(&plan, &ctx, &mut rx).await;
        assert!(matches!(outcome, StepRunOutcome::Passed));
        assert_eq!(
            fs::read_to_string(out_dir.join("output.env"))
                .unwrap()
                .trim(),
            "ok=1"
        );
    }
}
