// SPDX-License-Identifier: AGPL-3.0-only

//! Ephemeral per-job OCI service container lifecycle manager (`network create`, hardened
//! `run -d --rm --cap-drop=ALL --security-opt=no-new-privileges`, loopback port lookup,
//! reactive readiness probing with cancellation support, and guaranteed reverse-order teardown).

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use kat0_pipeline_engine::{
    SandboxSpec, SecretRedactor, ServiceCommandPlan, ServiceContainerSpec, ServiceLifecyclePlan,
};
use kat0_pipeline_protocol::model::FailureKind as ProtocolFailureKind;
use tokio::{
    io::{AsyncRead, AsyncReadExt as _},
    net::TcpStream,
    process::Command,
    sync::watch,
    time::{sleep, timeout},
};

use crate::{
    exec::{scrub_with_redactor, terminate_child},
    signal,
};

use super::CLEANUP_TIMEOUT;

const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);
const TCP_PROBE_TIMEOUT: Duration = Duration::from_secs(1);
const EXEC_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_OCI_CMD_OUTPUT_BYTES: usize = 64 * 1024;
const DROP_TEARDOWN_BUDGET: Duration = Duration::from_secs(3);

/// Typed error returned when starting or waiting for a job's ephemeral service containers fails.
#[derive(Debug)]
pub(crate) enum ServiceStartError {
    /// Startup, port-resolution, or readiness probe failed (all partial resources cleaned up).
    Failed {
        kind: ProtocolFailureKind,
        message: String,
    },
    /// Run was cancelled (`SIGINT`/`SIGTERM`) during service startup or readiness wait.
    Cancelled,
}

/// Active ephemeral service containers and isolated per-job bridge network.
///
/// Guarantees reverse-order teardown (`rm -f <svc>...`, then `network rm <net>`) both via
/// explicit [`Self::shutdown`] and via a synchronous [`Drop`] fallback guard if dropped early.
pub(crate) struct ActiveJobServices {
    network_name: String,
    injected_env: BTreeMap<String, String>,
    /// Teardown commands stored in startup order and executed in strict reverse order.
    teardown_commands: Vec<ServiceCommandPlan>,
    cleaned_up: bool,
    #[cfg(test)]
    program_override: Option<PathBuf>,
}

impl ActiveJobServices {
    /// Ephemeral per-job OCI bridge network name shared by the job's services and OCI sandbox.
    pub(crate) fn network_name(&self) -> &str {
        &self.network_name
    }

    /// Connection environment variables (`KAT0_SERVICE_<NAME>_HOST`,
    /// `KAT0_SERVICE_<NAME>_PORT_<P>`) injected into every step of the job.
    pub(crate) fn injected_env(&self) -> &BTreeMap<String, String> {
        &self.injected_env
    }

    /// Explicitly destroys every started service container in reverse startup order and removes
    /// the ephemeral per-job network.
    pub(crate) async fn shutdown(mut self) {
        self.run_async_teardown().await;
        self.cleaned_up = true;
    }

    fn resolve_program(&self, plan_program: &str) -> PathBuf {
        #[cfg(test)]
        if let Some(override_path) = &self.program_override {
            return override_path.clone();
        }
        PathBuf::from(plan_program)
    }

    async fn run_async_teardown(&self) {
        for cmd_plan in self.teardown_commands.iter().rev() {
            let program = self.resolve_program(&cmd_plan.program);
            // Send SIGKILL immediately before `rm -f` so containers whose PID 1 ignores SIGTERM
            // terminate in milliseconds rather than waiting for an engine's 10s stop timeout.
            if cmd_plan.args.len() == 3 && cmd_plan.args[0] == "rm" && cmd_plan.args[1] == "-f" {
                let mut kill_cmd = Command::new(&program);
                kill_cmd
                    .args(["kill", &cmd_plan.args[2]])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .kill_on_drop(true);
                signal::configure_child_command(&mut kill_cmd);
                if let Ok(mut child) = kill_cmd.spawn() {
                    let _ = timeout(Duration::from_secs(5), child.wait()).await;
                }
            }
            let mut cmd = Command::new(&program);
            cmd.args(&cmd_plan.args)
                .envs(&cmd_plan.env)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            signal::configure_child_command(&mut cmd);
            if let Ok(mut child) = cmd.spawn() {
                let _ = timeout(CLEANUP_TIMEOUT, child.wait()).await;
            }
        }
    }
}

impl Drop for ActiveJobServices {
    fn drop(&mut self) {
        if self.cleaned_up {
            return;
        }
        // Synchronous safety-net teardown when an async task is aborted or dropped before
        // `shutdown().await` ran, bounded by `DROP_TEARDOWN_BUDGET` per command so a stuck OCI
        // daemon can never hang `Drop` indefinitely.
        for cmd_plan in self.teardown_commands.iter().rev() {
            let program = self.resolve_program(&cmd_plan.program);
            if cmd_plan.args.len() == 3 && cmd_plan.args[0] == "rm" && cmd_plan.args[1] == "-f" {
                let mut kill_cmd = std::process::Command::new(&program);
                kill_cmd
                    .args(["kill", &cmd_plan.args[2]])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                signal::scrub_std_child_env(&mut kill_cmd);
                run_bounded_sync_teardown(&mut kill_cmd, DROP_TEARDOWN_BUDGET);
            }
            let mut teardown_cmd = std::process::Command::new(&program);
            teardown_cmd
                .args(&cmd_plan.args)
                .envs(&cmd_plan.env)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            signal::scrub_std_child_env(&mut teardown_cmd);
            run_bounded_sync_teardown(&mut teardown_cmd, DROP_TEARDOWN_BUDGET);
        }
        self.cleaned_up = true;
    }
}

fn run_bounded_sync_teardown(cmd: &mut std::process::Command, budget: Duration) {
    let Ok(mut child) = cmd.spawn() else {
        return;
    };
    let deadline = Instant::now() + budget;
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

/// Starts all declared ephemeral service containers for `job_id`, awaits their readiness probes
/// with reactive cancellation, and returns an [`ActiveJobServices`] guard ready for step
/// execution.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn start_job_services(
    run_id: &str,
    job_id: &str,
    services: &BTreeMap<String, ServiceContainerSpec>,
    job_sandbox: &SandboxSpec,
    strict_digests: bool,
    redactor: &Arc<Mutex<SecretRedactor>>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<ActiveJobServices, ServiceStartError> {
    start_job_services_impl(
        run_id,
        job_id,
        services,
        job_sandbox,
        strict_digests,
        redactor,
        cancel_rx,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn start_job_services_impl(
    run_id: &str,
    job_id: &str,
    services: &BTreeMap<String, ServiceContainerSpec>,
    job_sandbox: &SandboxSpec,
    strict_digests: bool,
    redactor: &Arc<Mutex<SecretRedactor>>,
    cancel_rx: &mut watch::Receiver<bool>,
    program_override: Option<PathBuf>,
) -> Result<ActiveJobServices, ServiceStartError> {
    let plan = ServiceLifecyclePlan::build(run_id, job_id, services, job_sandbox, strict_digests)
        .map_err(|err| ServiceStartError::Failed {
        kind: ProtocolFailureKind::Startup,
        message: scrub_with_redactor(redactor, &format!("Invalid service lifecycle plan: {err}")),
    })?;

    if *cancel_rx.borrow() {
        return Err(ServiceStartError::Cancelled);
    }

    let mut guard = ActiveJobServices {
        network_name: plan.network_name.clone(),
        injected_env: BTreeMap::new(),
        teardown_commands: Vec::with_capacity(plan.services.len() + 1),
        cleaned_up: false,
        #[cfg(test)]
        program_override: program_override.clone(),
    };
    #[cfg(not(test))]
    let _ = &program_override;

    // 1. Create isolated ephemeral per-job bridge network.
    let net_out = run_oci_command(
        &plan.create_network_command,
        program_override.as_deref(),
        COMMAND_TIMEOUT,
        cancel_rx,
    )
    .await;
    match net_out {
        Ok(out) if out.success => {
            // Register network teardown FIRST so reverse iteration removes it LAST.
            guard.teardown_commands.push(ServiceCommandPlan {
                program: plan.network_engine_cli.clone(),
                args: vec![
                    "network".to_owned(),
                    "rm".to_owned(),
                    plan.network_name.clone(),
                ],
                env: BTreeMap::new(),
            });
        }
        Ok(out) => {
            let msg = scrub_with_redactor(
                redactor,
                &format!(
                    "Failed to create ephemeral service network {:?} ({}): {}",
                    plan.network_name,
                    plan.network_engine_cli,
                    out.stderr.trim()
                ),
            );
            guard.shutdown().await;
            return Err(ServiceStartError::Failed {
                kind: ProtocolFailureKind::Startup,
                message: msg,
            });
        }
        Err(err) => {
            guard.shutdown().await;
            return Err(map_cmd_err(redactor, "create service network", err));
        }
    }

    // 2. Start each service container, resolve ephemeral loopback ports, and await readiness.
    for svc in &plan.services {
        if *cancel_rx.borrow() {
            guard.shutdown().await;
            return Err(ServiceStartError::Cancelled);
        }

        // Register container `rm -f` BEFORE spawning so partial/interrupted starts still clean up.
        guard.teardown_commands.push(svc.stop_command.clone());

        match run_oci_command(
            &svc.start_command,
            program_override.as_deref(),
            COMMAND_TIMEOUT,
            cancel_rx,
        )
        .await
        {
            Ok(out) if out.success => {}
            Ok(out) => {
                let msg = scrub_with_redactor(
                    redactor,
                    &format!(
                        "Failed to start service {:?} ({}): {}",
                        svc.name,
                        svc.engine_cli,
                        out.stderr.trim()
                    ),
                );
                guard.shutdown().await;
                return Err(ServiceStartError::Failed {
                    kind: ProtocolFailureKind::Startup,
                    message: msg,
                });
            }
            Err(err) => {
                guard.shutdown().await;
                return Err(map_cmd_err(
                    redactor,
                    &format!("start service {:?}", svc.name),
                    err,
                ));
            }
        }

        // Resolve ephemeral host loopback ports published for this service.
        let mut published_ports: BTreeMap<u16, u16> = BTreeMap::new();
        for (container_port, port_cmd) in &svc.port_lookup_commands {
            match run_oci_command(
                port_cmd,
                program_override.as_deref(),
                COMMAND_TIMEOUT,
                cancel_rx,
            )
            .await
            {
                Ok(out) if out.success => match parse_published_port(&out.stdout) {
                    Some(host_port) => {
                        published_ports.insert(*container_port, host_port);
                    }
                    None => {
                        let msg = scrub_with_redactor(
                            redactor,
                            &format!(
                                "Failed to parse published host port for service {:?} port {container_port} from {:?}",
                                svc.name,
                                out.stdout.trim()
                            ),
                        );
                        guard.shutdown().await;
                        return Err(ServiceStartError::Failed {
                            kind: ProtocolFailureKind::Startup,
                            message: msg,
                        });
                    }
                },
                Ok(out) => {
                    let msg = scrub_with_redactor(
                        redactor,
                        &format!(
                            "Failed to query published port {container_port} for service {:?}: {}",
                            svc.name,
                            out.stderr.trim()
                        ),
                    );
                    guard.shutdown().await;
                    return Err(ServiceStartError::Failed {
                        kind: ProtocolFailureKind::Startup,
                        message: msg,
                    });
                }
                Err(err) => {
                    guard.shutdown().await;
                    return Err(map_cmd_err(
                        redactor,
                        &format!("query port for service {:?}", svc.name),
                        err,
                    ));
                }
            }
        }

        // Await bounded readiness probe (TCP loopback or `<cli> exec`), reactive to cancel_rx.
        if let Err(err) = await_service_ready(
            svc,
            &published_ports,
            program_override.as_deref(),
            redactor,
            cancel_rx,
        )
        .await
        {
            guard.shutdown().await;
            return Err(err);
        }

        // Inject deterministic connection env vars for native vs OCI-sandboxed jobs.
        if job_sandbox.backend.is_native() {
            guard
                .injected_env
                .insert(format!("{}_HOST", svc.env_prefix), "127.0.0.1".to_owned());
            for (&container_port, &host_port) in &published_ports {
                guard.injected_env.insert(
                    format!("{}_PORT_{container_port}", svc.env_prefix),
                    host_port.to_string(),
                );
            }
        } else {
            guard
                .injected_env
                .insert(format!("{}_HOST", svc.env_prefix), svc.name.clone());
            for &container_port in &svc.ports {
                guard.injected_env.insert(
                    format!("{}_PORT_{container_port}", svc.env_prefix),
                    container_port.to_string(),
                );
            }
        }
    }

    Ok(guard)
}

async fn await_service_ready(
    svc: &kat0_pipeline_engine::PlannedService,
    published_ports: &BTreeMap<u16, u16>,
    program_override: Option<&Path>,
    redactor: &Arc<Mutex<SecretRedactor>>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<(), ServiceStartError> {
    if svc.ready_tcp_port.is_none() && svc.ready_exec_command.is_none() {
        return Ok(());
    }

    let deadline = Instant::now() + Duration::from_millis(svc.startup_timeout_ms);
    let poll_interval = Duration::from_millis(svc.ready_interval_ms);

    loop {
        if *cancel_rx.borrow() {
            return Err(ServiceStartError::Cancelled);
        }

        let ready = if let Some(container_port) = svc.ready_tcp_port {
            let Some(&host_port) = published_ports.get(&container_port) else {
                return Err(ServiceStartError::Failed {
                    kind: ProtocolFailureKind::Startup,
                    message: format!(
                        "Service {:?} missing published host port for TCP readiness port {container_port}",
                        svc.name
                    ),
                });
            };
            tokio::select! {
                biased;
                changed = cancel_rx.changed() => {
                    if changed.is_ok() && *cancel_rx.borrow() {
                        return Err(ServiceStartError::Cancelled);
                    }
                    false
                }
                res = timeout(TCP_PROBE_TIMEOUT, TcpStream::connect(("127.0.0.1", host_port))) => {
                    matches!(res, Ok(Ok(_)))
                }
            }
        } else if let Some(exec_cmd) = &svc.ready_exec_command {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let probe_limit = remaining
                .min(EXEC_PROBE_TIMEOUT)
                .max(Duration::from_millis(50));
            match run_oci_command(exec_cmd, program_override, probe_limit, cancel_rx).await {
                Ok(out) => out.success,
                Err(CmdExecError::Cancelled) => return Err(ServiceStartError::Cancelled),
                Err(_) => false,
            }
        } else {
            true
        };

        if ready {
            return Ok(());
        }

        let now = Instant::now();
        if now >= deadline {
            return Err(ServiceStartError::Failed {
                kind: ProtocolFailureKind::Timeout,
                message: scrub_with_redactor(
                    redactor,
                    &format!(
                        "Service {:?} failed to become ready within {}ms",
                        svc.name, svc.startup_timeout_ms
                    ),
                ),
            });
        }

        let wait_for = poll_interval.min(deadline.saturating_duration_since(now));
        tokio::select! {
            biased;
            changed = cancel_rx.changed() => {
                if changed.is_ok() && *cancel_rx.borrow() {
                    return Err(ServiceStartError::Cancelled);
                }
            }
            () = sleep(wait_for) => {}
        }
    }
}

struct CmdOutput {
    success: bool,
    stdout: String,
    stderr: String,
}

enum CmdExecError {
    Spawn(String),
    Timeout,
    Cancelled,
}

async fn run_oci_command(
    plan: &ServiceCommandPlan,
    program_override: Option<&Path>,
    limit: Duration,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<CmdOutput, CmdExecError> {
    let program = program_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(&plan.program));
    let mut cmd = Command::new(&program);
    cmd.args(&plan.args)
        .envs(&plan.env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    signal::configure_child_command(&mut cmd);

    let mut child = cmd
        .spawn()
        .map_err(|err| CmdExecError::Spawn(format!("{}: {err}", program.display())))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let outcome = {
        let wait_fut = async {
            let stdout_fut = async {
                match stdout_pipe {
                    Some(stream) => read_bounded_oci_stream(stream, MAX_OCI_CMD_OUTPUT_BYTES).await,
                    None => Vec::new(),
                }
            };
            let stderr_fut = async {
                match stderr_pipe {
                    Some(stream) => read_bounded_oci_stream(stream, MAX_OCI_CMD_OUTPUT_BYTES).await,
                    None => Vec::new(),
                }
            };
            let (status_res, stdout_bytes, stderr_bytes) =
                tokio::join!(child.wait(), stdout_fut, stderr_fut);
            status_res.map(|status| CmdOutput {
                success: status.success(),
                stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
                stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
            })
        };

        tokio::select! {
            biased;
            changed = cancel_rx.changed() => {
                if changed.is_ok() && *cancel_rx.borrow() {
                    Err(CmdExecError::Cancelled)
                } else {
                    Err(CmdExecError::Spawn("cancellation channel closed".to_owned()))
                }
            }
            res = timeout(limit, wait_fut) => match res {
                Ok(Ok(output)) => Ok(output),
                Ok(Err(err)) => Err(CmdExecError::Spawn(err.to_string())),
                Err(_) => Err(CmdExecError::Timeout),
            }
        }
    };

    if outcome.is_err() {
        terminate_child(&mut child, Duration::from_secs(2)).await;
    }
    outcome
}

async fn read_bounded_oci_stream<R: AsyncRead + Unpin>(mut stream: R, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.len() < max_bytes {
                    let keep = (max_bytes - out.len()).min(n);
                    out.extend_from_slice(&buf[..keep]);
                }
            }
        }
    }
    out
}

/// Parses `<host>:<port>` output returned by `docker port` / `podman port` (e.g.
/// `127.0.0.1:49153`, `0.0.0.0:49153`, or `[::1]:49153`), preferring IPv4 loopback lines.
pub(crate) fn parse_published_port(raw: &str) -> Option<u16> {
    let mut fallback = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((_, port_str)) = trimmed.rsplit_once(':')
            && let Ok(port) = port_str.trim().parse::<u16>()
            && port >= 1
        {
            if trimmed.starts_with("127.0.0.1:") {
                return Some(port);
            }
            if fallback.is_none() {
                fallback = Some(port);
            }
        }
    }
    fallback
}

fn map_cmd_err(
    redactor: &Arc<Mutex<SecretRedactor>>,
    action: &str,
    err: CmdExecError,
) -> ServiceStartError {
    match err {
        CmdExecError::Cancelled => ServiceStartError::Cancelled,
        CmdExecError::Timeout => ServiceStartError::Failed {
            kind: ProtocolFailureKind::Timeout,
            message: scrub_with_redactor(redactor, &format!("Timed out trying to {action}")),
        },
        CmdExecError::Spawn(detail) => ServiceStartError::Failed {
            kind: ProtocolFailureKind::Startup,
            message: scrub_with_redactor(redactor, &format!("Failed to {action}: {detail}")),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use kat0_pipeline_engine::{OciRuntimeName, SandboxBackend, SecretString, ServiceReadyCheck};

    use super::*;

    #[test]
    fn parses_docker_and_podman_published_port_outputs() {
        assert_eq!(parse_published_port("127.0.0.1:49153\n"), Some(49153));
        assert_eq!(
            parse_published_port("[::]:55000\n127.0.0.1:41234\n"),
            Some(41234)
        );
        assert_eq!(parse_published_port("0.0.0.0:32768"), Some(32768));
        assert_eq!(parse_published_port(""), None);
        assert_eq!(parse_published_port("127.0.0.1:0"), None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn service_manager_starts_probes_readiness_and_tears_down_zero_orphans_on_ok_fail_timeout_and_cancel()
     {
        use std::os::unix::fs::PermissionsExt as _;

        // Bind a real ephemeral loopback TCP listener to exercise real TCP readiness probing.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = listener.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let dir = tempfile::tempdir().unwrap();
        let log_file = dir.path().join("oci-services.log");
        let fake_cli = dir.path().join("fake-oci.sh");
        let script = format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             case \"$1\" in\n\
               network)\n\
                 exit 0\n\
                 ;;\n\
               rm)\n\
                 exit 0\n\
                 ;;\n\
               port)\n\
                 printf '127.0.0.1:{tcp_port}\\n'\n\
                 exit 0\n\
                 ;;\n\
               exec)\n\
                 if [ \"$FAKE_EXEC_MODE\" = \"never_ready\" ]; then exit 1; fi\n\
                 exit 0\n\
                 ;;\n\
               run)\n\
                 case \"$*\" in\n\
                   *fail-svc*)\n\
                     printf 'cannot start fail-svc secret=svc-secret-99\\n' >&2\n\
                     exit 1\n\
                     ;;\n\
                 esac\n\
                 printf 'cid-12345\\n'\n\
                 exit 0\n\
                 ;;\n\
             esac\n\
             exit 0\n",
            log_file.display()
        );
        fs::write(&fake_cli, script).unwrap();
        fs::set_permissions(&fake_cli, fs::Permissions::from_mode(0o755)).unwrap();

        let redactor = Arc::new(Mutex::new({
            let mut r = SecretRedactor::new();
            r.register(&SecretString::new("svc-secret-99"));
            r
        }));

        // 1. Success path (native job): TCP ready check + exec ready check + reverse teardown.
        let mut services_ok = BTreeMap::new();
        services_ok.insert(
            "db".to_owned(),
            ServiceContainerSpec {
                image: "docker.io/library/postgres:17-alpine".to_owned(),
                image_digest: None,
                engine_cli: Some("docker".to_owned()),
                oci_runtime: OciRuntimeName::default(),
                ports: vec![5432],
                env: BTreeMap::from([("POSTGRES_PASSWORD".to_owned(), "svc-secret-99".to_owned())]),
                command: None,
                ready_check: Some(ServiceReadyCheck {
                    tcp_port: Some(5432),
                    command: None,
                    interval_ms: 100,
                }),
                startup_timeout_ms: 5_000,
            },
        );
        services_ok.insert(
            "cache".to_owned(),
            ServiceContainerSpec {
                image: "docker.io/library/redis:7-alpine".to_owned(),
                image_digest: None,
                engine_cli: Some("docker".to_owned()),
                oci_runtime: OciRuntimeName::default(),
                ports: vec![6379],
                env: BTreeMap::new(),
                command: None,
                ready_check: Some(ServiceReadyCheck {
                    tcp_port: None,
                    command: Some(vec!["redis-cli".to_owned(), "ping".to_owned()]),
                    interval_ms: 100,
                }),
                startup_timeout_ms: 5_000,
            },
        );

        let (_tx, mut rx) = watch::channel(false);
        let active = start_job_services_impl(
            "r1",
            "j1",
            &services_ok,
            &SandboxSpec::default(),
            false,
            &redactor,
            &mut rx,
            Some(fake_cli.clone()),
        )
        .await
        .unwrap();
        assert_eq!(
            active
                .injected_env()
                .get("KAT0_SERVICE_DB_HOST")
                .map(String::as_str),
            Some("127.0.0.1")
        );
        assert_eq!(
            active
                .injected_env()
                .get("KAT0_SERVICE_DB_PORT_5432")
                .map(String::as_str),
            Some(tcp_port.to_string().as_str())
        );
        assert_eq!(
            active
                .injected_env()
                .get("KAT0_SERVICE_CACHE_HOST")
                .map(String::as_str),
            Some("127.0.0.1")
        );
        let net_name = active.network_name().to_owned();
        active.shutdown().await;
        let _ = accept_task.await;

        let log1 = fs::read_to_string(&log_file).unwrap();
        assert!(
            !log1.contains("svc-secret-99"),
            "secret leaked in argv: {log1}"
        );
        assert!(log1.contains(&format!("network create {net_name}")));
        assert!(log1.contains(&format!("network rm {net_name}")));
        // Reverse teardown: `db` (started 2nd in BTreeMap after `cache`) removed before `cache`, then network.
        let rm_db_pos = log1.rfind("rm -f kat0-svc-r1-j1-db").unwrap();
        let rm_cache_pos = log1.rfind("rm -f kat0-svc-r1-j1-cache").unwrap();
        let rm_net_pos = log1.rfind(&format!("network rm {net_name}")).unwrap();
        assert!(rm_db_pos < rm_cache_pos && rm_cache_pos < rm_net_pos);

        // 2. Startup failure on 2nd service tears down 1st service, 2nd service, AND network, redacting secrets.
        fs::write(&log_file, "").unwrap();
        let mut services_fail = BTreeMap::new();
        services_fail.insert(
            "alpha".to_owned(),
            ServiceContainerSpec {
                image: "docker.io/library/redis:7-alpine".to_owned(),
                image_digest: None,
                engine_cli: Some("docker".to_owned()),
                oci_runtime: OciRuntimeName::default(),
                ports: vec![6379],
                env: BTreeMap::new(),
                command: None,
                ready_check: None,
                startup_timeout_ms: 2_000,
            },
        );
        services_fail.insert(
            "fail-svc".to_owned(),
            ServiceContainerSpec {
                image: "docker.io/library/redis:7-alpine".to_owned(),
                image_digest: None,
                engine_cli: Some("docker".to_owned()),
                oci_runtime: OciRuntimeName::default(),
                ports: vec![6380],
                env: BTreeMap::new(),
                command: None,
                ready_check: None,
                startup_timeout_ms: 2_000,
            },
        );
        let err = start_job_services_impl(
            "r2",
            "jfail",
            &services_fail,
            &SandboxSpec::default(),
            false,
            &redactor,
            &mut rx,
            Some(fake_cli.clone()),
        )
        .await
        .err()
        .unwrap();
        match err {
            ServiceStartError::Failed { kind, message } => {
                assert_eq!(kind, ProtocolFailureKind::Startup);
                assert!(
                    !message.contains("svc-secret-99"),
                    "secret leaked in error message: {message}"
                );
            }
            ServiceStartError::Cancelled => panic!("expected Startup error"),
        }
        let log2 = fs::read_to_string(&log_file).unwrap();
        assert!(log2.contains("rm -f kat0-svc-r2-jfail-fail-svc"), "{log2}");
        assert!(log2.contains("rm -f kat0-svc-r2-jfail-alpha"), "{log2}");
        assert!(log2.contains("network rm kat0-net-r2-jfail"), "{log2}");

        // 3. Readiness timeout tears down container AND network.
        let fake_timeout_cli = dir.path().join("fake-timeout-oci.sh");
        fs::write(
            &fake_timeout_cli,
            format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> '{}'\n\
                 if [ \"$1\" = \"exec\" ]; then exit 1; fi\n\
                 if [ \"$1\" = \"port\" ]; then printf '127.0.0.1:49999\\n'; exit 0; fi\n\
                 exit 0\n",
                log_file.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&fake_timeout_cli, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&log_file, "").unwrap();

        let mut services_timeout = BTreeMap::new();
        services_timeout.insert(
            "slow".to_owned(),
            ServiceContainerSpec {
                image: "docker.io/library/redis:7-alpine".to_owned(),
                image_digest: None,
                engine_cli: Some("docker".to_owned()),
                oci_runtime: OciRuntimeName::default(),
                ports: vec![6379],
                env: BTreeMap::new(),
                command: None,
                ready_check: Some(ServiceReadyCheck {
                    tcp_port: None,
                    command: Some(vec!["false".to_owned()]),
                    interval_ms: 100,
                }),
                startup_timeout_ms: 300,
            },
        );
        let timeout_err = start_job_services_impl(
            "r3",
            "jtime",
            &services_timeout,
            &SandboxSpec::default(),
            false,
            &redactor,
            &mut rx,
            Some(fake_timeout_cli.clone()),
        )
        .await
        .err()
        .unwrap();
        assert!(matches!(
            timeout_err,
            ServiceStartError::Failed {
                kind: ProtocolFailureKind::Timeout,
                ..
            }
        ));
        let log3 = fs::read_to_string(&log_file).unwrap();
        assert!(log3.contains("rm -f kat0-svc-r3-jtime-slow"), "{log3}");
        assert!(log3.contains("network rm kat0-net-r3-jtime"), "{log3}");

        // 4. Cancellation (`SIGINT`/cancel_rx) during readiness wait tears down container AND network.
        fs::write(&log_file, "").unwrap();
        let mut services_cancel = services_timeout;
        services_cancel.get_mut("slow").unwrap().startup_timeout_ms = 10_000;
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        tokio::spawn(async move {
            sleep(Duration::from_millis(120)).await;
            let _ = cancel_tx.send(true);
        });
        let cancel_err = start_job_services_impl(
            "r4",
            "jcancel",
            &services_cancel,
            &SandboxSpec::default(),
            false,
            &redactor,
            &mut cancel_rx,
            Some(fake_timeout_cli),
        )
        .await
        .err()
        .unwrap();
        assert!(matches!(cancel_err, ServiceStartError::Cancelled));
        let log4 = fs::read_to_string(&log_file).unwrap();
        assert!(log4.contains("rm -f kat0-svc-r4-jcancel-slow"), "{log4}");
        assert!(log4.contains("network rm kat0-net-r4-jcancel"), "{log4}");

        // 5. OCI-sandboxed job injects DNS alias + container port (instead of 127.0.0.1).
        let oci_sb = SandboxSpec {
            backend: SandboxBackend::Docker,
            image: Some("docker.io/library/alpine:3.21".to_owned()),
            ..SandboxSpec::default()
        };
        let mut services_oci = BTreeMap::new();
        services_oci.insert(
            "api-db".to_owned(),
            ServiceContainerSpec {
                image: "docker.io/library/postgres:17-alpine".to_owned(),
                image_digest: None,
                engine_cli: None,
                oci_runtime: OciRuntimeName::default(),
                ports: vec![5432],
                env: BTreeMap::new(),
                command: None,
                ready_check: None,
                startup_timeout_ms: 2_000,
            },
        );
        let active_oci = start_job_services_impl(
            "r5",
            "joci",
            &services_oci,
            &oci_sb,
            false,
            &redactor,
            &mut rx,
            Some(fake_cli),
        )
        .await
        .unwrap();
        assert_eq!(
            active_oci
                .injected_env()
                .get("KAT0_SERVICE_API_DB_HOST")
                .map(String::as_str),
            Some("api-db")
        );
        assert_eq!(
            active_oci
                .injected_env()
                .get("KAT0_SERVICE_API_DB_PORT_5432")
                .map(String::as_str),
            Some("5432")
        );
        active_oci.shutdown().await;
    }
}
