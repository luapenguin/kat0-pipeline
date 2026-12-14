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
/// Cumulative wall-clock ceiling for synchronous `Drop` teardown across all services/networks
/// so an aborted job never blocks the single-threaded Tokio runtime for tens of seconds.
const DROP_TEARDOWN_TOTAL_BUDGET: Duration = Duration::from_secs(5);
/// Per-command cap within [`DROP_TEARDOWN_TOTAL_BUDGET`] so a single hung command cannot starve
/// the remaining teardown steps.
const DROP_TEARDOWN_PER_CMD_BUDGET: Duration = Duration::from_secs(2);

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
            if let [cmd, flag, container] = cmd_plan.args.as_slice()
                && cmd == "rm"
                && flag == "-f"
            {
                let mut kill_cmd = Command::new(&program);
                kill_cmd
                    .args(["kill", container.as_str()])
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

impl ActiveJobServices {
    fn run_sync_teardown_with_budget(&mut self, total_budget: Duration) {
        if self.cleaned_up {
            return;
        }
        let total_deadline = Instant::now() + total_budget;
        // Intentionally bounded synchronous safety-net teardown (`DROP_TEARDOWN_TOTAL_BUDGET`
        // cumulative across all commands): only reached if an async task is cancelled/dropped
        // before `shutdown().await` ran (normal completion always awaits `shutdown().await`,
        // making `Drop` a no-op).
        for cmd_plan in self.teardown_commands.iter().rev() {
            let program = self.resolve_program(&cmd_plan.program);
            if let [cmd, flag, container] = cmd_plan.args.as_slice()
                && cmd == "rm"
                && flag == "-f"
            {
                let Some(budget) = remaining_teardown_budget(total_deadline) else {
                    eprintln!(
                        "[kat0-pipeline] warning: synchronous service teardown budget exhausted; skipping remaining cleanup"
                    );
                    break;
                };
                let mut kill_cmd = std::process::Command::new(&program);
                kill_cmd
                    .args(["kill", container.as_str()])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                signal::scrub_std_child_env(&mut kill_cmd);
                run_bounded_sync_teardown(&mut kill_cmd, budget);
            }
            let Some(budget) = remaining_teardown_budget(total_deadline) else {
                eprintln!(
                    "[kat0-pipeline] warning: synchronous service teardown budget exhausted; skipping remaining cleanup"
                );
                break;
            };
            let mut teardown_cmd = std::process::Command::new(&program);
            teardown_cmd
                .args(&cmd_plan.args)
                .envs(&cmd_plan.env)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            signal::scrub_std_child_env(&mut teardown_cmd);
            run_bounded_sync_teardown(&mut teardown_cmd, budget);
        }
        self.cleaned_up = true;
    }
}

fn remaining_teardown_budget(total_deadline: Instant) -> Option<Duration> {
    let remaining = total_deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        None
    } else {
        Some(remaining.min(DROP_TEARDOWN_PER_CMD_BUDGET))
    }
}

impl Drop for ActiveJobServices {
    fn drop(&mut self) {
        self.run_sync_teardown_with_budget(DROP_TEARDOWN_TOTAL_BUDGET);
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

/// Parameters required to start a job's declared ephemeral service containers.
pub(crate) struct JobServicesRequest<'a> {
    pub(crate) run_id: &'a str,
    pub(crate) job_id: &'a str,
    pub(crate) services: &'a BTreeMap<String, ServiceContainerSpec>,
    pub(crate) job_sandbox: &'a SandboxSpec,
    pub(crate) strict_digests: bool,
    pub(crate) redactor: &'a Arc<Mutex<SecretRedactor>>,
}

/// Starts all declared ephemeral service containers for `request.job_id`, awaits their readiness
/// probes with reactive cancellation, and returns an [`ActiveJobServices`] guard ready for step
/// execution.
pub(crate) async fn start_job_services(
    request: &JobServicesRequest<'_>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<ActiveJobServices, ServiceStartError> {
    start_job_services_impl(request, cancel_rx, None).await
}

async fn start_job_services_impl(
    request: &JobServicesRequest<'_>,
    cancel_rx: &mut watch::Receiver<bool>,
    program_override: Option<PathBuf>,
) -> Result<ActiveJobServices, ServiceStartError> {
    let JobServicesRequest {
        run_id,
        job_id,
        services,
        job_sandbox,
        strict_digests,
        redactor,
    } = *request;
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
                    if let Some(bytes) = buf.get(..keep) {
                        out.extend_from_slice(bytes);
                    }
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
#[path = "services_tests.rs"]
mod tests;
