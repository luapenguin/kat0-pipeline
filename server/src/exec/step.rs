// SPDX-License-Identifier: AGPL-3.0-only

//! Step execution (shell, argv, built-in `output set`, adapters, and sandboxes), bounded
//! redacted `stderr` tee capture, graceful process-group termination, and `KAT0_PIPELINE_OUTPUT`
//! parsing.

use std::{
    collections::{BTreeMap, VecDeque},
    fs as std_fs,
    io::Read as _,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};

use kat0_pipeline_engine::{
    CompiledStep, SandboxBackend, SandboxMountRequest, SandboxSpec, SecretRedactor, SecretString,
    StepCommand, builtin_sandbox_driver,
};
use kat0_pipeline_protocol::{
    limits::{MAX_JOB_OUTPUTS, MAX_OUTPUT_VALUE_BYTES, MAX_STEP_STDERR_EXCERPT_BYTES},
    model::FailureKind as ProtocolFailureKind,
};
use tokio::{io::AsyncReadExt as _, process::Command, sync::watch, time::timeout};

use crate::{
    adapters::{AdapterRunContext, run_adapter_step},
    sandbox::{SandboxExecContext, ephemeral_container_name, run_external_sandbox_driver},
    signal,
};

use super::{
    JOB_OUTPUT_ENV, JobRuntimeContext,
    diagnostics::{lock_recover, record_step_error_note, scrub_with_redactor, truncate_tail_utf8},
};

pub(crate) enum StepRunOutcome {
    Passed,
    Failed(ProtocolFailureKind),
    Cancelled,
}

/// Bounded tail buffer holding the most recent secret-redacted `stderr` lines up to
/// [`MAX_STEP_STDERR_EXCERPT_BYTES`] bytes.
#[derive(Default)]
struct BoundedStderrBuffer {
    lines: VecDeque<String>,
    total_bytes: usize,
    max_bytes: usize,
}

impl BoundedStderrBuffer {
    fn new(max_bytes: usize) -> Self {
        Self {
            lines: VecDeque::new(),
            total_bytes: 0,
            max_bytes,
        }
    }

    fn push_line(&mut self, line: String) {
        if self.max_bytes == 0 || line.is_empty() {
            return;
        }
        let clipped = if line.len() > self.max_bytes {
            truncate_tail_utf8(&line, self.max_bytes)
        } else {
            line
        };
        while self.total_bytes.saturating_add(clipped.len()) > self.max_bytes {
            let Some(oldest) = self.lines.pop_front() else {
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(oldest.len());
        }
        self.total_bytes = self.total_bytes.saturating_add(clipped.len());
        self.lines.push_back(clipped);
    }

    fn into_string(self) -> String {
        let mut out = String::with_capacity(self.total_bytes);
        for line in self.lines {
            out.push_str(&line);
        }
        out
    }
}

/// Resolves relative `program` paths containing a path separator against `cwd` so
/// `Command::new(program).current_dir(cwd)` behaves deterministically across Unix and Windows.
/// Bare executable names (`"cargo"`, `"gh"`) and already-absolute paths are returned unchanged.
pub(super) fn resolve_argv_program(program: &str, cwd: &Path) -> PathBuf {
    let path = Path::new(program);
    if !path.is_absolute() && (program.contains('/') || program.contains('\\')) {
        cwd.join(path)
    } else {
        path.to_path_buf()
    }
}

pub(crate) fn build_shell_command(script: &str) -> Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        let mut std_cmd = std::process::Command::new("cmd");
        std_cmd.arg("/C").raw_arg(script);
        Command::from(std_cmd)
    }
    #[cfg(not(windows))]
    {
        let mut c = Command::new("sh");
        c.args(["-e", "-c", script]);
        c
    }
}

pub(super) struct NativeStepContext<'a> {
    pub(super) job_id: &'a str,
    pub(super) step: &'a CompiledStep,
    pub(super) cwd: &'a Path,
    pub(super) output_path: &'a Path,
    pub(super) job_secret_env: &'a BTreeMap<String, SecretString>,
    pub(super) service_env: &'a BTreeMap<String, String>,
}

pub(super) async fn run_single_step(
    step_ctx: &NativeStepContext<'_>,
    runtime: &JobRuntimeContext,
    cancel_rx: &mut watch::Receiver<bool>,
) -> StepRunOutcome {
    let NativeStepContext {
        job_id,
        step,
        cwd,
        output_path,
        job_secret_env,
        service_env,
    } = *step_ctx;
    let mut merged_env = service_env.clone();
    for (key, secret) in job_secret_env {
        merged_env.insert(key.clone(), secret.expose_secret().to_owned());
    }
    merged_env.extend(step.env.clone());

    let scrub_stdio = !job_secret_env.is_empty() || !lock_recover(&runtime.redactor).is_empty();
    let stdio_cfg = RedactedStdioConfig {
        redactor: &runtime.redactor,
        scrub_stdio,
        route_stdout_to_stderr: runtime.json_output,
    };

    let mut cmd = match &step.command {
        StepCommand::Shell(script) => build_shell_command(script),
        StepCommand::Argv { program, args } => {
            if program == "kat0-pipeline"
                && let [sub, action, key, value] = args.as_slice()
                && sub == "output"
                && action == "set"
            {
                return match crate::cli::output::write_output_entry(output_path, key, value) {
                    Ok(()) => StepRunOutcome::Passed,
                    Err(err) => {
                        let msg = scrub_with_redactor(&runtime.redactor, &err.to_string());
                        eprintln!(
                            "[kat0-pipeline] Failed to write job output for {job_id:?}: {msg}"
                        );
                        record_step_error_note(
                            &runtime.step_error_notes,
                            &runtime.redactor,
                            job_id,
                            Some(&step.id),
                            &msg,
                        );
                        StepRunOutcome::Failed(ProtocolFailureKind::Execution)
                    }
                };
            }
            let resolved_program = resolve_argv_program(program, cwd);
            let mut command = Command::new(resolved_program);
            command.args(args);
            command
        }
        StepCommand::Adapter { name, inputs } => {
            let adapter_ctx = AdapterRunContext {
                job_id,
                step_id: &step.id,
                cwd,
                workspace_root: &runtime.workspace_root,
                output_path,
                env: &merged_env,
                timeout_ms: step.timeout_ms,
                shutdown_grace: runtime.shutdown_grace,
                external_adapters: &runtime.external_adapters,
                redactor: &runtime.redactor,
                scrub_stdio,
                route_stdout_to_stderr: runtime.json_output,
                step_error_notes: &runtime.step_error_notes,
            };
            return run_adapter_step(name, inputs, &adapter_ctx, cancel_rx).await;
        }
    };

    cmd.current_dir(cwd)
        .env(JOB_OUTPUT_ENV, output_path)
        .envs(&merged_env)
        .stdin(Stdio::null())
        .kill_on_drop(true);
    configure_redacted_stdio(&mut cmd, &stdio_cfg);
    signal::configure_child_command(&mut cmd);

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            record_step_error_note(
                &runtime.step_error_notes,
                &runtime.redactor,
                job_id,
                Some(&step.id),
                &format!("failed to spawn step command: {err}"),
            );
            return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
        }
    };

    let pumps = attach_redacted_pumps(&mut child, &stdio_cfg);

    let wait_step = async {
        tokio::select! {
            biased;
            changed = cancel_rx.changed() => {
                if changed.is_ok() && *cancel_rx.borrow() {
                    terminate_child(&mut child, runtime.shutdown_grace).await;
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

    let outcome = match step.timeout_ms {
        Some(limit_ms) => match timeout(Duration::from_millis(limit_ms), wait_step).await {
            Ok(outcome) => outcome,
            Err(_) => {
                terminate_child(&mut child, Duration::from_secs(2)).await;
                StepRunOutcome::Failed(ProtocolFailureKind::Timeout)
            }
        },
        None => wait_step.await,
    };
    let captured_stderr = match outcome {
        StepRunOutcome::Cancelled | StepRunOutcome::Failed(ProtocolFailureKind::Timeout) => {
            pumps.finish_after_terminate().await
        }
        _ => pumps.finish().await,
    };
    if !matches!(outcome, StepRunOutcome::Passed) && !captured_stderr.trim().is_empty() {
        record_step_error_note(
            &runtime.step_error_notes,
            &runtime.redactor,
            job_id,
            Some(&step.id),
            &captured_stderr,
        );
    }
    outcome
}

pub(super) struct SandboxedStepContext<'a> {
    pub(super) job_id: &'a str,
    pub(super) sandbox: &'a SandboxSpec,
    pub(super) working_subdir: Option<&'a str>,
    pub(super) step: &'a CompiledStep,
    pub(super) attempt: u16,
    pub(super) output_host_dir: &'a Path,
    pub(super) artifacts_host_dir: &'a Path,
    pub(super) job_secret_env: &'a BTreeMap<String, SecretString>,
    pub(super) service_env: &'a BTreeMap<String, String>,
    pub(super) service_network: Option<&'a str>,
}

pub(super) async fn run_sandboxed_step(
    step_ctx: &SandboxedStepContext<'_>,
    runtime: &JobRuntimeContext,
    cancel_rx: &mut watch::Receiver<bool>,
) -> StepRunOutcome {
    let SandboxedStepContext {
        job_id,
        sandbox,
        working_subdir,
        step,
        attempt,
        output_host_dir,
        artifacts_host_dir,
        job_secret_env,
        service_env,
        service_network,
    } = *step_ctx;
    let command_argv = match &step.command {
        StepCommand::Shell(script) => {
            vec![
                "sh".to_owned(),
                "-e".to_owned(),
                "-c".to_owned(),
                script.clone(),
            ]
        }
        StepCommand::Argv { program, args } => {
            let mut argv = Vec::with_capacity(1 + args.len());
            argv.push(program.clone());
            argv.extend(args.iter().cloned());
            argv
        }
        StepCommand::Adapter { name, .. } => {
            let msg = format!(
                "Step adapter {name:?} in job {job_id:?} cannot run inside sandbox backend {:?}",
                sandbox.backend.as_str()
            );
            eprintln!("[kat0-pipeline] {msg}");
            record_step_error_note(
                &runtime.step_error_notes,
                &runtime.redactor,
                job_id,
                Some(&step.id),
                &msg,
            );
            return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
        }
    };

    let canonical_ws = std_fs::canonicalize(&runtime.workspace_root)
        .unwrap_or_else(|_| runtime.workspace_root.clone());
    let (Some(ws_str), Some(out_str), Some(art_str)) = (
        canonical_ws.to_str(),
        output_host_dir.to_str(),
        artifacts_host_dir.to_str(),
    ) else {
        let msg = "Sandbox mount path is not valid UTF-8";
        eprintln!("[kat0-pipeline] {msg}");
        record_step_error_note(
            &runtime.step_error_notes,
            &runtime.redactor,
            job_id,
            Some(&step.id),
            msg,
        );
        return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
    };

    let mut merged_env = service_env.clone();
    for (key, secret) in job_secret_env {
        merged_env.insert(key.clone(), secret.expose_secret().to_owned());
    }
    merged_env.extend(step.env.clone());

    let mount_req = SandboxMountRequest {
        container_name: ephemeral_container_name(&runtime.run_id, job_id, &step.id, attempt),
        workspace_host_path: ws_str.to_owned(),
        output_host_dir: out_str.to_owned(),
        artifacts_host_dir: art_str.to_owned(),
        working_subdir: working_subdir.map(str::to_owned),
        command_argv,
        env: merged_env,
        strict_digests: runtime.strict_digests,
        network_override: service_network.map(str::to_owned),
    };

    let stderr_capture: Mutex<Option<String>> = Mutex::new(None);
    let ctx = SandboxExecContext {
        workspace_root: &canonical_ws,
        timeout_ms: step.timeout_ms,
        shutdown_grace: runtime.shutdown_grace,
        scrub_stdio: !job_secret_env.is_empty() || !lock_recover(&runtime.redactor).is_empty(),
        route_stdout_to_stderr: runtime.json_output,
        redactor: &runtime.redactor,
        stderr_capture: Some(&stderr_capture),
    };

    let outcome = if sandbox.backend == SandboxBackend::External {
        let Some(driver_name) = sandbox.driver.as_deref() else {
            let msg = format!("External sandbox on job {job_id:?} is missing `driver`");
            eprintln!("[kat0-pipeline] {msg}");
            record_step_error_note(
                &runtime.step_error_notes,
                &runtime.redactor,
                job_id,
                Some(&step.id),
                &msg,
            );
            return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
        };
        let Some(driver_cfg) = runtime.external_sandbox_drivers.get(driver_name) else {
            let msg = format!(
                "External sandbox driver {driver_name:?} on job {job_id:?} is not declared under [sandbox_drivers]"
            );
            eprintln!("[kat0-pipeline] {msg}");
            record_step_error_note(
                &runtime.step_error_notes,
                &runtime.redactor,
                job_id,
                Some(&step.id),
                &msg,
            );
            return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
        };
        run_external_sandbox_driver(
            driver_name,
            driver_cfg,
            sandbox,
            &mount_req,
            &ctx,
            cancel_rx,
        )
        .await
    } else {
        let Some(driver) = builtin_sandbox_driver(sandbox.backend) else {
            let msg = format!(
                "No built-in sandbox driver available for backend {:?}",
                sandbox.backend.as_str()
            );
            eprintln!("[kat0-pipeline] {msg}");
            record_step_error_note(
                &runtime.step_error_notes,
                &runtime.redactor,
                job_id,
                Some(&step.id),
                &msg,
            );
            return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
        };
        let plan = match driver.build_plan(sandbox, &mount_req) {
            Ok(plan) => plan,
            Err(err) => {
                let msg = scrub_with_redactor(&runtime.redactor, &err.to_string());
                eprintln!(
                    "[kat0-pipeline] Invalid sandbox invocation plan ({}) for job {job_id:?}: {msg}",
                    driver.name()
                );
                record_step_error_note(
                    &runtime.step_error_notes,
                    &runtime.redactor,
                    job_id,
                    Some(&step.id),
                    &format!("sandbox invocation plan error: {msg}"),
                );
                return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
            }
        };
        runtime
            .sandbox_runner
            .run_step(&plan, &ctx, cancel_rx)
            .await
    };
    if !matches!(outcome, StepRunOutcome::Passed)
        && let Some(excerpt) = lock_recover(&stderr_capture).take()
        && !excerpt.trim().is_empty()
    {
        record_step_error_note(
            &runtime.step_error_notes,
            &runtime.redactor,
            job_id,
            Some(&step.id),
            &excerpt,
        );
    }
    outcome
}

/// Chunk size for bounded streaming of child `stdout`/`stderr` without unbounded line buffers.
const STREAM_READ_CHUNK_BYTES: usize = 64 * 1024;
/// Upper bound on overlap tail retained across chunk boundaries to avoid splitting secrets.
const MAX_REDACTION_OVERLAP_BYTES: usize = 64 * 1024;

/// Returns the longest prefix length of `bytes` that does not end inside an incomplete UTF-8
/// multi-byte sequence, so chunk splits never corrupt valid multi-byte characters.
fn utf8_complete_prefix_len(bytes: &[u8]) -> usize {
    let len = bytes.len();
    let start = len.saturating_sub(3);
    for (offset, &byte) in bytes.iter().enumerate().skip(start).rev() {
        if (byte & 0b1100_0000) == 0b1000_0000 {
            continue;
        }
        let expected_len = if byte < 0x80 {
            1
        } else if (byte & 0b1110_0000) == 0b1100_0000 {
            2
        } else if (byte & 0b1111_0000) == 0b1110_0000 {
            3
        } else if (byte & 0b1111_1000) == 0b1111_0000 {
            4
        } else {
            return len;
        };
        return if len - offset < expected_len {
            offset
        } else {
            len
        };
    }
    len
}

pub(super) async fn pump_redacted_chunks<R, F>(
    mut stream: R,
    redactor: Arc<Mutex<SecretRedactor>>,
    mut emit: F,
) where
    R: tokio::io::AsyncRead + Unpin,
    F: FnMut(String),
{
    let mut pending = Vec::new();
    let mut chunk = vec![0u8; STREAM_READ_CHUNK_BYTES];
    loop {
        let read = match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if let Some(bytes) = chunk.get(..read) {
            pending.extend_from_slice(bytes);
        }

        // Flush complete `\n`-terminated lines immediately so live logs stay responsive.
        while let Some(nl_pos) = pending.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = pending.drain(..=nl_pos).collect();
            let text = String::from_utf8_lossy(&line_bytes);
            let scrubbed = scrub_with_redactor(&redactor, &text);
            emit(scrubbed);
        }

        // For long unterminated output (no `\n`), flush a bounded prefix while retaining an
        // overlap tail sized to the longest registered secret so secrets straddling chunk
        // boundaries are never split and leaked.
        if pending.len() >= STREAM_READ_CHUNK_BYTES {
            let valid_len = utf8_complete_prefix_len(&pending);
            let tail_utf8 = pending.split_off(valid_len);
            let text = String::from_utf8_lossy(&pending);
            let (scrubbed, max_secret_len) = {
                let guard = lock_recover(&redactor);
                (guard.redact(&text), guard.max_secret_len())
            };
            let overlap = max_secret_len
                .min(MAX_REDACTION_OVERLAP_BYTES)
                .saturating_sub(1);
            if scrubbed.len() > overlap {
                let mut split = scrubbed.len() - overlap;
                while split > 0 && !scrubbed.is_char_boundary(split) {
                    split -= 1;
                }
                if split > 0 {
                    emit(scrubbed[..split].to_owned());
                    pending = scrubbed
                        .as_bytes()
                        .get(split..)
                        .unwrap_or_default()
                        .to_vec();
                } else {
                    pending = scrubbed.into_bytes();
                }
            } else {
                pending = scrubbed.into_bytes();
            }
            pending.extend_from_slice(&tail_utf8);
        }
    }

    if !pending.is_empty() {
        let text = String::from_utf8_lossy(&pending);
        let scrubbed = scrub_with_redactor(&redactor, &text);
        emit(scrubbed);
    }
}

/// Shared policy controlling how a child process's `stdout` and `stderr` are piped, scrubbed
/// through [`SecretRedactor`], optionally redirected for `--json` mode, and captured for
/// actionable failure diagnostics.
pub(crate) struct RedactedStdioConfig<'a> {
    pub(crate) redactor: &'a Arc<Mutex<SecretRedactor>>,
    pub(crate) scrub_stdio: bool,
    pub(crate) route_stdout_to_stderr: bool,
}

/// Active background pump tasks draining piped child `stdout`/`stderr` through [`SecretRedactor`].
pub(crate) struct RedactedStdioPumps {
    stdout: Option<tokio::task::JoinHandle<()>>,
    stderr: Option<tokio::task::JoinHandle<String>>,
}

/// Maximum time spent draining piped `stdout`/`stderr` after a child was forcefully terminated
/// (timeout, cancellation, or protocol violation) so an escaped grandchild cannot hang teardown.
const TERMINATED_PIPE_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

impl RedactedStdioPumps {
    /// Awaits all background stream pumps and returns the bounded redacted `stderr` excerpt.
    pub(crate) async fn finish(self) -> String {
        if let Some(handle) = self.stdout {
            let _ = handle.await;
        }
        match self.stderr {
            Some(handle) => handle.await.unwrap_or_default(),
            None => String::new(),
        }
    }

    /// Awaits background stream pumps up to [`TERMINATED_PIPE_DRAIN_TIMEOUT`], aborting any task
    /// that remains blocked because an escaped grandchild still holds the pipe open.
    pub(crate) async fn finish_after_terminate(self) -> String {
        let mut stdout = self.stdout;
        let mut stderr = self.stderr;
        let drain = async {
            if let Some(handle) = stdout.as_mut() {
                let _ = handle.await;
            }
            match stderr.as_mut() {
                Some(handle) => handle.await.unwrap_or_default(),
                None => String::new(),
            }
        };
        match timeout(TERMINATED_PIPE_DRAIN_TIMEOUT, drain).await {
            Ok(captured) => captured,
            Err(_) => {
                if let Some(handle) = stdout {
                    handle.abort();
                }
                if let Some(handle) = stderr {
                    handle.abort();
                }
                String::new()
            }
        }
    }
}

/// Configures `cmd`'s `stdout` and `stderr` according to `cfg`: `stdout` stays inherited when
/// neither secret scrubbing nor `--json` routing is required, while `stderr` is always piped so
/// live output is redacted and bounded diagnostic excerpts are retained on failure.
pub(crate) fn configure_redacted_stdio(cmd: &mut Command, cfg: &RedactedStdioConfig<'_>) {
    cmd.stdout(if cfg.scrub_stdio || cfg.route_stdout_to_stderr {
        Stdio::piped()
    } else {
        Stdio::inherit()
    })
    .stderr(Stdio::piped());
}

/// Spawns redacted background pumps for a child's piped `stdout` (if piped) and `stderr`.
pub(crate) fn attach_redacted_pumps(
    child: &mut tokio::process::Child,
    cfg: &RedactedStdioConfig<'_>,
) -> RedactedStdioPumps {
    let route_to_stderr = cfg.route_stdout_to_stderr;
    let stdout = child.stdout.take().map(|out| {
        let redactor = Arc::clone(cfg.redactor);
        tokio::spawn(async move {
            pump_redacted_stream(out, redactor, route_to_stderr).await;
        })
    });
    let stderr = child.stderr.take().map(|err| {
        let redactor = Arc::clone(cfg.redactor);
        tokio::spawn(async move { pump_redacted_stream_with_capture(err, redactor).await })
    });
    RedactedStdioPumps { stdout, stderr }
}

/// Spawns a redacted `stderr` tee+capture pump for an RPC child whose `stdout` carries framed
/// protocol messages rather than terminal logs.
pub(crate) fn attach_redacted_stderr_pump(
    child: &mut tokio::process::Child,
    redactor: &Arc<Mutex<SecretRedactor>>,
) -> RedactedStdioPumps {
    let stderr = child.stderr.take().map(|err| {
        let redactor = Arc::clone(redactor);
        tokio::spawn(async move { pump_redacted_stream_with_capture(err, redactor).await })
    });
    RedactedStdioPumps {
        stdout: None,
        stderr,
    }
}

async fn pump_redacted_stream<R: tokio::io::AsyncRead + Unpin>(
    stream: R,
    redactor: Arc<Mutex<SecretRedactor>>,
    to_stderr: bool,
) {
    pump_redacted_chunks(stream, redactor, |scrubbed| {
        if to_stderr {
            eprint!("{scrubbed}");
        } else {
            print!("{scrubbed}");
        }
    })
    .await;
}

/// Tees a child `stderr` stream to host `stderr` with secret redaction while retaining a bounded
/// tail of at most [`MAX_STEP_STDERR_EXCERPT_BYTES`] bytes for failure diagnostics.
async fn pump_redacted_stream_with_capture<R: tokio::io::AsyncRead + Unpin>(
    stream: R,
    redactor: Arc<Mutex<SecretRedactor>>,
) -> String {
    let mut buffer = BoundedStderrBuffer::new(MAX_STEP_STDERR_EXCERPT_BYTES);
    pump_redacted_chunks(stream, redactor, |scrubbed| {
        eprint!("{scrubbed}");
        buffer.push_line(scrubbed);
    })
    .await;
    buffer.into_string()
}

pub(crate) async fn terminate_child(child: &mut tokio::process::Child, grace: Duration) {
    let pgid = child.id();
    if !grace.is_zero()
        && signal::send_graceful_terminate(child)
        && timeout(grace, child.wait()).await.is_ok()
    {
        // Reap any orphaned grandchildren left in the child's isolated Unix process group
        // (e.g. a subshell child still holding inherited stdout/stderr pipes open).
        if let Some(raw_pid) = pgid {
            signal::kill_process_group_by_id(raw_pid);
        }
        return;
    }
    signal::force_kill_tree(child).await;
    let _ = child.wait().await;
}

pub(super) async fn read_job_outputs(
    path: &Path,
) -> Result<BTreeMap<String, String>, std::io::Error> {
    let max_bytes = MAX_JOB_OUTPUTS.saturating_mul(MAX_OUTPUT_VALUE_BYTES + 128);
    let owned_path = path.to_path_buf();
    let Some(raw) =
        tokio::task::spawn_blocking(move || read_bounded_regular_file(&owned_path, max_bytes))
            .await
            .map_err(std::io::Error::other)??
    else {
        return Ok(BTreeMap::new());
    };
    let mut outputs = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if outputs.len() >= MAX_JOB_OUTPUTS {
            break;
        }
        if let Some((key, value)) = trimmed.split_once('=') {
            let key = key.trim();
            let value = value.trim();
            if !key.is_empty()
                && key.len() <= 64
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                && value.len() <= MAX_OUTPUT_VALUE_BYTES
            {
                outputs.insert(key.to_owned(), value.to_owned());
            }
        }
    }
    Ok(outputs)
}

/// Reads `path` into a UTF-8 string without following symlinks, without blocking on FIFOs/devices,
/// and without allocating more than `max_bytes + 1` bytes. Returns `Ok(None)` when the file
/// exceeds `max_bytes`.
fn read_bounded_regular_file(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<String>, std::io::Error> {
    #[cfg(unix)]
    let file = {
        use rustix::fs::{FileType, Mode, OFlags, fstat, open};

        let fd = open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(std::io::Error::from)?;
        let stat = fstat(&fd).map_err(std::io::Error::from)?;
        if !FileType::from_raw_mode(stat.st_mode).is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Refusing to read non-regular job output file",
            ));
        }
        std_fs::File::from(fd)
    };
    #[cfg(not(unix))]
    let file = {
        let meta = std_fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Refusing to read symlink or non-regular job output file",
            ));
        }
        std_fs::File::open(path)?
    };

    let mut bytes = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Ok(None);
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
}
