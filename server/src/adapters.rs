// SPDX-License-Identifier: AGPL-3.0-only

//! Runtime execution of built-in (`exec`, `ndjson`, `http`) and pinned external process step
//! adapters.
//!
//! Security invariants:
//! - External adapters must live inside `workspace_root` (no path traversal, no symlinks) and
//!   their on-disk SHA-256 digest is verified against `ExternalAdapterConfig.sha256` before spawn.
//! - External adapter RPC messages over stdin/stdout are bounded to [`MAX_ADAPTER_MESSAGE_BYTES`].
//! - Built-in `http` probes reject CRLF header injection, bound response reads to 64 KiB, and
//!   honor step timeouts and cancellation signals.
//! - Built-in `ndjson` steps reuse the platform-isolated private [`EventSocket`] transport.

use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};

use kat0_pipeline_engine::{
    ADAPTER_PROTOCOL_SCHEMA_VERSION, AdapterRequest, AdapterResponse, ExternalAdapterConfig,
    MAX_ADAPTER_MESSAGE_BYTES, SecretRedactor,
};
use kat0_pipeline_protocol::{
    limits::{MAX_ARTIFACT_BYTES, MAX_JOB_OUTPUTS, MAX_OUTPUT_VALUE_BYTES},
    model::{FailureKind as ProtocolFailureKind, Status},
    v3::{Event, RunOutcome},
};
use tokio::{
    fs::OpenOptions,
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
    process::Command,
    sync::watch,
    time::timeout,
};

use crate::{
    confined::{VerifiedExecutable, spawn_verified_executable, stage_verified_executable},
    exec::{
        JOB_OUTPUT_ENV, RedactedStdioConfig, StepErrorNotes, StepRunOutcome, attach_redacted_pumps,
        attach_redacted_stderr_pump, build_shell_command, configure_redacted_stdio,
        record_step_error_note, scrub_with_redactor, terminate_child,
    },
    signal,
    transport::ipc::{EVENTS_SOCK_ENV, EventSocket, IncomingMessage},
};

/// Maximum HTTP response bytes read by the built-in `http` probe adapter (64 KiB).
const MAX_HTTP_PROBE_RESPONSE_BYTES: usize = 64 * 1024;

/// Default timeout for the built-in `http` probe adapter when step `timeout_ms` is unset.
const DEFAULT_HTTP_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Execution context supplied by `exec.rs` to run an adapter step.
pub(crate) struct AdapterRunContext<'a> {
    pub(crate) job_id: &'a str,
    pub(crate) step_id: &'a str,
    pub(crate) cwd: &'a Path,
    pub(crate) workspace_root: &'a Path,
    pub(crate) output_path: &'a Path,
    pub(crate) env: &'a BTreeMap<String, String>,
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) shutdown_grace: Duration,
    pub(crate) external_adapters: &'a BTreeMap<String, ExternalAdapterConfig>,
    pub(crate) redactor: &'a Arc<Mutex<SecretRedactor>>,
    pub(crate) scrub_stdio: bool,
    pub(crate) route_stdout_to_stderr: bool,
    pub(crate) step_error_notes: &'a Mutex<StepErrorNotes>,
}

impl AdapterRunContext<'_> {
    fn stdio_config(&self) -> RedactedStdioConfig<'_> {
        RedactedStdioConfig {
            redactor: self.redactor,
            scrub_stdio: self.scrub_stdio,
            route_stdout_to_stderr: self.route_stdout_to_stderr,
        }
    }

    fn record_error(&self, raw: &str) {
        record_step_error_note(
            self.step_error_notes,
            self.redactor,
            self.job_id,
            Some(self.step_id),
            raw,
        );
    }
}

/// Dispatches a compiled `StepCommand::Adapter` to a built-in or SHA-256-pinned external adapter.
pub(crate) async fn run_adapter_step(
    name: &str,
    inputs: &BTreeMap<String, String>,
    ctx: &AdapterRunContext<'_>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> StepRunOutcome {
    match name {
        "exec" => run_builtin_exec(inputs, ctx, cancel_rx).await,
        "ndjson" => run_builtin_ndjson(inputs, ctx, cancel_rx).await,
        "http" => run_builtin_http(inputs, ctx, cancel_rx).await,
        other => match ctx.external_adapters.get(other) {
            Some(config) => run_external_adapter(other, config, inputs, ctx, cancel_rx).await,
            None => {
                let msg = format!("Unknown step adapter {other:?}");
                eprintln!("[kat0-pipeline] {msg}");
                ctx.record_error(&msg);
                StepRunOutcome::Failed(ProtocolFailureKind::Startup)
            }
        },
    }
}

async fn run_builtin_exec(
    inputs: &BTreeMap<String, String>,
    ctx: &AdapterRunContext<'_>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> StepRunOutcome {
    let Some(script) = inputs.get("run").filter(|s| !s.trim().is_empty()) else {
        ctx.record_error("Built-in `exec` adapter requires a non-empty `run` input");
        return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
    };
    let stdio_cfg = ctx.stdio_config();
    let mut cmd = build_shell_command(script);
    cmd.current_dir(ctx.cwd)
        .env(JOB_OUTPUT_ENV, ctx.output_path)
        .envs(ctx.env)
        .stdin(Stdio::null())
        .kill_on_drop(true);
    configure_redacted_stdio(&mut cmd, &stdio_cfg);
    signal::configure_child_command(&mut cmd);

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            let msg = format!("failed to spawn built-in `exec` adapter command: {err}");
            eprintln!(
                "[kat0-pipeline] {}",
                scrub_with_redactor(ctx.redactor, &msg)
            );
            ctx.record_error(&msg);
            return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
        }
    };
    let pumps = attach_redacted_pumps(&mut child, &stdio_cfg);
    let outcome =
        wait_child_with_timeout(&mut child, ctx.timeout_ms, ctx.shutdown_grace, cancel_rx).await;
    let captured_stderr = match outcome {
        StepRunOutcome::Cancelled | StepRunOutcome::Failed(ProtocolFailureKind::Timeout) => {
            pumps.finish_after_terminate().await
        }
        _ => pumps.finish().await,
    };
    if !matches!(outcome, StepRunOutcome::Passed) && !captured_stderr.trim().is_empty() {
        ctx.record_error(&captured_stderr);
    }
    outcome
}

async fn run_builtin_ndjson(
    inputs: &BTreeMap<String, String>,
    ctx: &AdapterRunContext<'_>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> StepRunOutcome {
    let Some(script) = inputs.get("run").filter(|s| !s.trim().is_empty()) else {
        ctx.record_error("Built-in `ndjson` adapter requires a non-empty `run` input");
        return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
    };

    let (socket, mut rx) = match EventSocket::bind() {
        Ok(pair) => pair,
        Err(err) => {
            let msg = format!("Failed to bind NDJSON adapter IPC socket: {err}");
            eprintln!(
                "[kat0-pipeline] {}",
                scrub_with_redactor(ctx.redactor, &msg)
            );
            ctx.record_error(&msg);
            return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
        }
    };

    let stdio_cfg = ctx.stdio_config();
    let mut cmd = build_shell_command(script);
    cmd.current_dir(ctx.cwd)
        .env(JOB_OUTPUT_ENV, ctx.output_path)
        .env(EVENTS_SOCK_ENV, socket.path())
        .envs(ctx.env)
        .stdin(Stdio::null())
        .kill_on_drop(true);
    configure_redacted_stdio(&mut cmd, &stdio_cfg);
    signal::configure_child_command(&mut cmd);

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            socket.close().await;
            let msg = format!("failed to spawn built-in `ndjson` adapter command: {err}");
            eprintln!(
                "[kat0-pipeline] {}",
                scrub_with_redactor(ctx.redactor, &msg)
            );
            ctx.record_error(&msg);
            return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
        }
    };
    let pumps = attach_redacted_pumps(&mut child, &stdio_cfg);
    let drain_redactor = Arc::clone(ctx.redactor);

    let drain_handle = tokio::spawn(async move {
        let mut saw_failure = false;
        let mut saw_cancelled = false;
        let mut protocol_error: Option<String> = None;
        while let Some(msg) = rx.recv().await {
            match msg {
                IncomingMessage::Event(Event::RunFinished { status, .. }) => match status {
                    RunOutcome::Failed => saw_failure = true,
                    RunOutcome::Cancelled => saw_cancelled = true,
                    RunOutcome::Passed | _ => {}
                },
                IncomingMessage::Event(_) => {}
                IncomingMessage::ProtocolError(err) => {
                    let safe_err = scrub_with_redactor(&drain_redactor, &err);
                    eprintln!("[kat0-pipeline] NDJSON adapter protocol error: {safe_err}");
                    if protocol_error.is_none() {
                        protocol_error = Some(format!("NDJSON adapter protocol error: {safe_err}"));
                    }
                    saw_failure = true;
                }
            }
        }
        (saw_failure, saw_cancelled, protocol_error)
    });

    let child_outcome =
        wait_child_with_timeout(&mut child, ctx.timeout_ms, ctx.shutdown_grace, cancel_rx).await;
    socket.close().await;
    let captured_stderr = match child_outcome {
        StepRunOutcome::Cancelled | StepRunOutcome::Failed(ProtocolFailureKind::Timeout) => {
            pumps.finish_after_terminate().await
        }
        _ => pumps.finish().await,
    };
    let (saw_failure, saw_cancelled, protocol_error) =
        drain_handle.await.unwrap_or((true, false, None));

    let outcome = match child_outcome {
        StepRunOutcome::Passed if saw_cancelled => StepRunOutcome::Cancelled,
        StepRunOutcome::Passed if saw_failure => {
            StepRunOutcome::Failed(ProtocolFailureKind::Assertion)
        }
        other => other,
    };
    if !matches!(outcome, StepRunOutcome::Passed) {
        if !captured_stderr.trim().is_empty() {
            ctx.record_error(&captured_stderr);
        } else if let Some(err_note) = protocol_error {
            ctx.record_error(&err_note);
        }
    }
    outcome
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedHttpUrl {
    connect_addr: String,
    host_header: String,
    path_and_query: String,
}

fn parse_http_url(url: &str) -> Result<ParsedHttpUrl, String> {
    if url.chars().any(char::is_control) {
        return Err("HTTP adapter URL must not contain control characters".to_owned());
    }
    let Some(rest) = url.strip_prefix("http://") else {
        return Err(
            "Built-in `http` adapter supports plain `http://host[:port]/path` probes only"
                .to_owned(),
        );
    };
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') || authority.contains(' ') {
        return Err("Invalid HTTP authority in probe URL".to_owned());
    }
    if path_and_query.contains(' ') {
        return Err("HTTP path must not contain spaces".to_owned());
    }

    let (host, port) = if let Some(bracket_rest) = authority.strip_prefix('[') {
        let Some(end) = bracket_rest.find(']') else {
            return Err("Malformed IPv6 host in probe URL".to_owned());
        };
        let ipv6 = &bracket_rest[..end];
        let after = &bracket_rest[end + 1..];
        let port = if after.is_empty() {
            80u16
        } else if let Some(port_str) = after.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| format!("Invalid port in probe URL: {port_str:?}"))?
        } else {
            return Err("Malformed port after IPv6 literal".to_owned());
        };
        (format!("[{ipv6}]"), port)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| format!("Invalid port in probe URL: {port_str:?}"))?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), 80u16)
    };

    if host.is_empty() || port == 0 {
        return Err("HTTP probe URL requires a non-empty host and non-zero port".to_owned());
    }

    Ok(ParsedHttpUrl {
        connect_addr: format!("{host}:{port}"),
        host_header: authority.to_owned(),
        path_and_query: path_and_query.to_owned(),
    })
}

async fn run_builtin_http(
    inputs: &BTreeMap<String, String>,
    ctx: &AdapterRunContext<'_>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> StepRunOutcome {
    let Some(url) = inputs.get("url") else {
        return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
    };
    let parsed = match parse_http_url(url) {
        Ok(p) => p,
        Err(err) => {
            let msg = format!("HTTP adapter invalid URL: {err}");
            eprintln!(
                "[kat0-pipeline] {}",
                scrub_with_redactor(ctx.redactor, &msg)
            );
            ctx.record_error(&msg);
            return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
        }
    };
    let method = inputs.get("method").map(String::as_str).unwrap_or("GET");
    if !matches!(method, "GET" | "HEAD" | "POST") {
        return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
    }
    let expect_status: u16 = match inputs
        .get("expect_status")
        .map(String::as_str)
        .unwrap_or("200")
        .parse()
    {
        Ok(code) if (100..=599).contains(&code) => code,
        _ => return StepRunOutcome::Failed(ProtocolFailureKind::Startup),
    };
    let expect_body = inputs.get("expect_body_contains").map(String::as_str);

    let probe_timeout = ctx
        .timeout_ms
        .map(Duration::from_millis)
        .unwrap_or(DEFAULT_HTTP_PROBE_TIMEOUT);

    let probe_future = async {
        let mut stream = TcpStream::connect(&parsed.connect_addr)
            .await
            .map_err(|_| ProtocolFailureKind::Execution)?;
        let extra_headers = if method == "POST" {
            "Content-Length: 0\r\n"
        } else {
            ""
        };
        let request = format!(
            "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: kat0-pipeline-http-adapter\r\n{extra_headers}Connection: close\r\n\r\n",
            parsed.path_and_query, parsed.host_header
        );
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|_| ProtocolFailureKind::Execution)?;
        // Let the HTTP server close the connection after sending its response (`Connection: close`).

        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        while buf.len() < MAX_HTTP_PROBE_RESPONSE_BYTES {
            let to_read = (MAX_HTTP_PROBE_RESPONSE_BYTES - buf.len()).min(chunk.len());
            let Some(read_buf) = chunk.get_mut(..to_read) else {
                break;
            };
            let read_len = stream
                .read(read_buf)
                .await
                .map_err(|_| ProtocolFailureKind::Execution)?;
            if read_len == 0 {
                break;
            }
            if let Some(bytes) = chunk.get(..read_len) {
                buf.extend_from_slice(bytes);
            }
        }

        let response_text = String::from_utf8_lossy(&buf);
        let status_code =
            parse_http_status_line(&response_text).ok_or(ProtocolFailureKind::Execution)?;
        let safe_url = scrub_with_redactor(ctx.redactor, sanitize_url_for_log(url));
        if status_code != expect_status {
            let msg = format!(
                "HTTP adapter probe {safe_url} returned status {status_code}, expected {expect_status}"
            );
            eprintln!("[kat0-pipeline] {msg}");
            ctx.record_error(&msg);
            return Err(ProtocolFailureKind::Assertion);
        }
        if let Some(needle) = expect_body {
            let body = response_text
                .split_once("\r\n\r\n")
                .map(|(_, body)| body)
                .unwrap_or("");
            if !body.contains(needle) {
                let msg = format!(
                    "HTTP adapter probe {safe_url} body did not contain expected substring"
                );
                eprintln!("[kat0-pipeline] {msg}");
                ctx.record_error(&msg);
                return Err(ProtocolFailureKind::Assertion);
            }
        }
        Ok(())
    };

    tokio::select! {
        biased;
        changed = cancel_rx.changed() => {
            if changed.is_ok() && *cancel_rx.borrow() {
                return StepRunOutcome::Cancelled;
            }
            StepRunOutcome::Failed(ProtocolFailureKind::Execution)
        }
        res = timeout(probe_timeout, probe_future) => match res {
            Ok(Ok(())) => StepRunOutcome::Passed,
            Ok(Err(kind)) => StepRunOutcome::Failed(kind),
            Err(_) => StepRunOutcome::Failed(ProtocolFailureKind::Timeout),
        }
    }
}

fn parse_http_status_line(response: &str) -> Option<u16> {
    let first_line = response.lines().next()?;
    let mut parts = first_line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

/// Strips any query string (`?...`) or fragment (`#...`) from an HTTP probe URL before logging
/// so query-borne API tokens cannot leak into terminal or diagnostic logs.
fn sanitize_url_for_log(url: &str) -> &str {
    url.split(['?', '#']).next().unwrap_or(url)
}

async fn run_external_adapter(
    name: &str,
    config: &ExternalAdapterConfig,
    inputs: &BTreeMap<String, String>,
    ctx: &AdapterRunContext<'_>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> StepRunOutcome {
    let ws_root = ctx.workspace_root.to_path_buf();
    let owned_config = config.clone();
    let verified_exec = match tokio::task::spawn_blocking(move || {
        verify_pinned_adapter_binary(&ws_root, &owned_config)
    })
    .await
    {
        Ok(Ok(verified)) => verified,
        Ok(Err(err)) => {
            let msg = format!("Refusing to execute external adapter {name:?}: {err}");
            eprintln!(
                "[kat0-pipeline] {}",
                scrub_with_redactor(ctx.redactor, &msg)
            );
            ctx.record_error(&msg);
            return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
        }
        Err(err) => {
            let msg = format!("External adapter verification task failed for {name:?}: {err}");
            eprintln!(
                "[kat0-pipeline] {}",
                scrub_with_redactor(ctx.redactor, &msg)
            );
            ctx.record_error(&msg);
            return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
        }
    };
    let binary_path = strip_windows_verbatim_prefix(verified_exec.path().to_path_buf());

    let request = AdapterRequest {
        schema_version: ADAPTER_PROTOCOL_SCHEMA_VERSION,
        adapter: name.to_owned(),
        job_id: ctx.job_id.to_owned(),
        step_id: ctx.step_id.to_owned(),
        inputs: inputs.clone(),
        capabilities: config.capabilities.clone(),
    };
    let request_line = match request.encode_line() {
        Ok(line) => format!("{line}\n"),
        Err(err) => {
            let msg = format!("Failed to encode adapter request for {name:?}: {err}");
            eprintln!(
                "[kat0-pipeline] {}",
                scrub_with_redactor(ctx.redactor, &msg)
            );
            ctx.record_error(&msg);
            return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
        }
    };

    let mut cmd = Command::new(&binary_path);
    signal::configure_isolated_external_command(&mut cmd);
    cmd.current_dir(ctx.cwd)
        .env(JOB_OUTPUT_ENV, ctx.output_path)
        .envs(ctx.env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    signal::scrub_child_env(&mut cmd);

    let mut child = match spawn_verified_executable(&mut cmd).await {
        Ok(child) => child,
        Err(err) => {
            let msg = format!("Failed to spawn external adapter {name:?}: {err}");
            eprintln!(
                "[kat0-pipeline] {}",
                scrub_with_redactor(ctx.redactor, &msg)
            );
            ctx.record_error(&msg);
            return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
        }
    };
    let stderr_pumps = attach_redacted_stderr_pump(&mut child, ctx.redactor);

    let stdin = child.stdin.take();
    let Some(mut stdout) = child.stdout.take() else {
        drop(stdin);
        terminate_child(&mut child, ctx.shutdown_grace).await;
        let _ = stderr_pumps.finish_after_terminate().await;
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
            let max_len = MAX_ADAPTER_MESSAGE_BYTES + 2;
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
            // Reject oversized stdout immediately before `child.wait()` so a noisy adapter
            // cannot deadlock on a full pipe buffer.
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
            let resp = AdapterResponse::decode_line(first_line)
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

    let mut resp_failure_message: Option<String> = None;
    let (outcome, terminated) = match waited {
        Ok(None) => {
            terminate_child(&mut child, ctx.shutdown_grace).await;
            (StepRunOutcome::Cancelled, true)
        }
        Ok(Some((child_ok, resp))) => {
            if !resp.outputs.is_empty() {
                match append_sanitized_outputs(ctx.output_path, &resp.outputs).await {
                    Ok(skipped) if skipped > 0 => {
                        eprintln!(
                            "[kat0-pipeline] warning: skipped {skipped} invalid or excess output entr{} from external adapter {name:?}",
                            if skipped == 1 { "y" } else { "ies" }
                        );
                    }
                    Ok(_) => {}
                    Err(err) => {
                        let msg = format!(
                            "Failed to persist outputs for external adapter {name:?}: {err}"
                        );
                        eprintln!(
                            "[kat0-pipeline] {}",
                            scrub_with_redactor(ctx.redactor, &msg)
                        );
                        ctx.record_error(&msg);
                        let _ = stderr_pumps.finish().await;
                        return StepRunOutcome::Failed(ProtocolFailureKind::Execution);
                    }
                }
            }
            let outcome = match resp.status {
                Status::Passed if child_ok => StepRunOutcome::Passed,
                Status::Cancelled => StepRunOutcome::Cancelled,
                _ => {
                    resp_failure_message = resp.message;
                    StepRunOutcome::Failed(
                        resp.failure_kind.unwrap_or(ProtocolFailureKind::Execution),
                    )
                }
            };
            (outcome, false)
        }
        Err(kind) => {
            terminate_child(&mut child, ctx.shutdown_grace).await;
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
            ctx.record_error(&captured_stderr);
        } else if let Some(msg) = resp_failure_message.as_deref()
            && !msg.trim().is_empty()
        {
            ctx.record_error(msg);
        }
    }
    outcome
}

fn verify_pinned_adapter_binary(
    workspace_root: &Path,
    config: &ExternalAdapterConfig,
) -> Result<VerifiedExecutable, String> {
    stage_verified_executable(
        workspace_root,
        &config.path,
        &config.sha256,
        "External adapter",
        Some(MAX_ARTIFACT_BYTES),
    )
}

/// Strips the Windows `\\?\` verbatim prefix from local drive paths (`\\?\C:\...` -> `C:\...`)
/// so `Command::new` can execute `.cmd`/`.bat` scripts and binaries that reject verbatim paths.
fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(raw) = path.to_str()
            && let Some(stripped) = strip_verbatim_drive_str(raw)
        {
            return PathBuf::from(stripped);
        }
    }
    path
}

#[cfg(any(windows, test))]
fn strip_verbatim_drive_str(raw: &str) -> Option<&str> {
    let rest = raw.strip_prefix(r"\\?\")?;
    match rest.as_bytes() {
        [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic() => Some(rest),
        _ => None,
    }
}

async fn append_sanitized_outputs(
    output_path: &Path,
    outputs: &BTreeMap<String, String>,
) -> io::Result<usize> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(output_path)
        .await?;
    let mut skipped = outputs.len().saturating_sub(MAX_JOB_OUTPUTS);
    for (key, value) in outputs.iter().take(MAX_JOB_OUTPUTS) {
        if !key.is_empty()
            && key.len() <= 64
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            && value.len() <= MAX_OUTPUT_VALUE_BYTES
            && !value.chars().any(char::is_control)
        {
            file.write_all(format!("{key}={value}\n").as_bytes())
                .await?;
        } else {
            skipped = skipped.saturating_add(1);
        }
    }
    Ok(skipped)
}

async fn wait_child_with_timeout(
    child: &mut tokio::process::Child,
    timeout_ms: Option<u64>,
    shutdown_grace: Duration,
    cancel_rx: &mut watch::Receiver<bool>,
) -> StepRunOutcome {
    let wait_step = async {
        tokio::select! {
            biased;
            changed = cancel_rx.changed() => {
                if changed.is_ok() && *cancel_rx.borrow() {
                    terminate_child(child, shutdown_grace).await;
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

    match timeout_ms {
        Some(limit_ms) => match timeout(Duration::from_millis(limit_ms), wait_step).await {
            Ok(outcome) => outcome,
            Err(_) => {
                terminate_child(child, Duration::from_secs(2)).await;
                StepRunOutcome::Failed(ProtocolFailureKind::Timeout)
            }
        },
        None => wait_step.await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_http_probe_urls_and_rejects_malformed_or_injection() {
        assert_eq!(
            parse_http_url("http://127.0.0.1:8080/healthz?ok=1").unwrap(),
            ParsedHttpUrl {
                connect_addr: "127.0.0.1:8080".into(),
                host_header: "127.0.0.1:8080".into(),
                path_and_query: "/healthz?ok=1".into(),
            }
        );
        assert_eq!(
            parse_http_url("http://localhost").unwrap(),
            ParsedHttpUrl {
                connect_addr: "localhost:80".into(),
                host_header: "localhost".into(),
                path_and_query: "/".into(),
            }
        );
        assert!(parse_http_url("https://example.com").is_err());
        assert!(parse_http_url("http://127.0.0.1:8080/a\r\nX-Inject: 1").is_err());
        assert!(parse_http_url("http://user@127.0.0.1:8080/").is_err());
        assert!(parse_http_url("http://127.0.0.1:0/").is_err());
    }

    #[test]
    fn strips_windows_verbatim_prefix_only_for_local_drive_paths() {
        assert_eq!(
            strip_verbatim_drive_str(r"\\?\C:\Users\runner\tools\adapter.cmd"),
            Some(r"C:\Users\runner\tools\adapter.cmd")
        );
        assert_eq!(
            strip_verbatim_drive_str(r"\\?\UNC\server\share\a.cmd"),
            None
        );
        assert_eq!(strip_verbatim_drive_str("/tmp/tools/adapter.sh"), None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn external_adapter_rejects_oversized_stdout_without_deadlock_and_respects_timeout() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path();
        let tools = ws.join("tools");
        std::fs::create_dir_all(&tools).unwrap();

        // 1. Adapter that floods stdout past MAX_ADAPTER_MESSAGE_BYTES without waiting on stdin.
        let flood_bin = tools.join("flood.sh");
        let flood_bytes = MAX_ADAPTER_MESSAGE_BYTES + 4096;
        std::fs::write(
            &flood_bin,
            format!("#!/bin/sh\nhead -c {flood_bytes} /dev/zero | tr '\\0' 'A'\n"),
        )
        .unwrap();
        std::fs::set_permissions(&flood_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let flood_sha =
            kat0_pipeline_engine::sha256::hex_prefix(&std::fs::read(&flood_bin).unwrap(), 32);

        let flood_cfg = ExternalAdapterConfig {
            path: "tools/flood.sh".to_owned(),
            sha256: flood_sha,
            capabilities: std::collections::BTreeSet::new(),
        };
        let mut adapters = BTreeMap::new();
        adapters.insert("flood".to_owned(), flood_cfg);

        // 2. Adapter that ignores stdin and sleeps indefinitely; timeout_ms must abort it.
        let hang_bin = tools.join("hang.sh");
        std::fs::write(&hang_bin, "#!/bin/sh\nsleep 30\n").unwrap();
        std::fs::set_permissions(&hang_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let hang_sha =
            kat0_pipeline_engine::sha256::hex_prefix(&std::fs::read(&hang_bin).unwrap(), 32);
        adapters.insert(
            "hang".to_owned(),
            ExternalAdapterConfig {
                path: "tools/hang.sh".to_owned(),
                sha256: hang_sha,
                capabilities: std::collections::BTreeSet::new(),
            },
        );

        let output_path = ws.join("output.env");
        let env = BTreeMap::new();
        let (_tx, mut cancel_rx) = watch::channel(false);
        let redactor = Arc::new(Mutex::new(SecretRedactor::new()));
        let notes = Mutex::new(StepErrorNotes::new());

        let flood_ctx = AdapterRunContext {
            job_id: "j1",
            step_id: "s1",
            cwd: ws,
            workspace_root: ws,
            output_path: &output_path,
            env: &env,
            timeout_ms: Some(10_000),
            shutdown_grace: Duration::from_millis(200),
            external_adapters: &adapters,
            redactor: &redactor,
            scrub_stdio: false,
            route_stdout_to_stderr: false,
            step_error_notes: &notes,
        };
        let started = std::time::Instant::now();
        let outcome = run_adapter_step("flood", &BTreeMap::new(), &flood_ctx, &mut cancel_rx).await;
        assert!(
            matches!(
                outcome,
                StepRunOutcome::Failed(ProtocolFailureKind::Execution)
            ),
            "oversized stdout should fail with Execution without waiting for timeout"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "oversized stdout handler took too long ({:?}), possible pipe deadlock",
            started.elapsed()
        );

        let hang_ctx = AdapterRunContext {
            timeout_ms: Some(150),
            ..flood_ctx
        };
        let started_hang = std::time::Instant::now();
        let outcome_hang =
            run_adapter_step("hang", &BTreeMap::new(), &hang_ctx, &mut cancel_rx).await;
        assert!(
            matches!(
                outcome_hang,
                StepRunOutcome::Failed(ProtocolFailureKind::Timeout)
            ),
            "stalled adapter must fail with Timeout"
        );
        assert!(
            started_hang.elapsed() < Duration::from_secs(3),
            "stalled adapter exceeded timeout window ({:?})",
            started_hang.elapsed()
        );
    }

    #[tokio::test]
    async fn http_post_probe_emits_content_length_zero_and_sanitizes_logged_url() {
        assert_eq!(
            sanitize_url_for_log("http://127.0.0.1:8080/hook?token=secret123#frag"),
            "http://127.0.0.1:8080/hook"
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut req_buf = vec![0u8; 2048];
            let n = stream.read(&mut req_buf).await.unwrap();
            let req = String::from_utf8_lossy(&req_buf[..n]).into_owned();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            req
        });

        let dir = tempfile::tempdir().unwrap();
        let output_path = dir.path().join("output.env");
        let env = BTreeMap::new();
        let adapters = BTreeMap::new();
        let redactor = Arc::new(Mutex::new(SecretRedactor::new()));
        let notes = Mutex::new(StepErrorNotes::new());
        let ctx = AdapterRunContext {
            job_id: "j1",
            step_id: "s1",
            cwd: dir.path(),
            workspace_root: dir.path(),
            output_path: &output_path,
            env: &env,
            timeout_ms: Some(3_000),
            shutdown_grace: Duration::from_millis(100),
            external_adapters: &adapters,
            redactor: &redactor,
            scrub_stdio: false,
            route_stdout_to_stderr: false,
            step_error_notes: &notes,
        };
        let mut inputs = BTreeMap::new();
        inputs.insert("url".to_owned(), format!("http://{addr}/notify?key=secret"));
        inputs.insert("method".to_owned(), "POST".to_owned());
        inputs.insert("expect_status".to_owned(), "200".to_owned());
        inputs.insert("expect_body_contains".to_owned(), "ok".to_owned());

        let (_tx, mut cancel_rx) = watch::channel(false);
        let outcome = run_adapter_step("http", &inputs, &ctx, &mut cancel_rx).await;
        assert!(matches!(outcome, StepRunOutcome::Passed));

        let received = server_task.await.unwrap();
        assert!(
            received.contains("POST /notify?key=secret HTTP/1.1\r\n"),
            "unexpected HTTP request line: {received:?}"
        );
        assert!(
            received.contains("Content-Length: 0\r\n"),
            "POST probe must emit Content-Length: 0 header: {received:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn external_adapter_isolates_host_env_and_runs_from_private_verified_copy() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path();
        let tools = ws.join("tools");
        std::fs::create_dir_all(&tools).unwrap();

        let env_dump = dir.path().join("adapter-env.txt");
        let adapter_bin = tools.join("inspect.sh");
        let script = format!(
            "#!/bin/sh\n\
             IFS= read -r _req\n\
             printf 'ARGV0=%s\\n' \"$0\" > '{}'\n\
             env >> '{}'\n\
             printf '{{\"schema_version\":1,\"status\":\"passed\"}}\\n'\n",
            env_dump.display(),
            env_dump.display()
        );
        std::fs::write(&adapter_bin, &script).unwrap();
        std::fs::set_permissions(&adapter_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sha = kat0_pipeline_engine::sha256::hex_prefix(script.as_bytes(), 32);

        let mut adapters = BTreeMap::new();
        adapters.insert(
            "inspect".to_owned(),
            ExternalAdapterConfig {
                path: "tools/inspect.sh".to_owned(),
                sha256: sha,
                capabilities: std::collections::BTreeSet::new(),
            },
        );
        let output_path = ws.join("output.env");
        let mut declared_env = BTreeMap::new();
        declared_env.insert(
            "DECLARED_ADAPTER_VAR".to_owned(),
            "allowed-value".to_owned(),
        );
        declared_env.insert(
            kat0_pipeline_store::VAULT_KEY_ENV.to_owned(),
            "must-not-leak".to_owned(),
        );
        let redactor = Arc::new(Mutex::new(SecretRedactor::new()));
        let notes = Mutex::new(StepErrorNotes::new());
        let ctx = AdapterRunContext {
            job_id: "j1",
            step_id: "s1",
            cwd: ws,
            workspace_root: ws,
            output_path: &output_path,
            env: &declared_env,
            timeout_ms: Some(5_000),
            shutdown_grace: Duration::from_millis(200),
            external_adapters: &adapters,
            redactor: &redactor,
            scrub_stdio: false,
            route_stdout_to_stderr: false,
            step_error_notes: &notes,
        };
        let (_tx, mut cancel_rx) = watch::channel(false);
        let outcome = run_adapter_step("inspect", &BTreeMap::new(), &ctx, &mut cancel_rx).await;
        assert!(matches!(outcome, StepRunOutcome::Passed));

        let dumped = std::fs::read_to_string(&env_dump).unwrap();
        // Private staged copy must NOT be the mutable workspace path (eliminates TOCTOU).
        assert!(
            !dumped.contains(&format!("ARGV0={}", adapter_bin.display())),
            "adapter must execute from private verified staging copy, got: {dumped}"
        );
        assert!(
            dumped.contains("DECLARED_ADAPTER_VAR=allowed-value"),
            "explicitly declared env must be forwarded: {dumped}"
        );
        assert!(
            !dumped.contains(kat0_pipeline_store::VAULT_KEY_ENV),
            "vault master key must never be forwarded: {dumped}"
        );
        // Cargo sets CARGO_MANIFEST_DIR on every `cargo test` process; env_clear() must strip it.
        assert!(
            !dumped.contains("CARGO_MANIFEST_DIR="),
            "unlisted host env variable must be stripped by env_clear(): {dumped}"
        );
    }

    #[tokio::test]
    async fn append_sanitized_outputs_counts_skipped_and_builtin_spawn_failure_records_note() {
        let dir = tempfile::tempdir().unwrap();
        let output_path = dir.path().join("output.env");

        let mut raw_outputs = BTreeMap::new();
        raw_outputs.insert("VALID_KEY".to_owned(), "good-value".to_owned());
        raw_outputs.insert("BAD KEY".to_owned(), "dropped".to_owned());
        raw_outputs.insert("CTRL_VAL".to_owned(), "line1\nline2".to_owned());

        let skipped = append_sanitized_outputs(&output_path, &raw_outputs)
            .await
            .unwrap();
        assert_eq!(skipped, 2);
        let written = std::fs::read_to_string(&output_path).unwrap();
        assert_eq!(written, "VALID_KEY=good-value\n");

        // Trigger spawn failure via non-existent `cwd` and verify step_error_notes records it.
        let missing_cwd = dir.path().join("does-not-exist-secret-cwd-4455");
        let env = BTreeMap::new();
        let adapters = BTreeMap::new();
        let mut sec_redactor = SecretRedactor::new();
        sec_redactor.register(&kat0_pipeline_engine::SecretString::new("secret-cwd-4455"));
        let redactor = Arc::new(Mutex::new(sec_redactor));
        let notes = Mutex::new(StepErrorNotes::new());
        let ctx = AdapterRunContext {
            job_id: "j_spawn",
            step_id: "s_spawn",
            cwd: &missing_cwd,
            workspace_root: dir.path(),
            output_path: &output_path,
            env: &env,
            timeout_ms: Some(2_000),
            shutdown_grace: Duration::from_millis(100),
            external_adapters: &adapters,
            redactor: &redactor,
            scrub_stdio: true,
            route_stdout_to_stderr: false,
            step_error_notes: &notes,
        };
        let mut inputs = BTreeMap::new();
        inputs.insert("run".to_owned(), "echo hi".to_owned());
        let (_tx, mut cancel_rx) = watch::channel(false);
        let outcome = run_adapter_step("exec", &inputs, &ctx, &mut cancel_rx).await;
        assert!(matches!(
            outcome,
            StepRunOutcome::Failed(ProtocolFailureKind::Startup)
        ));
        let recorded = notes
            .lock()
            .unwrap()
            .get(&("j_spawn".to_owned(), Some("s_spawn".to_owned())))
            .cloned()
            .expect("spawn failure should record a diagnostic step error note");
        assert!(
            !recorded.contains("secret-cwd-4455"),
            "spawn error note must be redacted: {recorded}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn external_adapter_fails_when_output_path_is_unwritable_and_redacts_stderr_note() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path();
        let tools = ws.join("tools");
        std::fs::create_dir_all(&tools).unwrap();

        let secret = "external-adapter-secret-9988";
        let adapter_bin = tools.join("emit.sh");
        let script = "#!/bin/sh\n\
             IFS= read -r _req\n\
             printf 'stderr-secret=%s\\n' \"$API_TOKEN\" >&2\n\
             printf '{\"schema_version\":1,\"status\":\"passed\",\"outputs\":{\"KEY\":\"val\"}}\\n'\n";
        std::fs::write(&adapter_bin, script).unwrap();
        std::fs::set_permissions(&adapter_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sha = kat0_pipeline_engine::sha256::hex_prefix(script.as_bytes(), 32);

        let mut adapters = BTreeMap::new();
        adapters.insert(
            "emit".to_owned(),
            ExternalAdapterConfig {
                path: "tools/emit.sh".to_owned(),
                sha256: sha,
                capabilities: std::collections::BTreeSet::new(),
            },
        );
        // Point `output_path` at an existing directory so `OpenOptions::open` fails deterministically.
        let unwritable_output = ws.join("output-is-a-dir");
        std::fs::create_dir_all(&unwritable_output).unwrap();

        let mut env = BTreeMap::new();
        env.insert("API_TOKEN".to_owned(), secret.to_owned());
        let mut sec_redactor = SecretRedactor::new();
        sec_redactor.register(&kat0_pipeline_engine::SecretString::new(secret));
        let redactor = Arc::new(Mutex::new(sec_redactor));
        let notes = Mutex::new(StepErrorNotes::new());
        let ctx = AdapterRunContext {
            job_id: "j_ext",
            step_id: "s_ext",
            cwd: ws,
            workspace_root: ws,
            output_path: &unwritable_output,
            env: &env,
            timeout_ms: Some(5_000),
            shutdown_grace: Duration::from_millis(200),
            external_adapters: &adapters,
            redactor: &redactor,
            scrub_stdio: true,
            route_stdout_to_stderr: true,
            step_error_notes: &notes,
        };
        let (_tx, mut cancel_rx) = watch::channel(false);
        let outcome = run_adapter_step("emit", &BTreeMap::new(), &ctx, &mut cancel_rx).await;
        assert!(
            matches!(
                outcome,
                StepRunOutcome::Failed(ProtocolFailureKind::Execution)
            ),
            "unwritable output_path must fail the step with Execution"
        );
        let recorded = notes
            .lock()
            .unwrap()
            .get(&("j_ext".to_owned(), Some("s_ext".to_owned())))
            .cloned()
            .expect("output persistence error should record a diagnostic note");
        assert!(
            recorded.contains("Failed to persist outputs"),
            "unexpected diagnostic note: {recorded}"
        );
        assert!(
            !recorded.contains(secret),
            "secret must never leak into step error note: {recorded}"
        );
    }
}
