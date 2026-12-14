// SPDX-License-Identifier: AGPL-3.0-only

//! SHA-256-pinned external process adapter verification, isolated execution, and bounded JSON-line
//! RPC exchange.

use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use kat0_pipeline_engine::{
    ADAPTER_PROTOCOL_SCHEMA_VERSION, AdapterRequest, AdapterResponse, ExternalAdapterConfig,
    MAX_ADAPTER_MESSAGE_BYTES, is_valid_output_key,
};
use kat0_pipeline_protocol::{
    limits::{MAX_ARTIFACT_BYTES, MAX_JOB_OUTPUTS, MAX_OUTPUT_VALUE_BYTES},
    model::{FailureKind as ProtocolFailureKind, Status},
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    process::{Child, ChildStdin, ChildStdout, Command},
    sync::watch,
    time::timeout,
};

use crate::{
    confined::{VerifiedExecutable, spawn_verified_executable, stage_verified_executable},
    exec::{
        JOB_OUTPUT_ENV, StepRunOutcome, append_job_output, attach_redacted_stderr_pump,
        scrub_with_redactor, terminate_child,
    },
    signal,
};

use super::AdapterRunContext;

pub(super) async fn run_external_adapter(
    name: &str,
    config: &ExternalAdapterConfig,
    inputs: &BTreeMap<String, String>,
    ctx: &AdapterRunContext<'_>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> StepRunOutcome {
    let Some(verified_exec) = stage_external_adapter_binary(name, config, ctx).await else {
        return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
    };
    let binary_path = strip_windows_verbatim_prefix(verified_exec.path().to_path_buf());
    let Some(request_line) = encode_adapter_request_line(name, config, inputs, ctx) else {
        return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
    };

    let Some(mut child) = spawn_external_adapter_child(name, &binary_path, ctx).await else {
        return StepRunOutcome::Failed(ProtocolFailureKind::Startup);
    };
    let stderr_pumps = attach_redacted_stderr_pump(&mut child, ctx.redactor);

    let stdin = child.stdin.take();
    let Some(mut stdout) = child.stdout.take() else {
        drop(stdin);
        terminate_child(&mut child, ctx.shutdown_grace).await;
        let _ = stderr_pumps.finish_after_terminate().await;
        return StepRunOutcome::Failed(ProtocolFailureKind::Execution);
    };

    let waited = exchange_adapter_rpc(
        &mut child,
        stdin,
        &mut stdout,
        &request_line,
        ctx.timeout_ms,
        cancel_rx,
    )
    .await;
    drop(stdout);

    let result = finalize_external_adapter_outcome(name, &mut child, waited, ctx).await;

    let captured_stderr = if result.terminated {
        stderr_pumps.finish_after_terminate().await
    } else {
        stderr_pumps.finish().await
    };
    if !result.error_recorded && !matches!(result.outcome, StepRunOutcome::Passed) {
        if !captured_stderr.trim().is_empty() {
            ctx.record_error(&captured_stderr);
        } else if let Some(msg) = result.resp_failure_message.as_deref()
            && !msg.trim().is_empty()
        {
            ctx.record_error(msg);
        }
    }
    result.outcome
}

async fn stage_external_adapter_binary(
    name: &str,
    config: &ExternalAdapterConfig,
    ctx: &AdapterRunContext<'_>,
) -> Option<VerifiedExecutable> {
    let ws_root = ctx.workspace_root.to_path_buf();
    let owned_config = config.clone();
    match tokio::task::spawn_blocking(move || verify_pinned_adapter_binary(&ws_root, &owned_config))
        .await
    {
        Ok(Ok(verified)) => Some(verified),
        Ok(Err(err)) => {
            let msg = format!("Refusing to execute external adapter {name:?}: {err}");
            eprintln!(
                "[kat0-pipeline] {}",
                scrub_with_redactor(ctx.redactor, &msg)
            );
            ctx.record_error(&msg);
            None
        }
        Err(err) => {
            let msg = format!("External adapter verification task failed for {name:?}: {err}");
            eprintln!(
                "[kat0-pipeline] {}",
                scrub_with_redactor(ctx.redactor, &msg)
            );
            ctx.record_error(&msg);
            None
        }
    }
}

fn encode_adapter_request_line(
    name: &str,
    config: &ExternalAdapterConfig,
    inputs: &BTreeMap<String, String>,
    ctx: &AdapterRunContext<'_>,
) -> Option<String> {
    let request = AdapterRequest {
        schema_version: ADAPTER_PROTOCOL_SCHEMA_VERSION,
        adapter: name.to_owned(),
        job_id: ctx.job_id.to_owned(),
        step_id: ctx.step_id.to_owned(),
        inputs: inputs.clone(),
        capabilities: config.capabilities.clone(),
    };
    match request.encode_line() {
        Ok(line) => Some(format!("{line}\n")),
        Err(err) => {
            let msg = format!("Failed to encode adapter request for {name:?}: {err}");
            eprintln!(
                "[kat0-pipeline] {}",
                scrub_with_redactor(ctx.redactor, &msg)
            );
            ctx.record_error(&msg);
            None
        }
    }
}

async fn spawn_external_adapter_child(
    name: &str,
    binary_path: &Path,
    ctx: &AdapterRunContext<'_>,
) -> Option<Child> {
    let mut cmd = Command::new(binary_path);
    signal::configure_isolated_external_command(&mut cmd);
    cmd.current_dir(ctx.cwd)
        .env(JOB_OUTPUT_ENV, ctx.output_path)
        .envs(ctx.env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    signal::scrub_child_env(&mut cmd);

    match spawn_verified_executable(&mut cmd).await {
        Ok(child) => Some(child),
        Err(err) => {
            let msg = format!("Failed to spawn external adapter {name:?}: {err}");
            eprintln!(
                "[kat0-pipeline] {}",
                scrub_with_redactor(ctx.redactor, &msg)
            );
            ctx.record_error(&msg);
            None
        }
    }
}

async fn exchange_adapter_rpc(
    child: &mut Child,
    stdin: Option<ChildStdin>,
    stdout: &mut ChildStdout,
    request_line: &str,
    timeout_ms: Option<u64>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<Option<(bool, AdapterResponse)>, ProtocolFailureKind> {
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
        let resp =
            AdapterResponse::decode_line(first_line).map_err(|_| ProtocolFailureKind::Execution)?;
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
            match timeout_ms {
                Some(ms) => match timeout(Duration::from_millis(ms), exchange).await {
                    Ok(inner) => inner.map(Some),
                    Err(_) => Err(ProtocolFailureKind::Timeout),
                },
                None => exchange.await.map(Some),
            }
        } => result,
    }
}

struct ExternalAdapterOutcome {
    outcome: StepRunOutcome,
    terminated: bool,
    error_recorded: bool,
    resp_failure_message: Option<String>,
}

async fn finalize_external_adapter_outcome(
    name: &str,
    child: &mut Child,
    waited: Result<Option<(bool, AdapterResponse)>, ProtocolFailureKind>,
    ctx: &AdapterRunContext<'_>,
) -> ExternalAdapterOutcome {
    match waited {
        Ok(None) => {
            terminate_child(child, ctx.shutdown_grace).await;
            ExternalAdapterOutcome {
                outcome: StepRunOutcome::Cancelled,
                terminated: true,
                error_recorded: false,
                resp_failure_message: None,
            }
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
                        return ExternalAdapterOutcome {
                            outcome: StepRunOutcome::Failed(ProtocolFailureKind::Execution),
                            terminated: false,
                            error_recorded: true,
                            resp_failure_message: None,
                        };
                    }
                }
            }
            match resp.status {
                Status::Passed if child_ok => ExternalAdapterOutcome {
                    outcome: StepRunOutcome::Passed,
                    terminated: false,
                    error_recorded: false,
                    resp_failure_message: None,
                },
                Status::Cancelled => ExternalAdapterOutcome {
                    outcome: StepRunOutcome::Cancelled,
                    terminated: false,
                    error_recorded: false,
                    resp_failure_message: None,
                },
                _ => ExternalAdapterOutcome {
                    outcome: StepRunOutcome::Failed(
                        resp.failure_kind.unwrap_or(ProtocolFailureKind::Execution),
                    ),
                    terminated: false,
                    error_recorded: false,
                    resp_failure_message: resp.message,
                },
            }
        }
        Err(kind) => {
            terminate_child(child, ctx.shutdown_grace).await;
            ExternalAdapterOutcome {
                outcome: StepRunOutcome::Failed(kind),
                terminated: true,
                error_recorded: false,
                resp_failure_message: None,
            }
        }
    }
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
pub(super) fn strip_verbatim_drive_str(raw: &str) -> Option<&str> {
    let rest = raw.strip_prefix(r"\\?\")?;
    match rest.as_bytes() {
        [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic() => Some(rest),
        _ => None,
    }
}

pub(super) async fn append_sanitized_outputs(
    output_path: &Path,
    outputs: &BTreeMap<String, String>,
) -> io::Result<usize> {
    let mut skipped = outputs.len().saturating_sub(MAX_JOB_OUTPUTS);
    let mut buf = String::new();
    for (key, value) in outputs.iter().take(MAX_JOB_OUTPUTS) {
        if is_valid_output_key(key)
            && value.len() <= MAX_OUTPUT_VALUE_BYTES
            && !value.chars().any(char::is_control)
        {
            buf.push_str(key);
            buf.push('=');
            buf.push_str(value);
            buf.push('\n');
        } else {
            skipped = skipped.saturating_add(1);
        }
    }
    append_job_output(output_path, buf.into_bytes()).await?;
    Ok(skipped)
}
