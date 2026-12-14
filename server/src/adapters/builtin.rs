// SPDX-License-Identifier: AGPL-3.0-only

//! Built-in `exec` and `ndjson` step adapter runtimes.

use std::{collections::BTreeMap, process::Stdio, sync::Arc};

use kat0_pipeline_protocol::{
    model::FailureKind as ProtocolFailureKind,
    v3::{Event, RunOutcome},
};
use tokio::sync::watch;

use crate::{
    exec::{
        JOB_OUTPUT_ENV, StepRunOutcome, attach_redacted_pumps, build_shell_command,
        configure_redacted_stdio, scrub_with_redactor,
    },
    signal,
    transport::ipc::{EVENTS_SOCK_ENV, EventSocket, IncomingMessage},
};

use super::{AdapterRunContext, wait_child_with_timeout};

pub(super) async fn run_builtin_exec(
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

pub(super) async fn run_builtin_ndjson(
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
