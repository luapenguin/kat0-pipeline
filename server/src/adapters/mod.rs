// SPDX-License-Identifier: AGPL-3.0-only

//! Runtime execution of built-in (`exec`, `ndjson`, `http`) and pinned external process step
//! adapters.
//!
//! Security invariants:
//! - External adapters must live inside `workspace_root` (no path traversal, no symlinks) and
//!   their on-disk SHA-256 digest is verified against `ExternalAdapterConfig.sha256` before spawn.
//! - External adapter RPC messages over stdin/stdout are bounded to
//!   [`kat0_pipeline_engine::MAX_ADAPTER_MESSAGE_BYTES`].
//! - Built-in `http` probes reject CRLF header injection, bound response reads to 64 KiB, and
//!   honor step timeouts and cancellation signals.
//! - Built-in `ndjson` steps reuse the platform-isolated private
//!   [`crate::transport::ipc::EventSocket`] transport.

use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use kat0_pipeline_engine::{ExternalAdapterConfig, SecretRedactor};
use kat0_pipeline_protocol::model::FailureKind as ProtocolFailureKind;
use tokio::{sync::watch, time::timeout};

use crate::exec::{
    RedactedStdioConfig, StepErrorNotes, StepRunOutcome, record_step_error_note, terminate_child,
};

mod builtin;
mod external;
mod http;

#[cfg(test)]
mod tests;

/// Execution context supplied by `exec` to run an adapter step.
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
    pub(super) fn stdio_config(&self) -> RedactedStdioConfig<'_> {
        RedactedStdioConfig {
            redactor: self.redactor,
            scrub_stdio: self.scrub_stdio,
            route_stdout_to_stderr: self.route_stdout_to_stderr,
        }
    }

    pub(super) fn record_error(&self, raw: &str) {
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
        "exec" => builtin::run_builtin_exec(inputs, ctx, cancel_rx).await,
        "ndjson" => builtin::run_builtin_ndjson(inputs, ctx, cancel_rx).await,
        "http" => http::run_builtin_http(inputs, ctx, cancel_rx).await,
        other => match ctx.external_adapters.get(other) {
            Some(config) => {
                external::run_external_adapter(other, config, inputs, ctx, cancel_rx).await
            }
            None => {
                let msg = format!("Unknown step adapter {other:?}");
                eprintln!("[kat0-pipeline] {msg}");
                ctx.record_error(&msg);
                StepRunOutcome::Failed(ProtocolFailureKind::Startup)
            }
        },
    }
}

pub(super) async fn wait_child_with_timeout(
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
