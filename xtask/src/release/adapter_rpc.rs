// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded JSON-line RPC entrypoint (`<= 64 KiB`) enabling `xtask release` to operate as a
//! workspace-pinned external release publisher adapter (`[adapters.<name>]`) under
//! `kat0-pipeline exec`.
//!
//! Enforces:
//! - Bounded `stdin` read (`<= MAX_ADAPTER_MESSAGE_BYTES`).
//! - Exact capability allowlist (`ExecProcess`, `NetworkHttp`, `ReadWorkspace`) via
//!   `validate_release_adapter_capabilities`.
//! - Typed `action` / optional `provider` input validation via
//!   `release_publisher_adapter_manifest`.
//! - Redacted, bounded `AdapterResponse` JSON-line output on `stdout`.

use std::{
    collections::BTreeMap,
    io::{self, Read as _},
};

use kat0_pipeline_engine::{
    ADAPTER_PROTOCOL_SCHEMA_VERSION, AdapterRequest, AdapterResponse, MAX_ADAPTER_MESSAGE_BYTES,
    protocol::model::{FailureKind, Status},
    release_publisher_adapter_manifest, validate_release_adapter_capabilities,
};

use super::{
    command::redact_sensitive_env,
    crates, github, gitlab,
    model::{ReleasePaths, ReleaseResult},
};

/// Reads one bounded `AdapterRequest` JSON line from `stdin`, executes the requested release
/// publication action, and writes one bounded `AdapterResponse` JSON line to `stdout`.
pub(super) fn run(paths: &ReleasePaths) -> ReleaseResult {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    run_with_io(&mut stdin, &mut stdout, |action| {
        dispatch_release_action(paths, action)
    })
}

fn dispatch_release_action(paths: &ReleasePaths, action: &str) -> ReleaseResult {
    match action {
        "publish-draft" => github::run_publish_draft(paths),
        "promote" => github::run_promote(paths),
        "publish-crates" => crates::run(paths),
        "publish-gitlab" => gitlab::run(paths),
        other => Err(format!("Unsupported release adapter action {other:?}").into()),
    }
}

pub(super) fn run_with_io<R, W, F>(
    reader: &mut R,
    writer: &mut W,
    mut execute_action: F,
) -> ReleaseResult
where
    R: io::Read,
    W: io::Write,
    F: FnMut(&str) -> ReleaseResult,
{
    let raw_line = read_bounded_line(reader)?;
    let response = handle_request_line(&raw_line, &mut execute_action);
    let encoded = response.encode_line()?;
    writeln!(writer, "{encoded}")?;
    writer.flush()?;
    if response.status == Status::Passed {
        Ok(())
    } else {
        Err(response
            .message
            .unwrap_or_else(|| "Release adapter execution failed".to_owned())
            .into())
    }
}

pub(super) fn handle_request_line<F>(raw_line: &str, execute_action: &mut F) -> AdapterResponse
where
    F: FnMut(&str) -> ReleaseResult,
{
    let request = match AdapterRequest::decode_line(raw_line) {
        Ok(req) => req,
        Err(err) => {
            return failed_response(FailureKind::Startup, &err.to_string());
        }
    };

    if let Err(err) = validate_release_adapter_capabilities(&request.capabilities) {
        return failed_response(FailureKind::Startup, &err.to_string());
    }

    let manifest = release_publisher_adapter_manifest();
    let resolved = match manifest.resolve_inputs(&request.inputs) {
        Ok(inputs) => inputs,
        Err(err) => {
            return failed_response(FailureKind::Startup, &err.to_string());
        }
    };

    let Some(action) = resolved.get("action").map(String::as_str) else {
        return failed_response(FailureKind::Startup, "Missing required `action` input");
    };
    let expected_provider = expected_provider_for_action(action);
    if let Some(explicit_provider) = resolved.get("provider").map(String::as_str)
        && explicit_provider != expected_provider
    {
        return failed_response(
            FailureKind::Startup,
            &format!(
                "Adapter input provider {explicit_provider:?} does not match action {action:?} (expected {expected_provider:?})"
            ),
        );
    }

    match execute_action(action) {
        Ok(()) => AdapterResponse {
            schema_version: ADAPTER_PROTOCOL_SCHEMA_VERSION,
            status: Status::Passed,
            failure_kind: None,
            outputs: BTreeMap::from([
                ("action".to_owned(), action.to_owned()),
                ("provider".to_owned(), expected_provider.to_owned()),
            ]),
            message: Some(format!("Completed release adapter action {action}")),
        },
        Err(err) => failed_response(FailureKind::Execution, &err.to_string()),
    }
}

fn expected_provider_for_action(action: &str) -> &'static str {
    match action {
        "publish-draft" | "promote" => "github",
        "publish-gitlab" => "gitlab",
        "publish-crates" => "crates",
        _ => "unknown",
    }
}

fn failed_response(kind: FailureKind, raw_message: &str) -> AdapterResponse {
    let scrubbed = redact_sensitive_env(raw_message);
    let truncated = truncate_message(&scrubbed, 4096);
    AdapterResponse {
        schema_version: ADAPTER_PROTOCOL_SCHEMA_VERSION,
        status: Status::Failed,
        failure_kind: Some(kind),
        outputs: BTreeMap::new(),
        message: Some(truncated),
    }
}

fn truncate_message(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", input.get(..end).unwrap_or_default())
}

fn read_bounded_line<R: io::Read>(reader: &mut R) -> ReleaseResult<String> {
    let cap = MAX_ADAPTER_MESSAGE_BYTES.saturating_add(2);
    let mut buf = Vec::new();
    let mut limited = reader.take(cap as u64 + 1);
    limited.read_to_end(&mut buf)?;
    if buf.len() > cap {
        return Err(format!(
            "Adapter request exceeds maximum bounded size of {} KiB",
            MAX_ADAPTER_MESSAGE_BYTES / 1024
        )
        .into());
    }
    let text = String::from_utf8(buf)
        .map_err(|_| "Adapter request on stdin must be valid UTF-8 JSON line")?;
    let line = text
        .lines()
        .find(|line| !line.trim().is_empty())
        .ok_or("Empty adapter request on stdin")?;
    Ok(line.to_owned())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use kat0_pipeline_engine::AdapterCapability;

    use super::*;

    fn valid_caps() -> BTreeSet<AdapterCapability> {
        BTreeSet::from([
            AdapterCapability::ExecProcess,
            AdapterCapability::NetworkHttp,
            AdapterCapability::ReadWorkspace,
        ])
    }

    #[test]
    fn adapter_rpc_round_trips_valid_action_and_enforces_capabilities_and_bounds() {
        let req = AdapterRequest {
            schema_version: ADAPTER_PROTOCOL_SCHEMA_VERSION,
            adapter: "release".into(),
            job_id: "publish".into(),
            step_id: "publish-gitlab".into(),
            inputs: BTreeMap::from([
                ("action".into(), "publish-gitlab".into()),
                ("provider".into(), "gitlab".into()),
            ]),
            capabilities: valid_caps(),
        };
        let input = format!("{}\n", req.encode_line().unwrap());
        let mut out = Vec::new();
        let mut dispatched = String::new();
        run_with_io(&mut input.as_bytes(), &mut out, |action| {
            dispatched = action.to_owned();
            Ok(())
        })
        .unwrap();
        assert_eq!(dispatched, "publish-gitlab");
        let resp = AdapterResponse::decode_line(std::str::from_utf8(&out).unwrap()).unwrap();
        assert_eq!(resp.status, Status::Passed);
        assert_eq!(
            resp.outputs.get("action").map(String::as_str),
            Some("publish-gitlab")
        );
        assert_eq!(
            resp.outputs.get("provider").map(String::as_str),
            Some("gitlab")
        );

        // Missing capability is rejected with Startup failure without dispatching.
        let mut missing_cap_req = req.clone();
        missing_cap_req
            .capabilities
            .remove(&AdapterCapability::NetworkHttp);
        let resp = handle_request_line(&missing_cap_req.encode_line().unwrap(), &mut |_| {
            panic!("must not execute action without required capability");
        });
        assert_eq!(resp.status, Status::Failed);
        assert_eq!(resp.failure_kind, Some(FailureKind::Startup));

        // Provider mismatch is rejected with Startup failure.
        let mut bad_provider = req;
        bad_provider
            .inputs
            .insert("provider".into(), "github".into());
        let resp = handle_request_line(&bad_provider.encode_line().unwrap(), &mut |_| {
            panic!("must not execute action when provider mismatches action");
        });
        assert_eq!(resp.status, Status::Failed);
        assert_eq!(resp.failure_kind, Some(FailureKind::Startup));

        // Oversized stdin payload (> 64 KiB) is rejected fail-closed.
        let huge = vec![b'a'; MAX_ADAPTER_MESSAGE_BYTES + 128];
        let mut out2 = Vec::new();
        assert!(run_with_io(&mut huge.as_slice(), &mut out2, |_| Ok(())).is_err());
    }
}
