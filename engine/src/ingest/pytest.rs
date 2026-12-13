// SPDX-License-Identifier: AGPL-3.0-only

//! `pytest-json-report` JSON document parser.

use std::collections::BTreeMap;

use kat0_pipeline_protocol::{
    model::{FailureKind, SkipReason},
    v3::TerminalStatus,
};
use serde_json::Value;

use crate::{
    EngineError,
    diagnostics::{extract_source_location, normalize_safe_source_file},
};

use super::{IngestOptions, ParsedCase, ParsedStep, ParsedSuite, bound_excerpt, seconds_to_ms};

pub(super) fn parse_pytest_json(
    text: &str,
    options: &IngestOptions,
) -> Result<Vec<ParsedSuite>, EngineError> {
    let root: Value = serde_json::from_str(text)
        .map_err(|err| EngineError::new(format!("Invalid pytest JSON report: {err}")))?;
    let Some(tests) = root.get("tests").and_then(Value::as_array) else {
        return Err(EngineError::new(
            "Pytest JSON report is missing required `tests` array",
        ));
    };

    let mut suites: BTreeMap<String, Vec<ParsedCase>> = BTreeMap::new();
    for entry in tests {
        let Some(nodeid) = entry.get("nodeid").and_then(Value::as_str) else {
            continue;
        };
        if nodeid.trim().is_empty() {
            continue;
        }
        let outcome = entry
            .get("outcome")
            .and_then(Value::as_str)
            .unwrap_or("failed");
        let (status, failure_kind, skip_reason) = pytest_outcome(outcome);

        let mut steps = Vec::new();
        let mut total_ms = 0u64;
        for phase in ["setup", "call", "teardown"] {
            if let Some(phase_obj) = entry.get(phase).and_then(Value::as_object) {
                let phase_outcome = phase_obj
                    .get("outcome")
                    .and_then(Value::as_str)
                    .unwrap_or("passed");
                let (p_status, p_kind, p_skip) = pytest_outcome(phase_outcome);
                let p_ms = phase_obj
                    .get("duration")
                    .and_then(Value::as_f64)
                    .map(seconds_to_ms)
                    .unwrap_or(0);
                total_ms = total_ms.saturating_add(p_ms);
                let phase_kind = if p_status == TerminalStatus::Failed && phase == "setup" {
                    Some(FailureKind::Startup)
                } else {
                    p_kind
                };
                steps.push(ParsedStep {
                    raw_id: phase.to_owned(),
                    title: phase.to_owned(),
                    status: p_status,
                    duration_ms: p_ms,
                    failure_kind: phase_kind,
                    skip_reason: p_skip,
                });
            }
        }
        if total_ms == 0 {
            total_ms = entry
                .get("duration")
                .and_then(Value::as_f64)
                .map(seconds_to_ms)
                .unwrap_or(0);
        }

        let (suite_title, case_title) = match nodeid.split_once("::") {
            Some((file, test)) => (file.to_owned(), test.to_owned()),
            None => (options.default_job_title.clone(), nodeid.to_owned()),
        };

        let error_excerpt = (status == TerminalStatus::Failed)
            .then(|| extract_pytest_longrepr(entry).map(|raw| bound_excerpt(&raw)))
            .flatten();
        let explicit_loc = entry
            .get("lineno")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&line| line >= 1)
            .and_then(|line| {
                nodeid
                    .split_once("::")
                    .and_then(|(file, _)| normalize_safe_source_file(file))
                    .map(|safe| (safe, line))
            });
        let source_location = error_excerpt
            .as_deref()
            .and_then(extract_source_location)
            .or(explicit_loc);

        suites.entry(suite_title).or_default().push(ParsedCase {
            raw_id: nodeid.to_owned(),
            title: case_title,
            status,
            duration_ms: total_ms,
            failure_kind,
            skip_reason,
            steps,
            error_excerpt,
            source_location,
        });
    }

    Ok(suites
        .into_iter()
        .map(|(suite_title, cases)| ParsedSuite {
            raw_id: if suite_title == options.default_job_title {
                options.default_job_id.clone()
            } else {
                suite_title.clone()
            },
            title: suite_title,
            cases,
        })
        .collect())
}

fn pytest_outcome(outcome: &str) -> (TerminalStatus, Option<FailureKind>, Option<SkipReason>) {
    match outcome {
        "passed" | "xfailed" => (TerminalStatus::Passed, None, None),
        "skipped" => (TerminalStatus::Skipped, None, Some(SkipReason::Filtered)),
        "error" => (TerminalStatus::Failed, Some(FailureKind::Startup), None),
        _ => (TerminalStatus::Failed, Some(FailureKind::Assertion), None),
    }
}

fn extract_pytest_longrepr(entry: &Value) -> Option<String> {
    for phase in ["call", "setup", "teardown"] {
        if let Some(phase_obj) = entry.get(phase) {
            if let Some(crash) = phase_obj.get("crash").and_then(crash_obj_text) {
                return Some(crash);
            }
            if let Some(longrepr) = phase_obj.get("longrepr").and_then(longrepr_text) {
                return Some(longrepr);
            }
        }
    }
    entry.get("longrepr").and_then(longrepr_text)
}

fn crash_obj_text(crash: &Value) -> Option<String> {
    let path = crash.get("path").and_then(Value::as_str)?;
    let line = crash.get("lineno").and_then(Value::as_u64)?;
    let msg = crash.get("message").and_then(Value::as_str).unwrap_or("");
    let formatted = format!("{path}:{line}: {msg}");
    (!formatted.trim().is_empty()).then_some(formatted)
}

fn longrepr_text(value: &Value) -> Option<String> {
    if let Some(s) = value.as_str() {
        return (!s.trim().is_empty()).then(|| s.to_owned());
    }
    value.get("reprcrash").and_then(crash_obj_text)
}
