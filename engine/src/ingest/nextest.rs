// SPDX-License-Identifier: AGPL-3.0-only

//! `cargo-nextest` / Rust `libtest` JSON lines (`--format json`) parser.

use std::collections::BTreeMap;

use kat0_pipeline_protocol::{
    model::{FailureKind, SkipReason},
    v3::TerminalStatus,
};
use serde_json::Value;

use crate::{EngineError, diagnostics::extract_source_location};

use super::{IngestOptions, ParsedCase, ParsedSuite, bound_excerpt, seconds_to_ms};

pub(super) fn parse_nextest_json(
    text: &str,
    options: &IngestOptions,
) -> Result<Vec<ParsedSuite>, EngineError> {
    let mut suites: BTreeMap<String, Vec<ParsedCase>> = BTreeMap::new();
    let mut parsed_any_json = false;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || !line.starts_with('{') {
            continue;
        }
        let value: Value = serde_json::from_str(line).map_err(|err| {
            EngineError::new(format!(
                "Invalid JSON line in nextest/libtest report: {err}"
            ))
        })?;
        parsed_any_json = true;

        if value.get("type").and_then(Value::as_str) != Some("test") {
            continue;
        }
        let Some(event) = value.get("event").and_then(Value::as_str) else {
            continue;
        };
        let (status, failure_kind, skip_reason) = match event {
            "ok" | "passed" => (TerminalStatus::Passed, None, None),
            "failed" => (TerminalStatus::Failed, Some(FailureKind::Assertion), None),
            "timeout" => (TerminalStatus::Failed, Some(FailureKind::Timeout), None),
            "ignored" | "skipped" => (TerminalStatus::Skipped, None, Some(SkipReason::Filtered)),
            _ => continue,
        };
        let Some(full_name) = value.get("name").and_then(Value::as_str) else {
            continue;
        };
        if full_name.trim().is_empty() {
            continue;
        }
        let duration_ms = value
            .get("exec_time")
            .and_then(Value::as_f64)
            .map(seconds_to_ms)
            .unwrap_or(0);

        // Nextest formats names as `<binary_id>$<test_name>` or `<module>::<test>`.
        let (suite_name, case_name) = if let Some((bin, test)) = full_name.split_once('$') {
            (bin.to_owned(), test.to_owned())
        } else if let Some((module, test)) = full_name.rsplit_once("::") {
            (module.to_owned(), test.to_owned())
        } else {
            (options.default_job_title.clone(), full_name.to_owned())
        };

        let error_excerpt = (status == TerminalStatus::Failed)
            .then(|| {
                value
                    .get("stdout")
                    .and_then(Value::as_str)
                    .or_else(|| value.get("stderr").and_then(Value::as_str))
                    .map(bound_excerpt)
            })
            .flatten();
        let source_location = error_excerpt.as_deref().and_then(extract_source_location);

        suites.entry(suite_name).or_default().push(ParsedCase {
            raw_id: full_name.to_owned(),
            title: case_name,
            status,
            duration_ms,
            failure_kind,
            skip_reason,
            steps: Vec::new(),
            error_excerpt,
            source_location,
        });
    }

    if !parsed_any_json {
        return Err(EngineError::new(
            "Nextest/libtest input did not contain any JSON event lines",
        ));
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
