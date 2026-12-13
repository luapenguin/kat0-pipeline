// SPDX-License-Identifier: AGPL-3.0-only

//! `vitest --reporter=json` / `jest --json` report parser.

use kat0_pipeline_protocol::{
    model::{FailureKind, SkipReason},
    v3::TerminalStatus,
};
use serde_json::Value;

use crate::{
    EngineError,
    diagnostics::{extract_source_location, normalize_safe_source_file},
};

use super::{IngestOptions, ParsedCase, ParsedSuite, bound_excerpt};

pub(super) fn parse_vitest_json(
    text: &str,
    options: &IngestOptions,
) -> Result<Vec<ParsedSuite>, EngineError> {
    let root: Value = serde_json::from_str(text)
        .map_err(|err| EngineError::new(format!("Invalid vitest/jest JSON report: {err}")))?;
    let Some(results) = root.get("testResults").and_then(Value::as_array) else {
        return Err(EngineError::new(
            "Vitest/Jest JSON report is missing required `testResults` array",
        ));
    };

    let mut suites = Vec::new();
    for suite_val in results {
        let suite_name = suite_val
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&options.default_job_title);
        let assertions = suite_val
            .get("assertionResults")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let mut cases = Vec::new();
        for assertion in assertions {
            let full_name = assertion
                .get("fullName")
                .and_then(Value::as_str)
                .or_else(|| assertion.get("title").and_then(Value::as_str))
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("unnamed-test");
            let status_str = assertion
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("failed");
            let (status, failure_kind, skip_reason) = match status_str {
                "passed" => (TerminalStatus::Passed, None, None),
                "pending" | "skipped" | "todo" | "disabled" => {
                    (TerminalStatus::Skipped, None, Some(SkipReason::Filtered))
                }
                _ => (TerminalStatus::Failed, Some(FailureKind::Assertion), None),
            };
            let duration_ms = assertion
                .get("duration")
                .and_then(Value::as_f64)
                .map(|ms| {
                    if ms.is_finite() && ms > 0.0 {
                        (ms.round() as u64).min(u64::MAX / 4)
                    } else {
                        0
                    }
                })
                .unwrap_or(0);
            let error_excerpt = (status == TerminalStatus::Failed)
                .then(|| {
                    assertion
                        .get("failureMessages")
                        .and_then(Value::as_array)
                        .map(|msgs| {
                            msgs.iter()
                                .filter_map(Value::as_str)
                                .collect::<Vec<_>>()
                                .join("\n")
                        })
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| bound_excerpt(&s))
                })
                .flatten();
            let explicit_loc = assertion
                .get("location")
                .and_then(|loc| loc.get("line"))
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .filter(|&line| line >= 1)
                .and_then(|line| normalize_safe_source_file(suite_name).map(|safe| (safe, line)));
            let source_location =
                explicit_loc.or_else(|| error_excerpt.as_deref().and_then(extract_source_location));

            cases.push(ParsedCase {
                raw_id: full_name.to_owned(),
                title: full_name.to_owned(),
                status,
                duration_ms,
                failure_kind,
                skip_reason,
                steps: Vec::new(),
                error_excerpt,
                source_location,
            });
        }

        if cases.is_empty() {
            // Handle suite-level load/syntax failures with zero assertionResults.
            let suite_status = suite_val
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("passed");
            let (status, failure_kind, skip_reason) = match suite_status {
                "passed" => (TerminalStatus::Passed, None, None),
                "skipped" | "pending" => {
                    (TerminalStatus::Skipped, None, Some(SkipReason::Filtered))
                }
                _ => (TerminalStatus::Failed, Some(FailureKind::Startup), None),
            };
            let error_excerpt = (status == TerminalStatus::Failed)
                .then(|| {
                    suite_val
                        .get("message")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .map(bound_excerpt)
                })
                .flatten();
            let source_location = error_excerpt.as_deref().and_then(extract_source_location);
            cases.push(ParsedCase {
                raw_id: "suite".to_owned(),
                title: suite_name.to_owned(),
                status,
                duration_ms: 0,
                failure_kind,
                skip_reason,
                steps: Vec::new(),
                error_excerpt,
                source_location,
            });
        }

        suites.push(ParsedSuite {
            raw_id: suite_name.to_owned(),
            title: suite_name.to_owned(),
            cases,
        });
    }

    Ok(suites)
}
