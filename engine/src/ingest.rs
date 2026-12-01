// SPDX-License-Identifier: AGPL-3.0-only

//! Pure, bounded ingestion parsers translating external test runner reports into NDJSON v3
//! (`Job -> Case -> Step`) event streams.
//!
//! Supported formats:
//! - `cargo-nextest` / `cargo test` libtest JSON lines (`--format json`)
//! - JUnit XML 1.0 (`<testsuites>` / `<testsuite>` / `<testcase>`)
//! - `pytest` JSON report (`pytest-json-report`)
//! - `vitest` / `jest` JSON report (`--reporter=json` / `--json`)

use std::collections::{BTreeMap, BTreeSet};

use kat0_pipeline_protocol::{
    limits::{
        MAX_CASES_PER_JOB, MAX_DESCRIPTION_BYTES, MAX_ID_BYTES, MAX_INGEST_BYTES, MAX_JOBS,
        MAX_STEP_STDERR_EXCERPT_BYTES, MAX_STEPS_PER_CONTAINER, MAX_TITLE_BYTES, MAX_TOTAL_CASES,
        MAX_TOTAL_STEPS,
    },
    model::{Case, Column, Definition, FailureKind, Job, SkipReason, Step},
    v3::{Event, RunOutcome, SCHEMA_VERSION, TerminalStatus, encode_line},
};
use serde_json::Value;

use crate::{
    EngineError, StepFailureMetadata,
    diagnostics::{extract_source_location, normalize_safe_source_file},
};

/// Supported external test runner report formats convertible into NDJSON v3 events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngestFormat {
    /// `cargo-nextest` / Rust `libtest` JSON lines (`{ "type": "test", "event": "ok" | "failed" | "ignored", ... }`).
    NextestJson,
    /// JUnit XML 1.0 (`<testsuites>` / `<testsuite>` / `<testcase>`).
    JunitXml,
    /// `pytest-json-report` JSON document (`{ "tests": [ ... ] }`).
    PytestJson,
    /// `vitest --reporter=json` or `jest --json` document (`{ "testResults": [ ... ] }`).
    VitestJson,
}

impl IngestFormat {
    /// Parses a CLI format name (`nextest`, `libtest`, `junit`, `pytest`, `vitest`, `jest`).
    pub fn parse(raw: &str) -> Result<Self, EngineError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "nextest" | "libtest" | "cargo-nextest" | "cargo-test" => Ok(Self::NextestJson),
            "junit" | "junit-xml" | "xml" => Ok(Self::JunitXml),
            "pytest" | "pytest-json" => Ok(Self::PytestJson),
            "vitest" | "jest" | "vitest-json" | "jest-json" => Ok(Self::VitestJson),
            other => Err(EngineError::new(format!(
                "Unsupported ingest format {other:?}. Expected one of: nextest, junit, pytest, vitest, jest"
            ))),
        }
    }

    /// Canonical format identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NextestJson => "nextest",
            Self::JunitXml => "junit",
            Self::PytestJson => "pytest",
            Self::VitestJson => "vitest",
        }
    }
}

/// Configuration metadata used when translating an external test report into NDJSON v3 events.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestOptions {
    /// Pipeline title emitted in `run_started`.
    pub pipeline_title: String,
    /// Pipeline description emitted in `run_started`.
    pub pipeline_description: String,
    /// Default job ID used when the source report does not group tests into suites.
    pub default_job_id: String,
    /// Default job display title.
    pub default_job_title: String,
}

impl Default for IngestOptions {
    fn default() -> Self {
        Self {
            pipeline_title: "Ingested Test Report".to_owned(),
            pipeline_description: "External test runner results translated to NDJSON v3".to_owned(),
            default_job_id: "tests".to_owned(),
            default_job_title: "Test Suite".to_owned(),
        }
    }
}

#[derive(Clone, Debug)]
struct ParsedStep {
    raw_id: String,
    title: String,
    status: TerminalStatus,
    duration_ms: u64,
    failure_kind: Option<FailureKind>,
    skip_reason: Option<SkipReason>,
}

#[derive(Clone, Debug)]
struct ParsedCase {
    raw_id: String,
    title: String,
    status: TerminalStatus,
    duration_ms: u64,
    failure_kind: Option<FailureKind>,
    skip_reason: Option<SkipReason>,
    steps: Vec<ParsedStep>,
    error_excerpt: Option<String>,
    source_location: Option<(String, u32)>,
}

#[derive(Clone, Debug)]
struct ParsedSuite {
    raw_id: String,
    title: String,
    cases: Vec<ParsedCase>,
}

/// Complete result of ingesting an external test runner report, including both NDJSON v3 events
/// and per-case failure excerpts / source locations for [`crate::diagnose_failures`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestedRun {
    /// Validated NDJSON v3 event stream starting with `run_started` and ending with `run_finished`.
    pub events: Vec<Event>,
    /// Per-case failure metadata keyed by normalized `(job_id, case_id)`.
    pub case_meta: BTreeMap<(String, String), StepFailureMetadata>,
}

/// Parses an external test runner report (bounded by [`MAX_INGEST_BYTES`]) and emits a validated,
/// monotonically timestamped NDJSON v3 [`Event`] stream starting with [`Event::RunStarted`] and
/// ending with [`Event::RunFinished`].
pub fn ingest_report(
    format: IngestFormat,
    input: &[u8],
    options: &IngestOptions,
) -> Result<Vec<Event>, EngineError> {
    ingest_report_with_diagnostics(format, input, options).map(|run| run.events)
}

/// Parses an external test runner report (bounded by [`MAX_INGEST_BYTES`]) and returns both the
/// validated NDJSON v3 event stream and extracted per-case failure metadata (`error_excerpt` and
/// `source_file:source_line`) for [`crate::diagnose_failures`].
pub fn ingest_report_with_diagnostics(
    format: IngestFormat,
    input: &[u8],
    options: &IngestOptions,
) -> Result<IngestedRun, EngineError> {
    if input.is_empty() {
        return Err(EngineError::new("Ingest report input cannot be empty"));
    }
    if input.len() > MAX_INGEST_BYTES {
        return Err(EngineError::new(format!(
            "Ingest report exceeds maximum size of {MAX_INGEST_BYTES} bytes (got {} bytes)",
            input.len()
        )));
    }
    let text = std::str::from_utf8(input)
        .map_err(|err| EngineError::new(format!("Ingest report is not valid UTF-8: {err}")))?;

    let suites = match format {
        IngestFormat::NextestJson => parse_nextest_json(text, options)?,
        IngestFormat::JunitXml => parse_junit_xml(text, options)?,
        IngestFormat::PytestJson => parse_pytest_json(text, options)?,
        IngestFormat::VitestJson => parse_vitest_json(text, options)?,
    };

    if suites.is_empty() {
        return Err(EngineError::new(
            "Ingest report did not contain any test suites or cases",
        ));
    }

    build_v3_events(suites, options)
}

/// Convenience wrapper around [`ingest_report`] returning newline-delimited NDJSON v3 text.
pub fn ingest_report_ndjson(
    format: IngestFormat,
    input: &[u8],
    options: &IngestOptions,
) -> Result<String, EngineError> {
    let events = ingest_report(format, input, options)?;
    let mut out = String::with_capacity(events.len() * 128);
    for event in &events {
        let line = encode_line(event)
            .map_err(|err| EngineError::new(format!("Failed to encode NDJSON v3 event: {err}")))?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

fn parse_nextest_json(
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

fn parse_pytest_json(text: &str, options: &IngestOptions) -> Result<Vec<ParsedSuite>, EngineError> {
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

fn parse_vitest_json(text: &str, options: &IngestOptions) -> Result<Vec<ParsedSuite>, EngineError> {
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

/// Zero-dependency, bounded JUnit XML 1.0 scanner supporting `<testsuites>`, `<testsuite>`,
/// `<testcase>`, `<failure>`, `<error>`, and `<skipped>` elements without recursion.
fn parse_junit_xml(text: &str, options: &IngestOptions) -> Result<Vec<ParsedSuite>, EngineError> {
    let trimmed = text.trim();
    if !trimmed.starts_with('<') {
        return Err(EngineError::new(
            "JUnit XML input must start with an XML tag",
        ));
    }
    if trimmed.contains("<!DOCTYPE") || trimmed.contains("<!ENTITY") {
        return Err(EngineError::new(
            "JUnit XML DOCTYPE and ENTITY declarations are rejected for security",
        ));
    }

    let mut suites: Vec<ParsedSuite> = Vec::new();
    let mut current_suite: Option<ParsedSuite> = None;
    let mut current_case: Option<ParsedCase> = None;
    let mut pos = 0usize;
    let bytes = trimmed.as_bytes();

    while pos < bytes.len() {
        let Some(lt_rel) = trimmed[pos..].find('<') else {
            break;
        };
        let tag_start = pos + lt_rel;

        // Skip XML comments `<!-- ... -->`.
        if trimmed[tag_start..].starts_with("<!--") {
            let Some(end_rel) = trimmed[tag_start + 4..].find("-->") else {
                return Err(EngineError::new("Unterminated XML comment in JUnit input"));
            };
            pos = tag_start + 4 + end_rel + 3;
            continue;
        }
        // Skip CDATA `<![CDATA[ ... ]]>`.
        if trimmed[tag_start..].starts_with("<![CDATA[") {
            let Some(end_rel) = trimmed[tag_start + 9..].find("]]>") else {
                return Err(EngineError::new(
                    "Unterminated CDATA section in JUnit input",
                ));
            };
            pos = tag_start + 9 + end_rel + 3;
            continue;
        }
        // Skip XML processing instructions `<? ... ?>`.
        if trimmed[tag_start..].starts_with("<?") {
            let Some(end_rel) = trimmed[tag_start + 2..].find("?>") else {
                return Err(EngineError::new(
                    "Unterminated XML processing instruction in JUnit input",
                ));
            };
            pos = tag_start + 2 + end_rel + 2;
            continue;
        }

        let Some(gt_end) = find_xml_tag_end(trimmed, tag_start + 1) else {
            return Err(EngineError::new("Unterminated XML tag in JUnit input"));
        };
        let tag_body = trimmed[tag_start + 1..gt_end].trim();
        pos = gt_end + 1;
        if tag_body.is_empty() {
            continue;
        }

        if let Some(closing) = tag_body.strip_prefix('/') {
            let tag_name = closing.trim();
            match tag_name {
                "testcase" => {
                    if let Some(case) = current_case.take() {
                        push_junit_case(&mut current_suite, case, options);
                    }
                }
                "testsuite" => {
                    if let Some(case) = current_case.take() {
                        push_junit_case(&mut current_suite, case, options);
                    }
                    if let Some(suite) = current_suite.take()
                        && !suite.cases.is_empty()
                    {
                        suites.push(suite);
                    }
                }
                _ => {}
            }
            continue;
        }

        let self_closing = tag_body.ends_with('/');
        let inner = tag_body.strip_suffix('/').unwrap_or(tag_body).trim();
        let (tag_name, attr_slice) = split_tag_name(inner);
        let attrs = parse_xml_attributes(attr_slice)?;

        match tag_name {
            "testsuite" => {
                if let Some(prev) = current_suite.take()
                    && !prev.cases.is_empty()
                {
                    suites.push(prev);
                }
                let suite_name = attrs
                    .get("name")
                    .filter(|s| !s.trim().is_empty())
                    .cloned()
                    .unwrap_or_else(|| options.default_job_title.clone());
                let suite = ParsedSuite {
                    raw_id: suite_name.clone(),
                    title: suite_name,
                    cases: Vec::new(),
                };
                if !self_closing {
                    current_suite = Some(suite);
                }
            }
            "testcase" => {
                if let Some(prev_case) = current_case.take() {
                    push_junit_case(&mut current_suite, prev_case, options);
                }
                let name = attrs
                    .get("name")
                    .filter(|s| !s.trim().is_empty())
                    .cloned()
                    .unwrap_or_else(|| "testcase".to_owned());
                let classname = attrs.get("classname").cloned().unwrap_or_default();
                let raw_id = if classname.is_empty() {
                    name.clone()
                } else {
                    format!("{classname}::{name}")
                };
                let duration_ms = attrs
                    .get("time")
                    .and_then(|raw| raw.parse::<f64>().ok())
                    .map(seconds_to_ms)
                    .unwrap_or(0);
                let explicit_loc = attrs
                    .get("file")
                    .and_then(|f| normalize_safe_source_file(f))
                    .and_then(|safe| {
                        attrs
                            .get("line")
                            .and_then(|raw| raw.parse::<u32>().ok())
                            .filter(|&line| line >= 1)
                            .map(|line| (safe, line))
                    });
                let case = ParsedCase {
                    raw_id,
                    title: name,
                    status: TerminalStatus::Passed,
                    duration_ms,
                    failure_kind: None,
                    skip_reason: None,
                    steps: Vec::new(),
                    error_excerpt: None,
                    source_location: explicit_loc,
                };
                if self_closing {
                    push_junit_case(&mut current_suite, case, options);
                } else {
                    current_case = Some(case);
                }
            }
            "failure" => {
                if let Some(case) = current_case.as_mut() {
                    let kind = attrs
                        .get("type")
                        .map(|t| classify_junit_failure_kind(t))
                        .unwrap_or(FailureKind::Assertion);
                    case.status = TerminalStatus::Failed;
                    case.failure_kind = Some(kind);
                    case.skip_reason = None;
                    let inner_text = if self_closing {
                        String::new()
                    } else {
                        extract_junit_element_text(trimmed, pos, "failure")
                    };
                    record_junit_failure_excerpt(
                        case,
                        attrs.get("message").map(String::as_str),
                        &inner_text,
                    );
                }
            }
            "error" => {
                if let Some(case) = current_case.as_mut() {
                    let kind = attrs
                        .get("type")
                        .map(|t| classify_junit_failure_kind(t))
                        .unwrap_or(FailureKind::Execution);
                    case.status = TerminalStatus::Failed;
                    case.failure_kind = Some(kind);
                    case.skip_reason = None;
                    let inner_text = if self_closing {
                        String::new()
                    } else {
                        extract_junit_element_text(trimmed, pos, "error")
                    };
                    record_junit_failure_excerpt(
                        case,
                        attrs.get("message").map(String::as_str),
                        &inner_text,
                    );
                }
            }
            "skipped" => {
                if let Some(case) = current_case.as_mut()
                    && case.status == TerminalStatus::Passed
                {
                    case.status = TerminalStatus::Skipped;
                    case.skip_reason = Some(SkipReason::Filtered);
                }
            }
            _ => {}
        }
    }

    if let Some(case) = current_case.take() {
        push_junit_case(&mut current_suite, case, options);
    }
    if let Some(suite) = current_suite.take()
        && !suite.cases.is_empty()
    {
        suites.push(suite);
    }

    Ok(suites)
}

fn push_junit_case(
    current_suite: &mut Option<ParsedSuite>,
    case: ParsedCase,
    options: &IngestOptions,
) {
    let suite = current_suite.get_or_insert_with(|| ParsedSuite {
        raw_id: options.default_job_id.clone(),
        title: options.default_job_title.clone(),
        cases: Vec::new(),
    });
    suite.cases.push(case);
}

fn classify_junit_failure_kind(raw_type: &str) -> FailureKind {
    let lower = raw_type.to_ascii_lowercase();
    if lower.contains("timeout") {
        FailureKind::Timeout
    } else if lower.contains("startup") || lower.contains("setup") {
        FailureKind::Startup
    } else if lower.contains("assert") || lower.contains("expect") {
        FailureKind::Assertion
    } else {
        FailureKind::Execution
    }
}

fn find_xml_tag_end(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) if b == q => quote = None,
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_tag_name(inner: &str) -> (&str, &str) {
    match inner.find(|ch: char| ch.is_ascii_whitespace()) {
        Some(idx) => (&inner[..idx], inner[idx..].trim()),
        None => (inner, ""),
    }
}

fn parse_xml_attributes(raw: &str) -> Result<BTreeMap<String, String>, EngineError> {
    let mut attrs = BTreeMap::new();
    let bytes = raw.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let name_start = pos;
        while pos < bytes.len() && bytes[pos] != b'=' && !bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let name = &raw[name_start..pos];
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() || bytes[pos] != b'=' {
            return Err(EngineError::new(format!(
                "Malformed XML attribute near {name:?}"
            )));
        }
        pos += 1;
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() || (bytes[pos] != b'"' && bytes[pos] != b'\'') {
            return Err(EngineError::new(format!(
                "Unquoted XML attribute value for {name:?}"
            )));
        }
        let quote = bytes[pos];
        pos += 1;
        let val_start = pos;
        while pos < bytes.len() && bytes[pos] != quote {
            pos += 1;
        }
        if pos >= bytes.len() {
            return Err(EngineError::new(format!(
                "Unterminated XML attribute value for {name:?}"
            )));
        }
        let val = decode_xml_entities(&raw[val_start..pos]);
        pos += 1;
        attrs.insert(name.to_owned(), val);
    }

    Ok(attrs)
}

fn decode_xml_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';') {
            let entity = &after[..semi];
            match entity {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                num if num.starts_with('#') => {
                    let parsed = if let Some(hex) = num.strip_prefix("#x") {
                        u32::from_str_radix(hex, 16).ok()
                    } else if let Some(hex) = num.strip_prefix("#X") {
                        u32::from_str_radix(hex, 16).ok()
                    } else {
                        num[1..].parse::<u32>().ok()
                    };
                    if let Some(ch) = parsed.and_then(char::from_u32)
                        && !ch.is_control()
                    {
                        out.push(ch);
                    }
                }
                _ => {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
            rest = &after[semi + 1..];
        } else {
            out.push('&');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

struct NormalizedCase {
    id: String,
    case: ParsedCase,
    steps: Vec<(String, ParsedStep)>,
}

struct NormalizedSuite {
    job_id: String,
    cases: Vec<NormalizedCase>,
}

fn build_v3_events(
    suites: Vec<ParsedSuite>,
    options: &IngestOptions,
) -> Result<IngestedRun, EngineError> {
    if suites.len() > MAX_JOBS {
        return Err(EngineError::new(format!(
            "Ingest report contains {} suites (maximum {MAX_JOBS} jobs)",
            suites.len()
        )));
    }

    let mut total_cases = 0usize;
    let mut total_steps = 0usize;
    let mut used_job_ids = BTreeSet::new();
    let mut jobs = Vec::with_capacity(suites.len());
    let mut normalized_suites: Vec<NormalizedSuite> = Vec::with_capacity(suites.len());

    for suite in suites {
        if suite.cases.len() > MAX_CASES_PER_JOB {
            return Err(EngineError::new(format!(
                "Ingest suite {:?} contains {} cases (maximum {MAX_CASES_PER_JOB})",
                suite.title,
                suite.cases.len()
            )));
        }
        total_cases += suite.cases.len();
        if total_cases > MAX_TOTAL_CASES {
            return Err(EngineError::new(format!(
                "Ingest report exceeds maximum of {MAX_TOTAL_CASES} total cases"
            )));
        }

        let job_id = unique_ascii_id(&suite.raw_id, "suite", &mut used_job_ids);
        let job_title = sanitize_bounded_text(&suite.title, MAX_TITLE_BYTES, &job_id);

        let mut used_case_ids = BTreeSet::new();
        let mut protocol_cases = Vec::with_capacity(suite.cases.len());
        let mut norm_cases = Vec::with_capacity(suite.cases.len());

        for mut case in suite.cases {
            if case.steps.len() > MAX_STEPS_PER_CONTAINER {
                return Err(EngineError::new(format!(
                    "Ingest case {:?} contains {} steps (maximum {MAX_STEPS_PER_CONTAINER})",
                    case.title,
                    case.steps.len()
                )));
            }
            total_steps += case.steps.len();
            if total_steps > MAX_TOTAL_STEPS {
                return Err(EngineError::new(format!(
                    "Ingest report exceeds maximum of {MAX_TOTAL_STEPS} total steps"
                )));
            }

            let case_id = unique_ascii_id(&case.raw_id, "case", &mut used_case_ids);
            let case_title = sanitize_bounded_text(&case.title, MAX_TITLE_BYTES, &case_id);

            let mut used_step_ids = BTreeSet::new();
            let raw_steps = std::mem::take(&mut case.steps);
            let mut protocol_steps = Vec::with_capacity(raw_steps.len());
            let mut norm_steps = Vec::with_capacity(raw_steps.len());
            for step in raw_steps {
                let step_id = unique_ascii_id(&step.raw_id, "step", &mut used_step_ids);
                let step_title = sanitize_bounded_text(&step.title, MAX_TITLE_BYTES, &step_id);
                protocol_steps.push(Step {
                    id: step_id.clone(),
                    title: step_title,
                });
                norm_steps.push((step_id, step));
            }

            protocol_cases.push(Case {
                id: case_id.clone(),
                title: case_title,
                steps: protocol_steps,
            });
            norm_cases.push(NormalizedCase {
                id: case_id,
                case,
                steps: norm_steps,
            });
        }

        jobs.push(Job {
            id: job_id.clone(),
            title: job_title,
            is_test: true,
            dependencies: Vec::new(),
            steps: Vec::new(),
            cases: protocol_cases,
            matrix_group: None,
            matrix_values: BTreeMap::new(),
            origin: kat0_pipeline_protocol::model::JobOrigin::Static,
        });
        normalized_suites.push(NormalizedSuite {
            job_id,
            cases: norm_cases,
        });
    }

    let definition = Definition {
        title: sanitize_bounded_text(
            &options.pipeline_title,
            MAX_TITLE_BYTES,
            "Ingested Test Report",
        ),
        description: sanitize_bounded_text(
            &options.pipeline_description,
            MAX_DESCRIPTION_BYTES,
            "Ingested report",
        ),
        columns: vec![Column {
            title: "Verify".to_owned(),
            jobs,
        }],
    };
    definition
        .validate()
        .map_err(|err| EngineError::new(format!("Ingested pipeline definition invalid: {err}")))?;

    let mut events = Vec::with_capacity(2 + total_cases * 2 + total_steps * 2);
    events.push(Event::RunStarted {
        schema_version: SCHEMA_VERSION,
        definition,
        workers: Some(1),
    });

    let mut clock_ms = 0u64;
    let mut any_failed = false;
    let mut case_meta: BTreeMap<(String, String), StepFailureMetadata> = BTreeMap::new();

    for NormalizedSuite { job_id, cases } in normalized_suites {
        let all_skipped = !cases.is_empty()
            && cases
                .iter()
                .all(|nc| nc.case.status == TerminalStatus::Skipped);
        if all_skipped {
            events.push(Event::JobFinished {
                job_id,
                status: TerminalStatus::Skipped,
                at_ms: clock_ms,
                kind: None,
                reason: Some(SkipReason::Filtered),
            });
            continue;
        }

        events.push(Event::JobStarted {
            job_id: job_id.clone(),
            at_ms: clock_ms,
            attempt: None,
        });

        let mut job_failed_kind: Option<FailureKind> = None;
        for NormalizedCase {
            id: case_id,
            case,
            steps,
        } in cases
        {
            if case.status == TerminalStatus::Skipped {
                events.push(Event::CaseFinished {
                    job_id: job_id.clone(),
                    case_id,
                    status: TerminalStatus::Skipped,
                    at_ms: clock_ms,
                    kind: None,
                    reason: case.skip_reason.or(Some(SkipReason::Filtered)),
                });
                continue;
            }

            events.push(Event::CaseStarted {
                job_id: job_id.clone(),
                case_id: case_id.clone(),
                title: None,
                at_ms: clock_ms,
                attempt: None,
            });

            if steps.is_empty() {
                clock_ms = clock_ms.saturating_add(case.duration_ms);
            } else {
                for (step_id, step) in steps {
                    if step.status == TerminalStatus::Skipped {
                        events.push(Event::StepFinished {
                            job_id: job_id.clone(),
                            case_id: Some(case_id.clone()),
                            step_id,
                            status: TerminalStatus::Skipped,
                            at_ms: clock_ms,
                            kind: None,
                            reason: step.skip_reason.or(Some(SkipReason::Filtered)),
                        });
                        continue;
                    }
                    events.push(Event::StepStarted {
                        job_id: job_id.clone(),
                        case_id: Some(case_id.clone()),
                        step_id: step_id.clone(),
                        title: None,
                        at_ms: clock_ms,
                        attempt: None,
                    });
                    clock_ms = clock_ms.saturating_add(step.duration_ms);
                    events.push(Event::StepFinished {
                        job_id: job_id.clone(),
                        case_id: Some(case_id.clone()),
                        step_id,
                        status: step.status,
                        at_ms: clock_ms,
                        kind: (step.status == TerminalStatus::Failed)
                            .then(|| step.failure_kind.unwrap_or(FailureKind::Execution)),
                        reason: None,
                    });
                }
            }

            if case.status == TerminalStatus::Failed {
                any_failed = true;
                let kind = case.failure_kind.unwrap_or(FailureKind::Assertion);
                job_failed_kind.get_or_insert(kind);
                if case.error_excerpt.is_some() || case.source_location.is_some() {
                    case_meta.insert(
                        (job_id.clone(), case_id.clone()),
                        StepFailureMetadata {
                            error_excerpt: case.error_excerpt,
                            source_location: case.source_location,
                            ..StepFailureMetadata::default()
                        },
                    );
                }
                events.push(Event::CaseFinished {
                    job_id: job_id.clone(),
                    case_id,
                    status: TerminalStatus::Failed,
                    at_ms: clock_ms,
                    kind: Some(kind),
                    reason: None,
                });
            } else {
                events.push(Event::CaseFinished {
                    job_id: job_id.clone(),
                    case_id,
                    status: TerminalStatus::Passed,
                    at_ms: clock_ms,
                    kind: None,
                    reason: None,
                });
            }
        }

        let (job_status, job_kind) = match job_failed_kind {
            Some(kind) => (TerminalStatus::Failed, Some(kind)),
            None => (TerminalStatus::Passed, None),
        };
        events.push(Event::JobFinished {
            job_id,
            status: job_status,
            at_ms: clock_ms,
            kind: job_kind,
            reason: None,
        });
    }

    events.push(Event::RunFinished {
        status: if any_failed {
            RunOutcome::Failed
        } else {
            RunOutcome::Passed
        },
        elapsed_ms: clock_ms,
    });

    Ok(IngestedRun { events, case_meta })
}

fn bound_excerpt(raw: &str) -> String {
    if raw.len() <= MAX_STEP_STDERR_EXCERPT_BYTES {
        return raw.to_owned();
    }
    let mut end = MAX_STEP_STDERR_EXCERPT_BYTES;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw[..end].to_owned()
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

fn extract_junit_element_text(xml: &str, start_pos: usize, tag_name: &str) -> String {
    let close_tag = format!("</{tag_name}>");
    let Some(rel_end) = xml[start_pos..].find(&close_tag) else {
        return String::new();
    };
    let raw = &xml[start_pos..start_pos + rel_end];
    let stripped = raw
        .trim()
        .strip_prefix("<![CDATA[")
        .and_then(|s| s.strip_suffix("]]>"))
        .unwrap_or(raw);
    decode_xml_entities(stripped)
}

fn record_junit_failure_excerpt(case: &mut ParsedCase, message: Option<&str>, inner_text: &str) {
    let mut parts = Vec::new();
    if let Some(msg) = message.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(msg);
    }
    let trimmed_body = inner_text.trim();
    if !trimmed_body.is_empty() {
        parts.push(trimmed_body);
    }
    if parts.is_empty() {
        return;
    }
    let combined = bound_excerpt(&parts.join("\n"));
    if case.source_location.is_none() {
        case.source_location = extract_source_location(&combined);
    }
    case.error_excerpt = Some(combined);
}

fn seconds_to_ms(secs: f64) -> u64 {
    if !secs.is_finite() || secs <= 0.0 {
        return 0;
    }
    let ms = (secs * 1_000.0).round();
    if ms >= (u64::MAX / 4) as f64 {
        u64::MAX / 4
    } else {
        ms as u64
    }
}

fn unique_ascii_id(raw: &str, fallback: &str, used: &mut BTreeSet<String>) -> String {
    let mut base = String::with_capacity(raw.len().min(MAX_ID_BYTES));
    let mut last_dash = false;
    for ch in raw.chars() {
        if base.len() >= MAX_ID_BYTES {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            base.push(ch);
            last_dash = false;
        } else if !last_dash && !base.is_empty() {
            base.push('-');
            last_dash = true;
        }
    }
    while base.ends_with('-') {
        base.pop();
    }
    if base.is_empty() {
        base.push_str(fallback);
    }
    if base.len() > MAX_ID_BYTES {
        base.truncate(MAX_ID_BYTES);
    }
    if used.insert(base.clone()) {
        return base;
    }
    for suffix in 2usize.. {
        let tag = format!("-{suffix}");
        let max_prefix = MAX_ID_BYTES.saturating_sub(tag.len());
        let prefix = &base[..base.len().min(max_prefix)];
        let candidate = format!("{prefix}{tag}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    base
}

fn sanitize_bounded_text(raw: &str, max_bytes: usize, fallback: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    for ch in raw.chars() {
        let mapped = if ch.is_control() { ' ' } else { ch };
        if out.len() + mapped.len_utf8() > max_bytes {
            break;
        }
        out.push(mapped);
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        fallback.chars().take(max_bytes).collect()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use kat0_pipeline_protocol::{model::Status, v3::RunState};

    use super::*;

    fn replay_events(events: Vec<Event>) -> RunState {
        let mut iter = events.into_iter();
        let first = iter.next().expect("non-empty event stream");
        let mut state = RunState::start(first).expect("valid run_started");
        for event in iter {
            state.apply(event).expect("valid v3 transition");
        }
        assert!(state.is_finished());
        state
    }

    #[test]
    fn ingests_nextest_json_lines_into_valid_v3_stream() {
        let input = r#"
{"type":"suite","event":"started","test_count":3}
{"type":"test","event":"started","name":"my-crate$auth::login_ok"}
{"type":"test","event":"ok","name":"my-crate$auth::login_ok","exec_time":0.125}
{"type":"test","event":"failed","name":"my-crate$auth::login_bad","exec_time":0.25}
{"type":"test","event":"ignored","name":"my-crate$auth::slow_case"}
{"type":"suite","event":"failed","passed":1,"failed":1,"ignored":1}
"#;
        let events = ingest_report(
            IngestFormat::NextestJson,
            input.as_bytes(),
            &IngestOptions::default(),
        )
        .unwrap();
        let state = replay_events(events);
        assert_eq!(state.snapshot().status, Status::Failed);
        assert_eq!(state.snapshot().summary().cases_total, 3);
        assert_eq!(state.snapshot().summary().cases_passed, 1);
        assert_eq!(state.snapshot().summary().cases_failed, 1);
        assert_eq!(state.snapshot().summary().cases_skipped, 1);
        assert_eq!(state.snapshot().elapsed_ms, 375);
    }

    #[test]
    fn ingests_junit_xml_with_entities_failures_and_skipped_cases() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="Suite" tests="3" failures="1" skipped="1">
  <testsuite name="auth &amp; billing" tests="3">
    <testcase classname="auth" name="sign_in" time="0.200"/>
    <testcase classname="auth" name="token_timeout" time="1.500">
      <failure type="TimeoutError" message="Timed out waiting for &lt;token&gt;"/>
    </testcase>
    <testcase classname="auth" name="legacy_flow" time="0.000">
      <skipped message="disabled"/>
    </testcase>
  </testsuite>
</testsuites>
"#;
        let events = ingest_report(
            IngestFormat::JunitXml,
            xml.as_bytes(),
            &IngestOptions::default(),
        )
        .unwrap();
        let state = replay_events(events);
        assert_eq!(state.snapshot().status, Status::Failed);
        assert_eq!(state.snapshot().summary().cases_passed, 1);
        assert_eq!(state.snapshot().summary().cases_failed, 1);
        assert_eq!(state.snapshot().summary().cases_skipped, 1);
        assert_eq!(state.failures()[0].kind, FailureKind::Timeout);
    }

    #[test]
    fn ingests_pytest_json_with_setup_call_teardown_steps() {
        let json = r#"{
          "tests": [
            {
              "nodeid": "tests/test_api.py::test_health",
              "outcome": "passed",
              "setup": {"duration": 0.01, "outcome": "passed"},
              "call": {"duration": 0.05, "outcome": "passed"},
              "teardown": {"duration": 0.005, "outcome": "passed"}
            },
            {
              "nodeid": "tests/test_api.py::test_auth",
              "outcome": "failed",
              "setup": {"duration": 0.01, "outcome": "passed"},
              "call": {"duration": 0.10, "outcome": "failed"},
              "teardown": {"duration": 0.005, "outcome": "passed"}
            }
          ]
        }"#;
        let events = ingest_report(
            IngestFormat::PytestJson,
            json.as_bytes(),
            &IngestOptions::default(),
        )
        .unwrap();
        let state = replay_events(events);
        assert_eq!(state.snapshot().status, Status::Failed);
        assert_eq!(state.snapshot().summary().cases_total, 2);
        assert_eq!(state.snapshot().summary().cases_passed, 1);
        assert_eq!(state.snapshot().summary().cases_failed, 1);
    }

    #[test]
    fn ingests_vitest_jest_json_and_encodes_ndjson() {
        let json = r#"{
          "testResults": [
            {
              "name": "src/button.test.ts",
              "status": "passed",
              "assertionResults": [
                {"fullName": "Button renders label", "status": "passed", "duration": 12.4},
                {"fullName": "Button skips draft", "status": "pending", "duration": 0}
              ]
            }
          ]
        }"#;
        let ndjson = ingest_report_ndjson(
            IngestFormat::VitestJson,
            json.as_bytes(),
            &IngestOptions::default(),
        )
        .unwrap();
        assert!(ndjson.lines().count() >= 5);
        let events = ingest_report(
            IngestFormat::VitestJson,
            json.as_bytes(),
            &IngestOptions::default(),
        )
        .unwrap();
        let state = replay_events(events);
        assert_eq!(state.snapshot().status, Status::Passed);
        assert_eq!(state.snapshot().summary().cases_passed, 1);
        assert_eq!(state.snapshot().summary().cases_skipped, 1);
    }

    #[test]
    fn rejects_oversized_empty_and_doctype_xxe_inputs() {
        assert!(ingest_report(IngestFormat::JunitXml, b"", &IngestOptions::default()).is_err());
        let xxe = b"<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><testsuite/>";
        assert!(ingest_report(IngestFormat::JunitXml, xxe, &IngestOptions::default()).is_err());
        let oversized = vec![b' '; MAX_INGEST_BYTES + 1];
        assert!(
            ingest_report(
                IngestFormat::NextestJson,
                &oversized,
                &IngestOptions::default()
            )
            .is_err()
        );
    }

    #[test]
    fn ingest_with_diagnostics_extracts_source_locations_across_formats() {
        use crate::diagnostics::{DiagnosticContext, diagnose_failures};

        // 1. JUnit XML with explicit file/line attributes.
        let junit = r#"<testsuite name="api">
            <testcase classname="api" name="auth" file="src/auth.rs" line="42" time="0.1">
                <failure message="assertion failed">expected 200</failure>
            </testcase>
        </testsuite>"#;
        let ing_junit = ingest_report_with_diagnostics(
            IngestFormat::JunitXml,
            junit.as_bytes(),
            &IngestOptions::default(),
        )
        .unwrap();
        let state_junit = replay_events(ing_junit.events);
        let hints_junit = diagnose_failures(
            state_junit.snapshot(),
            state_junit.failures(),
            &DiagnosticContext {
                case_meta: ing_junit.case_meta,
                ..DiagnosticContext::default()
            },
        );
        assert_eq!(hints_junit.len(), 1);
        assert_eq!(hints_junit[0].source_file.as_deref(), Some("src/auth.rs"));
        assert_eq!(hints_junit[0].source_line, Some(42));

        // 2. Nextest JSON with rustc panic location in stdout.
        let nextest = concat!(
            "{\"type\":\"test\",\"event\":\"started\",\"name\":\"api::tests::login\"}\n",
            "{\"type\":\"test\",\"event\":\"failed\",\"name\":\"api::tests::login\",\"exec_time\":0.02,\"stdout\":\"thread 'api::tests::login' panicked at crates/api/src/login.rs:91:5:\\nassertion failed\"}\n"
        );
        let ing_nextest = ingest_report_with_diagnostics(
            IngestFormat::NextestJson,
            nextest.as_bytes(),
            &IngestOptions::default(),
        )
        .unwrap();
        let state_nextest = replay_events(ing_nextest.events);
        let hints_nextest = diagnose_failures(
            state_nextest.snapshot(),
            state_nextest.failures(),
            &DiagnosticContext {
                case_meta: ing_nextest.case_meta,
                ..DiagnosticContext::default()
            },
        );
        assert_eq!(hints_nextest.len(), 1);
        assert_eq!(
            hints_nextest[0].source_file.as_deref(),
            Some("crates/api/src/login.rs")
        );
        assert_eq!(hints_nextest[0].source_line, Some(91));

        // 3. Pytest JSON with crash path/lineno.
        let pytest = r#"{
            "tests": [
                {
                    "nodeid": "tests/test_api.py::test_login",
                    "outcome": "failed",
                    "lineno": 20,
                    "call": {
                        "duration": 0.05,
                        "outcome": "failed",
                        "crash": {"path": "tests/test_api.py", "lineno": 27, "message": "AssertionError: 401 != 200"}
                    }
                }
            ]
        }"#;
        let ing_pytest = ingest_report_with_diagnostics(
            IngestFormat::PytestJson,
            pytest.as_bytes(),
            &IngestOptions::default(),
        )
        .unwrap();
        let state_pytest = replay_events(ing_pytest.events);
        let hints_pytest = diagnose_failures(
            state_pytest.snapshot(),
            state_pytest.failures(),
            &DiagnosticContext {
                case_meta: ing_pytest.case_meta,
                ..DiagnosticContext::default()
            },
        );
        assert_eq!(hints_pytest.len(), 1);
        assert_eq!(
            hints_pytest[0].source_file.as_deref(),
            Some("tests/test_api.py")
        );
        assert_eq!(hints_pytest[0].source_line, Some(27));

        // 4. Vitest/Jest JSON with failureMessages stack trace.
        let vitest = r#"{
            "testResults": [
                {
                    "name": "web/button.test.ts",
                    "status": "failed",
                    "assertionResults": [
                        {
                            "fullName": "Button submits form",
                            "status": "failed",
                            "duration": 15.0,
                            "failureMessages": ["Error: expect(received).toBe(expected)\n    at web/button.test.ts:53:12"]
                        }
                    ]
                }
            ]
        }"#;
        let ing_vitest = ingest_report_with_diagnostics(
            IngestFormat::VitestJson,
            vitest.as_bytes(),
            &IngestOptions::default(),
        )
        .unwrap();
        let state_vitest = replay_events(ing_vitest.events);
        let hints_vitest = diagnose_failures(
            state_vitest.snapshot(),
            state_vitest.failures(),
            &DiagnosticContext {
                case_meta: ing_vitest.case_meta,
                ..DiagnosticContext::default()
            },
        );
        assert_eq!(hints_vitest.len(), 1);
        assert_eq!(
            hints_vitest[0].source_file.as_deref(),
            Some("web/button.test.ts")
        );
        assert_eq!(hints_vitest[0].source_line, Some(53));
    }
}
