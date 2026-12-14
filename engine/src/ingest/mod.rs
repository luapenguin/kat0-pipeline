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

use crate::{EngineError, StepFailureMetadata};

mod junit;
mod nextest;
mod pytest;
mod vitest;

#[cfg(test)]
mod tests;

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
        IngestFormat::NextestJson => nextest::parse_nextest_json(text, options)?,
        IngestFormat::JunitXml => junit::parse_junit_xml(text, options)?,
        IngestFormat::PytestJson => pytest::parse_pytest_json(text, options)?,
        IngestFormat::VitestJson => vitest::parse_vitest_json(text, options)?,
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

struct NormalizedCase {
    id: String,
    case: ParsedCase,
    steps: Vec<(String, ParsedStep)>,
}

struct NormalizedSuite {
    job_id: String,
    cases: Vec<NormalizedCase>,
}

struct NormalizedIngestSuites {
    jobs: Vec<Job>,
    suites: Vec<NormalizedSuite>,
    total_cases: usize,
    total_steps: usize,
}

fn normalize_suites(suites: Vec<ParsedSuite>) -> Result<NormalizedIngestSuites, EngineError> {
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

    Ok(NormalizedIngestSuites {
        jobs,
        suites: normalized_suites,
        total_cases,
        total_steps,
    })
}

fn emit_case_steps(
    job_id: &str,
    case_id: &str,
    steps: Vec<(String, ParsedStep)>,
    clock_ms: &mut u64,
    events: &mut Vec<Event>,
) {
    for (step_id, step) in steps {
        if step.status == TerminalStatus::Skipped {
            events.push(Event::StepFinished {
                job_id: job_id.to_owned(),
                case_id: Some(case_id.to_owned()),
                step_id,
                status: TerminalStatus::Skipped,
                at_ms: *clock_ms,
                kind: None,
                reason: step.skip_reason.or(Some(SkipReason::Filtered)),
            });
            continue;
        }
        events.push(Event::StepStarted {
            job_id: job_id.to_owned(),
            case_id: Some(case_id.to_owned()),
            step_id: step_id.clone(),
            title: None,
            at_ms: *clock_ms,
            attempt: None,
        });
        *clock_ms = clock_ms.saturating_add(step.duration_ms);
        events.push(Event::StepFinished {
            job_id: job_id.to_owned(),
            case_id: Some(case_id.to_owned()),
            step_id,
            status: step.status,
            at_ms: *clock_ms,
            kind: (step.status == TerminalStatus::Failed)
                .then(|| step.failure_kind.unwrap_or(FailureKind::Execution)),
            reason: None,
        });
    }
}

fn emit_suite_events(
    suite: NormalizedSuite,
    clock_ms: &mut u64,
    any_failed: &mut bool,
    case_meta: &mut BTreeMap<(String, String), StepFailureMetadata>,
    events: &mut Vec<Event>,
) {
    let NormalizedSuite { job_id, cases } = suite;
    let all_skipped = !cases.is_empty()
        && cases
            .iter()
            .all(|nc| nc.case.status == TerminalStatus::Skipped);
    if all_skipped {
        events.push(Event::JobFinished {
            job_id,
            status: TerminalStatus::Skipped,
            at_ms: *clock_ms,
            kind: None,
            reason: Some(SkipReason::Filtered),
        });
        return;
    }

    events.push(Event::JobStarted {
        job_id: job_id.clone(),
        at_ms: *clock_ms,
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
                at_ms: *clock_ms,
                kind: None,
                reason: case.skip_reason.or(Some(SkipReason::Filtered)),
            });
            continue;
        }

        events.push(Event::CaseStarted {
            job_id: job_id.clone(),
            case_id: case_id.clone(),
            title: None,
            at_ms: *clock_ms,
            attempt: None,
        });

        if steps.is_empty() {
            *clock_ms = clock_ms.saturating_add(case.duration_ms);
        } else {
            emit_case_steps(&job_id, &case_id, steps, clock_ms, events);
        }

        if case.status == TerminalStatus::Failed {
            *any_failed = true;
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
                at_ms: *clock_ms,
                kind: Some(kind),
                reason: None,
            });
        } else {
            events.push(Event::CaseFinished {
                job_id: job_id.clone(),
                case_id,
                status: TerminalStatus::Passed,
                at_ms: *clock_ms,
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
        at_ms: *clock_ms,
        kind: job_kind,
        reason: None,
    });
}

fn build_v3_events(
    suites: Vec<ParsedSuite>,
    options: &IngestOptions,
) -> Result<IngestedRun, EngineError> {
    let NormalizedIngestSuites {
        jobs,
        suites: normalized_suites,
        total_cases,
        total_steps,
    } = normalize_suites(suites)?;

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

    for suite in normalized_suites {
        emit_suite_events(
            suite,
            &mut clock_ms,
            &mut any_failed,
            &mut case_meta,
            &mut events,
        );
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

pub(super) fn bound_excerpt(raw: &str) -> String {
    if raw.len() <= MAX_STEP_STDERR_EXCERPT_BYTES {
        return raw.to_owned();
    }
    let mut end = MAX_STEP_STDERR_EXCERPT_BYTES;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw.get(..end).unwrap_or_default().to_owned()
}

pub(super) fn seconds_to_ms(secs: f64) -> u64 {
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
        let prefix = base.get(..base.len().min(max_prefix)).unwrap_or(&base);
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
