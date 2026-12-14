// SPDX-License-Identifier: AGPL-3.0-only

//! Zero-dependency JUnit XML 1.0 serializer and atomic file exporter for CI panels.

use std::{
    collections::HashMap,
    fmt::Write as _,
    io::{self, Write as _},
    path::Path,
};

use kat0_pipeline_protocol::{
    model::{AttemptRecord, FailureKind, Row, SkipReason, Snapshot, Status},
    v3::RecordedFailure,
};

use crate::RunResult;

/// Renders a validated [`Snapshot`] (and optional recorded typed failures) into JUnit XML 1.0.
pub(crate) fn render(snapshot: &Snapshot, failures: &[RecordedFailure]) -> String {
    let summary = snapshot.summary();
    let mut failure_kinds: HashMap<(&str, Option<&str>), FailureKind> = HashMap::new();
    for entry in failures {
        failure_kinds
            .entry((entry.job_id.as_str(), entry.case_id.as_deref()))
            .or_insert(entry.kind);
    }

    let total_failures = summary.cases_failed + summary.cases_cancelled;
    let mut xml = String::with_capacity(2048);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        xml,
        "<testsuites name=\"{}\" tests=\"{}\" failures=\"{}\" skipped=\"{}\" time=\"{:.3}\">",
        escape_xml(&snapshot.definition().title),
        summary.cases_total,
        total_failures,
        summary.cases_skipped,
        ms_to_secs(summary.duration_ms),
    );

    for job in snapshot.definition().jobs().filter(|job| job.is_test) {
        let job_status = snapshot.job_status(&job.id);
        let job_duration = snapshot
            .row(&job.id, None)
            .and_then(|row| row.duration_ms)
            .unwrap_or(0);

        if job.cases.is_empty() {
            let job_row = snapshot.row(&job.id, None);
            if job.steps.is_empty() && job_status == Some(Status::Skipped) {
                continue;
            }
            let failed = usize::from(matches!(
                job_status,
                Some(Status::Failed | Status::Cancelled)
            ));
            let skipped = usize::from(matches!(
                job_status,
                Some(Status::Skipped | Status::Pending)
            ));
            let _ = writeln!(
                xml,
                "  <testsuite name=\"{}\" tests=\"1\" failures=\"{failed}\" skipped=\"{skipped}\" time=\"{:.3}\">",
                escape_xml(&job.title),
                ms_to_secs(job_duration),
            );
            write_testcase(
                &mut xml,
                &job.id,
                &job.title,
                job_row,
                failure_kinds.get(&(job.id.as_str(), None)).copied(),
            );
            xml.push_str("  </testsuite>\n");
            continue;
        }

        let mut suite_failed = 0usize;
        let mut suite_skipped = 0usize;
        for case in &job.cases {
            match snapshot
                .case_row(&job.id, &case.id, None)
                .map(|row| row.status)
            {
                Some(Status::Failed | Status::Cancelled) => suite_failed += 1,
                Some(Status::Skipped | Status::Pending) => suite_skipped += 1,
                _ => {}
            }
        }
        let _ = writeln!(
            xml,
            "  <testsuite name=\"{}\" tests=\"{}\" failures=\"{suite_failed}\" skipped=\"{suite_skipped}\" time=\"{:.3}\">",
            escape_xml(&job.title),
            job.cases.len(),
            ms_to_secs(job_duration),
        );
        for case in &job.cases {
            let row = snapshot.case_row(&job.id, &case.id, None);
            let kind = failure_kinds
                .get(&(job.id.as_str(), Some(case.id.as_str())))
                .copied();
            write_testcase(&mut xml, &job.id, &case.title, row, kind);
        }
        xml.push_str("  </testsuite>\n");
    }

    xml.push_str("</testsuites>\n");
    xml
}

fn write_testcase(
    xml: &mut String,
    classname: &str,
    name: &str,
    row: Option<&Row>,
    kind: Option<FailureKind>,
) {
    let class_attr = escape_xml(classname);
    let name_attr = escape_xml(name);
    let status = row.map(|row| row.status);
    let duration_ms = row.and_then(|row| row.duration_ms).unwrap_or(0);
    let attempts: &[AttemptRecord] = row.map_or(&[], |row| row.attempts.as_slice());
    let skip_reason: Option<SkipReason> = row.and_then(|row| row.skip_reason);
    let time = ms_to_secs(duration_ms);
    match status {
        Some(Status::Passed) if attempts.is_empty() => {
            let _ = writeln!(
                xml,
                "    <testcase classname=\"{class_attr}\" name=\"{name_attr}\" time=\"{time:.3}\"/>"
            );
        }
        Some(Status::Passed) => {
            let _ = writeln!(
                xml,
                "    <testcase classname=\"{class_attr}\" name=\"{name_attr}\" time=\"{time:.3}\">"
            );
            for attempt in attempts {
                let (kind_label, default_msg) = failure_kind_details(attempt.kind);
                let _ = writeln!(
                    xml,
                    "      <flakyFailure type=\"{kind_label}\" message=\"{default_msg} (attempt {}, {}ms)\"/>",
                    attempt.attempt, attempt.duration_ms
                );
            }
            xml.push_str("    </testcase>\n");
        }
        Some(Status::Failed) => {
            let (kind_label, message) = failure_kind_details(kind);
            let _ = writeln!(
                xml,
                "    <testcase classname=\"{class_attr}\" name=\"{name_attr}\" time=\"{time:.3}\">"
            );
            let _ = writeln!(
                xml,
                "      <failure type=\"{kind_label}\" message=\"{message}\"/>"
            );
            for attempt in attempts {
                let (attempt_kind, attempt_msg) = failure_kind_details(attempt.kind);
                let _ = writeln!(
                    xml,
                    "      <rerunFailure type=\"{attempt_kind}\" message=\"{attempt_msg} (attempt {}, {}ms)\"/>",
                    attempt.attempt, attempt.duration_ms
                );
            }
            xml.push_str("    </testcase>\n");
        }
        Some(Status::Cancelled) => {
            let _ = writeln!(
                xml,
                "    <testcase classname=\"{class_attr}\" name=\"{name_attr}\" time=\"{time:.3}\">"
            );
            xml.push_str(
                "      <failure type=\"cancelled\" message=\"Execution was cancelled\"/>\n",
            );
            xml.push_str("    </testcase>\n");
        }
        _ => {
            let _ = writeln!(
                xml,
                "    <testcase classname=\"{class_attr}\" name=\"{name_attr}\" time=\"{time:.3}\">"
            );
            if let Some(reason) = skip_reason {
                let _ = writeln!(
                    xml,
                    "      <skipped message=\"{}\"/>",
                    escape_xml(reason.label())
                );
            } else {
                xml.push_str("      <skipped/>\n");
            }
            xml.push_str("    </testcase>\n");
        }
    }
}

fn failure_kind_details(kind: Option<FailureKind>) -> (&'static str, &'static str) {
    match kind {
        Some(FailureKind::Startup) => ("startup", "Startup failure"),
        Some(FailureKind::Assertion) => ("assertion", "Assertion failed"),
        Some(FailureKind::Timeout) => ("timeout", "Operation timed out"),
        Some(FailureKind::Execution) | Some(_) | None => ("execution", "Execution failure"),
    }
}

fn ms_to_secs(ms: u64) -> f64 {
    ms as f64 / 1_000.0
}

/// Escapes XML 1.0 special characters and strips illegal XML 1.0 characters (control chars and
/// `U+FFFE`/`U+FFFF` noncharacters forbidden by XML 1.0 §2.2).
fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(ch),
            '\u{FFFE}' | '\u{FFFF}' => {}
            ch if ch.is_control() => {}
            other => out.push(other),
        }
    }
    out
}

/// Validates before running a child command that a `--junit` target path does not already
/// exist and has a valid directory ancestor so existing files are rejected fail-fast.
pub(crate) async fn validate_target(path: &Path) -> RunResult {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || -> io::Result<()> {
        if path.file_name().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Invalid --junit file path: {}", path.display()),
            ));
        }
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "Refusing to overwrite existing --junit file: {}",
                        path.display()
                    ),
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let mut ancestor = path.parent();
        while let Some(dir) = ancestor.filter(|dir| !dir.as_os_str().is_empty()) {
            match std::fs::metadata(dir) {
                Ok(metadata) if metadata.is_dir() => break,
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "Parent path for --junit is not a directory: {}",
                            dir.display()
                        ),
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    ancestor = dir.parent();
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    })
    .await??;
    Ok(())
}

/// Atomically writes JUnit XML to `path` without overwriting an existing file (`persist_noclobber`).
pub(crate) async fn write_atomic(path: &Path, xml: &str) -> RunResult {
    let path = path.to_owned();
    let bytes = xml.as_bytes().to_vec();
    tokio::task::spawn_blocking(move || -> io::Result<()> {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::create_dir_all(parent)?;
        let mut staged = tempfile::Builder::new()
            .prefix(".junit-")
            .tempfile_in(parent)?;
        staged.write_all(&bytes)?;
        staged.as_file().sync_all()?;
        staged
            .persist_noclobber(&path)
            .map_err(|error| error.error)?;
        Ok(())
    })
    .await??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use kat0_pipeline_protocol::{
        builder::PipelineBuilder,
        v3::{Event, RunOutcome, RunState, SCHEMA_VERSION, TerminalStatus},
    };

    use super::*;

    #[test]
    fn renders_valid_escaped_junit_xml_matching_summary_and_skipping_empty_jobs() {
        let definition = PipelineBuilder::new("Web <Regression> & \"Checks\"", "JUnit export")
            .stage("Tests", |stage| {
                stage
                    .test_job("auth", "Auth & <Roles>", |job| {
                        job.case("login", "Sign in 'admin'", |_| {})
                            .case("fail", "Expect 200 <ok>", |_| {})
                            .case("skip", "Skipped case", |_| {});
                    })
                    .test_job("perf", "Performance", |_| {});
            })
            .build()
            .unwrap();
        let mut state = RunState::start(Event::RunStarted {
            schema_version: SCHEMA_VERSION,
            definition,
            workers: Some(1),
        })
        .unwrap();
        state
            .apply(Event::JobStarted {
                job_id: "auth".into(),
                at_ms: 0,
                attempt: None,
            })
            .unwrap();
        state
            .apply(Event::CaseStarted {
                job_id: "auth".into(),
                case_id: "login".into(),
                title: None,
                at_ms: 0,
                attempt: None,
            })
            .unwrap();
        state
            .apply(Event::CaseFinished {
                job_id: "auth".into(),
                case_id: "login".into(),
                status: TerminalStatus::Passed,
                at_ms: 125,
                kind: None,
                reason: None,
            })
            .unwrap();
        state
            .apply(Event::CaseStarted {
                job_id: "auth".into(),
                case_id: "fail".into(),
                title: None,
                at_ms: 125,
                attempt: None,
            })
            .unwrap();
        state
            .apply(Event::CaseFinished {
                job_id: "auth".into(),
                case_id: "fail".into(),
                status: TerminalStatus::Failed,
                at_ms: 375,
                kind: Some(FailureKind::Assertion),
                reason: None,
            })
            .unwrap();
        state
            .apply(Event::CaseFinished {
                job_id: "auth".into(),
                case_id: "skip".into(),
                status: TerminalStatus::Skipped,
                at_ms: 375,
                kind: None,
                reason: None,
            })
            .unwrap();
        state
            .apply(Event::JobFinished {
                job_id: "auth".into(),
                status: TerminalStatus::Failed,
                at_ms: 400,
                kind: None,
                reason: None,
            })
            .unwrap();
        state
            .apply(Event::JobFinished {
                job_id: "perf".into(),
                status: TerminalStatus::Skipped,
                at_ms: 400,
                kind: None,
                reason: None,
            })
            .unwrap();
        state
            .apply(Event::RunFinished {
                status: RunOutcome::Failed,
                elapsed_ms: 400,
            })
            .unwrap();

        let xml = render(state.snapshot(), state.failures());
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(xml.contains(
            "name=\"Web &lt;Regression&gt; &amp; &quot;Checks&quot;\" tests=\"3\" failures=\"1\" skipped=\"1\" time=\"0.400\""
        ));
        assert!(xml.contains("name=\"Auth &amp; &lt;Roles&gt;\""));
        assert!(xml.contains("name=\"Sign in &apos;admin&apos;\" time=\"0.125\"/>"));
        assert!(xml.contains("<failure type=\"assertion\" message=\"Assertion failed\"/>"));
        assert!(xml.contains("<skipped/>"));
        // Empty skipped job `Performance` must not appear as a bogus testcase.
        assert!(!xml.contains("Performance"));
    }

    #[test]
    fn counts_cancelled_cases_in_junit_failure_attributes() {
        let definition = PipelineBuilder::new("Cancelled Suite", "Cancellation test")
            .stage("Tests", |stage| {
                stage.test_job("auth", "Auth", |job| {
                    job.case("login", "Sign in", |_| {})
                        .case("aborted", "Interrupted case", |_| {})
                        .case("unreached", "Pending case", |_| {});
                });
            })
            .build()
            .unwrap();
        let mut state = RunState::start(Event::RunStarted {
            schema_version: SCHEMA_VERSION,
            definition,
            workers: Some(1),
        })
        .unwrap();
        state
            .apply(Event::JobStarted {
                job_id: "auth".into(),
                at_ms: 0,
                attempt: None,
            })
            .unwrap();
        state
            .apply(Event::CaseStarted {
                job_id: "auth".into(),
                case_id: "login".into(),
                title: None,
                at_ms: 0,
                attempt: None,
            })
            .unwrap();
        state
            .apply(Event::CaseFinished {
                job_id: "auth".into(),
                case_id: "login".into(),
                status: TerminalStatus::Passed,
                at_ms: 100,
                kind: None,
                reason: None,
            })
            .unwrap();
        state
            .apply(Event::CaseStarted {
                job_id: "auth".into(),
                case_id: "aborted".into(),
                title: None,
                at_ms: 100,
                attempt: None,
            })
            .unwrap();
        state.finalize_cancelled(250);

        let xml = render(state.snapshot(), state.failures());
        assert!(xml.contains(
            "<testsuites name=\"Cancelled Suite\" tests=\"3\" failures=\"1\" skipped=\"1\" time=\"0.250\">"
        ));
        assert!(xml.contains(
            "<testsuite name=\"Auth\" tests=\"3\" failures=\"1\" skipped=\"1\" time=\"0.250\">"
        ));
        assert!(xml.contains("<failure type=\"cancelled\" message=\"Execution was cancelled\"/>"));
        assert_eq!(xml.matches("<failure ").count(), 1);
    }

    #[tokio::test]
    async fn write_atomic_refuses_to_overwrite_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("results.xml");
        validate_target(&target).await.unwrap();
        write_atomic(&target, "<testsuites/>").await.unwrap();
        assert!(validate_target(&target).await.is_err());
        assert!(validate_target(&target.join("nested.xml")).await.is_err());
        assert!(validate_target(dir.path()).await.is_err());
        assert_eq!(
            tokio::fs::read_to_string(&target).await.unwrap(),
            "<testsuites/>"
        );
        assert!(write_atomic(&target, "<other/>").await.is_err());
        assert_eq!(
            tokio::fs::read_to_string(&target).await.unwrap(),
            "<testsuites/>"
        );
    }

    #[test]
    fn escape_xml_strips_illegal_control_and_noncharacter_codepoints() {
        let raw = "ok\t\n\r\x00\x0B\x1F\u{FFFE}mid\u{FFFF}<&>\"'é";
        assert_eq!(escape_xml(raw), "ok\t\n\rmid&lt;&amp;&gt;&quot;&apos;é");
    }
}
