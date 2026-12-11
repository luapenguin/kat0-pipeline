// SPDX-License-Identifier: AGPL-3.0-only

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
