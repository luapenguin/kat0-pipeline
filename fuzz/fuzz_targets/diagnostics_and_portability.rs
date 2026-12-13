// SPDX-License-Identifier: AGPL-3.0-only

#![no_main]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use kat0_pipeline_engine::{
    DiagnosticContext, SecretRedactor, SecretString, StepFailureMetadata, WorkflowDoc,
    diagnose_failures, extract_source_location, redact_diagnostics, validate_output_entry,
};
use kat0_pipeline_protocol::{
    model::{DiagnosticHint, FailureKind, PreflightSummary, Snapshot},
    v3::RecordedFailure,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = PreflightSummary::decode_json(data);
    if let Ok(hint) = serde_json::from_slice::<DiagnosticHint>(data) {
        let _ = hint.validate();
    }

    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    let extracted_loc = extract_source_location(text);

    if let Some((key, value)) = text.split_once('=') {
        let _ = validate_output_entry(key, value);
    } else {
        let _ = validate_output_entry(text, text);
    }

    if let Ok(doc) = WorkflowDoc::parse_toml(text)
        && let Ok(compiled) = doc.compile()
    {
        let issues = compiled.check_portability();
        let def = compiled.plan.definition().clone();
        if let Ok(snapshot) = Snapshot::new(def) {
            let mut failures = Vec::new();
            let mut step_meta = BTreeMap::new();
            if let Some(first_job) = snapshot.definition().jobs().next() {
                failures.push(RecordedFailure {
                    job_id: first_job.id.clone(),
                    case_id: None,
                    step_id: first_job.steps.first().map(|s| s.id.clone()),
                    kind: FailureKind::Execution,
                });
                step_meta.insert(
                    (
                        first_job.id.clone(),
                        first_job.steps.first().map(|s| s.id.clone()),
                    ),
                    StepFailureMetadata {
                        command_label: Some("fuzz-cmd".to_owned()),
                        error_excerpt: Some(format!("{text} FUZZ_SECRET_TOKEN_XYZ")),
                        sandbox_backend: None,
                        timeout_ms: Some(1_000),
                        portability_issue: issues.into_iter().next(),
                        source_location: extracted_loc,
                    },
                );
            }
            let ctx = DiagnosticContext {
                step_meta,
                rerun_command: Some("kat0-pipeline exec kat0-pipeline.toml".to_owned()),
                ..DiagnosticContext::default()
            };
            let raw = diagnose_failures(&snapshot, &failures, &ctx);
            let mut redactor = SecretRedactor::new();
            redactor.register(&SecretString::new("FUZZ_SECRET_TOKEN_XYZ"));
            let scrubbed = redact_diagnostics(&raw, &redactor);
            for hint in &scrubbed {
                hint.validate()
                    .expect("redacted diagnostic hint must always satisfy protocol bounds");
                if let Ok(encoded) = serde_json::to_string(hint) {
                    assert!(
                        !encoded.contains("FUZZ_SECRET_TOKEN_XYZ"),
                        "secret leaked into diagnostic hint"
                    );
                }
            }
        }
    }
});
