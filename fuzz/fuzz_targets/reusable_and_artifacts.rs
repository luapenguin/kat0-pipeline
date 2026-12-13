// SPDX-License-Identifier: AGPL-3.0-only

#![no_main]
#![forbid(unsafe_code)]

use kat0_pipeline_engine::{
    AdapterRequest, AdapterResponse, MemoryWorkflowSource, WorkflowDoc, WorkflowLockfile,
    normalize_workflow_ref, resolve_workflow, validate_artifact_name, validate_safe_rel_path,
    validate_sha256_hex,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = validate_artifact_name(text);
        let _ = validate_safe_rel_path(text, "fuzz");
        let _ = validate_sha256_hex(text);
        let _ = normalize_workflow_ref("", text);
        let _ = AdapterRequest::decode_line(text);
        let _ = AdapterResponse::decode_line(text);

        let lock = WorkflowLockfile::parse_toml(text)
            .or_else(|_| WorkflowLockfile::parse_json(text))
            .ok();

        let mut source = MemoryWorkflowSource::new();
        source.insert("workflows/sub.toml", text);

        if let Ok(doc) = WorkflowDoc::parse_toml(text)
            && let Ok(resolved) = resolve_workflow(&doc, "", &source, lock.as_ref())
        {
            let _ = resolved.compile();
        }
        if let Ok(doc) = WorkflowDoc::parse_json(text)
            && let Ok(resolved) = resolve_workflow(&doc, "", &source, lock.as_ref())
        {
            let _ = resolved.compile();
        }
    }
});
