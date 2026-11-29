// SPDX-License-Identifier: AGPL-3.0-only

#![no_main]

use kat0_pipeline_engine::{Condition, EvalContext, WorkflowDoc};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(cond) = Condition::parse(text) {
            let _ = cond.evaluate(&EvalContext::default());
        }
        if let Ok(doc) = WorkflowDoc::parse_toml(text) {
            let _ = doc.compile();
        }
        if let Ok(doc) = WorkflowDoc::parse_json(text) {
            let _ = doc.compile();
        }
    }
});
