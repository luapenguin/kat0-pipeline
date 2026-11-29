// SPDX-License-Identifier: AGPL-3.0-only

#![no_main]

use kat0_pipeline_engine::{Condition, EvalContext, RerunSelection, ShardSpec, WorkflowDoc};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = RerunSelection::decode_json(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = ShardSpec::parse(text);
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
