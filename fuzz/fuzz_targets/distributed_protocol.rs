// SPDX-License-Identifier: AGPL-3.0-only

#![no_main]

use kat0_pipeline_engine::{
    AgentHeartbeatRequest, AgentRegisterRequest, LeaseCompleteRequest, LeaseEventBatchRequest,
    SubmitRunRequest, validate_runner_label,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = validate_runner_label(text);
    }
    let _ = serde_json::from_slice::<AgentRegisterRequest>(data);
    let _ = serde_json::from_slice::<AgentHeartbeatRequest>(data);
    let _ = serde_json::from_slice::<LeaseEventBatchRequest>(data);
    let _ = serde_json::from_slice::<LeaseCompleteRequest>(data);
    let _ = serde_json::from_slice::<SubmitRunRequest>(data);
});
