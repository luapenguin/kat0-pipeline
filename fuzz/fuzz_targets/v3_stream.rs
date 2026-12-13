// SPDX-License-Identifier: AGPL-3.0-only

#![no_main]
#![forbid(unsafe_code)]

use kat0_pipeline_protocol::{
    v2::validate_snapshot,
    v3::{RunState, decode_line, encode_line},
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    let mut state: Option<RunState> = None;
    for line in text.lines() {
        let Ok(event) = decode_line(line) else {
            continue;
        };
        if let Ok(reencoded) = encode_line(&event) {
            let round_tripped = decode_line(&reencoded).expect("re-encoded event must decode");
            assert_eq!(round_tripped, event);
        }
        match state.as_mut() {
            None => {
                if let Ok(started) = RunState::start(event) {
                    validate_snapshot(started.snapshot()).expect("initial snapshot must be valid");
                    state = Some(started);
                }
            }
            Some(run) => {
                let prev_def = run.snapshot().definition().clone();
                if let Ok(updated) = run.apply(event) {
                    assert!(
                        prev_def.is_monotonic_extension(updated.definition()),
                        "RunState transitions must preserve monotonic definition extension"
                    );
                    validate_snapshot(updated).expect("updated snapshot must stay valid");
                }
            }
        }
    }

    if let Some(mut run) = state
        && !run.is_finished()
    {
        let elapsed = run.snapshot().elapsed_ms.saturating_add(10);
        let aborted = run.finalize_aborted(elapsed);
        validate_snapshot(aborted).expect("aborted snapshot must be valid");
    }
});
