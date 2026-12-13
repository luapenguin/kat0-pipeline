// SPDX-License-Identifier: AGPL-3.0-only

#![no_main]
#![forbid(unsafe_code)]

use kat0_pipeline_protocol::v2;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = v2::schema_version(data);
    if let Ok(snapshot) = v2::decode(data) {
        v2::validate_snapshot(&snapshot).expect("decoded snapshot must pass validation");
        let _ = snapshot.summary();
        let _ = snapshot.active_label();
        if let Ok(reencoded) = v2::encode(&snapshot) {
            let round_tripped = v2::decode(&reencoded).expect("re-encoded snapshot must decode");
            assert_eq!(round_tripped, snapshot);
        }
    }
});
