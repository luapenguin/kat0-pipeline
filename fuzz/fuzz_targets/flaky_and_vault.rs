// SPDX-License-Identifier: AGPL-3.0-only

#![no_main]
#![forbid(unsafe_code)]

use kat0_pipeline_engine::{
    QuarantinePolicy, SecretRedactor, SecretString, validate_secret_name, validate_secret_value,
};
use kat0_pipeline_store::decrypt_envelope_json;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = validate_secret_name(text);
        let _ = validate_secret_value(text);
        let _ = QuarantinePolicy::parse_toml(text);
        let _ = QuarantinePolicy::parse_json(text);

        let key = SecretString::new("fuzz-master-key");
        let _ = decrypt_envelope_json(text, &key);

        let mut redactor = SecretRedactor::new();
        let secret = SecretString::new(text);
        redactor.register(&secret);
        let _ = redactor.redact(text);
    }
});
