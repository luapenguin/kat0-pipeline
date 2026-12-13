// SPDX-License-Identifier: AGPL-3.0-only

#![no_main]
#![forbid(unsafe_code)]

use kat0_pipeline_protocol::{
    model::Attachment,
    v2::{validate_attachment, validate_label, validate_title},
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    let mut parts = text.splitn(3, '\n');
    let label = parts.next().unwrap_or_default();
    let mime_type = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or_default();

    let _ = validate_title(label);
    let _ = validate_label(label, mime_type);

    let attachment = Attachment {
        label: label.to_owned(),
        mime_type: mime_type.to_owned(),
        path: path.to_owned(),
    };
    if validate_attachment(&attachment).is_ok() {
        assert!(matches!(
            attachment.mime_type.as_str(),
            "image/png" | "image/webp" | "image/jpeg" | "text/plain" | "application/json"
        ));
        assert!(!attachment.path.is_empty());
        assert!(!attachment.path.starts_with('/'));
        assert!(!attachment.path.contains('\\'));
        assert!(!attachment.path.contains(':'));
        assert!(!attachment.path.chars().any(char::is_control));
        assert!(
            attachment
                .path
                .split('/')
                .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
        );
    }
});
