// SPDX-License-Identifier: AGPL-3.0-only

#![no_main]

use kat0_pipeline_engine::{
    CronSchedule, SecretString, WebhookProvider, WorkflowTriggers, glob_matches,
    parse_timezone_offset, parse_webhook_event, verify_generic_signature, verify_github_signature,
    verify_gitlab_token,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let secret = SecretString::new("fuzz-webhook-secret".to_owned());

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = CronSchedule::parse(text);
        let _ = parse_timezone_offset(text);
        let _ = toml::from_str::<WorkflowTriggers>(text);
        let _ = serde_json::from_str::<WorkflowTriggers>(text);

        if let Some((pat, candidate)) = text.split_once('\n') {
            if pat.len() <= 256 && candidate.len() <= 512 {
                let _ = glob_matches(pat, candidate);
            }
        }
        let _ = verify_github_signature(&secret, data, text);
        let _ = verify_gitlab_token(&secret, text);
        let _ = verify_generic_signature(&secret, 1_700_000_000, data, text, 1_700_000_010, 300);
    }

    for provider in [
        WebhookProvider::Github,
        WebhookProvider::Gitlab,
        WebhookProvider::Generic,
    ] {
        let _ = parse_webhook_event(provider, Some("push"), "fuzz-deliv-1", data);
    }
});
