// SPDX-License-Identifier: AGPL-3.0-only

//! Centralized, opaque secret redactor for errors, titles, and diagnostics.

use std::{fmt, sync::Arc};

use kat0_pipeline_engine::SecretString;

pub(crate) type RedactorFn = Arc<dyn Fn(&str) -> String + Send + Sync>;

/// Placeholder substituted whenever a registered secret or credential is masked.
pub const REDACTED: &str = "[REDACTED]";

/// Thread-safe, clonable secret redactor with opaque [`fmt::Debug`] formatting.
///
/// Exact secrets are stored as zeroizing [`SecretString`] values and matched longest-first so
/// shorter substrings cannot leak fragments of longer credentials, followed by any
/// caller-supplied transformation closures in registration order.
#[derive(Clone, Default)]
pub struct Redactor {
    secrets: Arc<Vec<SecretString>>,
    transforms: Arc<Vec<RedactorFn>>,
}

impl Redactor {
    /// Builds a [`Redactor`] from exact literal secrets and custom transform functions.
    pub fn new(mut secrets: Vec<String>, transforms: Vec<RedactorFn>) -> Self {
        secrets.retain(|secret| !secret.is_empty());
        secrets.sort_by(|left, right| right.len().cmp(&left.len()).then_with(|| left.cmp(right)));
        secrets.dedup();
        let zeroizing: Vec<SecretString> = secrets.into_iter().map(SecretString::new).collect();
        Self {
            secrets: Arc::new(zeroizing),
            transforms: Arc::new(transforms),
        }
    }

    /// Returns `true` when no secrets or custom redactors have been registered.
    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty() && self.transforms.is_empty()
    }

    /// Redacts registered secrets and applies custom redactors to `input`.
    pub fn sanitize(&self, input: &str) -> String {
        if self.is_empty() {
            return input.to_owned();
        }
        let mut out = input.to_owned();
        for secret in self.secrets.iter() {
            let needle = secret.expose_secret();
            if out.contains(needle) {
                out = out.replace(needle, REDACTED);
            }
        }
        for transform in self.transforms.iter() {
            out = transform(&out);
        }
        out
    }
}

impl fmt::Debug for Redactor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Redactor")
            .field("secrets_count", &self.secrets.len())
            .field("transforms_count", &self.transforms.len())
            .finish()
    }
}

/// Sanitizes common credential patterns embedded in error messages:
///
/// - URL userinfo (`scheme://user:password@host` -> `scheme://[REDACTED]@host`)
/// - Authorization bearer tokens (`Bearer <token>` -> `Bearer [REDACTED]`)
pub fn redact_common_credentials(input: &str) -> String {
    let stage1 = redact_url_userinfo(input);
    redact_bearer_tokens(&stage1)
}

fn redact_url_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(rel_scheme) = input[cursor..].find("://") {
        let authority_start = cursor + rel_scheme + 3;
        out.push_str(&input[cursor..authority_start]);
        let rest = &input[authority_start..];
        let authority_end = rest
            .find(|ch: char| ch.is_whitespace() || matches!(ch, '/' | '?' | '#' | '"' | '\'' | ')'))
            .unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str(REDACTED);
            out.push('@');
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }
        cursor = authority_start + authority_end;
    }
    out.push_str(&input[cursor..]);
    out
}

fn redact_bearer_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    while cursor < bytes.len() {
        let remaining = &input[cursor..];
        if remaining.len() > 7
            && remaining
                .as_bytes()
                .get(..6)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"bearer"))
            && remaining.as_bytes().get(6) == Some(&b' ')
        {
            out.push_str(&remaining[..7]);
            let after_prefix = &remaining[7..];
            let token_len = after_prefix
                .find(|ch: char| ch.is_whitespace() || matches!(ch, '"' | '\'' | ',' | ';' | ')'))
                .unwrap_or(after_prefix.len());
            if token_len > 0 {
                out.push_str(REDACTED);
                cursor += 7 + token_len;
                continue;
            }
        }
        let ch = remaining.chars().next().unwrap_or_default();
        out.push(ch);
        cursor += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_longest_secrets_first_and_never_exposes_them_in_debug() {
        let redactor = Redactor::new(
            vec!["hunter2".into(), "hunter2-super-token".into()],
            vec![Arc::new(redact_common_credentials)],
        );
        let debug = format!("{redactor:?}");
        assert!(!debug.contains("hunter2"));
        assert!(debug.contains("secrets_count: 2"));

        let message = "login failed with hunter2-super-token and postgres://admin:p@ss@db:5432/app header Bearer eyJhbGci.123.xyz";
        let clean = redactor.sanitize(message);
        assert!(!clean.contains("hunter2-super-token"));
        assert!(!clean.contains("hunter2"));
        assert!(!clean.contains("admin:p@ss"));
        assert!(!clean.contains("eyJhbGci.123.xyz"));
        assert!(clean.contains("postgres://[REDACTED]@db:5432/app"));
        assert!(clean.contains("Bearer [REDACTED]"));
    }
}
