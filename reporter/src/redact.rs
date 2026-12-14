// SPDX-License-Identifier: AGPL-3.0-only

//! Centralized, opaque secret redactor for errors, titles, and diagnostics.

use std::{borrow::Cow, fmt, sync::Arc};

use kat0_pipeline_engine::{REDACTED_MARKER, SecretRedactor, SecretString};

pub(crate) type RedactorFn = Arc<dyn Fn(&str) -> String + Send + Sync>;

/// Placeholder substituted whenever a registered secret or credential is masked.
pub const REDACTED: &str = REDACTED_MARKER;

/// Thread-safe, clonable secret redactor with opaque [`fmt::Debug`] formatting.
///
/// Exact secrets are delegated to [`SecretRedactor`] (stored as zeroizing [`SecretString`] values
/// and matched longest-first so shorter substrings cannot leak fragments of longer credentials),
/// followed by any caller-supplied transformation closures in registration order.
#[derive(Clone, Default)]
pub struct Redactor {
    secrets: Arc<SecretRedactor>,
    transforms: Arc<Vec<RedactorFn>>,
}

impl Redactor {
    /// Builds a [`Redactor`] from exact literal secrets and custom transform functions.
    pub fn new(secrets: Vec<String>, transforms: Vec<RedactorFn>) -> Self {
        let mut engine_redactor = SecretRedactor::new();
        for secret in secrets {
            if !secret.is_empty() {
                engine_redactor.register(&SecretString::new(secret));
            }
        }
        Self {
            secrets: Arc::new(engine_redactor),
            transforms: Arc::new(transforms),
        }
    }

    /// Returns `true` when no secrets or custom redactors have been registered.
    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty() && self.transforms.is_empty()
    }

    /// Redacts registered secrets and applies custom redactors to `input`, returning
    /// [`Cow::Borrowed`] with zero heap allocation when no secrets match and no custom transforms
    /// are registered.
    pub fn sanitize_cow<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if self.is_empty() || input.is_empty() {
            return Cow::Borrowed(input);
        }
        let mut out = self.secrets.redact_cow(input);
        for transform in self.transforms.iter() {
            out = Cow::Owned(transform(&out));
        }
        out
    }

    /// Redacts registered secrets and applies custom redactors to `input`.
    pub fn sanitize(&self, input: &str) -> String {
        self.sanitize_cow(input).into_owned()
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
    let mut rest = input;
    while let Some((before_scheme, after_scheme)) = rest.split_once("://") {
        out.push_str(before_scheme);
        out.push_str("://");
        let authority_end = after_scheme
            .find(|ch: char| ch.is_whitespace() || matches!(ch, '/' | '?' | '#' | '"' | '\'' | ')'))
            .unwrap_or(after_scheme.len());
        let authority = after_scheme.get(..authority_end).unwrap_or(after_scheme);
        if let Some((_, host_part)) = authority.rsplit_once('@') {
            out.push_str(REDACTED);
            out.push('@');
            out.push_str(host_part);
        } else {
            out.push_str(authority);
        }
        rest = after_scheme.get(authority_end..).unwrap_or_default();
    }
    out.push_str(rest);
    out
}

fn redact_bearer_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut remaining = input;
    while !remaining.is_empty() {
        if let Some(prefix) = remaining.get(..7)
            && prefix
                .as_bytes()
                .get(..6)
                .is_some_and(|head| head.eq_ignore_ascii_case(b"bearer"))
            && prefix.as_bytes().get(6) == Some(&b' ')
            && let Some(after_prefix) = remaining.get(7..)
            && !after_prefix.is_empty()
        {
            let token_len = after_prefix
                .find(|ch: char| ch.is_whitespace() || matches!(ch, '"' | '\'' | ',' | ';' | ')'))
                .unwrap_or(after_prefix.len());
            if token_len > 0 {
                out.push_str(prefix);
                out.push_str(REDACTED);
                remaining = after_prefix.get(token_len..).unwrap_or_default();
                continue;
            }
        }
        let mut chars = remaining.chars();
        let Some(ch) = chars.next() else {
            break;
        };
        out.push(ch);
        remaining = chars.as_str();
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

        let literal_only = Redactor::new(vec!["secret123".into()], Vec::new());
        assert!(matches!(
            literal_only.sanitize_cow("no secrets here"),
            Cow::Borrowed("no secrets here")
        ));
        assert_eq!(
            literal_only.sanitize_cow("value=secret123"),
            Cow::<'_, str>::Owned("value=[REDACTED]".into())
        );
    }
}
