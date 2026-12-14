// SPDX-License-Identifier: AGPL-3.0-only

//! Layer 1 secret management contracts: zeroizing [`SecretString`], [`SecretProvider`],
//! least-privilege resolution with name-only [`SecretAuditRecord`], and longest-first
//! [`SecretRedactor`].
//!
//! Security invariants:
//! - [`SecretString`] wipes its heap buffer on drop via `zeroize` and implements opaque `Debug`
//!   and `Display` (`[REDACTED]`).
//! - [`SecretAuditRecord`] records only secret *names* and provider identifiers — never values.
//! - [`resolve_job_secrets`] enforces least privilege by fetching exclusively the secrets
//!   explicitly declared by a job.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use kat0_pipeline_protocol::limits::{
    MAX_SECRET_NAME_BYTES, MAX_SECRET_VALUE_BYTES, MAX_WORKFLOW_SECRETS,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::EngineError;

/// Replacement token emitted wherever a registered secret is masked.
pub const REDACTED_MARKER: &str = "[REDACTED]";

/// Heap-allocated secret string wiped on drop with opaque [`fmt::Debug`] and [`fmt::Display`].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretString {
    inner: String,
}

impl SecretString {
    /// Wraps `value` in a zeroizing [`SecretString`].
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            inner: value.into(),
        }
    }

    /// Exposes the underlying secret value for explicit injection or cryptographic use.
    pub fn expose_secret(&self) -> &str {
        &self.inner
    }

    /// Returns the UTF-8 byte length of the secret.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` when the secret is empty.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        crate::sha256::ct_eq(self.inner.as_bytes(), other.inner.as_bytes())
    }
}

impl Eq for SecretString {}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_MARKER)
    }
}

/// Validates a secret identifier (`1..=MAX_SECRET_NAME_BYTES`, ASCII `[A-Za-z_][A-Za-z0-9_]*`).
pub fn validate_secret_name(name: &str) -> Result<(), EngineError> {
    if name.is_empty() || name.len() > MAX_SECRET_NAME_BYTES {
        return Err(EngineError::new(format!(
            "Invalid secret name {name:?}: expected 1..={MAX_SECRET_NAME_BYTES} bytes"
        )));
    }
    let Some((&first, rest)) = name.as_bytes().split_first() else {
        return Err(EngineError::new(format!(
            "Invalid secret name {name:?}: expected 1..={MAX_SECRET_NAME_BYTES} bytes"
        )));
    };
    let first_ok = first.is_ascii_alphabetic() || first == b'_';
    let rest_ok = rest.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if !first_ok || !rest_ok {
        return Err(EngineError::new(format!(
            "Invalid secret name {name:?}: expected ASCII identifier [A-Za-z_][A-Za-z0-9_]*"
        )));
    }
    Ok(())
}

/// Validates a secret value size (`<= MAX_SECRET_VALUE_BYTES`, no NUL bytes).
pub fn validate_secret_value(value: &str) -> Result<(), EngineError> {
    if value.len() > MAX_SECRET_VALUE_BYTES {
        return Err(EngineError::new(format!(
            "Secret value exceeds maximum of {} KiB",
            MAX_SECRET_VALUE_BYTES / 1024
        )));
    }
    if value.as_bytes().contains(&0) {
        return Err(EngineError::new("Secret value must not contain NUL bytes"));
    }
    Ok(())
}

/// Name-only audit entry recording that a job resolved a declared secret from a provider.
///
/// Secret values are intentionally absent from this struct and never persisted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretAuditRecord {
    /// Job identifier that requested the secret.
    pub job_id: String,
    /// Declared secret name accessed by the job.
    pub secret_name: String,
    /// Provider name that supplied the secret (e.g., `"vault"`, `"env"`, `"adapter"`).
    pub provider: String,
    /// UNIX timestamp in milliseconds when the secret was resolved.
    pub accessed_at_ms: u64,
}

/// Layer 1 secret retrieval contract implemented by allowlisted environment providers,
/// encrypted local vaults (`kat0-pipeline-store`), and external secret adapters.
pub trait SecretProvider: Send + Sync {
    /// Human-readable provider identifier recorded in [`SecretAuditRecord`].
    fn provider_name(&self) -> &'static str;

    /// Fetches a secret by validated name, returning `Ok(None)` when not present in this provider.
    fn get_secret(&self, name: &str) -> Result<Option<SecretString>, EngineError>;

    /// Lists secret *names* available in this provider (never values).
    fn list_names(&self) -> Result<Vec<String>, EngineError>;
}

/// Pure in-memory [`SecretProvider`] for deterministic tests and embedded callers.
#[derive(Clone, Default)]
pub struct MemorySecretProvider {
    entries: BTreeMap<String, SecretString>,
}

impl fmt::Debug for MemorySecretProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemorySecretProvider")
            .field("count", &self.entries.len())
            .finish()
    }
}

impl MemorySecretProvider {
    /// Creates an empty in-memory secret provider.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a validated `(name, value)` pair into the provider.
    pub fn insert(
        &mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<(), EngineError> {
        let name = name.into();
        let value = value.into();
        validate_secret_name(&name)?;
        validate_secret_value(&value)?;
        self.entries.insert(name, SecretString::new(value));
        Ok(())
    }
}

impl SecretProvider for MemorySecretProvider {
    fn provider_name(&self) -> &'static str {
        "memory"
    }

    fn get_secret(&self, name: &str) -> Result<Option<SecretString>, EngineError> {
        validate_secret_name(name)?;
        Ok(self.entries.get(name).cloned())
    }

    fn list_names(&self) -> Result<Vec<String>, EngineError> {
        Ok(self.entries.keys().cloned().collect())
    }
}

/// Resolves **only** the `declared_secrets` explicitly listed for `job_id`, returning their
/// [`SecretString`] values and name-only [`SecretAuditRecord`] entries.
pub fn resolve_job_secrets(
    provider: &dyn SecretProvider,
    job_id: &str,
    declared_secrets: &BTreeSet<String>,
    accessed_at_ms: u64,
) -> Result<(BTreeMap<String, SecretString>, Vec<SecretAuditRecord>), EngineError> {
    if declared_secrets.len() > MAX_WORKFLOW_SECRETS {
        return Err(EngineError::new(format!(
            "Job {job_id:?} exceeds maximum of {MAX_WORKFLOW_SECRETS} declared secrets"
        )));
    }
    let mut resolved = BTreeMap::new();
    let mut audits = Vec::new();
    for name in declared_secrets {
        validate_secret_name(name)?;
        if let Some(secret) = provider.get_secret(name)? {
            audits.push(SecretAuditRecord {
                job_id: job_id.to_owned(),
                secret_name: name.clone(),
                provider: provider.provider_name().to_owned(),
                accessed_at_ms,
            });
            resolved.insert(name.clone(), secret);
        }
    }
    Ok((resolved, audits))
}

/// Longest-first secret scrubber shared across Layer 1, Layer 2, and Layer 3 with opaque `Debug`.
#[derive(Clone, Default)]
pub struct SecretRedactor {
    secrets: Vec<SecretString>,
}

impl fmt::Debug for SecretRedactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretRedactor")
            .field("registered_secrets", &self.secrets.len())
            .finish()
    }
}

impl SecretRedactor {
    /// Creates an empty redactor.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a non-empty [`SecretString`] to be masked longest-first.
    pub fn register(&mut self, secret: &SecretString) {
        if secret.is_empty() {
            return;
        }
        if self.secrets.iter().any(|existing| existing == secret) {
            return;
        }
        self.secrets.push(secret.clone());
        // Sort descending by byte length so compound tokens are masked before substrings.
        self.secrets
            .sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    }

    /// Returns `true` when no secrets are registered.
    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty()
    }

    /// Returns the number of registered secrets.
    pub fn len(&self) -> usize {
        self.secrets.len()
    }

    /// Returns the UTF-8 byte length of the longest registered secret, or `0` when empty.
    pub fn max_secret_len(&self) -> usize {
        self.secrets.first().map_or(0, SecretString::len)
    }

    /// Replaces every registered secret occurrence in `text` with [`REDACTED_MARKER`], returning
    /// [`Cow::Borrowed`] with zero heap allocation when no registered secret matches.
    pub fn redact_cow<'a>(&self, text: &'a str) -> Cow<'a, str> {
        if self.secrets.is_empty() || text.is_empty() {
            return Cow::Borrowed(text);
        }
        let mut scrubbed: Cow<'a, str> = Cow::Borrowed(text);
        for secret in &self.secrets {
            let needle = secret.expose_secret();
            if !needle.is_empty() && scrubbed.contains(needle) {
                scrubbed = Cow::Owned(scrubbed.replace(needle, REDACTED_MARKER));
            }
        }
        scrubbed
    }

    /// Replaces every registered secret occurrence in `text` with [`REDACTED_MARKER`].
    pub fn redact(&self, text: &str) -> String {
        self.redact_cow(text).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_has_opaque_formatting_and_constant_time_equality() {
        let secret = SecretString::new("super-secret-token-999");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert_eq!(format!("{secret:?}"), "SecretString([REDACTED])");
        assert!(!format!("{secret:?}").contains("super-secret"));
        assert_eq!(secret.expose_secret(), "super-secret-token-999");
        assert_eq!(secret, SecretString::new("super-secret-token-999"));
        assert_ne!(secret, SecretString::new("other"));
    }

    #[test]
    fn validates_secret_names_values_least_privilege_and_longest_first_redaction() {
        validate_secret_name("API_TOKEN_1").unwrap();
        validate_secret_name("_PRIVATE").unwrap();
        assert!(validate_secret_name("").is_err());
        assert!(validate_secret_name("1INVALID").is_err());
        assert!(validate_secret_name("HAS-DASH").is_err());
        assert!(validate_secret_value("has\0nul").is_err());

        let mut provider = MemorySecretProvider::new();
        provider.insert("DB_PASS", "s3cr3t").unwrap();
        provider
            .insert("DB_URL", "postgres://user:s3cr3t@host/db")
            .unwrap();
        provider.insert("UNDECLARED", "must-not-leak").unwrap();

        let declared = BTreeSet::from(["DB_PASS".to_owned(), "DB_URL".to_owned()]);
        let (resolved, audits) = resolve_job_secrets(&provider, "migrate", &declared, 42).unwrap();
        assert_eq!(resolved.len(), 2);
        assert!(!resolved.contains_key("UNDECLARED"));
        assert_eq!(audits.len(), 2);
        assert!(audits.iter().all(|a| a.provider == "memory"));

        let mut redactor = SecretRedactor::new();
        for secret in resolved.values() {
            redactor.register(secret);
        }
        let scrubbed =
            redactor.redact("Failed connecting to postgres://user:s3cr3t@host/db (pw=s3cr3t)");
        assert_eq!(scrubbed, "Failed connecting to [REDACTED] (pw=[REDACTED])");
        assert!(!scrubbed.contains("s3cr3t"));
        assert!(!format!("{redactor:?}").contains("s3cr3t"));
        assert_eq!(redactor.len(), 2);

        // Zero-allocation borrowed fast path when no registered secret matches.
        let clean = redactor.redact_cow("clean diagnostic line");
        assert!(matches!(clean, Cow::Borrowed("clean diagnostic line")));
        let masked = redactor.redact_cow("token=s3cr3t");
        assert!(matches!(masked, Cow::Owned(_)));
        assert_eq!(masked, "token=[REDACTED]");
    }
}
