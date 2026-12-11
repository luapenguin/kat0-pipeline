// SPDX-License-Identifier: AGPL-3.0-only

use serde::{Deserialize, Serialize};

use crate::{
    limits::{
        MAX_DIAGNOSTIC_CAUSE_BYTES, MAX_DIAGNOSTIC_FIX_BYTES, MAX_DIAGNOSTIC_RERUN_BYTES,
        MAX_DIAGNOSTIC_SUMMARY_BYTES, MAX_DIAGNOSTICS_PER_RUN, MAX_GIT_SHA_BYTES,
        MAX_PREFLIGHT_SUMMARY_FAILURES, MAX_SOURCE_FILE_BYTES, MAX_SUGGESTED_FIXES,
    },
    v2::WireError,
};

use super::{
    definition::valid_id,
    status::{FailureKind, FailureOrigin, Status},
};

/// Bounded metadata for an evidence attachment (such as a screenshot or visual diff)
/// associated with a job, case, or step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attachment {
    /// Display label rendered in the report UI.
    pub label: String,
    /// Allowlisted MIME type (e.g. `image/png`, `image/webp`, `image/jpeg`, `text/plain`, `application/json`).
    pub mime_type: String,
    /// Safe relative POSIX path without `..`, leading `/`, drive prefixes, or URL schemes.
    pub path: String,
}

/// Attachment entry bound to a specific job, optional case, and optional step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentRecord {
    /// Parent job identifier.
    pub job_id: String,
    /// Optional parent case identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,
    /// Optional step identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_id: Option<String>,
    /// Validated attachment metadata.
    pub attachment: Attachment,
}

/// Actionable, redacted diagnostic hint explaining a failure, its probable root cause, and fixes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticHint {
    /// Failing job identifier this diagnostic belongs to.
    pub job_id: String,
    /// Optional failing nested case identifier within `job_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,
    /// Optional failing step identifier within `job_id` (or `case_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_id: Option<String>,
    /// Stable machine-readable diagnostic rule code (ASCII `[A-Za-z0-9_-]`, `1..=MAX_ID_BYTES`).
    pub code: String,
    /// Root-cause / historical classification of the failure.
    pub origin: FailureOrigin,
    /// Concise one-line summary of what failed (`1..=MAX_DIAGNOSTIC_SUMMARY_BYTES`).
    pub summary: String,
    /// Probable root-cause explanation (`1..=MAX_DIAGNOSTIC_CAUSE_BYTES`).
    pub probable_cause: String,
    /// Bounded ordered list of concrete remediation steps (`<= MAX_SUGGESTED_FIXES`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggested_fixes: Vec<String>,
    /// Optional exact command to re-run the failing scope (`1..=MAX_DIAGNOSTIC_RERUN_BYTES`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rerun_command: Option<String>,
    /// Optional Git commit SHA of the most recent passing run for this item (`1..=MAX_GIT_SHA_BYTES` ASCII hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_passed_git_sha: Option<String>,
    /// Optional repository-relative POSIX source file where the failure originated (`1..=MAX_SOURCE_FILE_BYTES`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    /// Optional 1-based line number within [`Self::source_file`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_line: Option<u32>,
}

impl DiagnosticHint {
    /// Validates identifiers, UTF-8 byte ceilings, control characters, source location, and fix list bounds.
    pub fn validate(&self) -> Result<(), WireError> {
        if !valid_id(&self.job_id) {
            return Err(WireError::new(format!(
                "Invalid diagnostic job_id {:?}",
                self.job_id
            )));
        }
        if let Some(case_id) = &self.case_id
            && !valid_id(case_id)
        {
            return Err(WireError::new(format!(
                "Invalid diagnostic case_id {case_id:?}"
            )));
        }
        if let Some(step_id) = &self.step_id
            && !valid_id(step_id)
        {
            return Err(WireError::new(format!(
                "Invalid diagnostic step_id {step_id:?}"
            )));
        }
        if !valid_id(&self.code) {
            return Err(WireError::new(format!(
                "Invalid diagnostic code {:?}",
                self.code
            )));
        }
        validate_diagnostic_text("summary", &self.summary, MAX_DIAGNOSTIC_SUMMARY_BYTES)?;
        validate_diagnostic_text(
            "probable_cause",
            &self.probable_cause,
            MAX_DIAGNOSTIC_CAUSE_BYTES,
        )?;
        if self.suggested_fixes.len() > MAX_SUGGESTED_FIXES {
            return Err(WireError::new(format!(
                "Diagnostic exceeds maximum of {MAX_SUGGESTED_FIXES} suggested fixes"
            )));
        }
        for fix in &self.suggested_fixes {
            validate_diagnostic_text("suggested_fix", fix, MAX_DIAGNOSTIC_FIX_BYTES)?;
        }
        if let Some(cmd) = &self.rerun_command {
            validate_diagnostic_text("rerun_command", cmd, MAX_DIAGNOSTIC_RERUN_BYTES)?;
        }
        if let Some(sha) = &self.last_passed_git_sha {
            validate_diagnostic_git_sha(sha)?;
        }
        if let Some(path) = &self.source_file {
            validate_diagnostic_source_file(path)?;
        }
        if let Some(line) = self.source_line {
            if line == 0 {
                return Err(WireError::new("Diagnostic source_line must be at least 1"));
            }
            if self.source_file.is_none() {
                return Err(WireError::new(
                    "Diagnostic source_line requires source_file to be set",
                ));
            }
        }
        Ok(())
    }
}

fn validate_diagnostic_git_sha(sha: &str) -> Result<(), WireError> {
    if sha.is_empty()
        || sha.len() > MAX_GIT_SHA_BYTES
        || !sha.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(WireError::new(format!(
            "Diagnostic last_passed_git_sha must be 1..={MAX_GIT_SHA_BYTES} ASCII hex characters"
        )));
    }
    Ok(())
}

fn validate_diagnostic_source_file(path: &str) -> Result<(), WireError> {
    if path.is_empty()
        || path.len() > MAX_SOURCE_FILE_BYTES
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains(':')
        || path.chars().any(char::is_control)
    {
        return Err(WireError::new(format!(
            "Diagnostic source_file must be a safe relative POSIX path up to {MAX_SOURCE_FILE_BYTES} bytes"
        )));
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(WireError::new(
                "Diagnostic source_file must not contain empty, '.', or '..' segments",
            ));
        }
    }
    Ok(())
}

fn validate_diagnostic_text(field: &str, text: &str, max_bytes: usize) -> Result<(), WireError> {
    if text.trim().is_empty() {
        return Err(WireError::new(format!(
            "Diagnostic {field} must not be empty"
        )));
    }
    if text.len() > max_bytes {
        return Err(WireError::new(format!(
            "Diagnostic {field} exceeds maximum of {max_bytes} bytes"
        )));
    }
    if text.chars().any(char::is_control) {
        return Err(WireError::new(format!(
            "Diagnostic {field} must not contain control characters"
        )));
    }
    Ok(())
}

/// Current schema version for compact pre-flight JSON summaries (`--json`).
pub const PREFLIGHT_SUMMARY_SCHEMA_VERSION: u32 = 1;

/// Compact failure entry emitted inside [`PreflightSummary`] for humans and AI agents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreflightFailure {
    /// Failing job identifier.
    pub job_id: String,
    /// Display title of the failing job.
    pub job_title: String,
    /// Optional failing nested case identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,
    /// Optional display title of the failing nested case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_title: Option<String>,
    /// Optional failing step identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_id: Option<String>,
    /// Optional display title of the failing step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_title: Option<String>,
    /// Typed failure category.
    pub kind: FailureKind,
    /// Duration of the failing item in milliseconds, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

/// Compact, deterministic pre-flight JSON summary designed for local inner loops and AI agents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreflightSummary {
    /// Compact pre-flight summary schema version; must equal [`PREFLIGHT_SUMMARY_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Pipeline display title.
    pub title: String,
    /// Terminal run status.
    pub status: Status,
    /// Total elapsed wall-clock duration in milliseconds.
    pub elapsed_ms: u64,
    /// Total jobs in the pipeline definition.
    pub jobs_total: usize,
    /// Jobs that passed.
    pub jobs_passed: usize,
    /// Jobs that failed.
    pub jobs_failed: usize,
    /// Jobs that were skipped.
    pub jobs_skipped: usize,
    /// Jobs that were cancelled.
    pub jobs_cancelled: usize,
    /// Total test cases (or flat test jobs).
    pub cases_total: usize,
    /// Passing test cases.
    pub cases_passed: usize,
    /// Failing test cases.
    pub cases_failed: usize,
    /// Skipped test cases.
    pub cases_skipped: usize,
    /// Flaky test cases (passed after retry).
    pub cases_flaky: usize,
    /// Bounded list of failed jobs, cases, or steps (`<= MAX_PREFLIGHT_SUMMARY_FAILURES`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<PreflightFailure>,
    /// Count of additional failures omitted due to [`MAX_PREFLIGHT_SUMMARY_FAILURES`].
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub failures_truncated: usize,
    /// Bounded actionable diagnostics derived for failed items (`<= MAX_DIAGNOSTICS_PER_RUN`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<DiagnosticHint>,
    /// Exact command to re-run only failed/cancelled jobs when the run did not pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rerun_command: Option<String>,
    /// Path to the persisted `snapshot.json` artifact, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_path: Option<String>,
    /// Path to the persisted standalone offline `index.html` report, when generated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_path: Option<String>,
}

fn is_zero_usize(value: &usize) -> bool {
    *value == 0
}

impl PreflightSummary {
    /// Validates schema version and protocol bounds on this [`PreflightSummary`].
    pub fn validate(&self) -> Result<(), WireError> {
        if self.schema_version != PREFLIGHT_SUMMARY_SCHEMA_VERSION {
            return Err(WireError::new(format!(
                "Expected preflight summary schema_version {PREFLIGHT_SUMMARY_SCHEMA_VERSION}, got {}",
                self.schema_version
            )));
        }
        if self.failures.len() > MAX_PREFLIGHT_SUMMARY_FAILURES {
            return Err(WireError::new(format!(
                "Preflight summary exceeds maximum of {MAX_PREFLIGHT_SUMMARY_FAILURES} failures"
            )));
        }
        for failure in &self.failures {
            if !valid_id(&failure.job_id) {
                return Err(WireError::new(format!(
                    "Invalid failing job_id {:?} in preflight summary",
                    failure.job_id
                )));
            }
            if let Some(case_id) = &failure.case_id
                && !valid_id(case_id)
            {
                return Err(WireError::new(format!(
                    "Invalid failing case_id {case_id:?} in preflight summary"
                )));
            }
            if let Some(step_id) = &failure.step_id
                && !valid_id(step_id)
            {
                return Err(WireError::new(format!(
                    "Invalid failing step_id {step_id:?} in preflight summary"
                )));
            }
        }
        if self.diagnostics.len() > MAX_DIAGNOSTICS_PER_RUN {
            return Err(WireError::new(format!(
                "Preflight summary exceeds maximum of {MAX_DIAGNOSTICS_PER_RUN} diagnostics"
            )));
        }
        for hint in &self.diagnostics {
            hint.validate()?;
        }
        Ok(())
    }

    /// Parses and validates a [`PreflightSummary`] from JSON while enforcing `deny_unknown_fields`
    /// and [`MAX_PREFLIGHT_SUMMARY_FAILURES`].
    pub fn decode_json(bytes: &[u8]) -> Result<Self, WireError> {
        let summary: Self = serde_json::from_slice(bytes)?;
        summary.validate()?;
        Ok(summary)
    }

    /// Encodes this [`PreflightSummary`] as compact single-line JSON after validation.
    pub fn encode_json(&self) -> Result<String, WireError> {
        self.validate()?;
        Ok(serde_json::to_string(self)?)
    }
}
