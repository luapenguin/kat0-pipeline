// SPDX-License-Identifier: AGPL-3.0-only

//! Core domain model for pipeline definitions, execution states, and snapshots.

mod attachment;
mod definition;
mod snapshot;
mod status;

#[cfg(test)]
mod tests;

pub use attachment::{
    Attachment, AttachmentRecord, DiagnosticHint, PREFLIGHT_SUMMARY_SCHEMA_VERSION,
    PreflightFailure, PreflightSummary,
};
pub use definition::{Case, Column, Definition, DefinitionError, Job, JobOrigin, Step};
pub(crate) use definition::{valid_id, valid_sha256_hex};
pub use snapshot::{AttemptRecord, CaseState, JobState, Row, RunSummary, Snapshot};
pub use status::{FailureKind, FailureOrigin, SkipReason, Status};
