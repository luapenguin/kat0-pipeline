// SPDX-License-Identifier: AGPL-3.0-only

//! Domain contracts, declarative handoff specs, and storage traits for pipeline artifacts.
//!
//! Security boundary:
//! - [`kat0_pipeline_protocol::model::Attachment`] remains strictly for offline-embeddable
//!   evidence under a safe MIME allowlist (`image/png`, `webp`, `jpeg`, `text/plain`, `application/json`).
//! - Pipeline **artifacts** (binaries, tarballs, `.zip` traces, HAR, coverage archives) are
//!   content-addressed by SHA-256 and managed via [`ArtifactStore`] (implemented locally by
//!   `kat0-pipeline-store` and extensible to remote S3/OCI backends in Etapa 6).

use kat0_pipeline_protocol::limits::{
    MAX_ARTIFACT_BYTES, MAX_ARTIFACT_NAME_BYTES, MAX_ARTIFACTS_PER_JOB, MAX_ARTIFACTS_PER_RUN,
    MAX_ID_BYTES, MAX_RUN_ARTIFACTS_BYTES, MAX_TITLE_BYTES,
};
use serde::{Deserialize, Serialize};

use crate::EngineError;

/// Declarative artifact upload rule on a workflow job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactUploadSpec {
    /// Unique artifact name within the job (`[A-Za-z0-9._-]`, `<= MAX_ARTIFACT_NAME_BYTES`).
    pub name: String,
    /// Safe relative POSIX file path inside the job/workspace directory.
    pub path: String,
    /// Optional retention window in days (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_days: Option<u32>,
}

/// Declarative artifact download rule consuming an artifact uploaded by an upstream `needs` job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactDownloadSpec {
    /// Upstream job ID (must be listed in `needs` or an expanded matrix member of a `needs` job).
    pub from_job: String,
    /// Artifact name published by `from_job`.
    pub name: String,
    /// Safe relative POSIX destination file path inside the consuming job's workspace.
    pub into: String,
}

/// Upload/download artifact handoff configuration attached to a [`crate::WorkflowJob`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobArtifactsSpec {
    /// Artifacts uploaded after this job's steps succeed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upload: Vec<ArtifactUploadSpec>,
    /// Artifacts downloaded from upstream `needs` jobs before this job's steps start.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub download: Vec<ArtifactDownloadSpec>,
}

impl JobArtifactsSpec {
    /// Validates all upload/download names, relative POSIX paths, and per-job quotas.
    pub fn validate(&self, job_id: &str) -> Result<(), EngineError> {
        if self.upload.len() > MAX_ARTIFACTS_PER_JOB {
            return Err(EngineError::new(format!(
                "Job {job_id:?} exceeds maximum of {MAX_ARTIFACTS_PER_JOB} artifact uploads"
            )));
        }
        if self.download.len() > MAX_ARTIFACTS_PER_JOB {
            return Err(EngineError::new(format!(
                "Job {job_id:?} exceeds maximum of {MAX_ARTIFACTS_PER_JOB} artifact downloads"
            )));
        }
        for up in &self.upload {
            validate_artifact_name(&up.name)?;
            validate_safe_rel_path(&up.path, "artifact upload path")?;
            if up.retention_days == Some(0) {
                return Err(EngineError::new(format!(
                    "Artifact {:?} on job {job_id:?} requires retention_days >= 1",
                    up.name
                )));
            }
        }
        for dl in &self.download {
            if dl.from_job.is_empty()
                || dl.from_job.len() > MAX_ID_BYTES
                || !dl
                    .from_job
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(EngineError::new(format!(
                    "Invalid artifact download from_job {:?} on job {job_id:?}",
                    dl.from_job
                )));
            }
            validate_artifact_name(&dl.name)?;
            validate_safe_rel_path(&dl.into, "artifact download target path")?;
        }
        Ok(())
    }
}

/// Content-addressed metadata record describing a stored pipeline artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactDescriptor {
    /// Logical artifact name.
    pub name: String,
    /// Lowercase 64-hex SHA-256 digest of the artifact payload.
    pub sha256: String,
    /// Payload size in bytes.
    pub size_bytes: u64,
    /// Original relative POSIX path from which the artifact was uploaded.
    pub original_rel_path: String,
    /// Producing job identifier.
    pub job_id: String,
    /// Creation timestamp in UNIX milliseconds.
    pub created_at_ms: u64,
    /// Optional time-to-live in seconds for retention pruning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
}

impl ArtifactDescriptor {
    /// Returns `true` when this artifact has a TTL that expired at or before `now_ms`.
    pub fn is_expired(&self, now_ms: u64) -> bool {
        let Some(ttl_secs) = self.ttl_secs else {
            return false;
        };
        let ttl_ms = ttl_secs.saturating_mul(1_000);
        self.created_at_ms.saturating_add(ttl_ms) <= now_ms
    }
}

/// Quotas enforced by [`ArtifactStore`] implementations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArtifactQuota {
    /// Maximum byte size allowed for a single artifact.
    pub max_artifact_bytes: u64,
    /// Maximum combined bytes allowed across all artifacts in one run.
    pub max_run_bytes: u64,
    /// Maximum number of artifacts uploaded by one job.
    pub max_artifacts_per_job: usize,
    /// Maximum total artifacts stored for one run.
    pub max_artifacts_per_run: usize,
}

impl Default for ArtifactQuota {
    fn default() -> Self {
        Self {
            max_artifact_bytes: MAX_ARTIFACT_BYTES,
            max_run_bytes: MAX_RUN_ARTIFACTS_BYTES,
            max_artifacts_per_job: MAX_ARTIFACTS_PER_JOB,
            max_artifacts_per_run: MAX_ARTIFACTS_PER_RUN,
        }
    }
}

/// Metadata identifying an artifact being stored in an [`ArtifactStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArtifactPutRequest<'a> {
    /// Run identifier owning the artifact.
    pub run_id: &'a str,
    /// Producing job identifier.
    pub job_id: &'a str,
    /// Logical artifact name (`[A-Za-z0-9._-]`, `<= MAX_ARTIFACT_NAME_BYTES`).
    pub name: &'a str,
    /// Original relative POSIX path inside the job workspace.
    pub original_rel_path: &'a str,
    /// Creation timestamp in UNIX milliseconds.
    pub created_at_ms: u64,
    /// Optional time-to-live in seconds for retention pruning.
    pub ttl_secs: Option<u64>,
}

/// Layer 1 storage abstraction for content-addressed pipeline artifacts (local CAS now,
/// S3/OCI backends in Etapa 6).
pub trait ArtifactStore: Send + Sync {
    /// Stores `bytes` under `request` enforcing quotas and returning a validated
    /// content-addressed [`ArtifactDescriptor`].
    fn put_bytes(
        &self,
        request: ArtifactPutRequest<'_>,
        bytes: &[u8],
    ) -> Result<ArtifactDescriptor, EngineError>;

    /// Reads and verifies the SHA-256 integrity of a stored artifact blob by digest.
    fn get_bytes(&self, sha256: &str) -> Result<Vec<u8>, EngineError>;

    /// Lists all artifacts recorded for `run_id`.
    fn list_run_artifacts(&self, run_id: &str) -> Result<Vec<ArtifactDescriptor>, EngineError>;

    /// Deletes expired artifacts as of `now_ms` and garbage-collects unreferenced blobs,
    /// returning the count of pruned blob files.
    fn prune_expired(&self, now_ms: u64) -> Result<usize, EngineError>;
}

/// Validates a logical artifact name (`1..=MAX_ARTIFACT_NAME_BYTES` ASCII `[A-Za-z0-9._-]`,
/// no leading `.` and no `..`).
pub fn validate_artifact_name(name: &str) -> Result<(), EngineError> {
    if name.is_empty()
        || name.len() > MAX_ARTIFACT_NAME_BYTES
        || name.starts_with('.')
        || name.contains("..")
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return Err(EngineError::new(format!(
            "Invalid artifact name {name:?}: expected 1..={MAX_ARTIFACT_NAME_BYTES} ASCII [A-Za-z0-9._-] without leading '.' or '..'"
        )));
    }
    Ok(())
}

/// Validates a safe relative POSIX path that cannot traverse outside its root directory.
pub fn validate_safe_rel_path(path: &str, label: &str) -> Result<(), EngineError> {
    if path.is_empty()
        || path.len() > MAX_TITLE_BYTES
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains(':')
        || path.chars().any(char::is_control)
    {
        return Err(EngineError::new(format!(
            "Invalid {label} {path:?}: must be a safe relative POSIX path"
        )));
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(EngineError::new(format!(
                "Invalid {label} {path:?}: path must not contain empty, '.', or '..' segments"
            )));
        }
    }
    Ok(())
}

/// Validates a 64-character lowercase hexadecimal SHA-256 digest string.
pub fn validate_sha256_hex(digest: &str) -> Result<(), EngineError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(EngineError::new(format!(
            "Invalid SHA-256 digest {digest:?}: expected 64 lowercase hexadecimal characters"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_artifact_names_paths_digests_and_expiration() {
        validate_artifact_name("build-linux_x86_64.tar.gz").unwrap();
        validate_safe_rel_path("dist/app.bin", "upload").unwrap();
        validate_sha256_hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
            .unwrap();

        for bad_name in ["", ".hidden", "../escape", "a/b", "with space", "a..b"] {
            assert!(
                validate_artifact_name(bad_name).is_err(),
                "accepted {bad_name}"
            );
        }
        for bad_path in [
            "",
            "/etc/passwd",
            "../secret",
            "a/../b",
            "./a",
            "a//b",
            r"a\b",
            "C:/win",
            "https://evil.test/x",
        ] {
            assert!(
                validate_safe_rel_path(bad_path, "test").is_err(),
                "accepted {bad_path}"
            );
        }
        for bad_sha in [
            "",
            "abc",
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        ] {
            assert!(validate_sha256_hex(bad_sha).is_err(), "accepted {bad_sha}");
        }

        let desc = ArtifactDescriptor {
            name: "trace.zip".into(),
            sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
            size_bytes: 128,
            original_rel_path: "traces/trace.zip".into(),
            job_id: "e2e".into(),
            created_at_ms: 10_000,
            ttl_secs: Some(60),
        };
        assert!(!desc.is_expired(69_999));
        assert!(desc.is_expired(70_000));
    }
}
