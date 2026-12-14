// SPDX-License-Identifier: AGPL-3.0-only

//! Local filesystem content-addressed artifact store (`LocalCasStore`).

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use kat0_pipeline_engine::sha256;
use kat0_pipeline_engine::{
    ArtifactDescriptor, ArtifactPutRequest, ArtifactQuota, ArtifactStore, EngineError,
    validate_artifact_name, validate_safe_rel_path,
};
use kat0_pipeline_protocol::limits::MAX_ID_BYTES;
use serde::{Deserialize, Serialize};

mod blob;
mod manifest;
mod prune;
mod workspace;

#[cfg(test)]
#[path = "../cas_tests.rs"]
mod tests;

/// Current schema version for per-run artifact index manifests (`runs/<run_id>/index.json`).
pub const RUN_ARTIFACTS_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Combined intra-process mutex + cross-process advisory file lock guard for [`LocalCasStore`].
///
/// Field declaration order ensures LIFO unlock: `_file_lock` releases `.cas.lock` before
/// `_mem_lock` releases the in-process mutex.
struct CasLockGuard<'a> {
    _file_lock: crate::fs_util::FileLockGuard,
    _mem_lock: MutexGuard<'a, ()>,
}

/// On-disk per-run manifest mapping logical `(job_id, name)` entries to SHA-256 blobs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RunArtifactsManifest {
    /// Must equal [`RUN_ARTIFACTS_MANIFEST_SCHEMA_VERSION`].
    pub(crate) schema_version: u32,
    /// Run identifier owning these artifacts.
    pub(crate) run_id: String,
    /// Uploaded artifacts recorded for this run.
    #[serde(default)]
    pub(crate) artifacts: Vec<ArtifactDescriptor>,
}

/// Content-addressed local artifact store implementing [`ArtifactStore`].
#[derive(Debug)]
pub struct LocalCasStore {
    root: PathBuf,
    quota: ArtifactQuota,
    lock: Mutex<()>,
}

impl LocalCasStore {
    /// Opens or initializes a local CAS store at `root` enforcing `quota`.
    pub fn open(root: impl Into<PathBuf>, quota: ArtifactQuota) -> Result<Self, EngineError> {
        let root = root.into();
        crate::fs_util::create_dir_all_restricted(&root, "CAS")?;
        crate::fs_util::create_dir_all_restricted(&root.join("blobs"), "CAS")?;
        crate::fs_util::create_dir_all_restricted(&root.join("runs"), "CAS")?;
        Ok(Self {
            root,
            quota,
            lock: Mutex::new(()),
        })
    }

    /// Returns the root directory of this store.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the configured [`ArtifactQuota`].
    pub fn quota(&self) -> ArtifactQuota {
        self.quota
    }

    /// Finds a specific artifact uploaded by `(run_id, job_id, name)`.
    pub fn find_artifact(
        &self,
        run_id: &str,
        job_id: &str,
        name: &str,
    ) -> Result<Option<ArtifactDescriptor>, EngineError> {
        validate_identifier(run_id, "run_id")?;
        validate_identifier(job_id, "job_id")?;
        validate_artifact_name(name)?;
        let entries = self.list_run_artifacts(run_id)?;
        Ok(entries
            .into_iter()
            .find(|desc| desc.job_id == job_id && desc.name == name))
    }

    fn lock_path(&self) -> PathBuf {
        self.root.join(".cas.lock")
    }

    fn lock_exclusive(&self) -> Result<CasLockGuard<'_>, EngineError> {
        let _mem_lock = self
            .lock
            .lock()
            .map_err(|_| EngineError::new("Artifact store lock poisoned"))?;
        let _file_lock = crate::fs_util::FileLockGuard::lock_exclusive(&self.lock_path(), "CAS")?;
        Ok(CasLockGuard {
            _file_lock,
            _mem_lock,
        })
    }

    fn lock_shared(&self) -> Result<CasLockGuard<'_>, EngineError> {
        let _mem_lock = self
            .lock
            .lock()
            .map_err(|_| EngineError::new("Artifact store lock poisoned"))?;
        let _file_lock = crate::fs_util::FileLockGuard::lock_shared(&self.lock_path(), "CAS")?;
        Ok(CasLockGuard {
            _file_lock,
            _mem_lock,
        })
    }

    fn blob_path(&self, sha256_hex: &str) -> PathBuf {
        let bucket = sha256_hex.get(..2).unwrap_or(sha256_hex);
        self.root.join("blobs").join(bucket).join(sha256_hex)
    }

    fn run_dir(&self, run_id: &str) -> PathBuf {
        self.root.join("runs").join(run_id)
    }

    fn run_manifest_path(&self, run_id: &str) -> PathBuf {
        self.run_dir(run_id).join("index.json")
    }
}

impl ArtifactStore for LocalCasStore {
    fn put_bytes(
        &self,
        request: ArtifactPutRequest<'_>,
        bytes: &[u8],
    ) -> Result<ArtifactDescriptor, EngineError> {
        validate_put_request(&request)?;
        let size_bytes = bytes.len() as u64;
        if size_bytes > self.quota.max_artifact_bytes {
            return Err(EngineError::new(format!(
                "Artifact {:?} ({size_bytes} bytes) exceeds maximum single-artifact quota ({} bytes)",
                request.name, self.quota.max_artifact_bytes
            )));
        }

        let digest = sha256::hex_prefix(bytes, 32);
        let descriptor = build_descriptor(&request, digest.clone(), size_bytes);

        let _guard = self.lock_exclusive()?;
        let manifest =
            self.prepare_manifest_with_descriptor(request.run_id, request.job_id, &descriptor)?;
        self.write_blob_if_absent(&digest, bytes)?;
        self.write_manifest_locked(&manifest)?;
        Ok(descriptor)
    }

    fn get_bytes(&self, sha256_hex: &str) -> Result<Vec<u8>, EngineError> {
        self.read_verified_blob_bytes(sha256_hex)
    }

    fn list_run_artifacts(&self, run_id: &str) -> Result<Vec<ArtifactDescriptor>, EngineError> {
        validate_identifier(run_id, "run_id")?;
        let _guard = self.lock_shared()?;
        Ok(self.read_manifest_locked(run_id)?.artifacts)
    }

    fn prune_expired(&self, now_ms: u64) -> Result<usize, EngineError> {
        self.prune_expired_impl(now_ms)
    }
}

fn validate_put_request(request: &ArtifactPutRequest<'_>) -> Result<(), EngineError> {
    validate_identifier(request.run_id, "run_id")?;
    validate_identifier(request.job_id, "job_id")?;
    validate_artifact_name(request.name)?;
    validate_safe_rel_path(request.original_rel_path, "artifact upload path")
}

fn build_descriptor(
    request: &ArtifactPutRequest<'_>,
    sha256: String,
    size_bytes: u64,
) -> ArtifactDescriptor {
    ArtifactDescriptor {
        name: request.name.to_owned(),
        sha256,
        size_bytes,
        original_rel_path: request.original_rel_path.to_owned(),
        job_id: request.job_id.to_owned(),
        created_at_ms: request.created_at_ms,
        ttl_secs: request.ttl_secs,
    }
}

fn validate_identifier(value: &str, label: &str) -> Result<(), EngineError> {
    let valid_chars = value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    if value.is_empty() || value.len() > MAX_ID_BYTES || !valid_chars {
        return Err(EngineError::new(format!(
            "Invalid {label} {value:?}: expected 1..={MAX_ID_BYTES} ASCII [A-Za-z0-9_-]"
        )));
    }
    Ok(())
}
