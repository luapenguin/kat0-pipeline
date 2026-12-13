// SPDX-License-Identifier: AGPL-3.0-only

//! Local filesystem content-addressed artifact store (`LocalCasStore`).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use kat0_pipeline_engine::sha256::{self, Sha256};
use kat0_pipeline_engine::{
    ArtifactDescriptor, ArtifactPutRequest, ArtifactQuota, ArtifactStore, EngineError,
    validate_artifact_name, validate_safe_rel_path, validate_sha256_hex,
};
use kat0_pipeline_protocol::limits::MAX_ID_BYTES;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

/// Current schema version for per-run artifact index manifests (`runs/<run_id>/index.json`).
pub const RUN_ARTIFACTS_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Maximum serialized size of a single run manifest file (1 MiB).
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
/// Fixed buffer size (64 KiB) for streaming SHA-256 hashing during CAS upload/download.
const CAS_STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// On-disk per-run manifest mapping logical `(job_id, name)` entries to SHA-256 blobs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunArtifactsManifest {
    /// Must equal [`RUN_ARTIFACTS_MANIFEST_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Run identifier owning these artifacts.
    pub run_id: String,
    /// Uploaded artifacts recorded for this run.
    #[serde(default)]
    pub artifacts: Vec<ArtifactDescriptor>,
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
        create_dir_private(&root)?;
        create_dir_private(&root.join("blobs"))?;
        create_dir_private(&root.join("runs"))?;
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

    /// Streams a regular file from `workspace_root / request.original_rel_path` in fixed 64 KiB
    /// chunks after rejecting path traversal and symlinks, hashing while staging to disk before
    /// publishing content-addressed into the CAS ($O(1)$ RAM).
    pub fn upload_from_workspace(
        &self,
        request: ArtifactPutRequest<'_>,
        workspace_root: &Path,
    ) -> Result<ArtifactDescriptor, EngineError> {
        let ArtifactPutRequest {
            run_id,
            job_id,
            name,
            original_rel_path,
            created_at_ms,
            ttl_secs,
        } = request;
        validate_identifier(run_id, "run_id")?;
        validate_identifier(job_id, "job_id")?;
        validate_artifact_name(name)?;
        validate_safe_rel_path(original_rel_path, "artifact upload path")?;

        let target = resolve_no_symlink_inside_workspace(workspace_root, original_rel_path, true)?;
        let meta = fs::symlink_metadata(&target).map_err(|err| {
            EngineError::new(format!(
                "Failed to inspect artifact source {original_rel_path:?}: {err}"
            ))
        })?;
        if !meta.file_type().is_file() {
            return Err(EngineError::new(format!(
                "Artifact source {original_rel_path:?} must be a regular file"
            )));
        }
        if meta.len() > self.quota.max_artifact_bytes {
            return Err(EngineError::new(format!(
                "Artifact {name:?} ({} bytes) exceeds maximum single-artifact quota ({} bytes)",
                meta.len(),
                self.quota.max_artifact_bytes
            )));
        }

        let mut src = fs::File::open(&target).map_err(|err| {
            EngineError::new(format!(
                "Failed to open artifact source {original_rel_path:?}: {err}"
            ))
        })?;
        let blobs_root = self.root.join("blobs");
        create_dir_private(&blobs_root)?;
        let (staged, digest_bytes, size_bytes) = stream_hash_to_staged_file(
            &mut src,
            &blobs_root,
            ".blob-",
            self.quota.max_artifact_bytes,
            name,
        )?;
        let digest = encode_sha256_hex(&digest_bytes);
        let descriptor = ArtifactDescriptor {
            name: name.to_owned(),
            sha256: digest.clone(),
            size_bytes,
            original_rel_path: original_rel_path.to_owned(),
            job_id: job_id.to_owned(),
            created_at_ms,
            ttl_secs,
        };

        let _guard = self
            .lock
            .lock()
            .map_err(|_| EngineError::new("Artifact store lock poisoned"))?;
        let manifest = self.prepare_manifest_with_descriptor(run_id, job_id, &descriptor)?;
        self.persist_staged_blob_if_absent(&digest, staged)?;
        self.write_manifest_locked(&manifest)?;
        Ok(descriptor)
    }

    /// Streams and SHA-256-verifies `descriptor` into `workspace_root / target_rel_path` in fixed
    /// 64 KiB chunks ($O(1)$ RAM), rejecting path traversal, symlinks, integrity mismatches, and
    /// conflicting overwrites. Bytes are staged, flushed, and SHA-256 verified **before**
    /// publishing via `persist_noclobber`.
    ///
    /// If the destination file already exists with the exact expected SHA-256 digest (for example,
    /// on an idempotent job retry), it is preserved without clobbering.
    pub fn download_to_workspace(
        &self,
        descriptor: &ArtifactDescriptor,
        workspace_root: &Path,
        target_rel_path: &str,
    ) -> Result<PathBuf, EngineError> {
        validate_safe_rel_path(target_rel_path, "artifact download target path")?;
        validate_sha256_hex(&descriptor.sha256)?;

        let blob_path = self.blob_path(&descriptor.sha256);
        let blob_meta = fs::symlink_metadata(&blob_path).map_err(|err| {
            EngineError::new(format!(
                "Artifact blob {} not accessible: {err}",
                descriptor.sha256
            ))
        })?;
        if !blob_meta.file_type().is_file() {
            return Err(EngineError::new(format!(
                "Artifact blob {} is not a regular file",
                descriptor.sha256
            )));
        }
        let mut blob_file = fs::File::open(&blob_path).map_err(|err| {
            EngineError::new(format!(
                "Failed to open artifact blob {}: {err}",
                descriptor.sha256
            ))
        })?;

        let dest = resolve_no_symlink_inside_workspace(workspace_root, target_rel_path, false)?;
        let parent = dest.parent().ok_or_else(|| {
            EngineError::new(format!(
                "Artifact download target {target_rel_path:?} has no parent directory"
            ))
        })?;

        // Create missing intermediate directories safely inside workspace_root.
        create_rel_parents_no_symlink(workspace_root, target_rel_path)?;
        let canonical_root = fs::canonicalize(workspace_root).map_err(|err| {
            EngineError::new(format!("Failed to canonicalize workspace root: {err}"))
        })?;
        let canonical_parent = fs::canonicalize(parent).map_err(|err| {
            EngineError::new(format!(
                "Failed to canonicalize target directory for {target_rel_path:?}: {err}"
            ))
        })?;
        if !canonical_parent.starts_with(&canonical_root) {
            return Err(EngineError::new(format!(
                "Artifact download target {target_rel_path:?} escapes workspace root"
            )));
        }

        // Stream CAS blob to a temporary staging file in `parent`, sync, and verify SHA-256
        // BEFORE publishing or accepting an existing destination.
        let (staged, actual_bytes, _size) = stream_hash_to_staged_file(
            &mut blob_file,
            parent,
            ".artifact-",
            self.quota.max_artifact_bytes,
            &descriptor.name,
        )?;
        let actual_hex = encode_sha256_hex(&actual_bytes);
        if actual_hex != descriptor.sha256 {
            return Err(EngineError::new(format!(
                "Artifact blob integrity mismatch for {} (computed {actual_hex})",
                descriptor.sha256
            )));
        }

        // Check if destination already exists: reject symlinks/dirs or conflicting contents.
        match fs::symlink_metadata(&dest) {
            Ok(existing) => {
                if !existing.file_type().is_file() {
                    return Err(EngineError::new(format!(
                        "Artifact download target {target_rel_path:?} already exists and is not a regular file"
                    )));
                }
                let existing_sha = sha256_file_bounded(&dest, self.quota.max_artifact_bytes)?;
                if existing_sha == descriptor.sha256 {
                    return Ok(dest);
                }
                return Err(EngineError::new(format!(
                    "Refusing to clobber existing file at {target_rel_path:?} with different contents"
                )));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(EngineError::new(format!(
                    "Failed to inspect artifact download target {target_rel_path:?}: {err}"
                )));
            }
        }

        staged.persist_noclobber(&dest).map_err(|err| {
            EngineError::new(format!(
                "Failed to persist staged file to {}: {}",
                dest.display(),
                err.error
            ))
        })?;
        Ok(dest)
    }

    /// Opens a content-addressed blob after rejecting symlinks and non-regular files, verifies its
    /// SHA-256 digest in 64 KiB streaming chunks up to the store's single-artifact quota, and
    /// rewinds the **same open file descriptor** to offset 0 for streaming reads without
    /// re-opening the path.
    pub fn open_verified_blob(&self, sha256_hex: &str) -> Result<(fs::File, u64), EngineError> {
        validate_sha256_hex(sha256_hex)?;
        let path = self.blob_path(sha256_hex);
        let meta = fs::symlink_metadata(&path).map_err(|err| {
            EngineError::new(format!("Artifact blob {sha256_hex} not accessible: {err}"))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(EngineError::new(format!(
                "Artifact blob {sha256_hex} is not a regular file"
            )));
        }
        let mut file = fs::File::open(&path).map_err(|err| {
            EngineError::new(format!("Failed to open artifact blob {sha256_hex}: {err}"))
        })?;
        let opened_meta = file.metadata().map_err(|err| {
            EngineError::new(format!(
                "Failed to inspect open artifact blob {sha256_hex}: {err}"
            ))
        })?;
        if !opened_meta.is_file() {
            return Err(EngineError::new(format!(
                "Artifact blob {sha256_hex} is not a regular file"
            )));
        }
        let (actual, size_bytes) = hash_open_file_bounded(
            &mut file,
            &path.display().to_string(),
            self.quota.max_artifact_bytes,
        )?;
        if actual != sha256_hex {
            return Err(EngineError::new(format!(
                "Artifact blob integrity mismatch for {sha256_hex} (computed {actual})"
            )));
        }
        file.seek(SeekFrom::Start(0)).map_err(|err| {
            EngineError::new(format!(
                "Failed to rewind verified artifact blob {sha256_hex}: {err}"
            ))
        })?;
        Ok((file, size_bytes))
    }

    fn blob_path(&self, sha256_hex: &str) -> PathBuf {
        self.root
            .join("blobs")
            .join(&sha256_hex[..2])
            .join(sha256_hex)
    }

    fn run_dir(&self, run_id: &str) -> PathBuf {
        self.root.join("runs").join(run_id)
    }

    fn run_manifest_path(&self, run_id: &str) -> PathBuf {
        self.run_dir(run_id).join("index.json")
    }

    fn read_manifest_locked(&self, run_id: &str) -> Result<RunArtifactsManifest, EngineError> {
        let path = self.run_manifest_path(run_id);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(EngineError::new(format!(
                        "Run artifact manifest for {run_id:?} is not a regular file"
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(RunArtifactsManifest {
                    schema_version: RUN_ARTIFACTS_MANIFEST_SCHEMA_VERSION,
                    run_id: run_id.to_owned(),
                    artifacts: Vec::new(),
                });
            }
            Err(err) => {
                return Err(EngineError::new(format!(
                    "Failed to inspect run artifact manifest for {run_id:?}: {err}"
                )));
            }
        }

        let bytes = read_bounded_file(&path, MAX_MANIFEST_BYTES)?;
        let manifest: RunArtifactsManifest = serde_json::from_slice(&bytes).map_err(|err| {
            EngineError::new(format!(
                "Corrupt run artifact manifest for {run_id:?}: {err}"
            ))
        })?;
        if manifest.schema_version != RUN_ARTIFACTS_MANIFEST_SCHEMA_VERSION {
            return Err(EngineError::new(format!(
                "Unsupported run artifact manifest schema_version {}",
                manifest.schema_version
            )));
        }
        Ok(manifest)
    }

    fn write_manifest_locked(&self, manifest: &RunArtifactsManifest) -> Result<(), EngineError> {
        let dir = self.run_dir(&manifest.run_id);
        create_dir_private(&dir)?;
        let bytes = serde_json::to_vec_pretty(manifest).map_err(|err| {
            EngineError::new(format!("Failed to serialize run artifact manifest: {err}"))
        })?;
        let mut tmp = tempfile::Builder::new()
            .prefix(".index-")
            .tempfile_in(&dir)
            .map_err(|err| {
                EngineError::new(format!("Failed to stage run artifact manifest: {err}"))
            })?;
        tmp.write_all(&bytes).map_err(|err| {
            EngineError::new(format!("Failed to write run artifact manifest: {err}"))
        })?;
        tmp.as_file().sync_all().map_err(|err| {
            EngineError::new(format!("Failed to sync run artifact manifest: {err}"))
        })?;
        tmp.persist(self.run_manifest_path(&manifest.run_id))
            .map_err(|err| {
                EngineError::new(format!("Failed to persist run artifact manifest: {err}"))
            })?;
        Ok(())
    }

    fn prepare_manifest_with_descriptor(
        &self,
        run_id: &str,
        job_id: &str,
        descriptor: &ArtifactDescriptor,
    ) -> Result<RunArtifactsManifest, EngineError> {
        let mut manifest = self.read_manifest_locked(run_id)?;

        // Replace existing entry for the same `(job_id, name)` if re-uploaded on retry.
        manifest
            .artifacts
            .retain(|existing| !(existing.job_id == job_id && existing.name == descriptor.name));
        manifest.artifacts.push(descriptor.clone());

        let job_count = manifest
            .artifacts
            .iter()
            .filter(|entry| entry.job_id == job_id)
            .count();
        if job_count > self.quota.max_artifacts_per_job {
            return Err(EngineError::new(format!(
                "Job {job_id:?} exceeds maximum of {} artifacts",
                self.quota.max_artifacts_per_job
            )));
        }
        if manifest.artifacts.len() > self.quota.max_artifacts_per_run {
            return Err(EngineError::new(format!(
                "Run {run_id:?} exceeds maximum of {} artifacts",
                self.quota.max_artifacts_per_run
            )));
        }
        let total_run_bytes: u64 = manifest
            .artifacts
            .iter()
            .try_fold(0u64, |acc, entry| acc.checked_add(entry.size_bytes))
            .ok_or_else(|| EngineError::new("Run artifact byte total overflow"))?;
        if total_run_bytes > self.quota.max_run_bytes {
            return Err(EngineError::new(format!(
                "Run {run_id:?} total artifacts ({total_run_bytes} bytes) exceed run quota ({} bytes)",
                self.quota.max_run_bytes
            )));
        }
        Ok(manifest)
    }

    fn persist_staged_blob_if_absent(
        &self,
        digest: &str,
        staged: NamedTempFile,
    ) -> Result<(), EngineError> {
        let path = self.blob_path(digest);
        if let Some(parent) = path.parent() {
            create_dir_private(parent)?;
        }
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(EngineError::new(format!(
                        "CAS blob path for {digest} is not a regular file"
                    )));
                }
                return Ok(());
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(EngineError::new(format!(
                    "Failed to inspect CAS blob {digest}: {err}"
                )));
            }
        }
        match staged.persist_noclobber(&path) {
            Ok(_) => Ok(()),
            Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            Err(err) => Err(EngineError::new(format!(
                "Failed to persist staged CAS blob {digest}: {}",
                err.error
            ))),
        }
    }

    fn write_blob_if_absent(&self, digest: &str, bytes: &[u8]) -> Result<(), EngineError> {
        let path = self.blob_path(digest);
        if let Some(parent) = path.parent() {
            create_dir_private(parent)?;
        }
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(EngineError::new(format!(
                        "CAS blob path for {digest} is not a regular file"
                    )));
                }
                return Ok(());
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(EngineError::new(format!(
                    "Failed to inspect CAS blob {digest}: {err}"
                )));
            }
        }

        let parent = path
            .parent()
            .ok_or_else(|| EngineError::new("CAS blob path missing parent directory"))?;
        match stage_and_persist_noclobber(parent, &path, ".blob-", bytes) {
            Ok(()) => Ok(()),
            Err(err) if is_already_exists_error(&err) => Ok(()),
            Err(err) => Err(err),
        }
    }
}

impl ArtifactStore for LocalCasStore {
    fn put_bytes(
        &self,
        request: ArtifactPutRequest<'_>,
        bytes: &[u8],
    ) -> Result<ArtifactDescriptor, EngineError> {
        let ArtifactPutRequest {
            run_id,
            job_id,
            name,
            original_rel_path,
            created_at_ms,
            ttl_secs,
        } = request;
        validate_identifier(run_id, "run_id")?;
        validate_identifier(job_id, "job_id")?;
        validate_artifact_name(name)?;
        validate_safe_rel_path(original_rel_path, "artifact upload path")?;

        let size_bytes = bytes.len() as u64;
        if size_bytes > self.quota.max_artifact_bytes {
            return Err(EngineError::new(format!(
                "Artifact {name:?} ({size_bytes} bytes) exceeds maximum single-artifact quota ({} bytes)",
                self.quota.max_artifact_bytes
            )));
        }

        let digest = sha256::hex_prefix(bytes, 32);
        let descriptor = ArtifactDescriptor {
            name: name.to_owned(),
            sha256: digest.clone(),
            size_bytes,
            original_rel_path: original_rel_path.to_owned(),
            job_id: job_id.to_owned(),
            created_at_ms,
            ttl_secs,
        };

        let _guard = self
            .lock
            .lock()
            .map_err(|_| EngineError::new("Artifact store lock poisoned"))?;
        let manifest = self.prepare_manifest_with_descriptor(run_id, job_id, &descriptor)?;

        self.write_blob_if_absent(&digest, bytes)?;
        self.write_manifest_locked(&manifest)?;
        Ok(descriptor)
    }

    fn get_bytes(&self, sha256_hex: &str) -> Result<Vec<u8>, EngineError> {
        validate_sha256_hex(sha256_hex)?;
        let path = self.blob_path(sha256_hex);
        let meta = fs::symlink_metadata(&path).map_err(|err| {
            EngineError::new(format!("Artifact blob {sha256_hex} not accessible: {err}"))
        })?;
        if !meta.file_type().is_file() {
            return Err(EngineError::new(format!(
                "Artifact blob {sha256_hex} is not a regular file"
            )));
        }
        let bytes = read_bounded_file(&path, self.quota.max_artifact_bytes)?;
        let actual = sha256::hex_prefix(&bytes, 32);
        if actual != sha256_hex {
            return Err(EngineError::new(format!(
                "Artifact blob integrity mismatch for {sha256_hex} (computed {actual})"
            )));
        }
        Ok(bytes)
    }

    fn list_run_artifacts(&self, run_id: &str) -> Result<Vec<ArtifactDescriptor>, EngineError> {
        validate_identifier(run_id, "run_id")?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| EngineError::new("Artifact store lock poisoned"))?;
        Ok(self.read_manifest_locked(run_id)?.artifacts)
    }

    fn prune_expired(&self, now_ms: u64) -> Result<usize, EngineError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| EngineError::new("Artifact store lock poisoned"))?;
        let runs_dir = self.root.join("runs");
        let mut live_digests = BTreeSet::new();

        if runs_dir.exists() {
            for entry in fs::read_dir(&runs_dir).map_err(|err| {
                EngineError::new(format!("Failed to list artifact runs directory: {err}"))
            })? {
                let entry = entry.map_err(|err| {
                    EngineError::new(format!("Failed to read artifact run entry: {err}"))
                })?;
                let file_type = entry.file_type().map_err(|err| {
                    EngineError::new(format!("Failed to inspect artifact run entry: {err}"))
                })?;
                if !file_type.is_dir() {
                    continue;
                }
                let Some(run_id) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if validate_identifier(&run_id, "run_id").is_err() {
                    continue;
                }
                let mut manifest = self.read_manifest_locked(&run_id)?;
                let before = manifest.artifacts.len();
                manifest.artifacts.retain(|desc| !desc.is_expired(now_ms));
                for desc in &manifest.artifacts {
                    live_digests.insert(desc.sha256.clone());
                }
                if manifest.artifacts.is_empty() {
                    let _ = fs::remove_dir_all(self.run_dir(&run_id));
                } else if manifest.artifacts.len() != before {
                    self.write_manifest_locked(&manifest)?;
                }
            }
        }

        let blobs_dir = self.root.join("blobs");
        let mut removed_blobs = 0usize;
        if blobs_dir.exists() {
            for bucket in fs::read_dir(&blobs_dir).map_err(|err| {
                EngineError::new(format!("Failed to list CAS blob buckets: {err}"))
            })? {
                let bucket = bucket.map_err(|err| {
                    EngineError::new(format!("Failed to read CAS blob bucket: {err}"))
                })?;
                let bucket_type = bucket.file_type().map_err(|err| {
                    EngineError::new(format!("Failed to inspect CAS blob bucket: {err}"))
                })?;
                if !bucket_type.is_dir() {
                    continue;
                }
                for blob in fs::read_dir(bucket.path()).map_err(|err| {
                    EngineError::new(format!("Failed to list CAS bucket entries: {err}"))
                })? {
                    let blob = blob.map_err(|err| {
                        EngineError::new(format!("Failed to read CAS blob entry: {err}"))
                    })?;
                    let blob_type = blob.file_type().map_err(|err| {
                        EngineError::new(format!("Failed to inspect CAS blob entry: {err}"))
                    })?;
                    if !blob_type.is_file() {
                        continue;
                    }
                    let name = blob.file_name();
                    let Some(digest) = name.to_str() else {
                        continue;
                    };
                    if validate_sha256_hex(digest).is_ok() && !live_digests.contains(digest) {
                        fs::remove_file(blob.path()).map_err(|err| {
                            EngineError::new(format!(
                                "Failed to remove unreferenced CAS blob {digest}: {err}"
                            ))
                        })?;
                        removed_blobs = removed_blobs.saturating_add(1);
                    }
                }
            }
        }

        Ok(removed_blobs)
    }
}

fn validate_identifier(value: &str, label: &str) -> Result<(), EngineError> {
    if value.is_empty()
        || value.len() > MAX_ID_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(EngineError::new(format!(
            "Invalid {label} {value:?}: expected 1..={MAX_ID_BYTES} ASCII [A-Za-z0-9_-]"
        )));
    }
    Ok(())
}

fn create_dir_private(path: &Path) -> Result<(), EngineError> {
    fs::create_dir_all(path).map_err(|err| {
        EngineError::new(format!(
            "Failed to create directory {}: {err}",
            path.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|err| {
            EngineError::new(format!(
                "Failed to enforce 0700 permissions on directory {}: {err}",
                path.display()
            ))
        })?;
    }
    Ok(())
}

fn encode_sha256_hex(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for &byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn sha256_file_bounded(path: &Path, max_bytes: u64) -> Result<String, EngineError> {
    let mut file = fs::File::open(path)
        .map_err(|err| EngineError::new(format!("Failed to open {}: {err}", path.display())))?;
    let (digest, _) = hash_open_file_bounded(&mut file, &path.display().to_string(), max_bytes)?;
    Ok(digest)
}

fn hash_open_file_bounded(
    file: &mut fs::File,
    label: &str,
    max_bytes: u64,
) -> Result<(String, u64), EngineError> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; CAS_STREAM_CHUNK_BYTES];
    let mut total: u64 = 0;
    loop {
        let read = file
            .read(&mut buf)
            .map_err(|err| EngineError::new(format!("Failed to read {label}: {err}")))?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > max_bytes {
            return Err(EngineError::new(format!(
                "File {label} exceeds maximum allowed size ({max_bytes} bytes)"
            )));
        }
        let Some(chunk) = buf.get(..read) else {
            return Err(EngineError::new(format!(
                "Read count {read} exceeded streaming buffer while hashing {label}"
            )));
        };
        hasher.update(chunk);
    }
    Ok((encode_sha256_hex(&hasher.finalize()), total))
}

fn stream_hash_to_staged_file(
    src: &mut fs::File,
    staging_dir: &Path,
    prefix: &str,
    max_bytes: u64,
    artifact_name: &str,
) -> Result<(NamedTempFile, [u8; 32], u64), EngineError> {
    let mut tmp: NamedTempFile = tempfile::Builder::new()
        .prefix(prefix)
        .tempfile_in(staging_dir)
        .map_err(|err| {
            EngineError::new(format!(
                "Failed to create temporary staging file in {}: {err}",
                staging_dir.display()
            ))
        })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; CAS_STREAM_CHUNK_BYTES];
    let mut total: u64 = 0;
    loop {
        let read = src.read(&mut buf).map_err(|err| {
            EngineError::new(format!(
                "Failed to read artifact {artifact_name:?} during streaming hash: {err}"
            ))
        })?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > max_bytes {
            return Err(EngineError::new(format!(
                "Artifact {artifact_name:?} exceeds maximum single-artifact quota ({max_bytes} bytes)"
            )));
        }
        let Some(chunk) = buf.get(..read) else {
            return Err(EngineError::new(format!(
                "Read count {read} exceeded streaming buffer for artifact {artifact_name:?}"
            )));
        };
        hasher.update(chunk);
        tmp.write_all(chunk).map_err(|err| {
            EngineError::new(format!(
                "Failed to write staged bytes for artifact {artifact_name:?}: {err}"
            ))
        })?;
    }
    tmp.as_file().sync_all().map_err(|err| {
        EngineError::new(format!(
            "Failed to sync staged file for artifact {artifact_name:?}: {err}"
        ))
    })?;
    Ok((tmp, hasher.finalize(), total))
}

fn read_bounded_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, EngineError> {
    let file = fs::File::open(path)
        .map_err(|err| EngineError::new(format!("Failed to open {}: {err}", path.display())))?;
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| EngineError::new(format!("Failed to read {}: {err}", path.display())))?;
    if bytes.len() as u64 > max_bytes {
        return Err(EngineError::new(format!(
            "File {} exceeds maximum allowed size ({max_bytes} bytes)",
            path.display()
        )));
    }
    Ok(bytes)
}

fn stage_and_persist_noclobber(
    parent_dir: &Path,
    dest: &Path,
    prefix: &str,
    bytes: &[u8],
) -> Result<(), EngineError> {
    let mut tmp: NamedTempFile = tempfile::Builder::new()
        .prefix(prefix)
        .tempfile_in(parent_dir)
        .map_err(|err| {
            EngineError::new(format!(
                "Failed to create temporary staging file in {}: {err}",
                parent_dir.display()
            ))
        })?;
    tmp.write_all(bytes)
        .map_err(|err| EngineError::new(format!("Failed to write staged bytes: {err}")))?;
    tmp.as_file()
        .sync_all()
        .map_err(|err| EngineError::new(format!("Failed to sync staged file: {err}")))?;
    tmp.persist_noclobber(dest).map_err(|err| {
        EngineError::new(format!(
            "Failed to persist staged file to {}: {}",
            dest.display(),
            err.error
        ))
    })?;
    Ok(())
}

fn is_already_exists_error(err: &EngineError) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("file exists") || msg.contains("already exists")
}

/// Walks every path component of `rel_path` relative to `workspace_root`, rejecting any symlink.
/// When `must_exist` is true, also verifies canonical containment inside `workspace_root`.
fn resolve_no_symlink_inside_workspace(
    workspace_root: &Path,
    rel_path: &str,
    must_exist: bool,
) -> Result<PathBuf, EngineError> {
    let canonical_root = fs::canonicalize(workspace_root).map_err(|err| {
        EngineError::new(format!(
            "Failed to canonicalize workspace root {}: {err}",
            workspace_root.display()
        ))
    })?;
    let mut current = canonical_root.clone();
    for segment in rel_path.split('/') {
        current.push(segment);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(EngineError::new(format!(
                        "Refusing to traverse symlink at {rel_path:?}"
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound && !must_exist => {}
            Err(err) => {
                return Err(EngineError::new(format!(
                    "Failed to inspect workspace path {rel_path:?}: {err}"
                )));
            }
        }
    }
    if must_exist {
        let canonical_target = fs::canonicalize(&current).map_err(|err| {
            EngineError::new(format!(
                "Failed to canonicalize workspace path {rel_path:?}: {err}"
            ))
        })?;
        if !canonical_target.starts_with(&canonical_root) {
            return Err(EngineError::new(format!(
                "Workspace path {rel_path:?} escapes workspace root"
            )));
        }
        Ok(canonical_target)
    } else {
        Ok(current)
    }
}

fn create_rel_parents_no_symlink(workspace_root: &Path, rel_path: &str) -> Result<(), EngineError> {
    let segments: Vec<&str> = rel_path.split('/').collect();
    let Some((_, parents)) = segments.split_last() else {
        return Ok(());
    };
    if parents.is_empty() {
        return Ok(());
    }
    let mut current = fs::canonicalize(workspace_root).map_err(|err| {
        EngineError::new(format!(
            "Failed to canonicalize workspace root {}: {err}",
            workspace_root.display()
        ))
    })?;
    for segment in parents {
        current.push(segment);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(EngineError::new(format!(
                        "Refusing to create directory through symlink or non-directory at {rel_path:?}"
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&current).map_err(|create_err| {
                    EngineError::new(format!(
                        "Failed to create directory {}: {create_err}",
                        current.display()
                    ))
                })?;
            }
            Err(err) => {
                return Err(EngineError::new(format!(
                    "Failed to inspect directory for {rel_path:?}: {err}"
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "cas_tests.rs"]
mod tests;
