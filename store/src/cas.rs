// SPDX-License-Identifier: AGPL-3.0-only

//! Local filesystem content-addressed artifact store (`LocalCasStore`).

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use kat0_pipeline_engine::sha256;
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

    /// Reads a regular file from `workspace_root / request.original_rel_path` after rejecting
    /// path traversal and symlinks, then stores it content-addressed in the CAS.
    pub fn upload_from_workspace(
        &self,
        request: ArtifactPutRequest<'_>,
        workspace_root: &Path,
    ) -> Result<ArtifactDescriptor, EngineError> {
        let rel_path = request.original_rel_path;
        validate_safe_rel_path(rel_path, "artifact upload path")?;
        let target = resolve_no_symlink_inside_workspace(workspace_root, rel_path, true)?;
        let meta = fs::symlink_metadata(&target).map_err(|err| {
            EngineError::new(format!(
                "Failed to inspect artifact source {rel_path:?}: {err}"
            ))
        })?;
        if !meta.file_type().is_file() {
            return Err(EngineError::new(format!(
                "Artifact source {rel_path:?} must be a regular file"
            )));
        }
        if meta.len() > self.quota.max_artifact_bytes {
            return Err(EngineError::new(format!(
                "Artifact {:?} ({} bytes) exceeds maximum single-artifact quota ({} bytes)",
                request.name,
                meta.len(),
                self.quota.max_artifact_bytes
            )));
        }

        let file = fs::File::open(&target).map_err(|err| {
            EngineError::new(format!(
                "Failed to open artifact source {rel_path:?}: {err}"
            ))
        })?;
        let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
        file.take(self.quota.max_artifact_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|err| {
                EngineError::new(format!(
                    "Failed to read artifact source {rel_path:?}: {err}"
                ))
            })?;
        if bytes.len() as u64 > self.quota.max_artifact_bytes {
            return Err(EngineError::new(format!(
                "Artifact {:?} exceeds maximum single-artifact quota ({} bytes)",
                request.name, self.quota.max_artifact_bytes
            )));
        }

        self.put_bytes(request, &bytes)
    }

    /// Downloads and SHA-256-verifies `descriptor` into `workspace_root / target_rel_path`,
    /// rejecting path traversal, symlinks, and conflicting overwrites.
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
        let bytes = self.get_bytes(&descriptor.sha256)?;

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

        // Check if destination already exists: reject symlinks/dirs or conflicting contents.
        match fs::symlink_metadata(&dest) {
            Ok(existing) => {
                if !existing.file_type().is_file() {
                    return Err(EngineError::new(format!(
                        "Artifact download target {target_rel_path:?} already exists and is not a regular file"
                    )));
                }
                let existing_bytes = read_bounded_file(&dest, self.quota.max_artifact_bytes)?;
                let existing_sha = sha256::hex_prefix(&existing_bytes, 32);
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

        stage_and_persist_noclobber(parent, &dest, ".artifact-", &bytes)?;
        Ok(dest)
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
        let mut manifest = self.read_manifest_locked(run_id)?;

        // Replace existing entry for the same `(job_id, name)` if re-uploaded on retry.
        manifest
            .artifacts
            .retain(|existing| !(existing.job_id == job_id && existing.name == name));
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
    if segments.len() <= 1 {
        return Ok(());
    }
    let mut current = fs::canonicalize(workspace_root).map_err(|err| {
        EngineError::new(format!(
            "Failed to canonicalize workspace root {}: {err}",
            workspace_root.display()
        ))
    })?;
    for segment in &segments[..segments.len() - 1] {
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
mod tests {
    use super::*;

    fn req<'a>(
        run_id: &'a str,
        job_id: &'a str,
        name: &'a str,
        original_rel_path: &'a str,
        created_at_ms: u64,
        ttl_secs: Option<u64>,
    ) -> ArtifactPutRequest<'a> {
        ArtifactPutRequest {
            run_id,
            job_id,
            name,
            original_rel_path,
            created_at_ms,
            ttl_secs,
        }
    }

    #[test]
    fn round_trips_deduplicates_and_verifies_sha256_integrity() {
        let store_dir = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let store = LocalCasStore::open(store_dir.path(), ArtifactQuota::default()).unwrap();

        fs::create_dir_all(workspace.path().join("dist")).unwrap();
        fs::write(workspace.path().join("dist/app.bin"), b"binary-payload-v1").unwrap();

        let desc1 = store
            .upload_from_workspace(
                req(
                    "run-1",
                    "build",
                    "app-bin",
                    "dist/app.bin",
                    10_000,
                    Some(3600),
                ),
                workspace.path(),
            )
            .unwrap();
        // Same payload uploaded from a second job deduplicates to the exact same blob.
        let desc2 = store
            .upload_from_workspace(
                req(
                    "run-1",
                    "package",
                    "app-copy",
                    "dist/app.bin",
                    10_500,
                    Some(3600),
                ),
                workspace.path(),
            )
            .unwrap();
        assert_eq!(desc1.sha256, desc2.sha256);
        assert_eq!(store.list_run_artifacts("run-1").unwrap().len(), 2);
        assert_eq!(
            store
                .find_artifact("run-1", "build", "app-bin")
                .unwrap()
                .unwrap(),
            desc1
        );

        let downloaded = store
            .download_to_workspace(&desc1, workspace.path(), "out/sub/app.bin")
            .unwrap();
        assert_eq!(fs::read(&downloaded).unwrap(), b"binary-payload-v1");

        // Idempotent retry download into the same destination succeeds when contents match.
        store
            .download_to_workspace(&desc1, workspace.path(), "out/sub/app.bin")
            .unwrap();

        // Conflicting destination file must NOT be clobbered.
        fs::write(workspace.path().join("out/sub/conflict.bin"), b"other").unwrap();
        assert!(
            store
                .download_to_workspace(&desc1, workspace.path(), "out/sub/conflict.bin")
                .is_err()
        );

        // Tampering with the CAS blob on disk is detected on read.
        let blob_path = store.blob_path(&desc1.sha256);
        fs::write(&blob_path, b"corrupted-bytes!!").unwrap();
        assert!(store.get_bytes(&desc1.sha256).is_err());
    }

    #[test]
    fn enforces_artifact_and_run_quotas() {
        let store_dir = tempfile::tempdir().unwrap();
        let quota = ArtifactQuota {
            max_artifact_bytes: 8,
            max_run_bytes: 12,
            max_artifacts_per_job: 2,
            max_artifacts_per_run: 3,
        };
        let store = LocalCasStore::open(store_dir.path(), quota).unwrap();

        // Single artifact exceeding max_artifact_bytes is rejected.
        assert!(
            store
                .put_bytes(
                    req("run-q", "j1", "too-big", "a.bin", 1_000, None),
                    b"123456789"
                )
                .is_err()
        );

        store
            .put_bytes(req("run-q", "j1", "a1", "a1.bin", 1_000, None), b"123456")
            .unwrap();
        store
            .put_bytes(req("run-q", "j1", "a2", "a2.bin", 1_000, None), b"123456")
            .unwrap();
        // Exceeding max_artifacts_per_job is rejected.
        assert!(
            store
                .put_bytes(req("run-q", "j1", "a3", "a3.bin", 1_000, None), b"1")
                .is_err()
        );
        // Exceeding max_run_bytes across another job is rejected.
        assert!(
            store
                .put_bytes(req("run-q", "j2", "b1", "b1.bin", 1_000, None), b"1")
                .is_err()
        );
    }

    #[test]
    fn rejects_path_traversal_and_symlink_escape() {
        let store_dir = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let store = LocalCasStore::open(store_dir.path(), ArtifactQuota::default()).unwrap();

        assert!(
            store
                .upload_from_workspace(
                    req("run-sec", "job", "escape", "../secret.txt", 1_000, None),
                    workspace.path(),
                )
                .is_err()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempfile::tempdir().unwrap();
            let secret = outside.path().join("secret.txt");
            fs::write(&secret, b"top-secret").unwrap();
            symlink(&secret, workspace.path().join("link.txt")).unwrap();
            assert!(
                store
                    .upload_from_workspace(
                        req("run-sec", "job", "sym", "link.txt", 1_000, None),
                        workspace.path(),
                    )
                    .is_err()
            );

            let desc = store
                .put_bytes(req("run-sec", "job", "ok", "ok.txt", 1_000, None), b"safe")
                .unwrap();
            symlink(outside.path(), workspace.path().join("out_link")).unwrap();
            assert!(
                store
                    .download_to_workspace(&desc, workspace.path(), "out_link/escape.txt")
                    .is_err()
            );
        }
    }

    #[test]
    fn prunes_expired_artifacts_and_garbage_collects_unreferenced_blobs() {
        let store_dir = tempfile::tempdir().unwrap();
        let store = LocalCasStore::open(store_dir.path(), ArtifactQuota::default()).unwrap();

        let shared = store
            .put_bytes(
                req("run-old", "j1", "shared", "s.bin", 1_000, Some(10)),
                b"shared-data",
            )
            .unwrap();
        let old_only = store
            .put_bytes(
                req("run-old", "j1", "old", "o.bin", 1_000, Some(10)),
                b"old-only",
            )
            .unwrap();
        let keep = store
            .put_bytes(
                req("run-new", "j1", "shared", "s.bin", 50_000, Some(600)),
                b"shared-data",
            )
            .unwrap();
        assert_eq!(shared.sha256, keep.sha256);

        // At t = 20_000 ms, run-old artifacts expired (created 1_000 + 10_000 <= 20_000).
        // `old_only` blob must be deleted, while `shared` blob must be retained for `run-new`.
        let pruned = store.prune_expired(20_000).unwrap();
        assert_eq!(pruned, 1);
        assert!(store.get_bytes(&old_only.sha256).is_err());
        assert_eq!(store.get_bytes(&keep.sha256).unwrap(), b"shared-data");
        assert!(store.list_run_artifacts("run-old").unwrap().is_empty());
        assert_eq!(store.list_run_artifacts("run-new").unwrap().len(), 1);
    }
}
