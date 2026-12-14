// SPDX-License-Identifier: AGPL-3.0-only

//! Workspace upload/download streaming and symlink-safe path confinement for [`LocalCasStore`].

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use kat0_pipeline_engine::{
    ArtifactDescriptor, ArtifactPutRequest, EngineError, validate_safe_rel_path,
    validate_sha256_hex,
};

use super::{
    LocalCasStore,
    blob::{encode_sha256_hex, sha256_file_bounded, stream_hash_to_staged_file, verify_digest},
    build_descriptor, validate_put_request,
};

impl LocalCasStore {
    /// Streams a regular file from `workspace_root / request.original_rel_path` in fixed 64 KiB
    /// chunks after rejecting path traversal and symlinks, hashing while staging to disk before
    /// publishing content-addressed into the CAS ($O(1)$ RAM).
    pub fn upload_from_workspace(
        &self,
        request: ArtifactPutRequest<'_>,
        workspace_root: &Path,
    ) -> Result<ArtifactDescriptor, EngineError> {
        validate_put_request(&request)?;

        let mut src = open_verified_workspace_source(
            workspace_root,
            request.original_rel_path,
            self.quota.max_artifact_bytes,
            request.name,
        )?;
        let blobs_root = self.root.join("blobs");
        crate::fs_util::create_dir_all_restricted(&blobs_root, "CAS")?;
        let (staged, digest_bytes, size_bytes) = stream_hash_to_staged_file(
            &mut src,
            &blobs_root,
            ".blob-",
            self.quota.max_artifact_bytes,
            request.name,
        )?;
        let digest = encode_sha256_hex(&digest_bytes);
        let descriptor = build_descriptor(&request, digest.clone(), size_bytes);

        let _guard = self.lock_exclusive()?;
        let manifest =
            self.prepare_manifest_with_descriptor(request.run_id, request.job_id, &descriptor)?;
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

        let mut blob_file =
            open_blob_for_download(&self.blob_path(&descriptor.sha256), &descriptor.sha256)?;
        let (dest, parent) = prepare_download_destination(workspace_root, target_rel_path)?;

        // Stream CAS blob to a temporary staging file in `parent`, sync, and verify SHA-256
        // BEFORE publishing or accepting an existing destination.
        let (staged, actual_bytes, _size) = stream_hash_to_staged_file(
            &mut blob_file,
            &parent,
            ".artifact-",
            self.quota.max_artifact_bytes,
            &descriptor.name,
        )?;
        verify_digest(&descriptor.sha256, &encode_sha256_hex(&actual_bytes))?;

        if existing_download_matches(
            &dest,
            target_rel_path,
            &descriptor.sha256,
            self.quota.max_artifact_bytes,
        )? {
            return Ok(dest);
        }

        persist_staged_download(staged, &dest)?;
        Ok(dest)
    }
}

fn open_blob_for_download(blob_path: &Path, sha256: &str) -> Result<fs::File, EngineError> {
    crate::fs_util::open_regular_nofollow(blob_path).map_err(|err| {
        EngineError::new(format!(
            "Failed to open artifact blob {sha256} (symlinks and non-regular files rejected): {err}"
        ))
    })
}

fn persist_staged_download(
    staged: tempfile::NamedTempFile,
    dest: &Path,
) -> Result<(), EngineError> {
    staged.persist_noclobber(dest).map_err(|err| {
        EngineError::new(format!(
            "Failed to persist staged file to {}: {}",
            dest.display(),
            err.error
        ))
    })?;
    Ok(())
}

fn open_verified_workspace_source(
    workspace_root: &Path,
    rel_path: &str,
    max_bytes: u64,
    artifact_name: &str,
) -> Result<fs::File, EngineError> {
    let target = resolve_no_symlink_inside_workspace(workspace_root, rel_path, true)?;
    let src = crate::fs_util::open_regular_nofollow(&target).map_err(|err| {
        EngineError::new(format!(
            "Failed to open artifact source {rel_path:?} (symlinks and non-regular files rejected): {err}"
        ))
    })?;
    let meta = src.metadata().map_err(|err| {
        EngineError::new(format!(
            "Failed to inspect artifact source {rel_path:?}: {err}"
        ))
    })?;
    if meta.len() > max_bytes {
        return Err(EngineError::new(format!(
            "Artifact {artifact_name:?} ({} bytes) exceeds maximum single-artifact quota ({max_bytes} bytes)",
            meta.len()
        )));
    }
    Ok(src)
}

fn prepare_download_destination(
    workspace_root: &Path,
    target_rel_path: &str,
) -> Result<(PathBuf, PathBuf), EngineError> {
    let dest = resolve_no_symlink_inside_workspace(workspace_root, target_rel_path, false)?;
    let parent = dest
        .parent()
        .ok_or_else(|| {
            EngineError::new(format!(
                "Artifact download target {target_rel_path:?} has no parent directory"
            ))
        })?
        .to_path_buf();

    create_rel_parents_no_symlink(workspace_root, target_rel_path)?;
    let canonical_root = canonicalize_workspace_root(workspace_root)?;
    let canonical_parent = fs::canonicalize(&parent).map_err(|err| {
        EngineError::new(format!(
            "Failed to canonicalize target directory for {target_rel_path:?}: {err}"
        ))
    })?;
    if !canonical_parent.starts_with(&canonical_root) {
        return Err(EngineError::new(format!(
            "Artifact download target {target_rel_path:?} escapes workspace root"
        )));
    }
    Ok((dest, parent))
}

fn existing_download_matches(
    dest: &Path,
    target_rel_path: &str,
    expected_sha256: &str,
    max_bytes: u64,
) -> Result<bool, EngineError> {
    match fs::symlink_metadata(dest) {
        Ok(existing) if existing.file_type().is_file() => {
            let existing_sha = sha256_file_bounded(dest, max_bytes)?;
            if existing_sha == expected_sha256 {
                return Ok(true);
            }
            Err(EngineError::new(format!(
                "Refusing to clobber existing file at {target_rel_path:?} with different contents"
            )))
        }
        Ok(_) => Err(EngineError::new(format!(
            "Artifact download target {target_rel_path:?} already exists and is not a regular file"
        ))),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(EngineError::new(format!(
            "Failed to inspect artifact download target {target_rel_path:?}: {err}"
        ))),
    }
}

fn canonicalize_workspace_root(workspace_root: &Path) -> Result<PathBuf, EngineError> {
    fs::canonicalize(workspace_root).map_err(|err| {
        EngineError::new(format!(
            "Failed to canonicalize workspace root {}: {err}",
            workspace_root.display()
        ))
    })
}

/// Walks every path component of `rel_path` relative to `workspace_root`, rejecting any symlink.
/// When `must_exist` is true, also verifies canonical containment inside `workspace_root`.
fn resolve_no_symlink_inside_workspace(
    workspace_root: &Path,
    rel_path: &str,
    must_exist: bool,
) -> Result<PathBuf, EngineError> {
    let canonical_root = canonicalize_workspace_root(workspace_root)?;
    let mut current = canonical_root.clone();
    for segment in rel_path.split('/') {
        current.push(segment);
        reject_symlink_segment(&current, rel_path, must_exist)?;
    }
    if must_exist {
        verify_canonical_containment(&canonical_root, &current, rel_path)
    } else {
        Ok(current)
    }
}

fn reject_symlink_segment(
    path: &Path,
    rel_path: &str,
    must_exist: bool,
) -> Result<(), EngineError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(EngineError::new(format!(
            "Refusing to traverse symlink at {rel_path:?}"
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound && !must_exist => Ok(()),
        Err(err) => Err(EngineError::new(format!(
            "Failed to inspect workspace path {rel_path:?}: {err}"
        ))),
    }
}

fn verify_canonical_containment(
    canonical_root: &Path,
    current: &Path,
    rel_path: &str,
) -> Result<PathBuf, EngineError> {
    let canonical_target = fs::canonicalize(current).map_err(|err| {
        EngineError::new(format!(
            "Failed to canonicalize workspace path {rel_path:?}: {err}"
        ))
    })?;
    if !canonical_target.starts_with(canonical_root) {
        return Err(EngineError::new(format!(
            "Workspace path {rel_path:?} escapes workspace root"
        )));
    }
    Ok(canonical_target)
}

fn create_rel_parents_no_symlink(workspace_root: &Path, rel_path: &str) -> Result<(), EngineError> {
    let segments: Vec<&str> = rel_path.split('/').collect();
    let Some((_, parents)) = segments.split_last() else {
        return Ok(());
    };
    if parents.is_empty() {
        return Ok(());
    }
    let mut current = canonicalize_workspace_root(workspace_root)?;
    for segment in parents {
        current.push(segment);
        ensure_dir_segment_no_symlink(&current, rel_path)?;
    }
    Ok(())
}

fn ensure_dir_segment_no_symlink(path: &Path, rel_path: &str) -> Result<(), EngineError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_dir() && !meta.file_type().is_symlink() => Ok(()),
        Ok(_) => Err(EngineError::new(format!(
            "Refusing to create directory through symlink or non-directory at {rel_path:?}"
        ))),
        Err(err) if err.kind() == io::ErrorKind::NotFound => fs::create_dir(path).map_err(|err| {
            EngineError::new(format!(
                "Failed to create directory {}: {err}",
                path.display()
            ))
        }),
        Err(err) => Err(EngineError::new(format!(
            "Failed to inspect directory for {rel_path:?}: {err}"
        ))),
    }
}
