// SPDX-License-Identifier: AGPL-3.0-only

//! Content-addressed blob I/O, 64 KiB streaming SHA-256 verification, and atomic no-clobber
//! persistence for [`LocalCasStore`].

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use kat0_pipeline_engine::sha256::{self, Sha256};
use kat0_pipeline_engine::{EngineError, validate_sha256_hex};
use tempfile::NamedTempFile;

use super::LocalCasStore;

/// Fixed buffer size (64 KiB) for streaming SHA-256 hashing during CAS upload/download.
const CAS_STREAM_CHUNK_BYTES: usize = 64 * 1024;

impl LocalCasStore {
    /// Opens a content-addressed blob after rejecting symlinks and non-regular files, verifies its
    /// SHA-256 digest in 64 KiB streaming chunks up to the store's single-artifact quota, and
    /// rewinds the **same open file descriptor** to offset 0 for streaming reads without
    /// re-opening the path.
    pub fn open_verified_blob(&self, sha256_hex: &str) -> Result<(fs::File, u64), EngineError> {
        validate_sha256_hex(sha256_hex)?;
        let path = self.blob_path(sha256_hex);
        let mut file = crate::fs_util::open_regular_nofollow(&path).map_err(|err| {
            EngineError::new(format!(
                "Failed to open artifact blob {sha256_hex} (symlinks and non-regular files rejected): {err}"
            ))
        })?;
        let (actual, size_bytes) = hash_open_file_bounded(
            &mut file,
            &path.display().to_string(),
            self.quota.max_artifact_bytes,
        )?;
        verify_digest(sha256_hex, &actual)?;
        file.seek(SeekFrom::Start(0)).map_err(|err| {
            EngineError::new(format!(
                "Failed to rewind verified artifact blob {sha256_hex}: {err}"
            ))
        })?;
        Ok((file, size_bytes))
    }

    pub(super) fn read_verified_blob_bytes(
        &self,
        sha256_hex: &str,
    ) -> Result<Vec<u8>, EngineError> {
        validate_sha256_hex(sha256_hex)?;
        let path = self.blob_path(sha256_hex);
        let bytes = read_bounded_file(&path, self.quota.max_artifact_bytes)?;
        let actual = sha256::hex_prefix(&bytes, 32);
        verify_digest(sha256_hex, &actual)?;
        Ok(bytes)
    }

    pub(super) fn persist_staged_blob_if_absent(
        &self,
        digest: &str,
        staged: NamedTempFile,
    ) -> Result<(), EngineError> {
        let Some(path) = self.prepare_blob_target(digest)? else {
            return Ok(());
        };
        match staged.persist_noclobber(&path) {
            Ok(_) => Ok(()),
            Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            Err(err) => Err(EngineError::new(format!(
                "Failed to persist staged CAS blob {digest}: {}",
                err.error
            ))),
        }
    }

    pub(super) fn write_blob_if_absent(
        &self,
        digest: &str,
        bytes: &[u8],
    ) -> Result<(), EngineError> {
        let Some(path) = self.prepare_blob_target(digest)? else {
            return Ok(());
        };
        let parent = path
            .parent()
            .ok_or_else(|| EngineError::new("CAS blob path missing parent directory"))?;
        let _ = stage_and_persist_noclobber(parent, &path, ".blob-", bytes)?;
        Ok(())
    }

    /// Ensures the bucket directory exists and checks whether `digest` is already persisted.
    /// Returns `Ok(None)` if the blob already exists as a regular file, or `Ok(Some(path))` if it
    /// must be written.
    fn prepare_blob_target(&self, digest: &str) -> Result<Option<PathBuf>, EngineError> {
        let path = self.blob_path(digest);
        if let Some(parent) = path.parent() {
            crate::fs_util::create_dir_all_restricted(parent, "CAS")?;
        }
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_file() => Ok(None),
            Ok(_) => Err(EngineError::new(format!(
                "CAS blob path for {digest} is not a regular file"
            ))),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Some(path)),
            Err(err) => Err(EngineError::new(format!(
                "Failed to inspect CAS blob {digest}: {err}"
            ))),
        }
    }
}

pub(super) fn verify_digest(expected: &str, actual: &str) -> Result<(), EngineError> {
    if actual != expected {
        return Err(EngineError::new(format!(
            "Artifact blob integrity mismatch for {expected} (computed {actual})"
        )));
    }
    Ok(())
}

pub(super) fn encode_sha256_hex(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for &byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(super) fn sha256_file_bounded(path: &Path, max_bytes: u64) -> Result<String, EngineError> {
    let mut file = crate::fs_util::open_regular_nofollow(path).map_err(|err| {
        EngineError::new(format!(
            "Failed to open {} (symlinks and non-regular files rejected): {err}",
            path.display()
        ))
    })?;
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
        total = checked_quota_increment(total, read, max_bytes, || {
            format!("File {label} exceeds maximum allowed size ({max_bytes} bytes)")
        })?;
        hasher.update(slice_chunk(&buf, read, label)?);
    }
    Ok((encode_sha256_hex(&hasher.finalize()), total))
}

pub(super) fn stream_hash_to_staged_file(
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
    let (digest, total) = copy_and_hash_chunks(src, &mut tmp, max_bytes, artifact_name)?;
    tmp.as_file().sync_all().map_err(|err| {
        EngineError::new(format!(
            "Failed to sync staged file for artifact {artifact_name:?}: {err}"
        ))
    })?;
    Ok((tmp, digest, total))
}

fn copy_and_hash_chunks(
    src: &mut fs::File,
    dst: &mut NamedTempFile,
    max_bytes: u64,
    artifact_name: &str,
) -> Result<([u8; 32], u64), EngineError> {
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
        total = checked_quota_increment(total, read, max_bytes, || {
            format!(
                "Artifact {artifact_name:?} exceeds maximum single-artifact quota ({max_bytes} bytes)"
            )
        })?;
        let chunk = slice_chunk(&buf, read, artifact_name)?;
        hasher.update(chunk);
        dst.write_all(chunk).map_err(|err| {
            EngineError::new(format!(
                "Failed to write staged bytes for artifact {artifact_name:?}: {err}"
            ))
        })?;
    }
    Ok((hasher.finalize(), total))
}

fn checked_quota_increment(
    total: u64,
    read: usize,
    max_bytes: u64,
    on_exceed: impl FnOnce() -> String,
) -> Result<u64, EngineError> {
    let next = total.saturating_add(read as u64);
    if next > max_bytes {
        return Err(EngineError::new(on_exceed()));
    }
    Ok(next)
}

fn slice_chunk<'a>(buf: &'a [u8], read: usize, label: &str) -> Result<&'a [u8], EngineError> {
    buf.get(..read).ok_or_else(|| {
        EngineError::new(format!(
            "Read count {read} exceeded streaming buffer for {label}"
        ))
    })
}

fn read_bounded_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, EngineError> {
    let file = crate::fs_util::open_regular_nofollow(path).map_err(|err| {
        EngineError::new(format!(
            "Failed to open {} (symlinks and non-regular files rejected): {err}",
            path.display()
        ))
    })?;
    read_bounded_open_file(file, path, max_bytes)
}

pub(super) fn read_bounded_open_file(
    file: fs::File,
    path: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>, EngineError> {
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

/// Writes `bytes` to a temporary file in `parent_dir`, calls `sync_all`, and atomically
/// publishes it to `dest` without clobbering. Returns `Ok(true)` if created, `Ok(false)` if
/// `dest` already existed (`io::ErrorKind::AlreadyExists`).
fn stage_and_persist_noclobber(
    parent_dir: &Path,
    dest: &Path,
    prefix: &str,
    bytes: &[u8],
) -> Result<bool, EngineError> {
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
    match tmp.persist_noclobber(dest) {
        Ok(_) => Ok(true),
        Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(err) => Err(EngineError::new(format!(
            "Failed to persist staged file to {}: {}",
            dest.display(),
            err.error
        ))),
    }
}
