// SPDX-License-Identifier: AGPL-3.0-only

//! TTL retention pruning, unreferenced blob garbage collection, and stale `.blob-*` staging file
//! cleanup for [`LocalCasStore`].

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::Path;
use std::time::UNIX_EPOCH;

use kat0_pipeline_engine::{EngineError, validate_sha256_hex};

use super::{LocalCasStore, RunArtifactsManifest, validate_identifier};

/// Minimum age (24 h) before an orphaned `.blob-*` staging file in `blobs/` is garbage-collected
/// during `prune_expired`, preventing deletion of concurrent in-flight uploads.
pub(super) const ORPHAN_STAGING_BLOB_MAX_AGE_MS: u64 = 24 * 60 * 60 * 1_000;

struct PendingRunPrune {
    run_id: String,
    manifest: RunArtifactsManifest,
    before_count: usize,
}

impl LocalCasStore {
    pub(super) fn prune_expired_impl(&self, now_ms: u64) -> Result<usize, EngineError> {
        let _guard = self.lock_exclusive()?;
        // Phase 1: read and strictly validate every manifest before mutating or deleting any
        // directory or blob, so a swapped or corrupt manifest aborts without partial side effects.
        let (pending_runs, live_digests) = self.collect_pending_runs(now_ms)?;
        // Phase 2: apply validated manifest updates / empty-run directory removals and sweep blobs.
        self.apply_pending_run_updates(pending_runs)?;
        self.prune_unreferenced_blobs(&live_digests, now_ms)
    }

    fn collect_pending_runs(
        &self,
        now_ms: u64,
    ) -> Result<(Vec<PendingRunPrune>, BTreeSet<String>), EngineError> {
        let runs_dir = self.root.join("runs");
        let mut live_digests = BTreeSet::new();
        let mut pending = Vec::new();
        if !runs_dir.exists() {
            return Ok((pending, live_digests));
        }

        for entry in fs::read_dir(&runs_dir).map_err(|err| {
            EngineError::new(format!("Failed to list artifact runs directory: {err}"))
        })? {
            let entry = entry.map_err(|err| {
                EngineError::new(format!("Failed to read artifact run entry: {err}"))
            })?;
            if let Some(item) = self.load_run_dir_entry(entry, now_ms, &mut live_digests)? {
                pending.push(item);
            }
        }
        Ok((pending, live_digests))
    }

    fn load_run_dir_entry(
        &self,
        entry: fs::DirEntry,
        now_ms: u64,
        live_digests: &mut BTreeSet<String>,
    ) -> Result<Option<PendingRunPrune>, EngineError> {
        let file_type = entry.file_type().map_err(|err| {
            EngineError::new(format!("Failed to inspect artifact run entry: {err}"))
        })?;
        if !file_type.is_dir() {
            return Ok(None);
        }
        let Some(run_id) = entry.file_name().to_str().map(str::to_owned) else {
            return Ok(None);
        };
        if validate_identifier(&run_id, "run_id").is_err() {
            return Ok(None);
        }
        let mut manifest = self.read_manifest_locked(&run_id)?;
        let before_count = manifest.artifacts.len();
        manifest.artifacts.retain(|desc| !desc.is_expired(now_ms));
        for desc in &manifest.artifacts {
            live_digests.insert(desc.sha256.clone());
        }
        Ok(Some(PendingRunPrune {
            run_id,
            manifest,
            before_count,
        }))
    }

    fn apply_pending_run_updates(
        &self,
        pending_runs: Vec<PendingRunPrune>,
    ) -> Result<(), EngineError> {
        for item in pending_runs {
            if item.manifest.artifacts.is_empty() {
                remove_empty_run_dir(&self.run_dir(&item.run_id));
            } else if item.manifest.artifacts.len() != item.before_count {
                self.write_manifest_locked(&item.manifest)?;
            }
        }
        Ok(())
    }

    fn prune_unreferenced_blobs(
        &self,
        live_digests: &BTreeSet<String>,
        now_ms: u64,
    ) -> Result<usize, EngineError> {
        let blobs_dir = self.root.join("blobs");
        if !blobs_dir.exists() {
            return Ok(0);
        }
        let mut removed_blobs = 0usize;
        for entry in fs::read_dir(&blobs_dir)
            .map_err(|err| EngineError::new(format!("Failed to list CAS blob buckets: {err}")))?
        {
            let entry = entry.map_err(|err| {
                EngineError::new(format!("Failed to read CAS blob bucket: {err}"))
            })?;
            let removed = process_blobs_root_entry(&entry, live_digests, now_ms)?;
            removed_blobs = removed_blobs.saturating_add(removed);
        }
        Ok(removed_blobs)
    }
}

fn remove_empty_run_dir(run_dir: &Path) {
    if let Err(err) = fs::remove_dir_all(run_dir)
        && err.kind() != io::ErrorKind::NotFound
    {
        eprintln!(
            "[kat0] warning: failed to remove empty CAS run directory {}: {err}",
            run_dir.display()
        );
    }
}

fn process_blobs_root_entry(
    entry: &fs::DirEntry,
    live_digests: &BTreeSet<String>,
    now_ms: u64,
) -> Result<usize, EngineError> {
    let entry_type = entry
        .file_type()
        .map_err(|err| EngineError::new(format!("Failed to inspect CAS blob bucket: {err}")))?;
    if entry_type.is_file() {
        cleanup_orphan_staging_file(entry, now_ms);
        return Ok(0);
    }
    if !entry_type.is_dir() {
        return Ok(0);
    }
    prune_bucket_dir(&entry.path(), live_digests, now_ms)
}

fn prune_bucket_dir(
    bucket_path: &Path,
    live_digests: &BTreeSet<String>,
    now_ms: u64,
) -> Result<usize, EngineError> {
    let mut removed = 0usize;
    for blob in fs::read_dir(bucket_path)
        .map_err(|err| EngineError::new(format!("Failed to list CAS bucket entries: {err}")))?
    {
        let blob =
            blob.map_err(|err| EngineError::new(format!("Failed to read CAS blob entry: {err}")))?;
        removed = removed.saturating_add(process_bucket_entry(&blob, live_digests, now_ms)?);
    }
    Ok(removed)
}

fn process_bucket_entry(
    blob: &fs::DirEntry,
    live_digests: &BTreeSet<String>,
    now_ms: u64,
) -> Result<usize, EngineError> {
    let blob_type = blob
        .file_type()
        .map_err(|err| EngineError::new(format!("Failed to inspect CAS blob entry: {err}")))?;
    if !blob_type.is_file() {
        return Ok(0);
    }
    let name = blob.file_name();
    let Some(digest) = name.to_str() else {
        return Ok(0);
    };
    if digest.starts_with(".blob-") {
        cleanup_orphan_staging_file(blob, now_ms);
        return Ok(0);
    }
    if validate_sha256_hex(digest).is_ok() && !live_digests.contains(digest) {
        fs::remove_file(blob.path()).map_err(|err| {
            EngineError::new(format!(
                "Failed to remove unreferenced CAS blob {digest}: {err}"
            ))
        })?;
        return Ok(1);
    }
    Ok(0)
}

fn cleanup_orphan_staging_file(entry: &fs::DirEntry, now_ms: u64) {
    let name = entry.file_name();
    if !name.to_str().is_some_and(|s| s.starts_with(".blob-")) {
        return;
    }
    let path = entry.path();
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return;
    }
    let Some(mtime_ms) = file_modified_ms(&meta) else {
        return;
    };
    if now_ms.saturating_sub(mtime_ms) >= ORPHAN_STAGING_BLOB_MAX_AGE_MS
        && let Err(err) = fs::remove_file(&path)
        && err.kind() != io::ErrorKind::NotFound
    {
        eprintln!(
            "[kat0] warning: failed to remove stale CAS staging file {}: {err}",
            path.display()
        );
    }
}

fn file_modified_ms(meta: &fs::Metadata) -> Option<u64> {
    meta.modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
}
