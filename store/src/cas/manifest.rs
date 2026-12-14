// SPDX-License-Identifier: AGPL-3.0-only

//! Per-run CAS index (`runs/<run_id>/index.json`) reading, strict validation, and atomic
//! persistence.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write as _};
use std::path::Path;

use kat0_pipeline_engine::{
    ArtifactDescriptor, ArtifactQuota, EngineError, validate_artifact_name, validate_safe_rel_path,
    validate_sha256_hex,
};

use super::{
    LocalCasStore, RUN_ARTIFACTS_MANIFEST_SCHEMA_VERSION, RunArtifactsManifest,
    blob::read_bounded_open_file, validate_identifier,
};

/// Maximum serialized size of a single run index file (1 MiB).
const MAX_INDEX_BYTES: u64 = 1024 * 1024;

impl LocalCasStore {
    pub(super) fn read_manifest_locked(
        &self,
        run_id: &str,
    ) -> Result<RunArtifactsManifest, EngineError> {
        let path = self.run_manifest_path(run_id);
        let Some(file) = open_index_file(&path, run_id)? else {
            return Ok(empty_index(run_id));
        };
        let bytes = read_bounded_open_file(file, &path, MAX_INDEX_BYTES)?;
        let index = decode_index(&bytes, run_id)?;
        self.validate_index(run_id, &index)?;
        Ok(index)
    }

    pub(super) fn write_manifest_locked(
        &self,
        index: &RunArtifactsManifest,
    ) -> Result<(), EngineError> {
        let dir = self.run_dir(&index.run_id);
        crate::fs_util::create_dir_all_restricted(&dir, "CAS")?;
        let bytes = encode_index(index)?;
        persist_index_bytes(&dir, &self.run_manifest_path(&index.run_id), &bytes)
    }

    pub(super) fn prepare_manifest_with_descriptor(
        &self,
        run_id: &str,
        job_id: &str,
        descriptor: &ArtifactDescriptor,
    ) -> Result<RunArtifactsManifest, EngineError> {
        let mut index = self.read_manifest_locked(run_id)?;

        // Replace existing entry for the same `(job_id, name)` if re-uploaded on retry.
        index
            .artifacts
            .retain(|existing| !(existing.job_id == job_id && existing.name == descriptor.name));
        index.artifacts.push(descriptor.clone());
        self.validate_index(run_id, &index)?;
        Ok(index)
    }

    fn validate_index(
        &self,
        expected_run_id: &str,
        index: &RunArtifactsManifest,
    ) -> Result<(), EngineError> {
        validate_header(expected_run_id, index, &self.quota)?;
        let mut tracker = QuotaTracker::default();
        for entry in &index.artifacts {
            validate_entry(entry, &self.quota)?;
            tracker.track_entry(expected_run_id, entry, &self.quota)?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct QuotaTracker<'a> {
    seen_keys: BTreeSet<(&'a str, &'a str)>,
    per_job_counts: BTreeMap<&'a str, usize>,
    total_run_bytes: u64,
}

impl<'a> QuotaTracker<'a> {
    fn track_entry(
        &mut self,
        run_id: &str,
        entry: &'a ArtifactDescriptor,
        quota: &ArtifactQuota,
    ) -> Result<(), EngineError> {
        self.check_unique_key(run_id, entry.job_id.as_str(), entry.name.as_str())?;
        self.increment_job_count(entry.job_id.as_str(), quota.max_artifacts_per_job)?;
        self.add_bytes(run_id, entry.size_bytes, quota.max_run_bytes)
    }

    fn check_unique_key(
        &mut self,
        run_id: &str,
        job_id: &'a str,
        name: &'a str,
    ) -> Result<(), EngineError> {
        if !self.seen_keys.insert((job_id, name)) {
            return Err(EngineError::new(format!(
                "Duplicate artifact entry ({job_id:?}, {name:?}) in manifest for run {run_id:?}"
            )));
        }
        Ok(())
    }

    fn increment_job_count(
        &mut self,
        job_id: &'a str,
        max_per_job: usize,
    ) -> Result<(), EngineError> {
        let job_count = self.per_job_counts.entry(job_id).or_insert(0);
        *job_count = job_count.saturating_add(1);
        if *job_count > max_per_job {
            return Err(EngineError::new(format!(
                "Job {job_id:?} exceeds maximum of {max_per_job} artifacts"
            )));
        }
        Ok(())
    }

    fn add_bytes(
        &mut self,
        run_id: &str,
        size_bytes: u64,
        max_run_bytes: u64,
    ) -> Result<(), EngineError> {
        self.total_run_bytes = self
            .total_run_bytes
            .checked_add(size_bytes)
            .ok_or_else(|| EngineError::new("Run artifact byte total overflow"))?;
        if self.total_run_bytes > max_run_bytes {
            return Err(EngineError::new(format!(
                "Run {run_id:?} total artifacts ({} bytes) exceed run quota ({max_run_bytes} bytes)",
                self.total_run_bytes
            )));
        }
        Ok(())
    }
}

fn open_index_file(path: &Path, run_id: &str) -> Result<Option<std::fs::File>, EngineError> {
    match crate::fs_util::open_regular_nofollow(path) {
        Ok(file) => Ok(Some(file)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(EngineError::new(format!(
            "Failed to open run artifact manifest for {run_id:?} (symlinks and non-regular files rejected): {err}"
        ))),
    }
}

fn decode_index(bytes: &[u8], run_id: &str) -> Result<RunArtifactsManifest, EngineError> {
    serde_json::from_slice(bytes).map_err(|err| {
        EngineError::new(format!(
            "Corrupt run artifact manifest for {run_id:?}: {err}"
        ))
    })
}

fn encode_index(index: &RunArtifactsManifest) -> Result<Vec<u8>, EngineError> {
    serde_json::to_vec_pretty(index).map_err(|err| {
        EngineError::new(format!("Failed to serialize run artifact manifest: {err}"))
    })
}

fn empty_index(run_id: &str) -> RunArtifactsManifest {
    RunArtifactsManifest {
        schema_version: RUN_ARTIFACTS_MANIFEST_SCHEMA_VERSION,
        run_id: run_id.to_owned(),
        artifacts: Vec::new(),
    }
}

fn validate_header(
    expected_run_id: &str,
    index: &RunArtifactsManifest,
    quota: &ArtifactQuota,
) -> Result<(), EngineError> {
    validate_schema_version(index.schema_version)?;
    validate_run_id(expected_run_id, &index.run_id)?;
    validate_run_artifact_count(expected_run_id, index.artifacts.len(), quota)
}

fn validate_schema_version(version: u32) -> Result<(), EngineError> {
    if version != RUN_ARTIFACTS_MANIFEST_SCHEMA_VERSION {
        return Err(EngineError::new(format!(
            "Unsupported run artifact manifest schema_version {version}"
        )));
    }
    Ok(())
}

fn validate_run_id(expected: &str, actual: &str) -> Result<(), EngineError> {
    if actual != expected {
        return Err(EngineError::new(format!(
            "Run artifact manifest run_id mismatch: expected {expected:?}, found {actual:?}"
        )));
    }
    Ok(())
}

fn validate_run_artifact_count(
    run_id: &str,
    count: usize,
    quota: &ArtifactQuota,
) -> Result<(), EngineError> {
    if count > quota.max_artifacts_per_run {
        return Err(EngineError::new(format!(
            "Run {run_id:?} exceeds maximum of {} artifacts",
            quota.max_artifacts_per_run
        )));
    }
    Ok(())
}

fn validate_entry(entry: &ArtifactDescriptor, quota: &ArtifactQuota) -> Result<(), EngineError> {
    validate_identifier(&entry.job_id, "job_id")?;
    validate_artifact_name(&entry.name)?;
    validate_sha256_hex(&entry.sha256)?;
    validate_safe_rel_path(&entry.original_rel_path, "artifact upload path")?;
    validate_entry_size(&entry.name, entry.size_bytes, quota.max_artifact_bytes)
}

fn validate_entry_size(name: &str, size_bytes: u64, max_bytes: u64) -> Result<(), EngineError> {
    if size_bytes > max_bytes {
        return Err(EngineError::new(format!(
            "Artifact {name:?} ({size_bytes} bytes) exceeds maximum single-artifact quota ({max_bytes} bytes)"
        )));
    }
    Ok(())
}

fn persist_index_bytes(dir: &Path, target: &Path, bytes: &[u8]) -> Result<(), EngineError> {
    let mut tmp = stage_index_tempfile(dir)?;
    tmp.write_all(bytes)
        .map_err(|err| EngineError::new(format!("Failed to write run artifact manifest: {err}")))?;
    tmp.as_file()
        .sync_all()
        .map_err(|err| EngineError::new(format!("Failed to sync run artifact manifest: {err}")))?;
    tmp.persist(target).map_err(|err| {
        EngineError::new(format!("Failed to persist run artifact manifest: {err}"))
    })?;
    Ok(())
}

fn stage_index_tempfile(dir: &Path) -> Result<tempfile::NamedTempFile, EngineError> {
    tempfile::Builder::new()
        .prefix(".index-")
        .tempfile_in(dir)
        .map_err(|err| EngineError::new(format!("Failed to stage run artifact manifest: {err}")))
}
