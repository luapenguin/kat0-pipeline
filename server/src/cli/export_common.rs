// SPDX-License-Identifier: AGPL-3.0-only

//! Shared bounded workflow loading, `--check` drift verification, and atomic no-clobber YAML
//! writing used by both `export-ci` and `export-release`.

use std::{
    io::{self, Write as _},
    path::Path,
};

use kat0_pipeline_engine::WorkflowDoc;
use kat0_pipeline_protocol::limits::MAX_WORKFLOW_BYTES;

use crate::RunResult;

const MAX_CI_YAML_BYTES: u64 = 256 * 1024;

/// Normalizes a `--workflow` path to a repository-relative POSIX path suitable for CI wrapper
/// headers and commands.
pub(super) fn workflow_rel_path_for_ci(path: &Path) -> Result<String, String> {
    if path.is_absolute() {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| format!("Invalid --workflow path: {}", path.display()))?;
        return Ok(name.to_owned());
    }
    let raw = path
        .to_str()
        .ok_or_else(|| format!("--workflow path is not valid UTF-8: {}", path.display()))?;
    let normalized = raw.replace('\\', "/");
    let stripped = normalized.strip_prefix("./").unwrap_or(&normalized);
    Ok(stripped.to_owned())
}

/// Loads, size-bounds, anti-symlink checks, and parses a TOML or JSON [`WorkflowDoc`].
/// Concrete workflows (without `uses`) are compiled immediately to validate DAG invariants.
pub(super) async fn load_workflow_doc(
    path: &Path,
) -> Result<WorkflowDoc, Box<dyn std::error::Error + Send + Sync>> {
    let ext = path.extension().and_then(|ext| ext.to_str());
    let format = WorkflowDoc::format_from_extension(ext)?;
    let meta = tokio::fs::symlink_metadata(path)
        .await
        .map_err(|err| format!("Failed to access workflow {}: {err}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "Refusing to read workflow through symlink: {}",
            path.display()
        )
        .into());
    }
    if meta.len() > MAX_WORKFLOW_BYTES as u64 {
        return Err(format!(
            "Workflow {} exceeds maximum size of {MAX_WORKFLOW_BYTES} bytes",
            path.display()
        )
        .into());
    }
    let text = tokio::fs::read_to_string(path)
        .await
        .map_err(|err| format!("Failed to read workflow {}: {err}", path.display()))?;
    let doc = WorkflowDoc::parse(format, &text)?;
    if !doc.jobs.values().any(|job| job.uses.is_some()) {
        doc.compile()?;
    }
    Ok(doc)
}

/// Verifies that an existing CI YAML file is not a symlink, stays within size bounds, and matches
/// `expected` byte-for-byte.
pub(super) async fn verify_ci_file_sync(
    path: &Path,
    expected: &str,
    regen_command: &str,
) -> RunResult {
    let meta = tokio::fs::symlink_metadata(path).await.map_err(|err| {
        format!(
            "CI wrapper {} is missing or unreadable ({err}). Generate it with: {regen_command}",
            path.display(),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(format!("Refusing to check symlinked CI file: {}", path.display()).into());
    }
    if meta.len() > MAX_CI_YAML_BYTES {
        return Err(format!(
            "Existing CI file {} exceeds maximum size of {MAX_CI_YAML_BYTES} bytes",
            path.display()
        )
        .into());
    }
    let actual = tokio::fs::read_to_string(path)
        .await
        .map_err(|err| format!("Failed to read {}: {err}", path.display()))?;
    if actual != expected {
        return Err(format!(
            "CI wrapper {} is out of sync with workflow. Regenerate with: {regen_command}",
            path.display(),
        )
        .into());
    }
    Ok(())
}

/// Atomically writes `content` to `path` (`sync_all` + `persist_noclobber` for new files),
/// refusing symlinks and refusing to overwrite hand-written files lacking `generated_header`
/// unless `force` is set.
pub(super) async fn write_ci_file_atomic(
    path: &Path,
    content: &str,
    generated_header: &str,
    force: bool,
) -> RunResult {
    let path = path.to_owned();
    let bytes = content.as_bytes().to_vec();
    let expected_header = generated_header.to_owned();
    tokio::task::spawn_blocking(move || -> io::Result<()> {
        if path.file_name().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Invalid CI output path: {}", path.display()),
            ));
        }

        let mut existed = false;
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Refusing to write through symlink: {}", path.display()),
                ));
            }
            Ok(meta) if meta.is_dir() => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("CI output path is a directory: {}", path.display()),
                ));
            }
            Ok(meta) => {
                existed = true;
                if !force {
                    if meta.len() > MAX_CI_YAML_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            format!(
                                "Refusing to overwrite hand-written file {} (pass --force to replace)",
                                path.display()
                            ),
                        ));
                    }
                    let existing = std::fs::read_to_string(&path)?;
                    if !existing.starts_with(&expected_header) {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            format!(
                                "Refusing to overwrite non-generated file {} (pass --force to replace)",
                                path.display()
                            ),
                        ));
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }

        let parent = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::create_dir_all(parent)?;

        let mut staged = tempfile::Builder::new()
            .prefix(".kat0-ci-")
            .tempfile_in(parent)?;
        staged.write_all(&bytes)?;
        staged.as_file().sync_all()?;

        if existed {
            staged.persist(&path).map_err(|err| err.error)?;
        } else {
            staged.persist_noclobber(&path).map_err(|err| err.error)?;
        }
        Ok(())
    })
    .await??;
    Ok(())
}
