// SPDX-License-Identifier: AGPL-3.0-only

//! Cleans derived release outputs (`dist/`, `release-notes.md`, `reports/tool-versions.json`)
//! without ever deleting `local-runs/` or `exec` report directories.

use std::{fs, io, path::Path};

use super::model::{ReleasePaths, ReleaseResult};

/// Removes prior derived release artifacts so repeated local dry-runs work cleanly with
/// `persist_noclobber`. Only purges `target/kat0-release/local-runs/` when `include_runs` is true.
pub(super) fn run(paths: &ReleasePaths, include_runs: bool) -> ReleaseResult {
    remove_dir_if_exists(&paths.dist_dir())?;
    remove_file_if_exists(&paths.notes_path())?;
    remove_file_if_exists(&paths.tool_versions_path())?;
    if include_runs {
        remove_dir_if_exists(&paths.local_runs_dir())?;
        println!("Cleaned derived release artifacts and local-runs/ under target/kat0-release/");
    } else {
        println!("Cleaned derived release artifacts under target/kat0-release/");
    }
    Ok(())
}

fn remove_dir_if_exists(dir: &Path) -> ReleaseResult {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(
                    format!("Refusing to remove symlinked directory {}", dir.display()).into(),
                );
            }
            if !meta.is_dir() {
                return Err(format!(
                    "Expected directory at {}, found non-directory",
                    dir.display()
                )
                .into());
            }
            fs::remove_dir_all(dir)
                .map_err(|err| format!("Failed to remove {}: {err}", dir.display()))?;
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("Failed to inspect {}: {err}", dir.display()).into()),
    }
}

fn remove_file_if_exists(file: &Path) -> ReleaseResult {
    match fs::symlink_metadata(file) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("Refusing to remove symlinked file {}", file.display()).into());
            }
            if !meta.is_file() {
                return Err(format!("Expected regular file at {}", file.display()).into());
            }
            fs::remove_file(file)
                .map_err(|err| format!("Failed to remove {}: {err}", file.display()))?;
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("Failed to inspect {}: {err}", file.display()).into()),
    }
}
