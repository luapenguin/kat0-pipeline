// SPDX-License-Identifier: AGPL-3.0-only

//! Internal filesystem helpers shared by `vault` and `history` stores.

use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use kat0_pipeline_engine::EngineError;

/// Creates any missing directory segments along `dir`, enforcing `0700` permissions on Unix
/// **exclusively** on directories newly created by this call.
///
/// Pre-existing ancestor directories (such as `.`, `/tmp`, `$HOME`, or a workspace root) are
/// verified to be directories and never have their permissions modified.
pub(crate) fn create_dir_all_restricted(dir: &Path, label: &str) -> Result<(), EngineError> {
    if dir.as_os_str().is_empty() || dir == Path::new(".") {
        return Ok(());
    }

    let mut missing: Vec<PathBuf> = Vec::new();
    let mut cursor = dir;
    loop {
        match fs::symlink_metadata(cursor) {
            Ok(sym_meta) => {
                // Follow symlinks only for pre-existing ancestors (e.g. `/tmp -> /private/tmp`
                // on macOS), while still rejecting dangling symlinks and non-directories.
                let resolved_meta = if sym_meta.file_type().is_symlink() {
                    fs::metadata(cursor).map_err(|err| {
                        EngineError::new(format!(
                            "Failed to inspect {label} directory {}: {err}",
                            cursor.display()
                        ))
                    })?
                } else {
                    sym_meta
                };
                if !resolved_meta.is_dir() {
                    return Err(EngineError::new(format!(
                        "{label} ancestor {} is not a directory",
                        cursor.display()
                    )));
                }
                break;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                missing.push(cursor.to_path_buf());
                match cursor.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => cursor = parent,
                    _ => break,
                }
            }
            Err(err) => {
                return Err(EngineError::new(format!(
                    "Failed to inspect {label} directory {}: {err}",
                    cursor.display()
                )));
            }
        }
    }

    for path in missing.into_iter().rev() {
        match fs::create_dir(&path) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).map_err(
                        |err| {
                            EngineError::new(format!(
                                "Failed to enforce 0700 permissions on {label} directory {}: {err}",
                                path.display()
                            ))
                        },
                    )?;
                }
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                let meta = fs::metadata(&path).map_err(|meta_err| {
                    EngineError::new(format!(
                        "Failed to inspect {label} directory {}: {meta_err}",
                        path.display()
                    ))
                })?;
                if !meta.is_dir() {
                    return Err(EngineError::new(format!(
                        "{label} directory {} is not a directory",
                        path.display()
                    )));
                }
            }
            Err(err) => {
                return Err(EngineError::new(format!(
                    "Failed to create {label} directory {}: {err}",
                    path.display()
                )));
            }
        }
    }

    Ok(())
}
