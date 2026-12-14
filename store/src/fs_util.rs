// SPDX-License-Identifier: AGPL-3.0-only

//! Internal filesystem helpers shared by `cas`, `vault`, and `history` stores.

use std::{
    fs,
    io::{self, ErrorKind},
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

    let mut dir_builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        dir_builder.mode(0o700);
    }

    for path in missing.into_iter().rev() {
        match dir_builder.create(&path) {
            Ok(()) => {}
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

/// Opens `path` read-only without following symlinks and without blocking on FIFOs/devices,
/// verifying that the opened descriptor is a regular file.
pub(crate) fn open_regular_nofollow(path: &Path) -> io::Result<fs::File> {
    #[cfg(unix)]
    {
        use rustix::fs::{FileType, Mode, OFlags, fstat, open};

        let fd = open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        if !FileType::from_raw_mode(fstat(&fd)?.st_mode).is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "Refusing to open symlink or non-regular file",
            ));
        }
        Ok(fs::File::from(fd))
    }
    #[cfg(not(unix))]
    {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "Refusing to open symlink or non-regular file",
            ));
        }
        let file = fs::File::open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "Refusing to open non-regular file",
            ));
        }
        Ok(file)
    }
}
