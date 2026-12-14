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
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};

        // Win32 `FILE_FLAG_OPEN_REPARSE_POINT` (winbase.h) and `FILE_ATTRIBUTE_REPARSE_POINT` (winnt.h).
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let meta = file.metadata()?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "Refusing to open symlink, reparse point, or non-regular file",
            ));
        }
        Ok(file)
    }
    #[cfg(not(any(unix, windows)))]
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

/// Advisory cross-process and cross-instance file lock guard backed by [`fs::File::lock`]
/// (`flock(2)` on Unix, `LockFileEx` on Windows; stabilized in Rust 1.89).
///
/// The lock file is never replaced by `persist`, so concurrent openers synchronize on the same
/// stable inode/path. Dropping the guard releases the advisory lock cleanly.
pub(crate) struct FileLockGuard {
    file: fs::File,
}

impl FileLockGuard {
    /// Opens or creates a regular `0600` lock file at `path` (rejecting symlinks and non-regular
    /// files) and acquires an exclusive advisory lock.
    pub(crate) fn lock_exclusive(path: &Path, label: &str) -> Result<Self, EngineError> {
        let file = open_lock_file_rw(path).map_err(|err| {
            EngineError::new(format!(
                "Failed to open {label} lock file {} (symlinks rejected): {err}",
                path.display()
            ))
        })?;
        file.lock().map_err(|err| {
            EngineError::new(format!(
                "Failed to acquire exclusive {label} lock on {}: {err}",
                path.display()
            ))
        })?;
        Ok(Self { file })
    }

    /// Opens or creates a regular `0600` lock file at `path` (rejecting symlinks and non-regular
    /// files) and acquires a shared advisory lock.
    pub(crate) fn lock_shared(path: &Path, label: &str) -> Result<Self, EngineError> {
        let file = open_lock_file_rw(path).map_err(|err| {
            EngineError::new(format!(
                "Failed to open {label} lock file {} (symlinks rejected): {err}",
                path.display()
            ))
        })?;
        file.lock_shared().map_err(|err| {
            EngineError::new(format!(
                "Failed to acquire shared {label} lock on {}: {err}",
                path.display()
            ))
        })?;
        Ok(Self { file })
    }

    /// Acquires a shared advisory lock on `path` when the lock file already exists, returning
    /// `Ok(None)` without creating any files if `path` does not exist yet.
    pub(crate) fn try_lock_shared_if_exists(
        path: &Path,
        label: &str,
    ) -> Result<Option<Self>, EngineError> {
        match open_regular_nofollow(path) {
            Ok(file) => {
                file.lock_shared().map_err(|err| {
                    EngineError::new(format!(
                        "Failed to acquire shared {label} lock on {}: {err}",
                        path.display()
                    ))
                })?;
                Ok(Some(Self { file }))
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(EngineError::new(format!(
                "Failed to open {label} lock file {} (symlinks rejected): {err}",
                path.display()
            ))),
        }
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn open_lock_file_rw(path: &Path) -> io::Result<fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        use rustix::fs::{FileType, Mode, OFlags, fstat, open};

        let fd = open(
            path,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?;
        if !FileType::from_raw_mode(fstat(&fd)?.st_mode).is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "Refusing to use symlink or non-regular lock file",
            ));
        }
        let file = fs::File::from(fd);
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};

        // Win32 `FILE_FLAG_OPEN_REPARSE_POINT` (winbase.h) and `FILE_ATTRIBUTE_REPARSE_POINT` (winnt.h).
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let meta = file.metadata()?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "Refusing to use symlink, reparse point, or non-regular lock file",
            ));
        }
        Ok(file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "Refusing to use symlink or non-regular lock file",
                    ));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "Refusing to use non-regular lock file",
            ));
        }
        Ok(file)
    }
}
