// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded, anti-symlink, non-blocking regular-file readers shared across `server`.
//!
//! Every reader opens the target without following symlinks and without blocking on FIFOs or
//! special devices (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` + `fstat` regular-file
//! check on Unix; `FILE_FLAG_OPEN_REPARSE_POINT` + handle `file_attributes()` check on Windows;
//! `symlink_metadata` + `File::metadata` on other targets), then caps reads via
//! `Read::take(max_bytes + 1)` so an adversarial or growing file can never exhaust memory.

use std::{
    fs::File,
    io::{self, Read as _},
    path::Path,
};

fn non_regular_file_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Refusing to read symlink or non-regular file",
    )
}

/// Opens `path` read-only without following symlinks and without blocking on FIFOs or special
/// devices, verifying that the open descriptor is a regular file.
#[cfg(unix)]
pub(crate) fn open_regular_read(path: &Path) -> io::Result<File> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, open};

    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if !FileType::from_raw_mode(fstat(&fd)?.st_mode).is_file() {
        return Err(non_regular_file_error());
    }
    Ok(File::from(fd))
}

/// Opens `path` read-only without following symlinks or reparse points, verifying that the open
/// handle refers to a regular file.
#[cfg(windows)]
pub(crate) fn open_regular_read(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};

    // Win32 `FILE_FLAG_OPEN_REPARSE_POINT` (winbase.h) and `FILE_ATTRIBUTE_REPARSE_POINT` (winnt.h).
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.is_file() {
        return Err(non_regular_file_error());
    }
    Ok(file)
}

/// Opens `path` read-only without following symlinks, verifying that the open descriptor is a
/// regular file.
#[cfg(not(any(unix, windows)))]
pub(crate) fn open_regular_read(path: &Path) -> io::Result<File> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(non_regular_file_error());
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(non_regular_file_error());
    }
    Ok(file)
}

fn read_bounded_regular_bytes_opt(path: &Path, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
    let file = open_regular_read(path)?;
    let mut bytes = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Ok(None);
    }
    Ok(Some(bytes))
}

/// Reads `path` as UTF-8 up to `max_bytes`, returning `Ok(None)` when the file exceeds
/// `max_bytes`. Rejects symlinks, FIFOs, devices, and directories.
pub(crate) fn read_bounded_regular_utf8_opt(
    path: &Path,
    max_bytes: usize,
) -> io::Result<Option<String>> {
    let Some(bytes) = read_bounded_regular_bytes_opt(path, max_bytes)? else {
        return Ok(None);
    };
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

/// Reads `path` as UTF-8 up to `max_bytes`, returning a contextual error message using `label`
/// when reading fails or the file exceeds `max_bytes`.
pub(crate) fn read_bounded_regular_utf8(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<String, String> {
    match read_bounded_regular_utf8_opt(path, max_bytes) {
        Ok(Some(text)) => Ok(text),
        Ok(None) => Err(format!(
            "{label} {} exceeds maximum size of {max_bytes} bytes",
            path.display()
        )),
        Err(err) => Err(format!("Failed to read {label} {}: {err}", path.display())),
    }
}

/// Asynchronous counterpart of [`read_bounded_regular_bytes_opt`] with contextual error formatting,
/// running all blocking filesystem I/O inside a single `spawn_blocking` task.
pub(crate) async fn read_bounded_regular_bytes_async(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    let owned_path = path.to_path_buf();
    let owned_label = label.to_owned();
    tokio::task::spawn_blocking(move || {
        match read_bounded_regular_bytes_opt(&owned_path, max_bytes) {
            Ok(Some(bytes)) => Ok(bytes),
            Ok(None) => Err(format!(
                "{owned_label} {} exceeds maximum size of {max_bytes} bytes",
                owned_path.display()
            )),
            Err(err) => Err(format!(
                "Failed to read {owned_label} {}: {err}",
                owned_path.display()
            )),
        }
    })
    .await
    .map_err(|err| {
        format!(
            "Failed to join read task for {label} {}: {err}",
            path.display()
        )
    })?
}

/// Asynchronous counterpart of [`read_bounded_regular_utf8`], confining blocking I/O to a single
/// `spawn_blocking` task.
pub(crate) async fn read_bounded_regular_utf8_async(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<String, String> {
    let owned_path = path.to_path_buf();
    let owned_label = label.to_owned();
    tokio::task::spawn_blocking(move || {
        read_bounded_regular_utf8(&owned_path, max_bytes, &owned_label)
    })
    .await
    .map_err(|err| {
        format!(
            "Failed to join read task for {label} {}: {err}",
            path.display()
        )
    })?
}

/// Asynchronous counterpart of [`read_bounded_regular_utf8_opt`], confining blocking I/O to a
/// single `spawn_blocking` task.
pub(crate) async fn read_bounded_regular_utf8_opt_async(
    path: &Path,
    max_bytes: usize,
) -> io::Result<Option<String>> {
    let owned_path = path.to_path_buf();
    tokio::task::spawn_blocking(move || read_bounded_regular_utf8_opt(&owned_path, max_bytes))
        .await
        .map_err(io::Error::other)?
}

#[cfg(test)]
mod tests {
    use std::fs as std_fs;

    use super::*;

    #[tokio::test]
    async fn reads_exact_limit_and_rejects_one_byte_over_limit() {
        let dir = tempfile::tempdir().unwrap();
        let exact = dir.path().join("exact.txt");
        let over = dir.path().join("over.txt");
        std_fs::write(&exact, "a".repeat(64)).unwrap();
        std_fs::write(&over, "a".repeat(65)).unwrap();

        assert_eq!(
            read_bounded_regular_utf8(&exact, 64, "Test file").unwrap(),
            "a".repeat(64)
        );
        assert_eq!(
            read_bounded_regular_bytes_async(&exact, 64, "Test file")
                .await
                .unwrap()
                .len(),
            64
        );
        assert_eq!(
            read_bounded_regular_utf8_opt_async(&over, 64)
                .await
                .unwrap(),
            None
        );

        let err = read_bounded_regular_utf8_async(&over, 64, "Test file")
            .await
            .expect_err("MAX + 1 must be rejected");
        assert!(
            err.contains("exceeds maximum size of 64 bytes"),
            "unexpected size error: {err}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rejects_symlink_fifo_and_dev_null_without_blocking() {
        use std::{os::unix::fs::symlink, time::Duration};

        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let real = outside.path().join("secret.txt");
        std_fs::write(&real, "secret-data").unwrap();

        // 1. Symlink rejected atomically via O_NOFOLLOW.
        let link = dir.path().join("link.txt");
        symlink(&real, &link).unwrap();
        assert!(
            read_bounded_regular_utf8(&link, 1024, "Test file").is_err(),
            "symlink must be rejected"
        );

        // 2. Character device (/dev/null) rejected via fstat !is_file().
        let dev_null_err = read_bounded_regular_utf8_opt(Path::new("/dev/null"), 1024)
            .expect_err("/dev/null must be rejected as non-regular file");
        assert_eq!(dev_null_err.kind(), io::ErrorKind::InvalidData);

        // 3. FIFO with no writer rejected immediately without hanging.
        let fifo = dir.path().join("input.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo should be available on Unix");
        assert!(status.success(), "mkfifo failed");

        let fifo_res = tokio::time::timeout(
            Duration::from_secs(2),
            read_bounded_regular_bytes_async(&fifo, 1024, "FIFO"),
        )
        .await
        .expect("bounded reader must not block on a FIFO");
        assert!(fifo_res.is_err(), "FIFO must be rejected");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn rejects_windows_reparse_point_when_symlink_privilege_available() {
        use std::os::windows::fs::symlink_file;

        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let real = outside.path().join("secret.txt");
        std_fs::write(&real, "secret-data").unwrap();

        let link = dir.path().join("link.txt");
        match symlink_file(&real, &link) {
            Ok(()) => {
                let err = read_bounded_regular_utf8(&link, 1024, "Test file")
                    .expect_err("Windows symlink reparse point must be rejected");
                assert!(
                    err.contains("symlink") || err.contains("non-regular"),
                    "unexpected symlink rejection error: {err}"
                );
            }
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                // Standard Windows accounts without Developer Mode / SeCreateSymbolicLinkPrivilege.
            }
            Err(err) => panic!("failed to create Windows test symlink: {err}"),
        }
    }
}
