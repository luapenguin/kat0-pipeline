// SPDX-License-Identifier: AGPL-3.0-only

//! Hardened read/append access to the per-job `KAT0_PIPELINE_OUTPUT` file.
//!
//! Reads delegate to [`crate::fs_read::read_bounded_regular_utf8_opt_async`], while appends open
//! the target without following symlinks or blocking on FIFOs/devices, verify the opened
//! descriptor is a regular file, and flush via `sync_data` inside a single `spawn_blocking` task
//! so the `current_thread` runtime reactor is never stalled.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Write as _},
    path::Path,
};

use kat0_pipeline_engine::is_valid_output_key;
use kat0_pipeline_protocol::limits::{MAX_JOB_OUTPUTS, MAX_OUTPUT_VALUE_BYTES};

/// Appends `bytes` to the job output file at `path` (creating it if missing) and returns only
/// after the data has been written and synced (`sync_data`), so callers observe either the full
/// write or an error. Symlinks, FIFOs, devices, and directories are rejected.
pub(crate) async fn append_job_output(path: &Path, bytes: Vec<u8>) -> io::Result<()> {
    let owned_path = path.to_path_buf();
    tokio::task::spawn_blocking(move || append_regular_file_synced(&owned_path, &bytes))
        .await
        .map_err(io::Error::other)?
}

/// Parses validated `KEY=VALUE` lines from the job output file, dropping files larger than the
/// protocol output quota.
pub(super) async fn read_job_outputs(path: &Path) -> io::Result<BTreeMap<String, String>> {
    let max_bytes = MAX_JOB_OUTPUTS.saturating_mul(MAX_OUTPUT_VALUE_BYTES + 128);
    let Some(raw) = crate::fs_read::read_bounded_regular_utf8_opt_async(path, max_bytes).await?
    else {
        return Ok(BTreeMap::new());
    };
    let mut outputs = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if outputs.len() >= MAX_JOB_OUTPUTS {
            break;
        }
        if let Some((key, value)) = trimmed.split_once('=') {
            let key = key.trim();
            let value = value.trim();
            if is_valid_output_key(key) && value.len() <= MAX_OUTPUT_VALUE_BYTES {
                outputs.insert(key.to_owned(), value.to_owned());
            }
        }
    }
    Ok(outputs)
}

fn append_regular_file_synced(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = open_regular_file_append(path)?;
    if !bytes.is_empty() {
        file.write_all(bytes)?;
        file.sync_data()?;
    }
    Ok(())
}

fn non_regular_file_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Refusing to access symlink or non-regular job output file",
    )
}

#[cfg(unix)]
fn open_regular_file_append(path: &Path) -> io::Result<File> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, open};

    // `rw-rw-rw-` (`0o666`) before umask, identical to `std::fs::OpenOptions`, so files created
    // by `output set --file` keep their pre-existing permissions.
    const DEFAULT_APPEND_MODE: Mode = Mode::RUSR
        .union(Mode::WUSR)
        .union(Mode::RGRP)
        .union(Mode::WGRP)
        .union(Mode::ROTH)
        .union(Mode::WOTH);

    // NOFOLLOW: atomic symlink rejection (ELOOP/EMLINK). NONBLOCK: FIFOs/devices fail fast
    // instead of hanging a `spawn_blocking` thread; it has no effect on regular-file I/O.
    let fd = open(
        path,
        OFlags::WRONLY
            | OFlags::CREATE
            | OFlags::APPEND
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::CLOEXEC,
        DEFAULT_APPEND_MODE,
    )?;
    if !FileType::from_raw_mode(fstat(&fd)?.st_mode).is_file() {
        return Err(non_regular_file_error());
    }
    Ok(File::from(fd))
}

#[cfg(windows)]
fn open_regular_file_append(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};

    // Win32 `FILE_FLAG_OPEN_REPARSE_POINT` (winbase.h) and `FILE_ATTRIBUTE_REPARSE_POINT` (winnt.h).
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.is_file() {
        return Err(non_regular_file_error());
    }
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
fn open_regular_file_append(path: &Path) -> io::Result<File> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(non_regular_file_error());
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(non_regular_file_error());
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use std::fs as std_fs;

    use super::*;

    #[tokio::test]
    async fn append_job_output_is_visible_immediately_and_appends() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("output.env");

        append_job_output(&path, b"FIRST=one\n".to_vec())
            .await
            .unwrap();
        assert_eq!(std_fs::read_to_string(&path).unwrap(), "FIRST=one\n");

        append_job_output(&path, Vec::new()).await.unwrap();
        append_job_output(&path, b"SECOND=two\n".to_vec())
            .await
            .unwrap();
        assert_eq!(
            std_fs::read_to_string(&path).unwrap(),
            "FIRST=one\nSECOND=two\n"
        );
    }

    #[tokio::test]
    async fn append_job_output_rejects_directory_even_when_empty() {
        let dir = tempfile::tempdir().unwrap();
        let err = append_job_output(dir.path(), Vec::new())
            .await
            .expect_err("directory path must be rejected even with empty payload");
        assert!(
            err.kind() != io::ErrorKind::NotFound,
            "expected directory rejection error, got {err:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn append_job_output_rejects_symlinks_and_fifos_without_blocking() {
        use std::{os::unix::fs::symlink, time::Duration};

        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();

        // 1. Symlink to an existing outside file must fail without modifying target.
        let target_file = outside.path().join("outside.txt");
        std_fs::write(&target_file, "keep-me\n").unwrap();
        let link_path = dir.path().join("link.env");
        symlink(&target_file, &link_path).unwrap();
        assert!(
            append_job_output(&link_path, b"FORGED=1\n".to_vec())
                .await
                .is_err(),
            "symlink output path must be rejected"
        );
        assert_eq!(
            std_fs::read_to_string(&target_file).unwrap(),
            "keep-me\n",
            "symlink target must remain untouched"
        );

        // 2. Dangling symlink must fail without creating the target file.
        let dangling_target = outside.path().join("must-not-exist.txt");
        let dangling_link = dir.path().join("dangling.env");
        symlink(&dangling_target, &dangling_link).unwrap();
        assert!(
            append_job_output(&dangling_link, b"FORGED=1\n".to_vec())
                .await
                .is_err(),
            "dangling symlink output path must be rejected"
        );
        assert!(
            !dangling_target.exists(),
            "dangling symlink target must not be created"
        );

        // 3. Named pipe (FIFO) with no reader must fail immediately instead of hanging.
        let fifo_path = dir.path().join("fifo.env");
        let mkfifo_status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("mkfifo should be available on Unix");
        assert!(mkfifo_status.success(), "mkfifo failed");

        let fifo_res = tokio::time::timeout(
            Duration::from_secs(2),
            append_job_output(&fifo_path, b"BLOCK=1\n".to_vec()),
        )
        .await
        .expect("append_job_output must not block on a FIFO");
        assert!(fifo_res.is_err(), "FIFO output path must be rejected");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn append_job_output_rejects_windows_reparse_point_when_permitted() {
        use std::os::windows::fs::symlink_file;

        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target_file = outside.path().join("outside.txt");
        std_fs::write(&target_file, "keep-me\n").unwrap();

        let link_path = dir.path().join("link.env");
        match symlink_file(&target_file, &link_path) {
            Ok(()) => {
                assert!(
                    append_job_output(&link_path, b"FORGED=1\n".to_vec())
                        .await
                        .is_err(),
                    "Windows symlink output path must be rejected"
                );
                assert_eq!(
                    std_fs::read_to_string(&target_file).unwrap(),
                    "keep-me\n",
                    "symlink target must remain untouched"
                );
            }
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                // Standard Windows accounts without Developer Mode / SeCreateSymbolicLinkPrivilege.
            }
            Err(err) => panic!("failed to create Windows test symlink: {err}"),
        }
    }
}
