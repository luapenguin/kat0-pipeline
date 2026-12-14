// SPDX-License-Identifier: AGPL-3.0-only

//! Hardened read/append access to the per-job `KAT0_PIPELINE_OUTPUT` file.
//!
//! Both directions open the target path without following symlinks and without blocking on FIFOs
//! or devices, then verify that the opened descriptor is a regular file. Blocking I/O is confined
//! to a single `tokio::task::spawn_blocking` call per operation so the `current_thread` runtime
//! reactor is never stalled.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read as _, Write as _},
    path::Path,
};

use kat0_pipeline_protocol::limits::{MAX_JOB_OUTPUTS, MAX_OUTPUT_VALUE_BYTES};

#[derive(Clone, Copy)]
enum Access {
    Read,
    Append,
}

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
    let owned_path = path.to_path_buf();
    let Some(raw) =
        tokio::task::spawn_blocking(move || read_bounded_regular_file(&owned_path, max_bytes))
            .await
            .map_err(io::Error::other)??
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
            if !key.is_empty()
                && key.len() <= 64
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                && value.len() <= MAX_OUTPUT_VALUE_BYTES
            {
                outputs.insert(key.to_owned(), value.to_owned());
            }
        }
    }
    Ok(outputs)
}

fn append_regular_file_synced(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = open_regular_file(path, Access::Append)?;
    if !bytes.is_empty() {
        file.write_all(bytes)?;
        file.sync_data()?;
    }
    Ok(())
}

/// Reads `path` into a UTF-8 string without allocating more than `max_bytes + 1` bytes. Returns
/// `Ok(None)` when the file exceeds `max_bytes`.
fn read_bounded_regular_file(path: &Path, max_bytes: usize) -> io::Result<Option<String>> {
    let file = open_regular_file(path, Access::Read)?;
    let mut bytes = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Ok(None);
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

fn non_regular_file_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Refusing to access symlink or non-regular job output file",
    )
}

#[cfg(unix)]
fn open_regular_file(path: &Path, access: Access) -> io::Result<File> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, open};

    // `rw-rw-rw-` (`0o666`) before umask, identical to `std::fs::OpenOptions`, so files created
    // by `output set --file` keep their pre-existing permissions.
    const DEFAULT_APPEND_MODE: Mode = Mode::RUSR
        .union(Mode::WUSR)
        .union(Mode::RGRP)
        .union(Mode::WGRP)
        .union(Mode::ROTH)
        .union(Mode::WOTH);

    let (flags, mode) = match access {
        Access::Read => (OFlags::RDONLY, Mode::empty()),
        Access::Append => (
            OFlags::WRONLY | OFlags::CREATE | OFlags::APPEND,
            DEFAULT_APPEND_MODE,
        ),
    };
    // NOFOLLOW: atomic symlink rejection (ELOOP/EMLINK). NONBLOCK: FIFOs/devices fail fast
    // instead of hanging a `spawn_blocking` thread; it has no effect on regular-file I/O.
    let fd = open(
        path,
        flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        mode,
    )?;
    if !FileType::from_raw_mode(fstat(&fd)?.st_mode).is_file() {
        return Err(non_regular_file_error());
    }
    Ok(File::from(fd))
}

#[cfg(not(unix))]
fn open_regular_file(path: &Path, access: Access) -> io::Result<File> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(non_regular_file_error());
        }
        Ok(_) => {}
        Err(err) if matches!(access, Access::Append) && err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let file = match access {
        Access::Read => File::open(path)?,
        Access::Append => std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?,
    };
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
}
