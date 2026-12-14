// SPDX-License-Identifier: AGPL-3.0-only

//! Workspace-confined regular-file resolution (anti-symlink, anti-traversal) and streaming
//! $O(1)$-memory SHA-256 verification shared by external adapters and sandbox backends.

use std::{
    fs, io,
    io::{Read as _, Write as _},
    path::{Component, Path, PathBuf},
    time::Duration,
};

use kat0_pipeline_engine::{
    sha256::{Sha256, ct_eq},
    validate_safe_rel_path,
};
use tempfile::TempDir;
use tokio::process::{Child, Command};

const HASH_CHUNK_BYTES: usize = 64 * 1024;
/// Spawn attempts for a freshly staged executable before surfacing `ETXTBSY`.
const STAGED_SPAWN_ATTEMPTS: u32 = 6;
/// Initial backoff between staged spawn attempts; doubles each retry (10 → 160 ms, ~310 ms total).
const STAGED_SPAWN_INITIAL_BACKOFF: Duration = Duration::from_millis(10);

/// Resolves a relative POSIX file path confined inside `workspace_root`, rejecting path traversal,
/// any symlink component, non-regular targets, canonical escapes, and optional byte size overflow.
pub(crate) fn resolve_confined_regular_file(
    workspace_root: &Path,
    rel_path: &str,
    label: &str,
    max_bytes: Option<u64>,
) -> Result<PathBuf, String> {
    validate_safe_rel_path(rel_path, label)
        .map_err(|err| format!("Invalid {label} path {rel_path:?}: {err}"))?;

    let canonical_root = fs::canonicalize(workspace_root).map_err(|err| {
        format!(
            "Failed to canonicalize workspace root {}: {err}",
            workspace_root.display()
        )
    })?;

    let mut current = workspace_root.to_path_buf();
    for component in Path::new(rel_path).components() {
        match component {
            Component::Normal(part) => {
                current.push(part);
                let meta = fs::symlink_metadata(&current)
                    .map_err(|err| format!("{label} {rel_path:?} is not accessible: {err}"))?;
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "{label} {rel_path:?} must not traverse or point to a symlink"
                    ));
                }
            }
            _ => {
                return Err(format!(
                    "{label} {rel_path:?} contains disallowed path component"
                ));
            }
        }
    }

    let meta = fs::symlink_metadata(&current)
        .map_err(|err| format!("Failed to inspect {label} {rel_path:?}: {err}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("{label} {rel_path:?} must be a regular file"));
    }
    if let Some(limit) = max_bytes
        && meta.len() > limit
    {
        return Err(format!(
            "{label} {rel_path:?} exceeds maximum size ({limit} bytes)"
        ));
    }

    let canonical_file = fs::canonicalize(&current)
        .map_err(|err| format!("Failed to canonicalize {label} {rel_path:?}: {err}"))?;
    if !canonical_file.starts_with(&canonical_root) {
        return Err(format!("{label} {rel_path:?} escapes workspace root"));
    }

    Ok(canonical_file)
}

/// Computes the streaming SHA-256 digest of `path` using a fixed 64 KiB buffer ($O(1)$ RAM).
pub(crate) fn sha256_file(path: &Path) -> Result<[u8; 32], String> {
    let mut file = crate::fs_read::open_regular_read(path).map_err(|err| {
        format!(
            "Failed to open {} for SHA-256 verification: {err}",
            path.display()
        )
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; HASH_CHUNK_BYTES];
    loop {
        let read = file.read(&mut buf).map_err(|err| {
            format!(
                "Failed reading {} for SHA-256 verification: {err}",
                path.display()
            )
        })?;
        if read == 0 {
            break;
        }
        let Some(chunk) = buf.get(..read) else {
            return Err(format!(
                "Read count {read} exceeded streaming buffer while verifying {}",
                path.display()
            ));
        };
        hasher.update(chunk);
    }
    Ok(hasher.finalize())
}

/// Decodes a 64-character lowercase hexadecimal SHA-256 digest into 32 raw bytes.
pub(crate) fn decode_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(*bytes.get(idx * 2)?)?;
        let lo = hex_nibble(*bytes.get(idx * 2 + 1)?)?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

/// Verifies `path` against `expected_hex` using streaming SHA-256 and constant-time equality.
pub(crate) fn verify_file_sha256(
    path: &Path,
    expected_hex: &str,
    label: &str,
    rel_path: &str,
) -> Result<[u8; 32], String> {
    let expected_bytes = decode_sha256_hex(expected_hex)
        .ok_or_else(|| format!("Invalid expected SHA-256 hex digest {expected_hex:?}"))?;
    let actual_bytes = sha256_file(path)?;
    if !ct_eq(&actual_bytes, &expected_bytes) {
        return Err(format!(
            "{label} {rel_path:?} SHA-256 mismatch (expected {expected_hex})"
        ));
    }
    Ok(expected_bytes)
}

/// Private `0700` staged copy of a SHA-256-verified workspace executable.
///
/// Spawning from this private copy instead of the mutable workspace path eliminates the TOCTOU
/// window between SHA-256 verification and `execve`/`CreateProcess`. The directory and copy are
/// removed automatically when dropped.
#[derive(Debug)]
pub(crate) struct VerifiedExecutable {
    _dir: TempDir,
    path: PathBuf,
    digest: [u8; 32],
}

impl VerifiedExecutable {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

/// Resolves `rel_path` inside `workspace_root` (rejecting symlinks, traversal, and non-regular
/// targets), streams it in 64 KiB chunks into a private `0700` temporary directory while computing
/// its SHA-256 digest, verifies constant-time equality against `expected_hex`, flushes and closes
/// the staged copy, and returns a [`VerifiedExecutable`] guard safe to `spawn()` without TOCTOU.
pub(crate) fn stage_verified_executable(
    workspace_root: &Path,
    rel_path: &str,
    expected_hex: &str,
    label: &str,
    max_bytes: Option<u64>,
) -> Result<VerifiedExecutable, String> {
    let canonical_src = resolve_confined_regular_file(workspace_root, rel_path, label, max_bytes)?;
    let expected_bytes = decode_sha256_hex(expected_hex)
        .ok_or_else(|| format!("Invalid expected SHA-256 hex digest {expected_hex:?}"))?;

    let staged_dir = tempfile::Builder::new()
        .prefix("kat0-verified-exec-")
        .tempdir()
        .map_err(|err| format!("Failed to create private staging dir for {label}: {err}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(staged_dir.path(), fs::Permissions::from_mode(0o700))
            .map_err(|err| format!("Failed to restrict staging dir for {label}: {err}"))?;
    }

    let file_name = canonical_src
        .file_name()
        .ok_or_else(|| format!("{label} {rel_path:?} is missing a filename"))?;
    let staged_path = staged_dir.path().join(file_name);

    let mut src = crate::fs_read::open_regular_read(&canonical_src)
        .map_err(|err| format!("Failed to open {label} {rel_path:?} for verification: {err}"))?;
    let src_meta = src
        .metadata()
        .map_err(|err| format!("Failed to inspect open {label} {rel_path:?}: {err}"))?;
    if !src_meta.is_file() {
        return Err(format!("{label} {rel_path:?} is not a regular file"));
    }

    let mut dst = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged_path)
        .map_err(|err| format!("Failed to create staged copy for {label}: {err}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; HASH_CHUNK_BYTES];
    let mut total: u64 = 0;
    loop {
        let read = src.read(&mut buf).map_err(|err| {
            format!("Failed reading {label} {rel_path:?} for verification: {err}")
        })?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if let Some(limit) = max_bytes
            && total > limit
        {
            return Err(format!(
                "{label} {rel_path:?} exceeds maximum size ({limit} bytes)"
            ));
        }
        let Some(chunk) = buf.get(..read) else {
            return Err(format!(
                "Read count {read} exceeded streaming buffer while staging {label}"
            ));
        };
        hasher.update(chunk);
        dst.write_all(chunk)
            .map_err(|err| format!("Failed writing staged copy for {label}: {err}"))?;
    }

    let actual_bytes = hasher.finalize();
    if !ct_eq(&actual_bytes, &expected_bytes) {
        return Err(format!(
            "{label} {rel_path:?} SHA-256 mismatch (expected {expected_hex})"
        ));
    }

    dst.sync_all()
        .map_err(|err| format!("Failed to flush staged copy for {label}: {err}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = if (src_meta.permissions().mode() & 0o111) != 0 {
            0o700
        } else {
            0o600
        };
        dst.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|err| format!("Failed to set permissions on staged {label}: {err}"))?;
    }
    // Close write descriptor before spawning so Unix `execve` never observes `ETXTBSY`.
    drop(dst);

    Ok(VerifiedExecutable {
        _dir: staged_dir,
        path: staged_path,
        digest: expected_bytes,
    })
}

/// Spawns a command whose program is a [`VerifiedExecutable`], retrying with bounded exponential
/// backoff while the kernel reports `ETXTBSY` ("Text file busy").
///
/// [`stage_verified_executable`] closes its write descriptor before returning, but a concurrent
/// `fork()` on another thread may have duplicated that descriptor into a child that has not yet
/// reached `execve` (`O_CLOEXEC` only closes it at exec time). Until that child execs, Linux rejects
/// executing the staged inode with `ETXTBSY`. The window is short-lived, so a small bounded retry
/// converges without weakening the verify-then-spawn guarantee (the staged copy is never rewritten).
pub(crate) async fn spawn_verified_executable(cmd: &mut Command) -> io::Result<Child> {
    let mut backoff = STAGED_SPAWN_INITIAL_BACKOFF;
    let mut attempt = 1;
    loop {
        match cmd.spawn() {
            Err(err)
                if err.kind() == io::ErrorKind::ExecutableFileBusy
                    && attempt < STAGED_SPAWN_ATTEMPTS =>
            {
                tokio::time::sleep(backoff).await;
                backoff = backoff.saturating_mul(2);
                attempt += 1;
            }
            result => return result,
        }
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    #[cfg(target_os = "linux")]
    fn create_held_executable_script(path: &Path) -> fs::File {
        use std::os::unix::fs::PermissionsExt as _;

        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .unwrap();
        file.write_all(b"#!/bin/sh\nexit 0\n").unwrap();
        file.sync_all().unwrap();
        file.set_permissions(fs::Permissions::from_mode(0o755))
            .unwrap();
        file
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn spawn_verified_executable_recovers_from_transient_etxtbsy_and_fails_when_persistent() {
        let dir = tempfile::tempdir().unwrap();

        // (a) Transient ETXTBSY: writer closes after ~25 ms, leaving 4 retries (30/70/150/310 ms).
        let transient_script = dir.path().join("transient.sh");
        let held_transient = create_held_executable_script(&transient_script);
        let releaser = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            drop(held_transient);
        });
        let mut transient_cmd = Command::new(&transient_script);
        let mut child = spawn_verified_executable(&mut transient_cmd)
            .await
            .expect("spawn_verified_executable must recover once writer fd closes");
        let status = child.wait().await.unwrap();
        assert!(status.success(), "recovered child exited with {status}");
        releaser.await.unwrap();

        // (b) Persistent ETXTBSY: writer stays open past all 6 attempts (~310 ms).
        let persistent_script = dir.path().join("persistent.sh");
        let held_persistent = create_held_executable_script(&persistent_script);
        let mut persistent_cmd = Command::new(&persistent_script);
        let err = spawn_verified_executable(&mut persistent_cmd)
            .await
            .expect_err("persistent writer fd must exhaust retries");
        assert_eq!(
            err.kind(),
            io::ErrorKind::ExecutableFileBusy,
            "unexpected error kind: {err:?}"
        );
        drop(held_persistent);
    }

    #[tokio::test]
    async fn spawn_verified_executable_returns_not_found_without_backoff() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does-not-exist-kat0-bin");
        let mut cmd = Command::new(&missing);
        let started = Instant::now();
        let err = spawn_verified_executable(&mut cmd)
            .await
            .expect_err("non-existent binary must fail");
        assert_eq!(
            err.kind(),
            io::ErrorKind::NotFound,
            "unexpected error kind: {err:?}"
        );
        // Cumulative ETXTBSY backoff is 310 ms; non-ETXTBSY errors must return immediately.
        assert!(
            started.elapsed() < Duration::from_millis(300),
            "NotFound should not enter ETXTBSY backoff (elapsed: {:?})",
            started.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn confined_sha256_and_staging_reject_fifo_and_symlink_without_blocking() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("input.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo should be available on Unix");
        assert!(status.success(), "mkfifo failed");

        let started = Instant::now();
        assert!(
            sha256_file(&fifo).is_err(),
            "sha256_file must reject FIFO without blocking"
        );
        assert!(
            stage_verified_executable(
                dir.path(),
                "input.fifo",
                &"a".repeat(64),
                "Driver",
                Some(1024)
            )
            .is_err(),
            "stage_verified_executable must reject FIFO without blocking"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "FIFO handling blocked: {:?}",
            started.elapsed()
        );

        let real = dir.path().join("real.bin");
        fs::write(&real, b"hello").unwrap();
        let link = dir.path().join("link.bin");
        symlink(&real, &link).unwrap();
        assert!(
            sha256_file(&link).is_err(),
            "sha256_file must reject symlink atomically via open_regular_read"
        );
    }
}
