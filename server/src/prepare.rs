// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    error::Error,
    fmt, fs, io,
    path::{Path, PathBuf, absolute},
};

/// Destination layout for published run artifacts (`snapshot.json` and optional `index.html`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OutputTarget {
    /// Create a unique `run-*/` directory beneath this root.
    ReportRoot(PathBuf),
    /// Write `snapshot.json` and `index.html` directly into this empty/new directory.
    FlatDir(PathBuf),
}

#[derive(Debug)]
pub(crate) struct ReserveError {
    root: PathBuf,
    source: io::Error,
}

impl fmt::Display for ReserveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Failed to reserve run directory under {}: {}",
            self.root.display(),
            self.source
        )
    }
}

impl Error for ReserveError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.source)
    }
}

/// Verifies before executing a child command that a flat `--output-dir` is either missing
/// or an existing empty directory so existing artifacts are never overwritten.
pub(crate) async fn validate_flat_output_dir(output_dir: &Path) -> Result<(), ReserveError> {
    let dir = output_dir.to_owned();
    tokio::task::spawn_blocking(move || check_flat_dir_empty(&dir, false))
        .await
        .map_err(io::Error::other)
        .and_then(|result| result)
        .map_err(|source| ReserveError {
            root: output_dir.to_owned(),
            source,
        })
}

/// Prepares the output destination (`index.html` target path) according to [`OutputTarget`].
pub(crate) async fn prepare_output(target: &OutputTarget) -> Result<PathBuf, ReserveError> {
    match target {
        OutputTarget::ReportRoot(root) => reserve_report(root).await,
        OutputTarget::FlatDir(output_dir) => {
            let dir = output_dir.to_owned();
            tokio::task::spawn_blocking(move || {
                let dir = absolute(dir)?;
                check_flat_dir_empty(&dir, true)?;
                Ok(dir.join("index.html"))
            })
            .await
            .map_err(io::Error::other)
            .and_then(|result| result)
            .map_err(|source| ReserveError {
                root: output_dir.to_owned(),
                source,
            })
        }
    }
}

fn check_flat_dir_empty(dir: &Path, create_if_missing: bool) -> io::Result<()> {
    match fs::metadata(dir) {
        Ok(metadata) => {
            if !metadata.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "Output path exists and is not a directory",
                ));
            }
            if fs::read_dir(dir)?.next().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "Refusing to write into non-empty --output-dir",
                ));
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if create_if_missing {
                fs::create_dir_all(dir)?;
            }
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// Reserves a unique output path after the caller has validated the input.
/// The directory is retained, but the report file does not yet exist.
pub(crate) async fn reserve_report(output_root: &Path) -> Result<PathBuf, ReserveError> {
    let root = output_root.to_owned();
    tokio::task::spawn_blocking(move || {
        let root = absolute(root)?;
        fs::create_dir_all(&root)?;
        let directory = tempfile::Builder::new().prefix("run-").tempdir_in(root)?;
        Ok(directory.keep().join("index.html"))
    })
    .await
    .map_err(io::Error::other)
    .and_then(|result| result)
    .map_err(|source| ReserveError {
        root: output_root.to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn concurrent_runs_reserve_separate_report_paths() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().join("reports");
        let (first, second) = tokio::join!(reserve_report(&root), reserve_report(&root));
        let first = first.unwrap();
        let second = second.unwrap();
        assert_ne!(first.parent(), second.parent());
        for path in [&first, &second] {
            let directory = path.parent().unwrap();
            assert!(directory.is_dir());
            assert_eq!(directory.parent(), Some(root.as_path()));
            assert!(!path.exists());
        }
    }

    #[tokio::test]
    async fn output_error_preserves_an_existing_file() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().join("not-a-directory");
        tokio::fs::write(&root, b"existing file").await.unwrap();
        assert!(reserve_report(&root).await.is_err());
        assert_eq!(tokio::fs::read(&root).await.unwrap(), b"existing file");
    }

    #[tokio::test]
    async fn flat_output_dir_creates_missing_accepts_empty_and_rejects_non_empty() {
        let scratch = tempfile::tempdir().unwrap();

        let fresh = scratch.path().join("nested/flat-out");
        validate_flat_output_dir(&fresh).await.unwrap();
        assert!(!fresh.exists());
        let html = prepare_output(&OutputTarget::FlatDir(fresh.clone()))
            .await
            .unwrap();
        assert_eq!(html, fresh.join("index.html"));
        assert!(fresh.is_dir());

        // Existing empty directory is accepted.
        validate_flat_output_dir(&fresh).await.unwrap();

        // Non-empty directory is refused without touching existing files.
        let marker = fresh.join("existing.txt");
        tokio::fs::write(&marker, b"keep").await.unwrap();
        assert!(validate_flat_output_dir(&fresh).await.is_err());
        assert!(
            prepare_output(&OutputTarget::FlatDir(fresh.clone()))
                .await
                .is_err()
        );
        assert_eq!(tokio::fs::read(&marker).await.unwrap(), b"keep");

        // Regular file is refused.
        assert!(validate_flat_output_dir(&marker).await.is_err());
    }
}
