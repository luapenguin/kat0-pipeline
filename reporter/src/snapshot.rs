// SPDX-License-Identifier: AGPL-3.0-only

//! Atomic v2 `snapshot.json` persistence for standalone runs.

use std::{
    fs,
    io::{self, Write as _},
    path::{Path, PathBuf},
};

use kat0_pipeline_protocol::{model::Snapshot, v2};

use crate::{error::RunResult, reporter::Reporter};

/// Reserved unique `run-*/snapshot.json` file handle with atomic writes.
#[derive(Debug)]
pub struct SnapshotFile(PathBuf);

impl SnapshotFile {
    /// Reserves a unique `run-*/snapshot.json` output path under `root`.
    pub fn reserve(root: &Path) -> RunResult<Self> {
        let result = fs::create_dir_all(root)
            .and_then(|()| tempfile::Builder::new().prefix("run-").tempdir_in(root));
        let directory = result.map_err(|error| {
            format!(
                "Failed to reserve run directory under {}: {error}",
                root.display()
            )
        })?;
        Ok(Self(directory.keep().join("snapshot.json")))
    }

    /// Reserves a standalone [`SnapshotSink`] under `root`, or returns an orchestrated no-op sink
    /// without touching the filesystem when `reporter.is_orchestrated()` is `true`.
    pub fn for_reporter(root: &Path, reporter: &Reporter) -> RunResult<SnapshotSink> {
        SnapshotSink::for_reporter(root, reporter)
    }

    /// Returns the reserved `snapshot.json` path.
    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Atomically encodes and writes `snapshot` as a v2 JSON document.
    pub async fn write(&self, snapshot: Snapshot) -> RunResult {
        let path = self.0.clone();
        let result = tokio::task::spawn_blocking(move || publish(&path, &snapshot))
            .await
            .map_err(io::Error::other)
            .and_then(|result| result);
        result.map_err(|error| {
            format!(
                "Failed to publish snapshot {}: {error}",
                self.path().display()
            )
            .into()
        })
    }
}

/// Orchestrator-aware snapshot destination that writes atomically in standalone runs and acts as
/// a no-op when a parent `kat0-pipeline` orchestrator already publishes `snapshot.json`.
#[derive(Debug)]
pub enum SnapshotSink {
    /// Standalone run backed by a reserved [`SnapshotFile`].
    Standalone(SnapshotFile),
    /// Orchestrated run where the parent CLI owns `snapshot.json` persistence.
    Orchestrated,
}

impl SnapshotSink {
    /// Creates a [`SnapshotSink::Orchestrated`] no-op when `reporter.is_orchestrated()` is `true`,
    /// otherwise reserves a standalone `run-*/snapshot.json` file under `root`.
    pub fn for_reporter(root: &Path, reporter: &Reporter) -> RunResult<Self> {
        if reporter.is_orchestrated() {
            Ok(Self::Orchestrated)
        } else {
            Ok(Self::Standalone(SnapshotFile::reserve(root)?))
        }
    }

    /// Returns `true` when this sink writes to a local standalone [`SnapshotFile`].
    pub fn is_standalone(&self) -> bool {
        matches!(self, Self::Standalone(_))
    }

    /// Returns the reserved `snapshot.json` path in standalone mode, or `None` when orchestrated.
    pub fn path(&self) -> Option<&Path> {
        match self {
            Self::Standalone(file) => Some(file.path()),
            Self::Orchestrated => None,
        }
    }

    /// Writes `snapshot` atomically in standalone mode, or succeeds without I/O when orchestrated.
    pub async fn write(&self, snapshot: Snapshot) -> RunResult {
        match self {
            Self::Standalone(file) => file.write(snapshot).await,
            Self::Orchestrated => Ok(()),
        }
    }
}

fn publish(path: &Path, snapshot: &Snapshot) -> io::Result<()> {
    let bytes = v2::encode(snapshot).map_err(io::Error::other)?;
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("Snapshot path requires a parent directory"))?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    staged.write_all(&bytes)?;
    if snapshot.status.is_terminal() {
        staged.as_file().sync_all()?;
    }
    staged.persist(path).map_err(|error| error.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use kat0_pipeline_protocol::{builder::PipelineBuilder, model::Status};

    use super::*;

    #[tokio::test]
    async fn reserves_unique_directories_and_writes_valid_v2_snapshot() {
        let root = tempfile::tempdir().unwrap();
        let first = SnapshotFile::reserve(root.path()).unwrap();
        let second = SnapshotFile::reserve(root.path()).unwrap();
        assert_ne!(first.path(), second.path());

        let definition = PipelineBuilder::new("Standalone", "Snapshot persistence test")
            .stage("Verify", |stage| {
                stage.test_job("check", "Check", |_| {});
            })
            .build()
            .unwrap();
        let snapshot = Snapshot::new(definition).unwrap();
        first.write(snapshot.clone()).await.unwrap();

        let decoded = v2::decode(&tokio::fs::read(first.path()).await.unwrap()).unwrap();
        assert_eq!(decoded.status, Status::Running);
        assert_eq!(decoded, snapshot);
    }

    #[tokio::test]
    async fn snapshot_sink_writes_standalone_and_skips_filesystem_when_orchestrated() {
        let definition = PipelineBuilder::new("Sink", "Orchestrator-aware sink test")
            .stage("Verify", |stage| {
                stage.test_job("check", "Check", |_| {});
            })
            .build()
            .unwrap();

        // Standalone reporter writes snapshot.json normally.
        let standalone_root = tempfile::tempdir().unwrap();
        let standalone = Reporter::start_with_socket(definition.clone(), 1, None)
            .await
            .unwrap();
        let sink = SnapshotFile::for_reporter(standalone_root.path(), &standalone).unwrap();
        assert!(sink.is_standalone());
        let saved_path = sink.path().unwrap().to_owned();
        let snap = standalone.finish(true).await.unwrap();
        sink.write(snap.clone()).await.unwrap();
        assert_eq!(
            v2::decode(&tokio::fs::read(&saved_path).await.unwrap()).unwrap(),
            snap
        );

        // Orchestrated reporter acts as a no-op and never creates a directory.
        #[cfg(unix)]
        {
            let ipc_dir = tempfile::tempdir().unwrap();
            let sock = ipc_dir.path().join("events.sock");
            let _listener = tokio::net::UnixListener::bind(&sock).unwrap();
            let orchestrated = Reporter::start_with_socket(definition, 1, Some(&sock))
                .await
                .unwrap();
            assert!(orchestrated.is_orchestrated());

            let untouched_parent = tempfile::tempdir().unwrap();
            let untouched_root = untouched_parent.path().join("should-not-exist");
            let sink = SnapshotFile::for_reporter(&untouched_root, &orchestrated).unwrap();
            assert!(!sink.is_standalone());
            assert!(sink.path().is_none());
            let snap = orchestrated.finish(true).await.unwrap();
            sink.write(snap).await.unwrap();
            assert!(!untouched_root.exists());
        }
    }
}
