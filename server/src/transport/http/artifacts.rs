// SPDX-License-Identifier: AGPL-3.0-only

//! Run-scoped CAS artifact download handler (`/artifacts/{sha256}/{filename}`) using a two-pass
//! verified streaming design over the same open file descriptor:
//!
//! 1. Reject symlinks/non-regular files and verify the full SHA-256 digest in 64 KiB chunks off
//!    the `current_thread` Tokio executor (`spawn_blocking`); return `404` with zero bytes if the
//!    blob is missing, not owned by the active run, or corrupted.
//! 2. Rewind the exact same descriptor to offset `0` and stream 64 KiB chunks via
//!    [`axum::body::Body::from_stream`] without buffering the full artifact in RAM.

use std::{io, sync::Arc};

use axum::{
    body::{Body, Bytes},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::{Stream, stream};
use kat0_pipeline_engine::{ArtifactStore, validate_artifact_name, validate_sha256_hex};
use kat0_pipeline_store::LocalCasStore;
use tokio::io::AsyncReadExt as _;

/// Streaming chunk size (64 KiB) for verified `/artifacts/` downloads.
const ARTIFACT_STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Active run-scoped CAS store reference preventing `/artifacts/` from serving blobs belonging
/// to unrelated historical runs in the same CAS directory.
#[derive(Clone)]
pub(crate) struct RunArtifactStore {
    store: Arc<LocalCasStore>,
    run_id: Arc<str>,
}

impl RunArtifactStore {
    pub(crate) fn new(store: Arc<LocalCasStore>, run_id: impl Into<Arc<str>>) -> Self {
        Self {
            store,
            run_id: run_id.into(),
        }
    }
}

pub(super) async fn download_run_artifact(
    artifact_store: Option<&RunArtifactStore>,
    sha256: String,
    filename: String,
) -> Response {
    let Some(scoped) = artifact_store else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if validate_sha256_hex(&sha256).is_err() || validate_artifact_name(&filename).is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let disposition = format!("attachment; filename=\"{filename}\"");
    let Ok(disposition_header) = HeaderValue::from_str(&disposition) else {
        return StatusCode::BAD_REQUEST.into_response();
    };

    let store = Arc::clone(&scoped.store);
    let run_id = Arc::clone(&scoped.run_id);
    let sha256_for_io = sha256.clone();
    let filename_for_io = filename.clone();
    let (file, size_bytes) = match tokio::task::spawn_blocking(move || {
        let allowed = store
            .list_run_artifacts(&run_id)?
            .into_iter()
            .any(|entry| entry.sha256 == sha256_for_io && entry.name == filename_for_io);
        if !allowed {
            return Ok(None);
        }
        store.open_verified_blob(&sha256_for_io).map(Some)
    })
    .await
    {
        Ok(Ok(Some(verified))) => verified,
        Ok(Ok(None) | Err(_)) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };

    let body = Body::from_stream(stream_verified_file(
        tokio::fs::File::from_std(file),
        size_bytes,
    ));
    (
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            ),
            (header::CONTENT_DISPOSITION, disposition_header),
            (header::CONTENT_LENGTH, HeaderValue::from(size_bytes)),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        body,
    )
        .into_response()
}

fn stream_verified_file(
    file: tokio::fs::File,
    size_bytes: u64,
) -> impl Stream<Item = Result<Bytes, io::Error>> + Send + 'static {
    let initial_buf = vec![0u8; ARTIFACT_STREAM_CHUNK_BYTES];
    stream::unfold(
        (file, size_bytes, initial_buf),
        |(mut file, remaining, mut buf)| async move {
            if remaining == 0 {
                return None;
            }
            let cap = usize::try_from(remaining)
                .unwrap_or(buf.len())
                .min(buf.len());
            let slice = buf.get_mut(..cap)?;
            match file.read(slice).await {
                Ok(0) => None,
                Ok(n) => {
                    let chunk = Bytes::copy_from_slice(buf.get(..n)?);
                    let next_remaining = remaining.saturating_sub(n as u64);
                    Some((Ok(chunk), (file, next_remaining, buf)))
                }
                Err(err) => Some((Err(err), (file, 0, buf))),
            }
        },
    )
}
