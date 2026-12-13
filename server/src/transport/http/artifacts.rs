// SPDX-License-Identifier: AGPL-3.0-only

//! Run-scoped CAS artifact download handler (`/artifacts/{sha256}/{filename}`).

use std::sync::Arc;

use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use kat0_pipeline_engine::{ArtifactStore, validate_artifact_name, validate_sha256_hex};
use kat0_pipeline_store::LocalCasStore;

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
    let store = Arc::clone(&scoped.store);
    let run_id = Arc::clone(&scoped.run_id);
    let sha256_for_io = sha256.clone();
    let bytes = match tokio::task::spawn_blocking(move || {
        let allowed = store
            .list_run_artifacts(&run_id)?
            .into_iter()
            .any(|entry| entry.sha256 == sha256_for_io);
        if !allowed {
            return Ok(None);
        }
        store.get_bytes(&sha256_for_io).map(Some)
    })
    .await
    {
        Ok(Ok(Some(bytes))) => bytes,
        Ok(Ok(None) | Err(_)) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let disposition = format!("attachment; filename=\"{filename}\"");
    let Ok(disposition_header) = HeaderValue::from_str(&disposition) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    (
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            ),
            (header::CONTENT_DISPOSITION, disposition_header),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        bytes,
    )
        .into_response()
}
