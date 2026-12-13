// SPDX-License-Identifier: AGPL-3.0-only

//! Local content-addressed artifact storage (CAS) for `kat0-pipeline`.
//!
//! `kat0-pipeline-store` implements [`kat0_pipeline_engine::ArtifactStore`] on top of the local
//! filesystem with:
//!
//! - **SHA-256 content addressing** (`blobs/<2-hex>/<64-hex>`) with automatic deduplication and
//!   integrity verification on every read.
//! - **Atomic staging** (`tempfile` in destination directory + `sync_all()` + `persist_noclobber`)
//!   so partial writes never become visible.
//! - **Path traversal & symlink defense** when uploading from or downloading into a job workspace.
//! - **Per-artifact and per-run quotas** plus **TTL retention pruning** with unreferenced blob GC.
//!
//! # Quick Example
//!
//! ```
//! use kat0_pipeline_engine::{ArtifactPutRequest, ArtifactQuota, ArtifactStore};
//! use kat0_pipeline_store::LocalCasStore;
//!
//! let tmp = tempfile::tempdir().unwrap();
//! let store = LocalCasStore::open(tmp.path(), ArtifactQuota::default()).unwrap();
//! let desc = store
//!     .put_bytes(
//!         ArtifactPutRequest {
//!             run_id: "run-1",
//!             job_id: "build",
//!             name: "app.bin",
//!             original_rel_path: "dist/app.bin",
//!             created_at_ms: 1_000,
//!             ttl_secs: Some(3600),
//!         },
//!         b"hello",
//!     )
//!     .unwrap();
//! assert_eq!(store.get_bytes(&desc.sha256).unwrap(), b"hello");
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod fs_util;

pub mod cas;
pub mod history;
pub mod vault;

pub use cas::{LocalCasStore, RUN_ARTIFACTS_MANIFEST_SCHEMA_VERSION, RunArtifactsManifest};
pub use history::{HISTORY_SCHEMA_VERSION, HistoryStore, PruneReport, RunMetadata};
pub use kat0_pipeline_engine::{
    ArtifactDescriptor, ArtifactPutRequest, ArtifactQuota, ArtifactStore, EngineError,
    SecretAuditRecord, SecretProvider, SecretString,
};
pub use vault::{
    ChainedSecretProvider, DEFAULT_PBKDF2_ITERATIONS, EncryptedVaultProvider, EnvAllowlistProvider,
    VAULT_KEY_ENV, VAULT_SCHEMA_VERSION, VaultEnvelope, decrypt_envelope_json,
};
