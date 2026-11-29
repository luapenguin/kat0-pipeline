// SPDX-License-Identifier: AGPL-3.0-only

//! Configuration for `kat0-pipeline-hub`.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

use kat0_pipeline_engine::{CoordinatorConfig, SecretString};
use kat0_pipeline_protocol::limits::{DEFAULT_HEARTBEAT_INTERVAL_MS, DEFAULT_LEASE_TTL_MS};

use crate::{error::HubError, tls::HubTlsConfig};

/// Default bind address (`127.0.0.1:8844`, loopback-only unless explicitly overridden).
pub const DEFAULT_HUB_BIND_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8844);
/// Default lease reaper polling interval in milliseconds.
pub const DEFAULT_REAPER_INTERVAL_MS: u64 = 1_000;
/// Default graceful shutdown timeout.
pub const DEFAULT_HUB_SHUTDOWN_GRACE_SECS: u64 = 15;

/// Runtime configuration for `kat0-pipeline-hub`.
#[derive(Clone, Debug)]
pub struct HubConfig {
    /// TCP bind address (defaults to `127.0.0.1:8844`).
    pub bind: SocketAddr,
    /// Directory for the CAS artifact broker (`kat0-pipeline-store`).
    pub artifact_store_dir: PathBuf,
    /// Optional SQLite history database path for persisting completed distributed runs.
    pub history_db: Option<PathBuf>,
    /// Optional encrypted local secrets vault (`ChaCha20-Poly1305`) for job secret brokering.
    pub vault_path: Option<PathBuf>,
    /// Optional explicit vault key (defaults to `KAT0_PIPELINE_VAULT_KEY` when `vault_path` set).
    pub vault_key: Option<SecretString>,
    /// Bearer token authorizing admin endpoints (`/v1/runs`, `/v1/agents`). Fail closed if `None`.
    pub admin_token: Option<SecretString>,
    /// Allowed agent registration tokens (optional when mTLS client authentication is enabled).
    pub registration_tokens: Vec<SecretString>,
    /// Optional TLS / mTLS configuration.
    pub tls: Option<HubTlsConfig>,
    /// Coordinator lease/heartbeat/re-delivery parameters.
    pub coordinator: CoordinatorConfig,
    /// Interval at which expired leases are reaped and re-dispatched.
    pub reaper_interval: Duration,
    /// Graceful shutdown wait duration.
    pub shutdown_grace: Duration,
}

impl HubConfig {
    /// Creates a new configuration with secure defaults (loopback-only, no unauthenticated admin).
    pub fn new(artifact_store_dir: PathBuf) -> Self {
        Self {
            bind: DEFAULT_HUB_BIND_ADDR,
            artifact_store_dir,
            history_db: None,
            vault_path: None,
            vault_key: None,
            admin_token: None,
            registration_tokens: Vec::new(),
            tls: None,
            coordinator: CoordinatorConfig {
                lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
                heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
                max_lease_redelivery: 2,
            },
            reaper_interval: Duration::from_millis(DEFAULT_REAPER_INTERVAL_MS),
            shutdown_grace: Duration::from_secs(DEFAULT_HUB_SHUTDOWN_GRACE_SECS),
        }
    }

    /// Validates configuration invariants before binding sockets.
    pub fn validate(&self) -> Result<(), HubError> {
        if self.coordinator.lease_ttl_ms < 200 {
            return Err(HubError::BadRequest(
                "lease_ttl_ms must be at least 200 ms".to_owned(),
            ));
        }
        if self.coordinator.heartbeat_interval_ms < 50 {
            return Err(HubError::BadRequest(
                "heartbeat_interval_ms must be at least 50 ms".to_owned(),
            ));
        }
        let mtls_enabled = self
            .tls
            .as_ref()
            .and_then(|t| t.client_ca_pem.as_ref())
            .is_some();
        if self.registration_tokens.is_empty() && !mtls_enabled {
            return Err(HubError::BadRequest(
                "At least one --registration-token or --tls-client-ca (mTLS) must be configured"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// Returns `true` when mTLS client certificate verification is active.
    pub fn is_mtls_enabled(&self) -> bool {
        self.tls
            .as_ref()
            .and_then(|t| t.client_ca_pem.as_ref())
            .is_some()
    }
}
