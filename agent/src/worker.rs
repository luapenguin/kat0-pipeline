// SPDX-License-Identifier: AGPL-3.0-only

//! Outbound polling, heartbeat, distributed cancellation, and graceful drain worker loop for
//! `kat0-pipeline-agent`.

use std::{
    collections::BTreeMap,
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};

use kat0_pipeline_engine::{
    AgentHeartbeatRequest, AgentRegisterRequest, LeaseCompleteRequest, SecretString,
    validate_runner_label,
};
use kat0_pipeline_protocol::model::{FailureKind, Status};
use tokio::{sync::watch, task::JoinSet};

use crate::{client::HubClient, executor::execute_assignment, tls::AgentTlsConfig};

/// Runtime configuration for [`run_agent`].
#[derive(Clone, Debug)]
pub struct AgentConfig {
    /// Hub base URL (`https://host:port` or `http://host:port`).
    pub hub_url: String,
    /// Human-readable agent name.
    pub name: String,
    /// Capability labels advertised to `kat0-pipeline-hub` (e.g., `["linux", "x86_64"]`).
    pub labels: Vec<String>,
    /// Maximum concurrent job leases executed by this agent (`1..=32`).
    pub max_concurrency: u16,
    /// Optional registration token exchanged for a rotatable `agent_token`.
    pub registration_token: Option<SecretString>,
    /// Optional TLS / mTLS client configuration.
    pub tls: Option<AgentTlsConfig>,
    /// Interval between poll requests when idle.
    pub poll_interval: Duration,
    /// Graceful termination timeout for child process groups.
    pub shutdown_grace: Duration,
}

impl AgentConfig {
    /// Creates an [`AgentConfig`] with safe defaults (`max_concurrency = 1`, `poll_interval = 500ms`).
    pub fn new(hub_url: impl Into<String>, name: impl Into<String>, labels: Vec<String>) -> Self {
        Self {
            hub_url: hub_url.into(),
            name: name.into(),
            labels,
            max_concurrency: 1,
            registration_token: None,
            tls: None,
            poll_interval: Duration::from_millis(500),
            shutdown_grace: Duration::from_secs(10),
        }
    }

    /// Validates configuration fields before attempting registration.
    pub fn validate(&self) -> Result<(), String> {
        validate_runner_label(&self.name).map_err(|err| err.to_string())?;
        for label in &self.labels {
            validate_runner_label(label).map_err(|err| err.to_string())?;
        }
        if self.max_concurrency == 0 || self.max_concurrency > 32 {
            return Err("max_concurrency must be within 1..=32".to_owned());
        }
        Ok(())
    }
}

/// Runs the outbound agent worker loop (zero inbound ports): registers with `kat0-pipeline-hub`,
/// sends heartbeats, polls and executes leased jobs in ephemeral workspaces, handles distributed
/// cancellation, and drains active leases cleanly on `shutdown`.
pub async fn run_agent(
    config: AgentConfig,
    shutdown: impl Future<Output = ()>,
) -> Result<(), String> {
    config.validate()?;
    let client = HubClient::new(&config.hub_url, config.tls.as_ref())?;

    let reg = client
        .register(&AgentRegisterRequest {
            name: config.name.clone(),
            labels: config.labels.clone(),
            max_concurrency: config.max_concurrency,
            registration_token: config
                .registration_token
                .as_ref()
                .map(|s| s.expose_secret().to_owned()),
        })
        .await?;

    let agent_id = reg.agent_id;
    let agent_token = reg.agent_token;
    let hb_interval = Duration::from_millis(reg.heartbeat_interval_ms.max(50));

    let active_leases: Arc<Mutex<BTreeMap<String, watch::Sender<bool>>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let mut tasks: JoinSet<()> = JoinSet::new();
    let mut poll_ticker = tokio::time::interval(config.poll_interval);
    poll_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut hb_ticker = tokio::time::interval(hb_interval);
    hb_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut shutdown_fut = Box::pin(shutdown);

    loop {
        tokio::select! {
            biased;
            () = &mut shutdown_fut => {
                tracing::info!(agent_id = %agent_id, "agent shutdown requested; draining active leases");
                break;
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            _ = hb_ticker.tick() => {
                let lease_ids: Vec<String> = active_leases
                    .lock()
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default();
                match client
                    .heartbeat(&agent_id, &agent_token, &AgentHeartbeatRequest { active_lease_ids: lease_ids })
                    .await
                {
                    Ok(resp) => {
                        if let Ok(map) = active_leases.lock() {
                            for cancelled_id in resp.cancelled_lease_ids {
                                if let Some(tx) = map.get(&cancelled_id) {
                                    let _ = tx.send(true);
                                }
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(agent_id = %agent_id, error = %err, "agent heartbeat failed");
                    }
                }
            }
            _ = poll_ticker.tick() => {
                let current_active = active_leases.lock().map(|m| m.len()).unwrap_or(0);
                if current_active >= usize::from(config.max_concurrency) {
                    continue;
                }
                match client.poll(&agent_id, &agent_token).await {
                    Ok(resp) => {
                        if let Some(assignment) = resp.assignment {
                            let lease_id = assignment.lease_id.clone();
                            let lease_token = assignment.lease_token.clone();
                            let (cancel_tx, cancel_rx) = watch::channel(false);
                            if let Ok(mut map) = active_leases.lock() {
                                map.insert(lease_id.clone(), cancel_tx);
                            }
                            let client_clone = client.clone();
                            let active_clone = Arc::clone(&active_leases);
                            let grace = config.shutdown_grace;

                            tasks.spawn(async move {
                                let completion = match execute_assignment(
                                    &client_clone,
                                    &assignment,
                                    cancel_rx,
                                    grace,
                                )
                                .await
                                {
                                    Ok(req) => req,
                                    Err(err) => {
                                        tracing::error!(lease_id = %lease_id, error = %err, "lease execution error");
                                        LeaseCompleteRequest {
                                            status: Status::Failed,
                                            failure_kind: Some(FailureKind::Execution),
                                            outputs: BTreeMap::new(),
                                            uploaded_artifacts: Vec::new(),
                                        }
                                    }
                                };
                                if let Err(err) = client_clone
                                    .complete_lease(&lease_id, &lease_token, &completion)
                                    .await
                                {
                                    tracing::warn!(lease_id = %lease_id, error = %err, "failed to report lease completion");
                                }
                                if let Ok(mut map) = active_clone.lock() {
                                    map.remove(&lease_id);
                                }
                            });
                        }
                    }
                    Err(err) => {
                        tracing::debug!(agent_id = %agent_id, error = %err, "agent poll failed");
                    }
                }
            }
        }
    }

    // Graceful drain: wait up to `shutdown_grace` for active leases to finish, then cancel any
    // remaining jobs cleanly.
    let drain_res = tokio::time::timeout(config.shutdown_grace, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    if drain_res.is_err() {
        if let Ok(map) = active_leases.lock() {
            for tx in map.values() {
                let _ = tx.send(true);
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(3), async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
    }

    Ok(())
}
