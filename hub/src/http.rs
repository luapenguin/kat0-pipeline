// SPDX-License-Identifier: AGPL-3.0-only

//! Axum HTTP router, authentication guards, SSE live stream aggregator, and CAS artifact/secret
//! broker endpoints for `kat0-pipeline-hub`.

use std::{
    collections::BTreeMap,
    convert::Infallible,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{
        IntoResponse, Response,
        sse::{Event as SseEvent, KeepAlive, Sse},
    },
    routing::{get, post},
};
use futures_util::stream;
use kat0_pipeline_engine::{
    AgentHeartbeatRequest, AgentHeartbeatResponse, AgentInfo, AgentRegisterRequest,
    AgentRegisterResponse, ArtifactDescriptor, ArtifactPutRequest, ArtifactQuota, ArtifactStore,
    CompletedDistributedRun, HubCoordinator, LeaseCompleteRequest, LeaseEventBatchRequest,
    LeasePollResponse, RunStatusResponse, SecretProvider, SecretString, SubmitRunRequest,
    SubmitRunResponse, WorkflowDoc, WorkflowFormat, sha256::ct_eq, validate_artifact_name,
    validate_safe_rel_path, validate_sha256_hex,
};
use kat0_pipeline_protocol::{
    limits::{MAX_ARTIFACT_BYTES, MAX_HUB_BODY_BYTES},
    v2,
    v3::Event,
};
use kat0_pipeline_store::{
    ChainedSecretProvider, EncryptedVaultProvider, HistoryStore, LocalCasStore, RunMetadata,
    VAULT_KEY_ENV,
};
use serde::Serialize;
use tokio::sync::broadcast;

use crate::{config::HubConfig, error::HubError};

const SSE_CHANNEL_CAPACITY: usize = 256;

/// Shared state injected into all `kat0-pipeline-hub` Axum handlers.
pub struct HubState {
    /// Validated hub configuration.
    pub config: HubConfig,
    /// Pure Layer 1 distributed scheduling & lease state machine.
    pub coordinator: Mutex<HubCoordinator>,
    /// Local CAS store backing the distributed artifact broker.
    pub cas: LocalCasStore,
    /// Optional SQLite run history store for completed distributed runs.
    pub history: Option<HistoryStore>,
    /// Secret provider backing least-privilege per-job secret brokering.
    pub secrets: Arc<dyn SecretProvider>,
    /// Per-run broadcast channels fanning out NDJSON v3 events over SSE.
    sse_channels: Mutex<BTreeMap<String, broadcast::Sender<String>>>,
}

impl HubState {
    /// Initializes [`HubState`] from `config`, opening `LocalCasStore`, optional `HistoryStore`,
    /// and the default chained secret broker (`EnvAllowlistProvider` + optional vault).
    pub fn from_config(config: HubConfig) -> Result<Self, HubError> {
        config.validate()?;
        let cas = LocalCasStore::open(&config.artifact_store_dir, ArtifactQuota::default())
            .map_err(|err| HubError::Internal(format!("Failed to initialize CAS store: {err}")))?;
        let history =
            match &config.history_db {
                Some(path) => Some(HistoryStore::open(path).map_err(|err| {
                    HubError::Internal(format!("Failed to open history DB: {err}"))
                })?),
                None => None,
            };

        let mut chain = ChainedSecretProvider::new();
        if let Some(vault_path) = &config.vault_path {
            let key = match &config.vault_key {
                Some(k) => k.clone(),
                None => {
                    let raw = std::env::var(VAULT_KEY_ENV).map_err(|_| {
                        HubError::BadRequest(format!(
                            "Vault requires {VAULT_KEY_ENV} environment variable or explicit vault_key"
                        ))
                    })?;
                    SecretString::new(raw)
                }
            };
            let vault = EncryptedVaultProvider::open(vault_path, key)
                .map_err(|err| HubError::BadRequest(err.to_string()))?;
            chain.push(Box::new(vault));
        }
        let secrets: Arc<dyn SecretProvider> = Arc::new(chain);

        Ok(Self::with_secret_provider(config, cas, history, secrets))
    }

    /// Initializes [`HubState`] with a custom [`SecretProvider`] (useful in integration tests).
    pub fn with_secret_provider(
        config: HubConfig,
        cas: LocalCasStore,
        history: Option<HistoryStore>,
        secrets: Arc<dyn SecretProvider>,
    ) -> Self {
        let coordinator = HubCoordinator::new(config.coordinator);
        Self {
            config,
            coordinator: Mutex::new(coordinator),
            cas,
            history,
            secrets,
            sse_channels: Mutex::new(BTreeMap::new()),
        }
    }

    /// Broadcasts a list of NDJSON v3 events for `run_id` to active SSE subscribers.
    pub fn broadcast_events(&self, run_id: &str, events: &[Event]) {
        if events.is_empty() {
            return;
        }
        let sender = self.get_or_create_sse_channel(run_id);
        for ev in events {
            if let Ok(line) = serde_json::to_string(ev) {
                let _ = sender.send(line);
            }
        }
    }

    /// Persists a finished distributed run into `HistoryStore` when configured.
    pub fn persist_completed_run(&self, completed: &CompletedDistributedRun) {
        let Some(history) = &self.history else {
            return;
        };
        let meta = RunMetadata {
            run_id: completed.run_id.clone(),
            started_at_ms: completed.started_at_ms,
            git_sha: None,
            git_branch: None,
            trigger: "hub".to_owned(),
            snapshot_path: None,
            parent_run_id: None,
        };
        if let Err(err) = history.record_run(
            &meta,
            &completed.snapshot,
            &completed.artifacts,
            &completed.secret_audits,
        ) {
            tracing::error!(run_id = %completed.run_id, error = %err, "failed to persist distributed run to history DB");
        }
    }

    fn get_or_create_sse_channel(&self, run_id: &str) -> broadcast::Sender<String> {
        if let Ok(mut map) = self.sse_channels.lock() {
            return map
                .entry(run_id.to_owned())
                .or_insert_with(|| broadcast::channel(SSE_CHANNEL_CAPACITY).0)
                .clone();
        }
        broadcast::channel(1).0
    }
}

/// Builds the hardened Axum [`Router`] for `kat0-pipeline-hub`.
pub fn build_router(state: Arc<HubState>) -> Router {
    let artifact_upload_route = Router::new()
        .route("/v1/leases/{lease_id}/artifacts", post(upload_artifact))
        .layer(DefaultBodyLimit::max(
            usize::try_from(MAX_ARTIFACT_BYTES).unwrap_or(64 * 1024 * 1024),
        ));

    let control_routes = Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/agents/register", post(register_agent))
        .route("/v1/agents/{agent_id}/heartbeat", post(agent_heartbeat))
        .route("/v1/agents/{agent_id}/poll", post(agent_poll))
        .route("/v1/leases/{lease_id}/events", post(ingest_lease_events))
        .route("/v1/leases/{lease_id}/complete", post(complete_lease))
        .route(
            "/v1/leases/{lease_id}/artifacts/{sha256}",
            get(download_artifact),
        )
        .route("/v1/runs", post(submit_run))
        .route("/v1/runs/{run_id}", get(get_run_status))
        .route("/v1/runs/{run_id}/snapshot", get(get_run_snapshot))
        .route("/v1/runs/{run_id}/events", get(stream_run_events))
        .route("/v1/runs/{run_id}/cancel", post(cancel_run))
        .route("/v1/agents", get(list_agents))
        .layer(DefaultBodyLimit::max(MAX_HUB_BODY_BYTES));

    control_routes
        .merge(artifact_upload_route)
        .layer(middleware::from_fn(apply_security_headers))
        .with_state(state)
}

async fn apply_security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("cache-control", HeaderValue::from_static("no-store"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    response
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    mtls_enabled: bool,
    agents: usize,
}

async fn healthz(State(state): State<Arc<HubState>>) -> impl IntoResponse {
    let agents = state
        .coordinator
        .lock()
        .map(|c| c.list_agents().len())
        .unwrap_or(0);
    Json(HealthResponse {
        status: "ok",
        mtls_enabled: state.config.is_mtls_enabled(),
        agents,
    })
}

async fn register_agent(
    State(state): State<Arc<HubState>>,
    Json(req): Json<AgentRegisterRequest>,
) -> Result<(StatusCode, Json<AgentRegisterResponse>), HubError> {
    if !state.config.registration_tokens.is_empty() {
        let Some(provided) = req.registration_token.as_deref() else {
            return Err(HubError::Unauthorized(
                "Missing registration_token".to_owned(),
            ));
        };
        let matched = state
            .config
            .registration_tokens
            .iter()
            .any(|expected| ct_eq(expected.expose_secret().as_bytes(), provided.as_bytes()));
        if !matched {
            return Err(HubError::Unauthorized(
                "Invalid registration_token".to_owned(),
            ));
        }
    } else if !state.config.is_mtls_enabled() {
        return Err(HubError::Forbidden(
            "Agent registration requires a registration token or mTLS".to_owned(),
        ));
    }

    let agent_id = format!("agent-{}", random_hex_token(12)?);
    let agent_token = random_hex_token(32)?;
    let now_ms = current_unix_ms();

    let resp = state
        .coordinator
        .lock()
        .map_err(|_| HubError::Internal("Coordinator lock poisoned".to_owned()))?
        .register_agent(&req, agent_id, agent_token, now_ms)
        .map_err(|err| HubError::BadRequest(err.to_string()))?;

    Ok((StatusCode::CREATED, Json(resp)))
}

async fn agent_heartbeat(
    State(state): State<Arc<HubState>>,
    Path(agent_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<AgentHeartbeatRequest>,
) -> Result<Json<AgentHeartbeatResponse>, HubError> {
    let token = extract_bearer_token(&headers)?;
    let now_ms = current_unix_ms();

    let mut coord = state
        .coordinator
        .lock()
        .map_err(|_| HubError::Internal("Coordinator lock poisoned".to_owned()))?;
    coord
        .authenticate_agent(&agent_id, token)
        .map_err(|err| HubError::Unauthorized(err.to_string()))?;
    let resp = coord
        .heartbeat(&agent_id, &req, now_ms)
        .map_err(|err| HubError::BadRequest(err.to_string()))?;
    Ok(Json(resp))
}

async fn agent_poll(
    State(state): State<Arc<HubState>>,
    Path(agent_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<LeasePollResponse>, HubError> {
    let token = extract_bearer_token(&headers)?;
    let lease_id = format!("lease-{}", random_hex_token(12)?);
    let lease_token = random_hex_token(32)?;
    let now_ms = current_unix_ms();

    let polled = {
        let mut coord = state
            .coordinator
            .lock()
            .map_err(|_| HubError::Internal("Coordinator lock poisoned".to_owned()))?;
        coord
            .authenticate_agent(&agent_id, token)
            .map_err(|err| HubError::Unauthorized(err.to_string()))?;
        coord
            .poll_assignment(
                &agent_id,
                lease_id,
                lease_token,
                now_ms,
                state.secrets.as_ref(),
            )
            .map_err(|err| HubError::BadRequest(err.to_string()))?
    };

    if let Some((run_id, ev)) = polled.started_event {
        state.broadcast_events(&run_id, &[ev]);
    }
    Ok(Json(LeasePollResponse {
        assignment: polled.assignment,
    }))
}

async fn ingest_lease_events(
    State(state): State<Arc<HubState>>,
    Path(lease_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<LeaseEventBatchRequest>,
) -> Result<StatusCode, HubError> {
    let lease_token = extract_bearer_token(&headers)?;
    let now_ms = current_unix_ms();

    let (run_id, accepted) = {
        let mut coord = state
            .coordinator
            .lock()
            .map_err(|_| HubError::Internal("Coordinator lock poisoned".to_owned()))?;
        coord
            .ingest_events(&lease_id, lease_token, req.events, now_ms)
            .map_err(map_lease_error)?
    };
    state.broadcast_events(&run_id, &accepted);
    Ok(StatusCode::NO_CONTENT)
}

async fn complete_lease(
    State(state): State<Arc<HubState>>,
    Path(lease_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<LeaseCompleteRequest>,
) -> Result<StatusCode, HubError> {
    let lease_token = extract_bearer_token(&headers)?;
    let now_ms = current_unix_ms();

    let (run_id, emitted, completed) = {
        let mut coord = state
            .coordinator
            .lock()
            .map_err(|_| HubError::Internal("Coordinator lock poisoned".to_owned()))?;
        coord
            .complete_lease(&lease_id, lease_token, req, now_ms)
            .map_err(map_lease_error)?
    };
    state.broadcast_events(&run_id, &emitted);
    if let Some(done) = completed {
        state.persist_completed_run(&done);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn upload_artifact(
    State(state): State<Arc<HubState>>,
    Path(lease_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<ArtifactDescriptor>), HubError> {
    if body.len() as u64 > MAX_ARTIFACT_BYTES {
        return Err(HubError::PayloadTooLarge(format!(
            "Artifact exceeds maximum of {MAX_ARTIFACT_BYTES} bytes"
        )));
    }
    let lease_token = extract_bearer_token(&headers)?;
    let now_ms = current_unix_ms();

    let (run_id, job_id) = {
        let coord = state
            .coordinator
            .lock()
            .map_err(|_| HubError::Internal("Coordinator lock poisoned".to_owned()))?;
        coord
            .authorize_lease(&lease_id, lease_token, now_ms)
            .map_err(map_lease_error)?
    };

    let name = header_str(&headers, "x-kat0-artifact-name")
        .ok_or_else(|| HubError::BadRequest("Missing X-Kat0-Artifact-Name header".to_owned()))?;
    let rel_path = header_str(&headers, "x-kat0-artifact-path").unwrap_or(name);
    validate_artifact_name(name).map_err(|err| HubError::BadRequest(err.to_string()))?;
    validate_safe_rel_path(rel_path, "artifact path")
        .map_err(|err| HubError::BadRequest(err.to_string()))?;

    let put_req = ArtifactPutRequest {
        run_id: &run_id,
        job_id: &job_id,
        name,
        original_rel_path: rel_path,
        created_at_ms: now_ms,
        ttl_secs: None,
    };
    let descriptor = state
        .cas
        .put_bytes(put_req, &body)
        .map_err(|err| HubError::BadRequest(err.to_string()))?;

    Ok((StatusCode::CREATED, Json(descriptor)))
}

async fn download_artifact(
    State(state): State<Arc<HubState>>,
    Path((lease_id, sha256)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    validate_sha256_hex(&sha256).map_err(|err| HubError::BadRequest(err.to_string()))?;
    let lease_token = extract_bearer_token(&headers)?;
    let now_ms = current_unix_ms();

    {
        let coord = state
            .coordinator
            .lock()
            .map_err(|_| HubError::Internal("Coordinator lock poisoned".to_owned()))?;
        coord
            .authorize_artifact_read(&lease_id, lease_token, &sha256, now_ms)
            .map_err(|err| HubError::Forbidden(err.to_string()))?;
    }

    let bytes = state
        .cas
        .get_bytes(&sha256)
        .map_err(|err| HubError::NotFound(err.to_string()))?;

    let mut resp = (StatusCode::OK, bytes).into_response();
    resp.headers_mut().insert(
        "content-type",
        HeaderValue::from_static("application/octet-stream"),
    );
    resp.headers_mut().insert(
        "content-disposition",
        HeaderValue::from_static("attachment; filename=\"artifact.bin\""),
    );
    Ok(resp)
}

async fn submit_run(
    State(state): State<Arc<HubState>>,
    headers: HeaderMap,
    Json(req): Json<SubmitRunRequest>,
) -> Result<(StatusCode, Json<SubmitRunResponse>), HubError> {
    verify_admin_auth(&state, &headers)?;
    let format = match req.format.as_deref().unwrap_or("toml") {
        "toml" => WorkflowFormat::Toml,
        "json" => WorkflowFormat::Json,
        other => {
            return Err(HubError::BadRequest(format!(
                "Unsupported workflow format {other:?}; expected \"toml\" or \"json\""
            )));
        }
    };
    let doc = WorkflowDoc::parse(format, &req.workflow)
        .map_err(|err| HubError::BadRequest(err.to_string()))?;
    let compiled = doc
        .compile()
        .map_err(|err| HubError::BadRequest(err.to_string()))?;

    let run_id = format!("run-{}", random_hex_token(8)?);
    let now_ms = current_unix_ms();

    let (resp, emitted) = {
        let mut coord = state
            .coordinator
            .lock()
            .map_err(|_| HubError::Internal("Coordinator lock poisoned".to_owned()))?;
        coord
            .submit_run(run_id, compiled, req.vars, req.event, now_ms)
            .map_err(|err| HubError::BadRequest(err.to_string()))?
    };
    state.broadcast_events(&resp.run_id, &emitted);
    Ok((StatusCode::ACCEPTED, Json(resp)))
}

async fn get_run_status(
    State(state): State<Arc<HubState>>,
    Path(run_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<RunStatusResponse>, HubError> {
    verify_admin_auth(&state, &headers)?;
    let coord = state
        .coordinator
        .lock()
        .map_err(|_| HubError::Internal("Coordinator lock poisoned".to_owned()))?;
    let status = coord
        .run_status(&run_id)
        .ok_or_else(|| HubError::NotFound(format!("Unknown run {run_id:?}")))?;
    Ok(Json(status))
}

async fn get_run_snapshot(
    State(state): State<Arc<HubState>>,
    Path(run_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    verify_admin_auth(&state, &headers)?;
    let snapshot = {
        let coord = state
            .coordinator
            .lock()
            .map_err(|_| HubError::Internal("Coordinator lock poisoned".to_owned()))?;
        coord
            .run_snapshot(&run_id)
            .ok_or_else(|| HubError::NotFound(format!("Unknown run {run_id:?}")))?
    };
    let encoded = v2::encode(&snapshot)
        .map_err(|err| HubError::Internal(format!("Failed to encode v2 snapshot: {err}")))?;
    let mut resp = (StatusCode::OK, encoded).into_response();
    resp.headers_mut()
        .insert("content-type", HeaderValue::from_static("application/json"));
    Ok(resp)
}

async fn stream_run_events(
    State(state): State<Arc<HubState>>,
    Path(run_id): Path<String>,
    headers: HeaderMap,
) -> Result<Sse<impl futures_util::Stream<Item = Result<SseEvent, Infallible>>>, HubError> {
    verify_admin_auth(&state, &headers)?;
    {
        let coord = state
            .coordinator
            .lock()
            .map_err(|_| HubError::Internal("Coordinator lock poisoned".to_owned()))?;
        if coord.run_status(&run_id).is_none() {
            return Err(HubError::NotFound(format!("Unknown run {run_id:?}")));
        }
    }
    let rx = state.get_or_create_sse_channel(&run_id).subscribe();
    let event_stream = stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(payload) => {
                    return Some((Ok(SseEvent::default().data(payload)), rx));
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    Ok(Sse::new(event_stream).keep_alive(KeepAlive::default()))
}

async fn cancel_run(
    State(state): State<Arc<HubState>>,
    Path(run_id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, HubError> {
    verify_admin_auth(&state, &headers)?;
    let now_ms = current_unix_ms();

    let (emitted, completed) = {
        let mut coord = state
            .coordinator
            .lock()
            .map_err(|_| HubError::Internal("Coordinator lock poisoned".to_owned()))?;
        coord
            .cancel_run(&run_id, now_ms)
            .map_err(|err| HubError::NotFound(err.to_string()))?
    };
    state.broadcast_events(&run_id, &emitted);
    if let Some(done) = completed {
        state.persist_completed_run(&done);
    }
    Ok(StatusCode::ACCEPTED)
}

async fn list_agents(
    State(state): State<Arc<HubState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<AgentInfo>>, HubError> {
    verify_admin_auth(&state, &headers)?;
    let coord = state
        .coordinator
        .lock()
        .map_err(|_| HubError::Internal("Coordinator lock poisoned".to_owned()))?;
    Ok(Json(coord.list_agents()))
}

fn verify_admin_auth(state: &HubState, headers: &HeaderMap) -> Result<(), HubError> {
    let Some(expected) = &state.config.admin_token else {
        return Err(HubError::Forbidden(
            "Hub admin token is not configured; refusing administrative request".to_owned(),
        ));
    };
    let provided = extract_bearer_token(headers)?;
    if ct_eq(expected.expose_secret().as_bytes(), provided.as_bytes()) {
        Ok(())
    } else {
        Err(HubError::Unauthorized("Invalid admin token".to_owned()))
    }
}

fn extract_bearer_token(headers: &HeaderMap) -> Result<&str, HubError> {
    let raw = header_str(headers, "authorization")
        .ok_or_else(|| HubError::Unauthorized("Missing Authorization header".to_owned()))?;
    raw.trim()
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|tok| !tok.is_empty())
        .ok_or_else(|| {
            HubError::Unauthorized("Expected 'Authorization: Bearer <token>'".to_owned())
        })
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

fn map_lease_error(err: kat0_pipeline_engine::EngineError) -> HubError {
    let msg = err.to_string();
    if msg.contains("Invalid lease token") || msg.contains("expired") || msg.contains("Unknown") {
        HubError::Unauthorized(msg)
    } else {
        HubError::BadRequest(msg)
    }
}

fn random_hex_token(byte_len: usize) -> Result<String, HubError> {
    let mut buf = vec![0u8; byte_len];
    getrandom::fill(&mut buf)
        .map_err(|err| HubError::Internal(format!("OS CSPRNG failure: {err}")))?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(byte_len * 2);
    for byte in buf {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Ok(out)
}

/// Returns current wall-clock UNIX timestamp in milliseconds.
pub fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}
