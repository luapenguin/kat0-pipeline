// SPDX-License-Identifier: AGPL-3.0-only

//! Axum HTTP router and hardened webhook ingestion handlers (`GitHub`, `GitLab`, `Generic`).

use std::sync::Arc;

use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use kat0_pipeline_engine::{
    OverlapPolicy, SecretString, WebhookProvider, match_webhook_trigger, parse_webhook_event,
    validate_delivery_id, verify_generic_signature, verify_github_signature, verify_gitlab_token,
};
use kat0_pipeline_protocol::limits::MAX_WEBHOOK_BODY_BYTES;
use kat0_pipeline_store::HistoryStore;
use serde::Serialize;

use crate::{
    config::{DaemonConfig, RegisteredWorkflow},
    dispatcher::{EnqueueOutcome, RunQueue, RunRequest},
    error::DaemonError,
    rate_limit::RateLimiter,
    scheduler::current_unix_secs,
};

/// Pluggable wall-clock source for deterministic testing of timestamp skew and anti-replay TTLs.
pub type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Shared application state injected into Axum handlers.
pub struct DaemonState {
    /// Validated daemon configuration.
    pub config: DaemonConfig,
    /// Pre-compiled workflows registered at startup.
    pub workflows: Arc<Vec<RegisteredWorkflow>>,
    /// Embedded SQLite history and anti-replay state store.
    pub history: HistoryStore,
    /// Bounded run execution queue with overlap and backpressure enforcement.
    pub queue: Arc<RunQueue>,
    /// Per-source webhook rate limiter.
    pub rate_limiter: RateLimiter,
    /// Wall-clock UNIX timestamp provider (defaults to system clock).
    pub clock: ClockFn,
}

impl DaemonState {
    /// Builds [`DaemonState`] from a validated [`DaemonConfig`] and custom [`RunQueue`].
    pub fn new(
        config: DaemonConfig,
        workflows: Vec<RegisteredWorkflow>,
        history: HistoryStore,
        queue: Arc<RunQueue>,
    ) -> Self {
        let rate_limiter = RateLimiter::new(
            config.rate_limit_per_minute,
            std::time::Duration::from_secs(60),
        );
        Self {
            config,
            workflows: Arc::new(workflows),
            history,
            queue,
            rate_limiter,
            clock: Arc::new(current_unix_secs),
        }
    }

    /// Overrides the clock source (useful in deterministic tests).
    pub fn with_clock(mut self, clock: ClockFn) -> Self {
        self.clock = clock;
        self
    }

    fn now_secs(&self) -> u64 {
        (self.clock)()
    }

    fn resolve_provider_secrets(&self, provider: WebhookProvider) -> Vec<SecretString> {
        let mut secrets = Vec::new();
        for wf in self.workflows.iter() {
            for hook in &wf.webhooks {
                if hook.provider != provider {
                    continue;
                }
                if let Some(secret) = self
                    .config
                    .resolve_webhook_secret(provider, hook.secret_env.as_deref())
                    && !secrets.contains(&secret)
                {
                    secrets.push(secret);
                }
            }
        }
        if secrets.is_empty()
            && let Some(secret) = self.config.resolve_webhook_secret(provider, None)
        {
            secrets.push(secret);
        }
        secrets
    }
}

/// Constructs the hardened Axum [`Router`] with strict body limits and security response headers.
pub fn build_router(state: Arc<DaemonState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/webhooks/github", post(handle_github_webhook))
        .route("/webhooks/gitlab", post(handle_gitlab_webhook))
        .route("/webhooks/generic", post(handle_generic_webhook))
        .layer(DefaultBodyLimit::max(MAX_WEBHOOK_BODY_BYTES))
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
    workflows: usize,
    queued: usize,
    active: usize,
}

async fn healthz(State(state): State<Arc<DaemonState>>) -> impl IntoResponse {
    Json(HealthResponse {
        status: "ok",
        workflows: state.workflows.len(),
        queued: state.queue.queued_len(),
        active: state.queue.active_count(),
    })
}

#[derive(Serialize)]
struct WebhookAcceptedResponse {
    accepted: bool,
    provider: &'static str,
    event_type: String,
    delivery_id: String,
    matched_workflows: Vec<String>,
    queued_runs: usize,
}

async fn handle_github_webhook(
    State(state): State<Arc<DaemonState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, DaemonError> {
    enforce_rate_limit(&state, "github", &headers)?;
    enforce_body_size(&body)?;

    let secrets = state.resolve_provider_secrets(WebhookProvider::Github);
    if secrets.is_empty() {
        return Err(DaemonError::Forbidden(
            "GitHub webhook secret is not configured; refusing unauthenticated webhook".to_owned(),
        ));
    }

    let sig = header_str(&headers, "x-hub-signature-256").ok_or_else(|| {
        DaemonError::Unauthorized("Missing X-Hub-Signature-256 header".to_owned())
    })?;
    let verified = secrets
        .iter()
        .any(|secret| verify_github_signature(secret, &body, sig).is_ok());
    if !verified {
        return Err(DaemonError::Unauthorized(
            "Invalid GitHub webhook signature".to_owned(),
        ));
    }

    let delivery_raw = header_str(&headers, "x-github-delivery")
        .ok_or_else(|| DaemonError::BadRequest("Missing X-GitHub-Delivery header".to_owned()))?;
    let event_header = header_str(&headers, "x-github-event");

    ingest_verified_webhook(
        &state,
        WebhookProvider::Github,
        event_header,
        delivery_raw,
        &body,
    )
}

async fn handle_gitlab_webhook(
    State(state): State<Arc<DaemonState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, DaemonError> {
    enforce_rate_limit(&state, "gitlab", &headers)?;
    enforce_body_size(&body)?;

    let secrets = state.resolve_provider_secrets(WebhookProvider::Gitlab);
    if secrets.is_empty() {
        return Err(DaemonError::Forbidden(
            "GitLab webhook token is not configured; refusing unauthenticated webhook".to_owned(),
        ));
    }

    let token = header_str(&headers, "x-gitlab-token")
        .ok_or_else(|| DaemonError::Unauthorized("Missing X-Gitlab-Token header".to_owned()))?;
    let verified = secrets
        .iter()
        .any(|secret| verify_gitlab_token(secret, token).is_ok());
    if !verified {
        return Err(DaemonError::Unauthorized(
            "Invalid GitLab webhook token".to_owned(),
        ));
    }

    let delivery_raw = header_str(&headers, "x-gitlab-event-uuid")
        .or_else(|| header_str(&headers, "x-request-id"))
        .ok_or_else(|| {
            DaemonError::BadRequest(
                "Missing X-Gitlab-Event-UUID (or X-Request-Id) header for anti-replay".to_owned(),
            )
        })?;
    let event_header = header_str(&headers, "x-gitlab-event");

    ingest_verified_webhook(
        &state,
        WebhookProvider::Gitlab,
        event_header,
        delivery_raw,
        &body,
    )
}

async fn handle_generic_webhook(
    State(state): State<Arc<DaemonState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, DaemonError> {
    enforce_rate_limit(&state, "generic", &headers)?;
    enforce_body_size(&body)?;

    let secrets = state.resolve_provider_secrets(WebhookProvider::Generic);
    if secrets.is_empty() {
        return Err(DaemonError::Forbidden(
            "Generic webhook secret is not configured; refusing unauthenticated webhook".to_owned(),
        ));
    }

    let ts_raw = header_str(&headers, "x-kat0-timestamp")
        .ok_or_else(|| DaemonError::Unauthorized("Missing X-Kat0-Timestamp header".to_owned()))?;
    let ts: i64 = ts_raw
        .trim()
        .parse()
        .map_err(|_| DaemonError::BadRequest("Invalid integer X-Kat0-Timestamp".to_owned()))?;
    let sig = header_str(&headers, "x-kat0-signature-256").ok_or_else(|| {
        DaemonError::Unauthorized("Missing X-Kat0-Signature-256 header".to_owned())
    })?;

    let now_i64 = i64::try_from(state.now_secs()).unwrap_or(i64::MAX);
    let mut last_err = None;
    let mut verified = false;
    for secret in &secrets {
        match verify_generic_signature(
            secret,
            ts,
            &body,
            sig,
            now_i64,
            state.config.webhook_max_skew_secs,
        ) {
            Ok(()) => {
                verified = true;
                break;
            }
            Err(err) => last_err = Some(err),
        }
    }
    if !verified {
        let msg = last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "Invalid generic webhook signature".to_owned());
        return Err(DaemonError::Unauthorized(msg));
    }

    let delivery_raw = header_str(&headers, "x-kat0-delivery")
        .ok_or_else(|| DaemonError::BadRequest("Missing X-Kat0-Delivery header".to_owned()))?;
    let event_header = header_str(&headers, "x-kat0-event");

    ingest_verified_webhook(
        &state,
        WebhookProvider::Generic,
        event_header,
        delivery_raw,
        &body,
    )
}

fn ingest_verified_webhook(
    state: &DaemonState,
    provider: WebhookProvider,
    event_header: Option<&str>,
    delivery_raw: &str,
    body: &[u8],
) -> Result<(StatusCode, Json<WebhookAcceptedResponse>), DaemonError> {
    let delivery_id = validate_delivery_id(delivery_raw)
        .map_err(|err| DaemonError::BadRequest(err.to_string()))?;
    let event = parse_webhook_event(provider, event_header, delivery_id, body)
        .map_err(|err| DaemonError::BadRequest(err.to_string()))?;

    let delivery_key = format!("{}:{}", provider.as_str(), event.delivery_id);
    let fresh = state
        .history
        .claim_webhook_delivery(
            &delivery_key,
            provider.as_str(),
            state.now_secs(),
            state.config.webhook_replay_ttl_secs,
        )
        .map_err(|err| DaemonError::Internal(err.to_string()))?;
    if !fresh {
        return Err(DaemonError::ReplayDetected(format!(
            "Duplicate webhook delivery {:?}",
            event.delivery_id
        )));
    }

    let mut matched_workflows = Vec::new();
    let mut queued_runs = 0usize;

    for wf in state.workflows.iter() {
        let matched = wf
            .webhooks
            .iter()
            .any(|rule| match_webhook_trigger(rule, &event));
        if !matched {
            continue;
        }
        let request = RunRequest {
            run_key: format!("{}::webhook::{}", wf.key, provider.as_str()),
            workflow_path: wf.path.clone(),
            trigger: format!("webhook:{}", provider.as_str()),
            event_fields: event.event_fields.clone(),
            overlap: OverlapPolicy::Allow,
        };
        match state.queue.try_enqueue(request)? {
            EnqueueOutcome::Queued => {
                queued_runs += 1;
                matched_workflows.push(wf.path.display().to_string());
            }
            EnqueueOutcome::SkippedOverlap => {}
        }
    }

    tracing::info!(
        provider = provider.as_str(),
        event_type = %event.event_type,
        delivery_id = %event.delivery_id,
        queued_runs,
        "processed verified webhook"
    );

    Ok((
        StatusCode::ACCEPTED,
        Json(WebhookAcceptedResponse {
            accepted: true,
            provider: provider.as_str(),
            event_type: event.event_type,
            delivery_id: event.delivery_id,
            matched_workflows,
            queued_runs,
        }),
    ))
}

fn enforce_rate_limit(
    state: &DaemonState,
    route: &str,
    headers: &HeaderMap,
) -> Result<(), DaemonError> {
    let source = header_str(headers, "x-forwarded-for")
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .unwrap_or("direct");
    let bucket_key = format!("{route}:{source}");
    if !state.rate_limiter.allow(&bucket_key) {
        return Err(DaemonError::RateLimited(
            "Webhook rate limit exceeded; retry later".to_owned(),
        ));
    }
    Ok(())
}

fn enforce_body_size(body: &[u8]) -> Result<(), DaemonError> {
    if body.len() > MAX_WEBHOOK_BODY_BYTES {
        return Err(DaemonError::PayloadTooLarge(format!(
            "Webhook body exceeds maximum of {MAX_WEBHOOK_BODY_BYTES} bytes"
        )));
    }
    Ok(())
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}
