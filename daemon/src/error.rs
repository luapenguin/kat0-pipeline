// SPDX-License-Identifier: AGPL-3.0-only

//! Typed domain and HTTP boundary errors for `kat0-pipeline-daemon`.

use std::fmt;

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Serialize;

/// Typed daemon error mapped deterministically to HTTP status codes without leaking internal
/// paths or database details to remote callers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DaemonError {
    /// Missing or invalid authentication credentials / HMAC signature (`401 Unauthorized`).
    Unauthorized(String),
    /// Endpoint disabled because no verification secret is configured (`403 Forbidden`).
    Forbidden(String),
    /// Malformed request headers or JSON payload (`400 Bad Request`).
    BadRequest(String),
    /// Duplicate webhook delivery ID or expired replay window (`409 Conflict`).
    ReplayDetected(String),
    /// Request body exceeds [`kat0_pipeline_protocol::limits::MAX_WEBHOOK_BODY_BYTES`] (`413`).
    PayloadTooLarge(String),
    /// Per-source rate limit exceeded (`429 Too Many Requests`).
    RateLimited(String),
    /// Bounded run execution queue is saturated (`503 Service Unavailable`).
    QueueFull(String),
    /// Internal runtime or storage error (`500 Internal Server Error`, sanitized in HTTP responses).
    Internal(String),
}

impl DaemonError {
    /// Stable machine-readable error code exposed in JSON error responses.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unauthorized(_) => "unauthorized",
            Self::Forbidden(_) => "forbidden",
            Self::BadRequest(_) => "bad_request",
            Self::ReplayDetected(_) => "replay_detected",
            Self::PayloadTooLarge(_) => "payload_too_large",
            Self::RateLimited(_) => "rate_limited",
            Self::QueueFull(_) => "queue_full",
            Self::Internal(_) => "internal_error",
        }
    }

    /// HTTP status code associated with this error variant.
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::ReplayDetected(_) => StatusCode::CONFLICT,
            Self::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::RateLimited(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::QueueFull(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Safe client-facing message that avoids leaking internal storage paths or stack traces.
    pub fn public_message(&self) -> &str {
        match self {
            Self::Unauthorized(msg)
            | Self::Forbidden(msg)
            | Self::BadRequest(msg)
            | Self::ReplayDetected(msg)
            | Self::PayloadTooLarge(msg)
            | Self::RateLimited(msg)
            | Self::QueueFull(msg) => msg.as_str(),
            Self::Internal(_) => "Internal daemon error",
        }
    }
}

impl fmt::Display for DaemonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized(msg)
            | Self::Forbidden(msg)
            | Self::BadRequest(msg)
            | Self::ReplayDetected(msg)
            | Self::PayloadTooLarge(msg)
            | Self::RateLimited(msg)
            | Self::QueueFull(msg)
            | Self::Internal(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for DaemonError {}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: &'a str,
}

impl IntoResponse for DaemonError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        if matches!(self, Self::Internal(_)) {
            tracing::error!(error = %self, "daemon internal error");
        }
        let body = Json(ErrorEnvelope {
            error: ErrorBody {
                code: self.code(),
                message: self.public_message(),
            },
        });
        (status, body).into_response()
    }
}
