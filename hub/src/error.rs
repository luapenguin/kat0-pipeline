// SPDX-License-Identifier: AGPL-3.0-only

//! Typed domain and HTTP boundary errors for `kat0-pipeline-hub`.

use std::fmt;

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Serialize;

/// Typed hub error mapped deterministically to HTTP status codes without leaking internal paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HubError {
    /// Missing or invalid bearer / registration / lease credentials (`401 Unauthorized`).
    Unauthorized(String),
    /// Access denied or endpoint disabled by policy (`403 Forbidden`).
    Forbidden(String),
    /// Malformed payload, headers, or workflow definition (`400 Bad Request`).
    BadRequest(String),
    /// Requested run, agent, lease, or artifact was not found (`404 Not Found`).
    NotFound(String),
    /// Payload exceeds protocol size limits (`413 Payload Too Large`).
    PayloadTooLarge(String),
    /// Internal runtime, TLS, or storage failure (`500 Internal Server Error`, sanitized externally).
    Internal(String),
}

impl HubError {
    /// Stable machine-readable error code returned in JSON responses.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unauthorized(_) => "unauthorized",
            Self::Forbidden(_) => "forbidden",
            Self::BadRequest(_) => "bad_request",
            Self::NotFound(_) => "not_found",
            Self::PayloadTooLarge(_) => "payload_too_large",
            Self::Internal(_) => "internal_error",
        }
    }

    /// HTTP status code associated with this error.
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Client-safe message that avoids exposing internal filesystem or database details.
    pub fn public_message(&self) -> &str {
        match self {
            Self::Unauthorized(msg)
            | Self::Forbidden(msg)
            | Self::BadRequest(msg)
            | Self::NotFound(msg)
            | Self::PayloadTooLarge(msg) => msg.as_str(),
            Self::Internal(_) => "Internal hub error",
        }
    }
}

impl fmt::Display for HubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized(msg)
            | Self::Forbidden(msg)
            | Self::BadRequest(msg)
            | Self::NotFound(msg)
            | Self::PayloadTooLarge(msg)
            | Self::Internal(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for HubError {}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: &'a str,
}

impl IntoResponse for HubError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        if matches!(self, Self::Internal(_)) {
            tracing::error!(error = %self, "hub internal error");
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
