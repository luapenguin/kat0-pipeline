// SPDX-License-Identifier: AGPL-3.0-only

//! Loopback HTTP security middleware: `Host` pinning (DNS rebinding protection),
//! `Sec-Fetch-Site` Fetch Metadata enforcement, CSP, and baseline response headers.

use std::{io, sync::Arc};

use axum::{
    extract::{Request, State},
    http::{HeaderName, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};

const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");

#[derive(Clone)]
pub(super) struct SecurityState {
    pub(super) expected_host: Arc<str>,
    pub(super) csp: HeaderValue,
}

pub(super) fn build_csp_header(script_hash: Option<&str>) -> io::Result<HeaderValue> {
    let script_src = match script_hash {
        Some(hash) => format!("{hash} 'self' 'wasm-unsafe-eval'"),
        None => "'none'".to_owned(),
    };
    let policy = format!(
        "default-src 'none'; script-src {script_src}; style-src data:; style-src-elem data:; style-src-attr 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'"
    );
    HeaderValue::from_str(&policy)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
}

/// Enforces strict loopback `Host` matching (DNS rebinding protection), blocks cross-site
/// browser reads on live endpoints, and attaches baseline security headers to every response.
pub(super) async fn security_guard(
    State(security): State<SecurityState>,
    request: Request,
    next: Next,
) -> Response {
    let host_ok = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|host| host.eq_ignore_ascii_case(&security.expected_host));
    if !host_ok {
        return apply_security_headers(
            StatusCode::MISDIRECTED_REQUEST.into_response(),
            &security.csp,
        );
    }

    let path = request.uri().path();
    if (matches!(path, "/events" | "/snapshot")
        || path.starts_with("/artifacts/")
        || path.starts_with("/assets/"))
        && let Some(fetch_site) = request
            .headers()
            .get(&SEC_FETCH_SITE)
            .and_then(|value| value.to_str().ok())
        && !matches!(fetch_site, "same-origin" | "none")
    {
        return apply_security_headers(StatusCode::FORBIDDEN.into_response(), &security.csp);
    }

    apply_security_headers(next.run(request).await, &security.csp)
}

fn apply_security_headers(mut response: Response, csp: &HeaderValue) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CONTENT_SECURITY_POLICY, csp.clone());
    response
}
