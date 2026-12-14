// SPDX-License-Identifier: AGPL-3.0-only

//! Built-in bounded HTTP/1.1 probe step adapter (`adapter = "http"`).

use std::{collections::BTreeMap, time::Duration};

use kat0_pipeline_protocol::model::FailureKind as ProtocolFailureKind;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
    sync::watch,
    time::timeout,
};

use crate::exec::{StepRunOutcome, scrub_with_redactor};

use super::AdapterRunContext;

/// Maximum HTTP response bytes read by the built-in `http` probe adapter (64 KiB).
const MAX_HTTP_PROBE_RESPONSE_BYTES: usize = 64 * 1024;

/// Default timeout for the built-in `http` probe adapter when step `timeout_ms` is unset.
const DEFAULT_HTTP_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, PartialEq, Eq)]
pub(super) struct ParsedHttpUrl {
    pub(super) connect_addr: String,
    pub(super) host_header: String,
    pub(super) path_and_query: String,
}

pub(super) fn parse_http_url(url: &str) -> Result<ParsedHttpUrl, String> {
    if url.chars().any(char::is_control) {
        return Err("HTTP adapter URL must not contain control characters".to_owned());
    }
    let Some(rest) = url.strip_prefix("http://") else {
        return Err(
            "Built-in `http` adapter supports plain `http://host[:port]/path` probes only"
                .to_owned(),
        );
    };
    // Strip `#fragment` before splitting authority and path/query (RFC 9110 §7.1 forbids sending
    // fragments in the HTTP request-target).
    let without_fragment = rest.split('#').next().unwrap_or(rest);
    let (authority, path_and_query) = match without_fragment.find('/') {
        Some(idx) => (
            without_fragment.get(..idx).unwrap_or(without_fragment),
            without_fragment.get(idx..).unwrap_or("/"),
        ),
        None => (without_fragment, "/"),
    };
    if authority.is_empty() || authority.contains('@') || authority.contains(' ') {
        return Err("Invalid HTTP authority in probe URL".to_owned());
    }
    if path_and_query.contains(' ') {
        return Err("HTTP path must not contain spaces".to_owned());
    }

    let (host, port) = if let Some(bracket_rest) = authority.strip_prefix('[') {
        let Some((ipv6, after)) = bracket_rest.split_once(']') else {
            return Err("Malformed IPv6 host in probe URL".to_owned());
        };
        let port = if after.is_empty() {
            80u16
        } else if let Some(port_str) = after.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| format!("Invalid port in probe URL: {port_str:?}"))?
        } else {
            return Err("Malformed port after IPv6 literal".to_owned());
        };
        (format!("[{ipv6}]"), port)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| format!("Invalid port in probe URL: {port_str:?}"))?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), 80u16)
    };

    if host.is_empty() || port == 0 {
        return Err("HTTP probe URL requires a non-empty host and non-zero port".to_owned());
    }

    Ok(ParsedHttpUrl {
        connect_addr: format!("{host}:{port}"),
        host_header: authority.to_owned(),
        path_and_query: path_and_query.to_owned(),
    })
}

pub(super) async fn run_builtin_http(
    inputs: &BTreeMap<String, String>,
    ctx: &AdapterRunContext<'_>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> StepRunOutcome {
    let Some(url) = inputs.get("url") else {
        return record_http_startup_error(ctx, "HTTP adapter requires a `url` input");
    };
    let parsed = match parse_http_url(url) {
        Ok(p) => p,
        Err(err) => {
            return record_http_startup_error(ctx, &format!("HTTP adapter invalid URL: {err}"));
        }
    };
    let method = inputs.get("method").map(String::as_str).unwrap_or("GET");
    if !matches!(method, "GET" | "HEAD" | "POST") {
        return record_http_startup_error(
            ctx,
            &format!("HTTP adapter unsupported method {method:?}; expected GET, HEAD, or POST"),
        );
    }
    let raw_expect_status = inputs
        .get("expect_status")
        .map(String::as_str)
        .unwrap_or("200");
    let expect_status: u16 = match raw_expect_status.parse() {
        Ok(code) if (100..=599).contains(&code) => code,
        _ => {
            return record_http_startup_error(
                ctx,
                &format!(
                    "HTTP adapter invalid expect_status {raw_expect_status:?}; expected integer in 100..=599"
                ),
            );
        }
    };
    let expect_body = inputs.get("expect_body_contains").map(String::as_str);

    let probe_timeout = ctx
        .timeout_ms
        .map(Duration::from_millis)
        .unwrap_or(DEFAULT_HTTP_PROBE_TIMEOUT);

    let probe_future = async {
        let mut stream = TcpStream::connect(&parsed.connect_addr)
            .await
            .map_err(|_| ProtocolFailureKind::Execution)?;
        let extra_headers = if method == "POST" {
            "Content-Length: 0\r\n"
        } else {
            ""
        };
        let request = format!(
            "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: kat0-pipeline-http-adapter\r\n{extra_headers}Connection: close\r\n\r\n",
            parsed.path_and_query, parsed.host_header
        );
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|_| ProtocolFailureKind::Execution)?;
        // Let the HTTP server close the connection after sending its response (`Connection: close`).

        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        while buf.len() < MAX_HTTP_PROBE_RESPONSE_BYTES {
            let to_read = (MAX_HTTP_PROBE_RESPONSE_BYTES - buf.len()).min(chunk.len());
            let Some(read_buf) = chunk.get_mut(..to_read) else {
                break;
            };
            let read_len = stream
                .read(read_buf)
                .await
                .map_err(|_| ProtocolFailureKind::Execution)?;
            if read_len == 0 {
                break;
            }
            if let Some(bytes) = chunk.get(..read_len) {
                buf.extend_from_slice(bytes);
            }
        }

        let response_text = String::from_utf8_lossy(&buf);
        let status_code =
            parse_http_status_line(&response_text).ok_or(ProtocolFailureKind::Execution)?;
        let safe_url = scrub_with_redactor(ctx.redactor, sanitize_url_for_log(url));
        if status_code != expect_status {
            let msg = format!(
                "HTTP adapter probe {safe_url} returned status {status_code}, expected {expect_status}"
            );
            eprintln!("[kat0-pipeline] {msg}");
            ctx.record_error(&msg);
            return Err(ProtocolFailureKind::Assertion);
        }
        if let Some(needle) = expect_body {
            let body = response_text
                .split_once("\r\n\r\n")
                .map(|(_, body)| body)
                .unwrap_or("");
            if !body.contains(needle) {
                let msg = format!(
                    "HTTP adapter probe {safe_url} body did not contain expected substring"
                );
                eprintln!("[kat0-pipeline] {msg}");
                ctx.record_error(&msg);
                return Err(ProtocolFailureKind::Assertion);
            }
        }
        Ok(())
    };

    tokio::select! {
        biased;
        changed = cancel_rx.changed() => {
            if changed.is_ok() && *cancel_rx.borrow() {
                return StepRunOutcome::Cancelled;
            }
            StepRunOutcome::Failed(ProtocolFailureKind::Execution)
        }
        res = timeout(probe_timeout, probe_future) => match res {
            Ok(Ok(())) => StepRunOutcome::Passed,
            Ok(Err(kind)) => StepRunOutcome::Failed(kind),
            Err(_) => StepRunOutcome::Failed(ProtocolFailureKind::Timeout),
        }
    }
}

fn record_http_startup_error(ctx: &AdapterRunContext<'_>, msg: &str) -> StepRunOutcome {
    eprintln!("[kat0-pipeline] {}", scrub_with_redactor(ctx.redactor, msg));
    ctx.record_error(msg);
    StepRunOutcome::Failed(ProtocolFailureKind::Startup)
}

fn parse_http_status_line(response: &str) -> Option<u16> {
    let first_line = response.lines().next()?;
    let mut parts = first_line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

/// Strips any query string (`?...`) or fragment (`#...`) from an HTTP probe URL before logging
/// so query-borne API tokens cannot leak into terminal or diagnostic logs.
pub(super) fn sanitize_url_for_log(url: &str) -> &str {
    url.split(['?', '#']).next().unwrap_or(url)
}
