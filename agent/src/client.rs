// SPDX-License-Identifier: AGPL-3.0-only

//! Outbound-only HTTP/1.1 + TLS/mTLS client for communicating with `kat0-pipeline-hub`.

use std::time::Duration;

use http_body_util::{BodyExt as _, Full};
use hyper::{
    Method, Request, StatusCode,
    body::Bytes,
    header::{AUTHORIZATION, CONTENT_TYPE, HOST},
};
use hyper_util::rt::TokioIo;
use kat0_pipeline_engine::{
    AgentHeartbeatRequest, AgentHeartbeatResponse, AgentInfo, AgentRegisterRequest,
    AgentRegisterResponse, ArtifactDescriptor, LeaseCompleteRequest, LeaseEventBatchRequest,
    LeasePollResponse, RunStatusResponse, SubmitRunRequest, SubmitRunResponse,
};
use kat0_pipeline_protocol::limits::{MAX_ARTIFACT_BYTES, MAX_HUB_BODY_BYTES};
use rustls_pki_types::ServerName;
use serde::{Serialize, de::DeserializeOwned};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::tls::AgentTlsConfig;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Parsed hub base endpoint (`http://host:port` or `https://host:port`).
#[derive(Clone, Debug)]
struct HubEndpoint {
    https: bool,
    host: String,
    port: u16,
    host_header: String,
}

impl HubEndpoint {
    fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim().trim_end_matches('/');
        let (https, rest) = if let Some(after) = trimmed.strip_prefix("https://") {
            (true, after)
        } else if let Some(after) = trimmed.strip_prefix("http://") {
            (false, after)
        } else {
            return Err(format!(
                "Hub URL {raw:?} must start with 'https://' or 'http://'"
            ));
        };
        if rest.contains('/') || rest.contains('?') || rest.contains('#') || rest.contains('@') {
            return Err(format!(
                "Hub URL {raw:?} must contain only scheme and host[:port]"
            ));
        }
        let default_port = if https { 443u16 } else { 80u16 };
        let (host, port) = if let Some((h, p)) = rest.rsplit_once(':') {
            let parsed_port: u16 = p
                .parse()
                .map_err(|_| format!("Invalid port {p:?} in hub URL {raw:?}"))?;
            (h.to_owned(), parsed_port)
        } else {
            (rest.to_owned(), default_port)
        };
        if host.is_empty() {
            return Err(format!("Missing host in hub URL {raw:?}"));
        }
        let host_header = format!("{host}:{port}");
        Ok(Self {
            https,
            host,
            port,
            host_header,
        })
    }
}

/// Outbound-only HTTP/TLS/mTLS client for `kat0-pipeline-hub`.
#[derive(Clone)]
pub struct HubClient {
    endpoint: HubEndpoint,
    tls_connector: Option<TlsConnector>,
}

impl HubClient {
    /// Constructs a new [`HubClient`] targeting `hub_url` with optional TLS/mTLS configuration.
    pub fn new(hub_url: &str, tls: Option<&AgentTlsConfig>) -> Result<Self, String> {
        let endpoint = HubEndpoint::parse(hub_url)?;
        let tls_connector = match (endpoint.https, tls) {
            (true, Some(cfg)) => Some(cfg.build_connector()?),
            (true, None) => {
                return Err(
                    "HTTPS hub URL requires --ca-cert (AgentTlsConfig) for strict certificate verification"
                        .to_owned(),
                );
            }
            (false, _) => None,
        };
        Ok(Self {
            endpoint,
            tls_connector,
        })
    }

    /// Registers this agent with the hub and obtains a rotatable `agent_token`.
    pub async fn register(
        &self,
        req: &AgentRegisterRequest,
    ) -> Result<AgentRegisterResponse, String> {
        self.post_json("/v1/agents/register", None, req).await
    }

    /// Sends a heartbeat and receives any cancelled lease IDs.
    pub async fn heartbeat(
        &self,
        agent_id: &str,
        agent_token: &str,
        req: &AgentHeartbeatRequest,
    ) -> Result<AgentHeartbeatResponse, String> {
        self.post_json(
            &format!("/v1/agents/{agent_id}/heartbeat"),
            Some(agent_token),
            req,
        )
        .await
    }

    /// Polls for a matching job lease assignment.
    pub async fn poll(
        &self,
        agent_id: &str,
        agent_token: &str,
    ) -> Result<LeasePollResponse, String> {
        let (status, body) = self
            .send_raw(
                Method::POST,
                &format!("/v1/agents/{agent_id}/poll"),
                Some(agent_token),
                &[],
                Bytes::new(),
                MAX_HUB_BODY_BYTES,
            )
            .await?;
        expect_json(status, &body)
    }

    /// Streams a batch of NDJSON v3 events for an active lease.
    pub async fn send_events(
        &self,
        lease_id: &str,
        lease_token: &str,
        req: &LeaseEventBatchRequest,
    ) -> Result<(), String> {
        let payload = serde_json::to_vec(req)
            .map_err(|err| format!("Failed to serialize event batch: {err}"))?;
        let (status, body) = self
            .send_raw(
                Method::POST,
                &format!("/v1/leases/{lease_id}/events"),
                Some(lease_token),
                &[("content-type", "application/json")],
                Bytes::from(payload),
                MAX_HUB_BODY_BYTES,
            )
            .await?;
        if status.is_success() {
            Ok(())
        } else {
            Err(format!(
                "Hub rejected lease events ({status}): {}",
                String::from_utf8_lossy(&body)
            ))
        }
    }

    /// Completes an active lease with terminal status, outputs, and uploaded artifact descriptors.
    pub async fn complete_lease(
        &self,
        lease_id: &str,
        lease_token: &str,
        req: &LeaseCompleteRequest,
    ) -> Result<(), String> {
        let payload = serde_json::to_vec(req)
            .map_err(|err| format!("Failed to serialize lease completion: {err}"))?;
        let (status, body) = self
            .send_raw(
                Method::POST,
                &format!("/v1/leases/{lease_id}/complete"),
                Some(lease_token),
                &[("content-type", "application/json")],
                Bytes::from(payload),
                MAX_HUB_BODY_BYTES,
            )
            .await?;
        if status.is_success() {
            Ok(())
        } else {
            Err(format!(
                "Hub rejected lease completion ({status}): {}",
                String::from_utf8_lossy(&body)
            ))
        }
    }

    /// Uploads a single CAS artifact scoped to `lease_id`.
    pub async fn upload_artifact(
        &self,
        lease_id: &str,
        lease_token: &str,
        name: &str,
        rel_path: &str,
        bytes: Vec<u8>,
    ) -> Result<ArtifactDescriptor, String> {
        let (status, body) = self
            .send_raw(
                Method::POST,
                &format!("/v1/leases/{lease_id}/artifacts"),
                Some(lease_token),
                &[
                    ("content-type", "application/octet-stream"),
                    ("x-kat0-artifact-name", name),
                    ("x-kat0-artifact-path", rel_path),
                ],
                Bytes::from(bytes),
                MAX_HUB_BODY_BYTES,
            )
            .await?;
        expect_json(status, &body)
    }

    /// Downloads a pre-authorized upstream `needs` artifact by SHA-256 using `lease_token`.
    pub async fn download_artifact(
        &self,
        lease_id: &str,
        lease_token: &str,
        sha256: &str,
    ) -> Result<Vec<u8>, String> {
        let (status, body) = self
            .send_raw(
                Method::GET,
                &format!("/v1/leases/{lease_id}/artifacts/{sha256}"),
                Some(lease_token),
                &[],
                Bytes::new(),
                usize::try_from(MAX_ARTIFACT_BYTES).unwrap_or(64 * 1024 * 1024),
            )
            .await?;
        if status.is_success() {
            Ok(body.to_vec())
        } else {
            Err(format!(
                "Hub rejected artifact download ({status}): {}",
                String::from_utf8_lossy(&body)
            ))
        }
    }

    /// Submits a workflow run using an admin token (`POST /v1/runs`).
    pub async fn submit_run(
        &self,
        admin_token: &str,
        req: &SubmitRunRequest,
    ) -> Result<SubmitRunResponse, String> {
        self.post_json("/v1/runs", Some(admin_token), req).await
    }

    /// Queries the status of a distributed run (`GET /v1/runs/{run_id}`).
    pub async fn get_run_status(
        &self,
        admin_token: &str,
        run_id: &str,
    ) -> Result<RunStatusResponse, String> {
        let (status, body) = self
            .send_raw(
                Method::GET,
                &format!("/v1/runs/{run_id}"),
                Some(admin_token),
                &[],
                Bytes::new(),
                MAX_HUB_BODY_BYTES,
            )
            .await?;
        expect_json(status, &body)
    }

    /// Fetches the raw v2 snapshot JSON for a distributed run (`GET /v1/runs/{run_id}/snapshot`).
    pub async fn get_run_snapshot(
        &self,
        admin_token: &str,
        run_id: &str,
    ) -> Result<Vec<u8>, String> {
        let (status, body) = self
            .send_raw(
                Method::GET,
                &format!("/v1/runs/{run_id}/snapshot"),
                Some(admin_token),
                &[],
                Bytes::new(),
                MAX_HUB_BODY_BYTES,
            )
            .await?;
        if status.is_success() {
            Ok(body.to_vec())
        } else {
            Err(format!(
                "Hub rejected snapshot fetch ({status}): {}",
                String::from_utf8_lossy(&body)
            ))
        }
    }

    /// Requests distributed cancellation of `run_id` (`POST /v1/runs/{run_id}/cancel`).
    pub async fn cancel_run(&self, admin_token: &str, run_id: &str) -> Result<(), String> {
        let (status, body) = self
            .send_raw(
                Method::POST,
                &format!("/v1/runs/{run_id}/cancel"),
                Some(admin_token),
                &[],
                Bytes::new(),
                MAX_HUB_BODY_BYTES,
            )
            .await?;
        if status.is_success() {
            Ok(())
        } else {
            Err(format!(
                "Hub rejected run cancellation ({status}): {}",
                String::from_utf8_lossy(&body)
            ))
        }
    }

    /// Lists registered agents on the hub (`GET /v1/agents`).
    pub async fn list_agents(&self, admin_token: &str) -> Result<Vec<AgentInfo>, String> {
        let (status, body) = self
            .send_raw(
                Method::GET,
                "/v1/agents",
                Some(admin_token),
                &[],
                Bytes::new(),
                MAX_HUB_BODY_BYTES,
            )
            .await?;
        expect_json(status, &body)
    }

    async fn post_json<T: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        bearer: Option<&str>,
        payload: &T,
    ) -> Result<R, String> {
        let bytes = serde_json::to_vec(payload)
            .map_err(|err| format!("Failed to serialize JSON request: {err}"))?;
        let (status, body) = self
            .send_raw(
                Method::POST,
                path,
                bearer,
                &[("content-type", "application/json")],
                Bytes::from(bytes),
                MAX_HUB_BODY_BYTES,
            )
            .await?;
        expect_json(status, &body)
    }

    async fn send_raw(
        &self,
        method: Method,
        path: &str,
        bearer: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: Bytes,
        max_response_bytes: usize,
    ) -> Result<(StatusCode, Bytes), String> {
        let addr = format!("{}:{}", self.endpoint.host, self.endpoint.port);
        let tcp = tokio::time::timeout(REQUEST_TIMEOUT, TcpStream::connect(&addr))
            .await
            .map_err(|_| format!("Timed out connecting to hub at {addr}"))?
            .map_err(|err| format!("Failed to connect to hub at {addr}: {err}"))?;

        let mut req_builder = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, &self.endpoint.host_header);
        if let Some(tok) = bearer {
            req_builder = req_builder.header(AUTHORIZATION, format!("Bearer {tok}"));
        }
        for (name, value) in extra_headers {
            if name.eq_ignore_ascii_case("content-type") {
                req_builder = req_builder.header(CONTENT_TYPE, *value);
            } else {
                req_builder = req_builder.header(*name, *value);
            }
        }
        let req = req_builder
            .body(Full::new(body))
            .map_err(|err| format!("Failed to build HTTP request: {err}"))?;

        if let Some(connector) = &self.tls_connector {
            let server_name = ServerName::try_from(self.endpoint.host.clone()).map_err(|err| {
                format!("Invalid TLS server name {:?}: {err}", self.endpoint.host)
            })?;
            let tls_stream =
                tokio::time::timeout(REQUEST_TIMEOUT, connector.connect(server_name, tcp))
                    .await
                    .map_err(|_| "TLS handshake with hub timed out".to_owned())?
                    .map_err(|err| format!("TLS/mTLS handshake failed: {err}"))?;
            execute_http1(TokioIo::new(tls_stream), req, max_response_bytes).await
        } else {
            execute_http1(TokioIo::new(tcp), req, max_response_bytes).await
        }
    }
}

async fn execute_http1<IO>(
    io: IO,
    req: Request<Full<Bytes>>,
    max_response_bytes: usize,
) -> Result<(StatusCode, Bytes), String>
where
    IO: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|err| format!("HTTP/1.1 handshake failed: {err}"))?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let response = tokio::time::timeout(REQUEST_TIMEOUT, sender.send_request(req))
        .await
        .map_err(|_| "Hub HTTP request timed out".to_owned())?
        .map_err(|err| format!("Hub HTTP request failed: {err}"))?;
    let status = response.status();
    let collected = tokio::time::timeout(REQUEST_TIMEOUT, response.into_body().collect())
        .await
        .map_err(|_| "Timed out reading hub response body".to_owned())?
        .map_err(|err| format!("Failed reading hub response body: {err}"))?;
    let bytes = collected.to_bytes();
    drop(sender);
    let _ = conn_task.await;

    if bytes.len() > max_response_bytes {
        return Err(format!(
            "Hub response body ({} bytes) exceeds limit ({max_response_bytes} bytes)",
            bytes.len()
        ));
    }
    Ok((status, bytes))
}

fn expect_json<T: DeserializeOwned>(status: StatusCode, body: &[u8]) -> Result<T, String> {
    if !status.is_success() {
        return Err(format!(
            "Hub returned HTTP {status}: {}",
            String::from_utf8_lossy(body)
        ));
    }
    serde_json::from_slice(body).map_err(|err| format!("Invalid JSON response from hub: {err}"))
}
