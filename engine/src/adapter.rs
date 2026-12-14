// SPDX-License-Identifier: AGPL-3.0-only

//! Domain contracts for built-in (`exec`, `ndjson`, `http`) and external process step adapters.
//!
//! Defines [`StepAdapter`], [`AdapterManifest`], capability allowlists ([`AdapterCapability`]),
//! typed input schema validation, pinned binary manifests ([`ExternalAdapterConfig`]), and
//! bounded JSON-line RPC envelopes ([`AdapterRequest`] / [`AdapterResponse`]).

use std::collections::{BTreeMap, BTreeSet};

use kat0_pipeline_protocol::{
    limits::{MAX_ADAPTER_CAPABILITIES, MAX_ID_BYTES, MAX_TITLE_BYTES, MAX_WORKFLOW_INPUTS},
    model::{FailureKind, Status},
};
use serde::{Deserialize, Serialize};

use crate::{
    EngineError,
    artifact::{validate_safe_rel_path, validate_sha256_hex},
};

/// Schema version for [`AdapterManifest`] documents.
pub const ADAPTER_MANIFEST_SCHEMA_VERSION: u32 = 1;
/// Schema version for external adapter JSON-line request/response envelopes.
pub const ADAPTER_PROTOCOL_SCHEMA_VERSION: u32 = 1;
/// Maximum byte length accepted for a single external adapter JSON-line message.
pub const MAX_ADAPTER_MESSAGE_BYTES: usize = 64 * 1024;

/// Explicit capability granted to an adapter (deny-by-default).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AdapterCapability {
    /// Spawn local OS processes isolated in a process group.
    ExecProcess,
    /// Perform bounded outbound HTTP/TCP probes.
    NetworkHttp,
    /// Read files inside the workspace directory.
    ReadWorkspace,
    /// Upload or download pipeline artifacts.
    WriteArtifacts,
    /// Emit live NDJSON v3 events over private local IPC.
    EmitNdjson,
    /// Drive an optional external browser automation adapter (e.g. `kat0-pipeline-playwright`).
    BrowserAutomation,
}

/// Typed schema for an adapter or reusable workflow input value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterInputType {
    /// Arbitrary UTF-8 string free of control characters.
    #[default]
    String,
    /// Boolean literal (`"true"` or `"false"`).
    Bool,
    /// Signed 64-bit decimal integer.
    Int,
    /// Closed set of allowed string values (paired with `values`).
    Enum,
}

impl AdapterInputType {
    /// Validates that this type schema and its optional `values` list are well-formed.
    pub fn validate_schema(self, name: &str, values: &[String]) -> Result<(), EngineError> {
        match self {
            Self::Enum => {
                if values.is_empty() {
                    return Err(EngineError::new(format!(
                        "Enum input {name:?} must declare at least one allowed value"
                    )));
                }
                for val in values {
                    if val.trim().is_empty() || val.chars().any(char::is_control) {
                        return Err(EngineError::new(format!(
                            "Enum input {name:?} contains invalid allowed value {val:?}"
                        )));
                    }
                }
            }
            _ => {
                if !values.is_empty() {
                    return Err(EngineError::new(format!(
                        "Non-enum input {name:?} cannot specify `values`"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Validates a concrete string value against this input type.
    pub fn validate_value(
        self,
        name: &str,
        values: &[String],
        value: &str,
    ) -> Result<(), EngineError> {
        if value.chars().any(char::is_control) {
            return Err(EngineError::new(format!(
                "Input {name:?} cannot contain control characters"
            )));
        }
        match self {
            Self::String => Ok(()),
            Self::Bool => match value {
                "true" | "false" => Ok(()),
                other => Err(EngineError::new(format!(
                    "Input {name:?} expects a boolean ('true' or 'false'), got {other:?}"
                ))),
            },
            Self::Int => value.parse::<i64>().map(|_| ()).map_err(|_| {
                EngineError::new(format!(
                    "Input {name:?} expects a 64-bit integer, got {value:?}"
                ))
            }),
            Self::Enum => {
                if values.iter().any(|allowed| allowed == value) {
                    Ok(())
                } else {
                    Err(EngineError::new(format!(
                        "Input {name:?} value {value:?} is not in allowed enum values: {}",
                        values.join(", ")
                    )))
                }
            }
        }
    }
}

/// Declaration of a single named input accepted by an [`AdapterManifest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterInputSchema {
    /// Unique ASCII input key (`[A-Za-z0-9_-]`).
    pub name: String,
    /// Value type constraint (`string`, `bool`, `int`, or `enum`).
    #[serde(rename = "type", default)]
    pub kind: AdapterInputType,
    /// Allowed enum values when `kind == AdapterInputType::Enum`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
    /// Whether callers must supply this input when no default exists.
    #[serde(default)]
    pub required: bool,
    /// Optional default value applied when omitted by the caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    /// Short human-readable description.
    #[serde(default)]
    pub description: String,
}

/// Self-describing manifest declaring an adapter's identity, inputs, capabilities, and optional
/// SHA-256 digest (mandatory for external binary adapters).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterManifest {
    /// Manifest format version; must equal [`ADAPTER_MANIFEST_SCHEMA_VERSION`] (`1`).
    pub schema_version: u32,
    /// Unique ASCII adapter identifier (e.g. `"exec"`, `"http"`, `"ndjson"`, `"playwright"`).
    pub name: String,
    /// Semantic version string of this adapter.
    pub version: String,
    /// Short description of what this adapter executes.
    #[serde(default)]
    pub description: String,
    /// Required capabilities checked against runtime policy before execution.
    #[serde(default)]
    pub capabilities: BTreeSet<AdapterCapability>,
    /// Declared input parameter schemas.
    #[serde(default)]
    pub inputs: Vec<AdapterInputSchema>,
    /// Optional 64-hex SHA-256 binary digest (required for external process adapters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

impl AdapterManifest {
    /// Validates manifest schema version, identifiers, capability count, input schemas, and SHA-256.
    pub fn validate(&self) -> Result<(), EngineError> {
        if self.schema_version != ADAPTER_MANIFEST_SCHEMA_VERSION {
            return Err(EngineError::new(format!(
                "Unsupported adapter manifest schema_version {}; expected {ADAPTER_MANIFEST_SCHEMA_VERSION}",
                self.schema_version
            )));
        }
        validate_adapter_name(&self.name)?;
        if self.version.trim().is_empty()
            || self.version.len() > MAX_ID_BYTES
            || self.version.chars().any(char::is_control)
        {
            return Err(EngineError::new(format!(
                "Adapter {:?} has invalid version {:?}",
                self.name, self.version
            )));
        }
        if self.description.len() > MAX_TITLE_BYTES
            || self.description.chars().any(char::is_control)
        {
            return Err(EngineError::new(format!(
                "Adapter {:?} description is oversized or contains control characters",
                self.name
            )));
        }
        if self.capabilities.len() > MAX_ADAPTER_CAPABILITIES {
            return Err(EngineError::new(format!(
                "Adapter {:?} exceeds maximum of {MAX_ADAPTER_CAPABILITIES} capabilities",
                self.name
            )));
        }
        if self.inputs.len() > MAX_WORKFLOW_INPUTS {
            return Err(EngineError::new(format!(
                "Adapter {:?} exceeds maximum of {MAX_WORKFLOW_INPUTS} inputs",
                self.name
            )));
        }
        let mut seen = BTreeSet::new();
        for input in &self.inputs {
            validate_adapter_name(&input.name)?;
            if !seen.insert(input.name.as_str()) {
                return Err(EngineError::new(format!(
                    "Duplicate input {:?} in adapter {:?}",
                    input.name, self.name
                )));
            }
            input.kind.validate_schema(&input.name, &input.values)?;
            if let Some(default_val) = &input.default {
                input
                    .kind
                    .validate_value(&input.name, &input.values, default_val)?;
            }
        }
        if let Some(digest) = &self.sha256 {
            validate_sha256_hex(digest)?;
        }
        Ok(())
    }

    /// Validates caller-provided `inputs` against this manifest, applying defaults and rejecting
    /// unknown keys, missing required keys, or type mismatches.
    pub fn resolve_inputs(
        &self,
        provided: &BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, String>, EngineError> {
        let schema_by_name: BTreeMap<&str, &AdapterInputSchema> = self
            .inputs
            .iter()
            .map(|item| (item.name.as_str(), item))
            .collect();

        for key in provided.keys() {
            if !schema_by_name.contains_key(key.as_str()) {
                return Err(EngineError::new(format!(
                    "Unknown input {key:?} for adapter {:?}",
                    self.name
                )));
            }
        }

        let mut resolved = BTreeMap::new();
        for schema in &self.inputs {
            match provided.get(&schema.name) {
                Some(val) => {
                    schema
                        .kind
                        .validate_value(&schema.name, &schema.values, val)?;
                    resolved.insert(schema.name.clone(), val.clone());
                }
                None => match &schema.default {
                    Some(default_val) => {
                        resolved.insert(schema.name.clone(), default_val.clone());
                    }
                    None if schema.required => {
                        return Err(EngineError::new(format!(
                            "Missing required input {:?} for adapter {:?}",
                            schema.name, self.name
                        )));
                    }
                    None => {}
                },
            }
        }
        Ok(resolved)
    }
}

/// Layer 1 domain contract implemented by built-in and optional ecosystem step adapters
/// (for example `kat0-pipeline-playwright`).
pub trait StepAdapter: Send + Sync {
    /// Returns the static manifest describing this adapter's inputs and required capabilities.
    fn manifest(&self) -> &AdapterManifest;

    /// Validates and resolves caller inputs against [`Self::manifest`].
    fn validate_inputs(
        &self,
        inputs: &BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, String>, EngineError> {
        self.manifest().resolve_inputs(inputs)
    }
}

/// Declarative registration of a pinned external process adapter inside a workflow document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalAdapterConfig {
    /// Safe relative POSIX path to the local adapter executable (must not traverse outside workspace).
    pub path: String,
    /// Mandatory 64-character lowercase hex SHA-256 digest verified before executing the binary.
    pub sha256: String,
    /// Explicit capability allowlist granted to this external adapter.
    #[serde(default)]
    pub capabilities: BTreeSet<AdapterCapability>,
}

impl ExternalAdapterConfig {
    /// Validates path traversal safety, pinned SHA-256 syntax, and capability bounds.
    pub fn validate(&self, name: &str) -> Result<(), EngineError> {
        validate_adapter_name(name)?;
        validate_safe_rel_path(&self.path, "external adapter path")?;
        validate_sha256_hex(&self.sha256)?;
        if self.capabilities.len() > MAX_ADAPTER_CAPABILITIES {
            return Err(EngineError::new(format!(
                "External adapter {name:?} exceeds maximum of {MAX_ADAPTER_CAPABILITIES} capabilities"
            )));
        }
        Ok(())
    }
}

/// Bounded JSON-line request sent over `stdin` to an external process adapter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterRequest {
    /// Protocol version; must equal [`ADAPTER_PROTOCOL_SCHEMA_VERSION`] (`1`).
    pub schema_version: u32,
    /// Adapter name being invoked.
    pub adapter: String,
    /// Parent job identifier.
    pub job_id: String,
    /// Step identifier.
    pub step_id: String,
    /// Resolved key/value step inputs.
    #[serde(default)]
    pub inputs: BTreeMap<String, String>,
    /// Capabilities granted by the orchestrator for this invocation.
    #[serde(default)]
    pub capabilities: BTreeSet<AdapterCapability>,
}

impl AdapterRequest {
    /// Encodes this request as a single bounded JSON line.
    pub fn encode_line(&self) -> Result<String, EngineError> {
        let encoded = serde_json::to_string(self).map_err(|error| {
            EngineError::new(format!("Failed to serialize adapter request: {error}"))
        })?;
        if encoded.len() > MAX_ADAPTER_MESSAGE_BYTES {
            return Err(EngineError::new(format!(
                "Adapter request exceeds maximum of {} KiB",
                MAX_ADAPTER_MESSAGE_BYTES / 1024
            )));
        }
        Ok(encoded)
    }

    /// Decodes a bounded JSON-line adapter request.
    pub fn decode_line(line: &str) -> Result<Self, EngineError> {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() || trimmed.len() > MAX_ADAPTER_MESSAGE_BYTES {
            return Err(EngineError::new(format!(
                "Adapter request must be non-empty and at most {} KiB",
                MAX_ADAPTER_MESSAGE_BYTES / 1024
            )));
        }
        let req: Self = serde_json::from_str(trimmed)
            .map_err(|error| EngineError::new(format!("Invalid adapter request JSON: {error}")))?;
        if req.schema_version != ADAPTER_PROTOCOL_SCHEMA_VERSION {
            return Err(EngineError::new(format!(
                "Unsupported adapter request schema_version {}; expected {ADAPTER_PROTOCOL_SCHEMA_VERSION}",
                req.schema_version
            )));
        }
        Ok(req)
    }
}

/// Bounded JSON-line response returned on `stdout` by an external process adapter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterResponse {
    /// Protocol version; must equal [`ADAPTER_PROTOCOL_SCHEMA_VERSION`] (`1`).
    pub schema_version: u32,
    /// Execution status (`Passed`, `Failed`, or `Cancelled`).
    pub status: Status,
    /// Optional failure classification when `status == Status::Failed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_kind: Option<FailureKind>,
    /// Optional sanitized key/value outputs published to `KAT0_PIPELINE_OUTPUT`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub outputs: BTreeMap<String, String>,
    /// Optional short human-readable summary message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl AdapterResponse {
    /// Encodes this response as a single bounded JSON line.
    pub fn encode_line(&self) -> Result<String, EngineError> {
        let encoded = serde_json::to_string(self).map_err(|error| {
            EngineError::new(format!("Failed to serialize adapter response: {error}"))
        })?;
        if encoded.len() > MAX_ADAPTER_MESSAGE_BYTES {
            return Err(EngineError::new(format!(
                "Adapter response exceeds maximum of {} KiB",
                MAX_ADAPTER_MESSAGE_BYTES / 1024
            )));
        }
        Ok(encoded)
    }

    /// Decodes and validates a bounded JSON-line response from an external adapter.
    pub fn decode_line(line: &str) -> Result<Self, EngineError> {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() || trimmed.len() > MAX_ADAPTER_MESSAGE_BYTES {
            return Err(EngineError::new(format!(
                "Adapter response must be non-empty and at most {} KiB",
                MAX_ADAPTER_MESSAGE_BYTES / 1024
            )));
        }
        let resp: Self = serde_json::from_str(trimmed)
            .map_err(|error| EngineError::new(format!("Invalid adapter response JSON: {error}")))?;
        if resp.schema_version != ADAPTER_PROTOCOL_SCHEMA_VERSION {
            return Err(EngineError::new(format!(
                "Unsupported adapter response schema_version {}; expected {ADAPTER_PROTOCOL_SCHEMA_VERSION}",
                resp.schema_version
            )));
        }
        if !matches!(
            resp.status,
            Status::Passed | Status::Failed | Status::Cancelled
        ) {
            return Err(EngineError::new(format!(
                "Adapter response status must be terminal (passed, failed, or cancelled), got {:?}",
                resp.status
            )));
        }
        Ok(resp)
    }
}

/// Returns the manifest for the built-in `exec` process adapter.
pub(crate) fn builtin_exec_manifest() -> AdapterManifest {
    AdapterManifest {
        schema_version: ADAPTER_MANIFEST_SCHEMA_VERSION,
        name: "exec".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        description:
            "Execute local shell scripts or direct argv commands with process-group isolation"
                .to_owned(),
        capabilities: BTreeSet::from([
            AdapterCapability::ExecProcess,
            AdapterCapability::ReadWorkspace,
        ]),
        inputs: vec![AdapterInputSchema {
            name: "run".to_owned(),
            kind: AdapterInputType::String,
            values: Vec::new(),
            required: true,
            default: None,
            description: "Shell command string to execute".to_owned(),
        }],
        sha256: None,
    }
}

/// Returns the manifest for the built-in `ndjson` IPC producer adapter.
pub(crate) fn builtin_ndjson_manifest() -> AdapterManifest {
    AdapterManifest {
        schema_version: ADAPTER_MANIFEST_SCHEMA_VERSION,
        name: "ndjson".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        description: "Run an external NDJSON v3 producer connected over a private local IPC socket"
            .to_owned(),
        capabilities: BTreeSet::from([
            AdapterCapability::ExecProcess,
            AdapterCapability::EmitNdjson,
            AdapterCapability::ReadWorkspace,
        ]),
        inputs: vec![AdapterInputSchema {
            name: "run".to_owned(),
            kind: AdapterInputType::String,
            values: Vec::new(),
            required: true,
            default: None,
            description: "Command emitting NDJSON v3 events to KAT0_PIPELINE_EVENTS_SOCK"
                .to_owned(),
        }],
        sha256: None,
    }
}

/// Returns the manifest for the built-in `http` probe/healthcheck adapter.
pub(crate) fn builtin_http_manifest() -> AdapterManifest {
    AdapterManifest {
        schema_version: ADAPTER_MANIFEST_SCHEMA_VERSION,
        name: "http".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        description:
            "Bounded HTTP/1.1 healthcheck probe with status code and optional body assertion"
                .to_owned(),
        capabilities: BTreeSet::from([AdapterCapability::NetworkHttp]),
        inputs: vec![
            AdapterInputSchema {
                name: "url".to_owned(),
                kind: AdapterInputType::String,
                values: Vec::new(),
                required: true,
                default: None,
                description: "Target http://host[:port]/path endpoint".to_owned(),
            },
            AdapterInputSchema {
                name: "method".to_owned(),
                kind: AdapterInputType::Enum,
                values: vec!["GET".to_owned(), "HEAD".to_owned(), "POST".to_owned()],
                required: false,
                default: Some("GET".to_owned()),
                description: "HTTP method (GET, HEAD, or POST)".to_owned(),
            },
            AdapterInputSchema {
                name: "expect_status".to_owned(),
                kind: AdapterInputType::Int,
                values: Vec::new(),
                required: false,
                default: Some("200".to_owned()),
                description: "Expected HTTP status code (100..=599)".to_owned(),
            },
            AdapterInputSchema {
                name: "expect_body_contains".to_owned(),
                kind: AdapterInputType::String,
                values: Vec::new(),
                required: false,
                default: None,
                description: "Optional substring expected in the bounded response body".to_owned(),
            },
        ],
        sha256: None,
    }
}

/// Returns the canonical manifest for workspace-pinned external release publisher adapters
/// (`[adapters.<name>]`).
///
/// Enforces the exact capability allowlist (`ExecProcess`, `NetworkHttp`, `ReadWorkspace`) and
/// typed `action` / optional `provider` inputs for delegating publication to `gh`, `glab`, or
/// `cargo`.
pub fn release_publisher_adapter_manifest() -> AdapterManifest {
    AdapterManifest {
        schema_version: ADAPTER_MANIFEST_SCHEMA_VERSION,
        name: "release-publisher".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        description:
            "Workspace-pinned external release publication adapter delegating to gh, glab, or cargo"
                .to_owned(),
        capabilities: BTreeSet::from([
            AdapterCapability::ExecProcess,
            AdapterCapability::NetworkHttp,
            AdapterCapability::ReadWorkspace,
        ]),
        inputs: vec![
            AdapterInputSchema {
                name: "action".to_owned(),
                kind: AdapterInputType::Enum,
                values: vec![
                    "publish-draft".to_owned(),
                    "promote".to_owned(),
                    "publish-crates".to_owned(),
                    "publish-gitlab".to_owned(),
                ],
                required: true,
                default: None,
                description: "Idempotent release publication action to execute".to_owned(),
            },
            AdapterInputSchema {
                name: "provider".to_owned(),
                kind: AdapterInputType::Enum,
                values: vec![
                    "github".to_owned(),
                    "gitlab".to_owned(),
                    "crates".to_owned(),
                ],
                required: false,
                default: None,
                description: "Optional explicit provider guard matching `action`".to_owned(),
            },
        ],
        sha256: None,
    }
}

/// Validates that an external release publisher adapter's granted capability set matches the
/// allowed least-privilege set (`ExecProcess`, `NetworkHttp`, `ReadWorkspace`) with no missing
/// required capabilities and no disallowed extra capabilities.
pub fn validate_release_adapter_capabilities(
    granted: &BTreeSet<AdapterCapability>,
) -> Result<(), EngineError> {
    let required = release_publisher_adapter_manifest().capabilities;
    for cap in &required {
        if !granted.contains(cap) {
            return Err(EngineError::new(format!(
                "Release publisher adapter is missing required capability {cap:?}"
            )));
        }
    }
    for cap in granted {
        if !required.contains(cap) {
            return Err(EngineError::new(format!(
                "Release publisher adapter declares disallowed extra capability {cap:?}"
            )));
        }
    }
    Ok(())
}

/// Looks up a built-in adapter manifest by name (`exec`, `ndjson`, `http`).
pub fn builtin_adapter_manifest(name: &str) -> Option<AdapterManifest> {
    match name {
        "exec" => Some(builtin_exec_manifest()),
        "ndjson" => Some(builtin_ndjson_manifest()),
        "http" => Some(builtin_http_manifest()),
        _ => None,
    }
}

fn validate_adapter_name(name: &str) -> Result<(), EngineError> {
    if name.is_empty()
        || name.len() > MAX_ID_BYTES
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(EngineError::new(format!(
            "Invalid adapter identifier {name:?}: expected 1..={MAX_ID_BYTES} ASCII [A-Za-z0-9_-] bytes"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_builtin_manifests_and_typed_inputs() {
        for name in ["exec", "ndjson", "http"] {
            let manifest = builtin_adapter_manifest(name).expect("built-in adapter");
            manifest.validate().unwrap();
        }

        let http = builtin_http_manifest();
        let resolved = http
            .resolve_inputs(&BTreeMap::from([(
                "url".into(),
                "http://127.0.0.1:8080/health".into(),
            )]))
            .unwrap();
        assert_eq!(resolved.get("method").map(String::as_str), Some("GET"));
        assert_eq!(
            resolved.get("expect_status").map(String::as_str),
            Some("200")
        );

        // Reject missing required input, unknown input, and bad enum/int types.
        assert!(http.resolve_inputs(&BTreeMap::new()).is_err());
        assert!(
            http.resolve_inputs(&BTreeMap::from([
                ("url".into(), "http://127.0.0.1/".into()),
                ("unknown".into(), "1".into()),
            ]))
            .is_err()
        );
        assert!(
            http.resolve_inputs(&BTreeMap::from([
                ("url".into(), "http://127.0.0.1/".into()),
                ("method".into(), "DELETE".into()),
            ]))
            .is_err()
        );
        assert!(
            http.resolve_inputs(&BTreeMap::from([
                ("url".into(), "http://127.0.0.1/".into()),
                ("expect_status".into(), "not-a-number".into()),
            ]))
            .is_err()
        );
    }

    #[test]
    fn validates_external_adapter_config_and_rpc_envelopes() {
        let digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let cfg = ExternalAdapterConfig {
            path: "adapters/kat0-adapter-demo".into(),
            sha256: digest.into(),
            capabilities: BTreeSet::from([AdapterCapability::ReadWorkspace]),
        };
        cfg.validate("demo").unwrap();

        // Reject traversal and bad SHA-256.
        let mut bad_path = cfg.clone();
        bad_path.path = "../evil".into();
        assert!(bad_path.validate("demo").is_err());

        let mut bad_sha = cfg;
        bad_sha.sha256 = "not-hex".into();
        assert!(bad_sha.validate("demo").is_err());

        let req = AdapterRequest {
            schema_version: ADAPTER_PROTOCOL_SCHEMA_VERSION,
            adapter: "demo".into(),
            job_id: "j1".into(),
            step_id: "s1".into(),
            inputs: BTreeMap::from([("k".into(), "v".into())]),
            capabilities: BTreeSet::from([AdapterCapability::ReadWorkspace]),
        };
        let req_line = req.encode_line().unwrap();
        assert_eq!(AdapterRequest::decode_line(&req_line).unwrap(), req);

        let resp = AdapterResponse {
            schema_version: ADAPTER_PROTOCOL_SCHEMA_VERSION,
            status: Status::Passed,
            failure_kind: None,
            outputs: BTreeMap::from([("ready".into(), "true".into())]),
            message: Some("ok".into()),
        };
        let resp_line = resp.encode_line().unwrap();
        assert_eq!(AdapterResponse::decode_line(&resp_line).unwrap(), resp);

        // Non-terminal response status must be rejected.
        let bad_resp = r#"{"schema_version":1,"status":"running"}"#;
        assert!(AdapterResponse::decode_line(bad_resp).is_err());

        // Release publisher adapter contract: exact allowlist and typed action inputs.
        let rel_manifest = release_publisher_adapter_manifest();
        rel_manifest.validate().unwrap();
        validate_release_adapter_capabilities(&rel_manifest.capabilities).unwrap();
        let mut missing_cap = rel_manifest.capabilities.clone();
        missing_cap.remove(&AdapterCapability::NetworkHttp);
        assert!(validate_release_adapter_capabilities(&missing_cap).is_err());
        let mut extra_cap = rel_manifest.capabilities.clone();
        extra_cap.insert(AdapterCapability::BrowserAutomation);
        assert!(validate_release_adapter_capabilities(&extra_cap).is_err());

        let valid_inputs = BTreeMap::from([("action".into(), "publish-gitlab".into())]);
        assert!(rel_manifest.resolve_inputs(&valid_inputs).is_ok());
        let bad_inputs = BTreeMap::from([("action".into(), "arbitrary-shell".into())]);
        assert!(rel_manifest.resolve_inputs(&bad_inputs).is_err());
    }
}
