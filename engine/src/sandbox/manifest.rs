// SPDX-License-Identifier: AGPL-3.0-only

//! Contracts for SHA-256-verified external sandbox drivers (e.g. Firecracker, Cloud Hypervisor,
//! `smolvm`, `apple-container`).
//!
//! Mirrors the security model of [`crate::adapter`]:
//! - `#[serde(deny_unknown_fields)]` on every manifest, config, and RPC struct.
//! - Mandatory 64-hex SHA-256 binary pinning (verified on disk before spawn by Layer 3).
//! - Bounded JSON-line RPC (`<= MAX_SANDBOX_DRIVER_MANIFEST_BYTES`), zero shell, zero FFI.
//! - Secret values never appear in `SandboxDriverRequest`; only `env_keys` are transmitted over
//!   JSON while values travel exclusively through the isolated child process environment.

use kat0_pipeline_protocol::{
    limits::{MAX_ID_BYTES, MAX_SANDBOX_DRIVER_MANIFEST_BYTES, MAX_TITLE_BYTES},
    model::{FailureKind, Status},
};
use serde::{Deserialize, Serialize};

use crate::{EngineError, validate_safe_rel_path, validate_sha256_hex};

use super::{
    SandboxBackend, SandboxMountRequest, SandboxNetwork, SandboxSpec, validate_command_argv,
    validate_container_name, validate_host_mount_path, validate_mount_context,
    validate_sandbox_digest, validate_sandbox_driver_name,
};

/// Schema version for [`SandboxDriverManifest`] documents.
pub const SANDBOX_DRIVER_MANIFEST_SCHEMA_VERSION: u32 = 1;
/// Schema version for external sandbox driver JSON-line RPC envelopes.
pub const SANDBOX_DRIVER_PROTOCOL_SCHEMA_VERSION: u32 = 1;

/// Self-describing manifest declaring an external sandbox driver binary and its verified SHA-256
/// digest (for Firecracker, Cloud Hypervisor, `smolvm`, `apple-container`, etc.).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxDriverManifest {
    /// Manifest format version; must equal [`SANDBOX_DRIVER_MANIFEST_SCHEMA_VERSION`] (`1`).
    pub schema_version: u32,
    /// Unique ASCII sandbox driver identifier (`[A-Za-z0-9_-]`, no leading `-`).
    pub name: String,
    /// Semantic version string of this external driver.
    pub version: String,
    /// Short human-readable description.
    #[serde(default)]
    pub description: String,
    /// Mandatory 64-character lowercase hex SHA-256 digest of the external driver binary.
    pub sha256: String,
    /// Declares whether the driver enforces `network = "none"` isolation (defaults to `true`).
    #[serde(default = "default_true")]
    pub supports_network_none: bool,
    /// Declares whether the driver enforces read-only workspace mounting (defaults to `true`).
    #[serde(default = "default_true")]
    pub supports_read_only_workspace: bool,
    /// Declares whether the driver enforces pinned `image_digest` verification (defaults to `true`).
    #[serde(default = "default_true")]
    pub supports_strict_digests: bool,
}

fn default_true() -> bool {
    true
}

impl SandboxDriverManifest {
    /// Parses and validates a TOML [`SandboxDriverManifest`] bounded by
    /// [`MAX_SANDBOX_DRIVER_MANIFEST_BYTES`].
    pub fn parse_toml(input: &str) -> Result<Self, EngineError> {
        check_manifest_size(input.len())?;
        let parsed: Self = toml::from_str(input).map_err(|err| {
            EngineError::new(format!("Invalid TOML sandbox driver manifest: {err}"))
        })?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Parses and validates a JSON [`SandboxDriverManifest`] bounded by
    /// [`MAX_SANDBOX_DRIVER_MANIFEST_BYTES`].
    pub fn parse_json(input: &str) -> Result<Self, EngineError> {
        check_manifest_size(input.len())?;
        let parsed: Self = serde_json::from_str(input).map_err(|err| {
            EngineError::new(format!("Invalid JSON sandbox driver manifest: {err}"))
        })?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Validates schema version, identifier, version, description, and mandatory SHA-256 digest.
    pub fn validate(&self) -> Result<(), EngineError> {
        if self.schema_version != SANDBOX_DRIVER_MANIFEST_SCHEMA_VERSION {
            return Err(EngineError::new(format!(
                "Unsupported sandbox driver manifest schema_version {}; expected {SANDBOX_DRIVER_MANIFEST_SCHEMA_VERSION}",
                self.schema_version
            )));
        }
        validate_sandbox_driver_name(&self.name)?;
        if self.version.trim().is_empty()
            || self.version.len() > MAX_ID_BYTES
            || self.version.chars().any(char::is_control)
        {
            return Err(EngineError::new(format!(
                "Sandbox driver {:?} has invalid version {:?}",
                self.name, self.version
            )));
        }
        if self.description.len() > MAX_TITLE_BYTES
            || self.description.chars().any(char::is_control)
        {
            return Err(EngineError::new(format!(
                "Sandbox driver {:?} description is oversized or contains control characters",
                self.name
            )));
        }
        validate_sha256_hex(&self.sha256)?;
        Ok(())
    }
}

/// Pinned external sandbox driver configuration declared under `[sandbox_drivers.<name>]` in
/// `kat0-pipeline.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSandboxDriverConfig {
    /// Repository-relative safe POSIX path to the external sandbox driver executable.
    pub path: String,
    /// Mandatory 64-character lowercase hex SHA-256 digest verified before spawning.
    pub sha256: String,
    /// Optional repository-relative path to a [`SandboxDriverManifest`] (`.toml` or `.json`)
    /// verified alongside the binary before spawning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_path: Option<String>,
}

impl ExternalSandboxDriverConfig {
    /// Validates the driver identifier, relative executable path, mandatory SHA-256 digest, and
    /// optional manifest path.
    pub fn validate(&self, name: &str) -> Result<(), EngineError> {
        validate_sandbox_driver_name(name)?;
        validate_safe_rel_path(&self.path, "sandbox_driver.path")?;
        validate_sha256_hex(&self.sha256)?;
        if let Some(manifest_path) = self.manifest_path.as_deref() {
            validate_safe_rel_path(manifest_path, "sandbox_driver.manifest_path")?;
        }
        Ok(())
    }
}

/// Operation requested from an external sandbox driver process over stdin JSON-line RPC.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxDriverAction {
    /// Launch an ephemeral microVM/sandbox, execute `command_argv`, and remove it upon exit.
    Run,
    /// Force-stop and destroy any residual microVM/sandbox identified by `container_name`.
    Cleanup,
}

/// Single-line JSON RPC request written to an external sandbox driver's `stdin`.
///
/// Security invariant: carries only `env_keys` (variable names), never secret values. Values are
/// forwarded exclusively through the child process environment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxDriverRequest {
    /// RPC protocol version; must equal [`SANDBOX_DRIVER_PROTOCOL_SCHEMA_VERSION`] (`1`).
    pub schema_version: u32,
    /// Lifecycle action (`run` or `cleanup`).
    pub action: SandboxDriverAction,
    /// Declared external driver name.
    pub driver: String,
    /// Deterministic ephemeral VM/container identifier.
    pub container_name: String,
    /// Image reference requested by `[sandbox]`.
    pub image: String,
    /// Optional pinned `sha256:<64-hex>` digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<String>,
    /// Requested network isolation mode.
    #[serde(default)]
    pub network: SandboxNetwork,
    /// Optional vCPU cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<u16>,
    /// Optional memory cap in MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u64>,
    /// Whether `/workspace` must be mounted read-only.
    pub read_only_workspace: bool,
    /// Always `true` (enforced ephemeral execution).
    pub ephemeral: bool,
    /// Host workspace root mounted at `/workspace`.
    pub workspace_host_path: String,
    /// Host output exchange subdirectory (`0777` on Unix inside a private `0700` parent directory)
    /// mounted at `/kat0-out`.
    pub output_host_dir: String,
    /// Host artifact staging exchange subdirectory (`0777` on Unix inside a private `0700` parent
    /// directory) mounted at `/kat0-artifacts`.
    pub artifacts_host_dir: String,
    /// Optional validated repository-relative working subdirectory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_subdir: Option<String>,
    /// Direct command argv to execute inside the sandbox.
    pub command_argv: Vec<String>,
    /// Names of environment variables exported to the driver process that should be forwarded into
    /// the guest (values are never serialized into the JSON request).
    #[serde(default)]
    pub env_keys: Vec<String>,
}

impl SandboxDriverRequest {
    /// Builds a validated [`SandboxDriverRequest`] from a [`SandboxSpec`] (`backend = "external"`)
    /// and [`SandboxMountRequest`], keeping all secret values out of the JSON envelope.
    pub fn from_mount_request(
        action: SandboxDriverAction,
        spec: &SandboxSpec,
        request: &SandboxMountRequest,
    ) -> Result<Self, EngineError> {
        if spec.backend != SandboxBackend::External {
            return Err(EngineError::new(format!(
                "SandboxDriverRequest requires `backend = \"external\"`, got {:?}",
                spec.backend.as_str()
            )));
        }
        let validated = validate_mount_context(spec, request)?;
        let driver = spec
            .driver
            .as_deref()
            .ok_or_else(|| EngineError::new("External sandbox spec missing `driver` name"))?
            .to_owned();
        let mut env_keys = vec![
            "KAT0_PIPELINE_OUTPUT".to_owned(),
            "KAT0_PIPELINE_ARTIFACTS_DIR".to_owned(),
        ];
        for key in request.env.keys() {
            if !matches!(
                key.as_str(),
                "KAT0_PIPELINE_OUTPUT" | "KAT0_PIPELINE_ARTIFACTS_DIR"
            ) {
                env_keys.push(key.clone());
            }
        }
        Ok(Self {
            schema_version: SANDBOX_DRIVER_PROTOCOL_SCHEMA_VERSION,
            action,
            driver,
            container_name: request.container_name.clone(),
            image: validated.image,
            image_digest: validated.pinned_hex.map(|hex| format!("sha256:{hex}")),
            network: spec.network,
            cpu: spec.cpu,
            memory_mb: spec.memory_mb,
            read_only_workspace: spec.read_only_workspace,
            ephemeral: spec.ephemeral,
            workspace_host_path: request.workspace_host_path.clone(),
            output_host_dir: request.output_host_dir.clone(),
            artifacts_host_dir: request.artifacts_host_dir.clone(),
            working_subdir: request.working_subdir.clone(),
            command_argv: request.command_argv.clone(),
            env_keys,
        })
    }

    /// Validates all request invariants, quotas, and safe paths.
    pub fn validate(&self) -> Result<(), EngineError> {
        if self.schema_version != SANDBOX_DRIVER_PROTOCOL_SCHEMA_VERSION {
            return Err(EngineError::new(format!(
                "Unsupported sandbox driver request schema_version {}; expected {SANDBOX_DRIVER_PROTOCOL_SCHEMA_VERSION}",
                self.schema_version
            )));
        }
        validate_sandbox_driver_name(&self.driver)?;
        validate_container_name(&self.container_name)?;
        if !self.ephemeral {
            return Err(EngineError::new(
                "External sandbox driver request must enforce `ephemeral = true`",
            ));
        }
        if let Some(digest) = self.image_digest.as_deref() {
            validate_sandbox_digest(digest)?;
        }
        validate_host_mount_path(&self.workspace_host_path, "workspace_host_path")?;
        validate_host_mount_path(&self.output_host_dir, "output_host_dir")?;
        validate_host_mount_path(&self.artifacts_host_dir, "artifacts_host_dir")?;
        if let Some(sub) = self.working_subdir.as_deref() {
            validate_safe_rel_path(sub, "working_subdir")?;
        }
        validate_command_argv(&self.command_argv)?;
        Ok(())
    }

    /// Encodes this request as a single bounded JSON line (no embedded newlines).
    pub fn encode_line(&self) -> Result<String, EngineError> {
        self.validate()?;
        let line = serde_json::to_string(self).map_err(|err| {
            EngineError::new(format!("Failed to encode sandbox driver request: {err}"))
        })?;
        check_manifest_size(line.len())?;
        if line.contains('\n') || line.contains('\r') {
            return Err(EngineError::new(
                "Encoded sandbox driver request contains line breaks",
            ));
        }
        Ok(line)
    }

    /// Decodes and validates a single JSON-line [`SandboxDriverRequest`].
    pub fn decode_line(line: &str) -> Result<Self, EngineError> {
        check_manifest_size(line.len())?;
        let parsed: Self = serde_json::from_str(line).map_err(|err| {
            EngineError::new(format!("Invalid sandbox driver request JSON: {err}"))
        })?;
        parsed.validate()?;
        Ok(parsed)
    }
}

/// Single-line JSON RPC response read from an external sandbox driver's `stdout`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxDriverResponse {
    /// RPC protocol version; must equal [`SANDBOX_DRIVER_PROTOCOL_SCHEMA_VERSION`] (`1`).
    pub schema_version: u32,
    /// Terminal execution status (`passed`, `failed`, or `cancelled`).
    pub status: Status,
    /// Optional typed failure classification when `status == Status::Failed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_kind: Option<FailureKind>,
    /// Optional concise human-readable diagnostic message (`<= MAX_TITLE_BYTES`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl SandboxDriverResponse {
    /// Validates protocol version, terminal status, failure kind coherence, and message bounds.
    pub fn validate(&self) -> Result<(), EngineError> {
        if self.schema_version != SANDBOX_DRIVER_PROTOCOL_SCHEMA_VERSION {
            return Err(EngineError::new(format!(
                "Unsupported sandbox driver response schema_version {}; expected {SANDBOX_DRIVER_PROTOCOL_SCHEMA_VERSION}",
                self.schema_version
            )));
        }
        if !matches!(
            self.status,
            Status::Passed | Status::Failed | Status::Cancelled
        ) {
            return Err(EngineError::new(format!(
                "External sandbox driver returned non-terminal status {:?}",
                self.status
            )));
        }
        if self.status != Status::Failed && self.failure_kind.is_some() {
            return Err(EngineError::new(
                "External sandbox driver response may only include `failure_kind` when `status == \"failed\"`",
            ));
        }
        if let Some(msg) = self.message.as_deref()
            && (msg.len() > MAX_TITLE_BYTES || msg.chars().any(char::is_control))
        {
            return Err(EngineError::new(
                "External sandbox driver response message exceeds bounds or contains control characters",
            ));
        }
        Ok(())
    }

    /// Decodes and validates a single JSON-line [`SandboxDriverResponse`].
    pub fn decode_line(line: &str) -> Result<Self, EngineError> {
        check_manifest_size(line.len())?;
        let parsed: Self = serde_json::from_str(line).map_err(|err| {
            EngineError::new(format!("Invalid sandbox driver response JSON: {err}"))
        })?;
        parsed.validate()?;
        Ok(parsed)
    }
}

fn check_manifest_size(len: usize) -> Result<(), EngineError> {
    if len > MAX_SANDBOX_DRIVER_MANIFEST_BYTES {
        return Err(EngineError::new(format!(
            "Sandbox driver manifest/RPC payload exceeds maximum of {MAX_SANDBOX_DRIVER_MANIFEST_BYTES} bytes"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn validates_sandbox_driver_manifest_and_rpc_without_leaking_secrets() {
        let digest = "c".repeat(64);
        let toml_doc = format!(
            "schema_version = 1\n\
             name = \"firecracker\"\n\
             version = \"0.2.0\"\n\
             description = \"Ephemeral Firecracker microVM driver\"\n\
             sha256 = \"{digest}\"\n"
        );
        let manifest = SandboxDriverManifest::parse_toml(&toml_doc).unwrap();
        assert_eq!(manifest.name, "firecracker");
        assert!(manifest.supports_network_none);
        assert!(manifest.supports_read_only_workspace);
        assert!(manifest.supports_strict_digests);

        // JSON round-trip and deny_unknown_fields enforcement.
        let json_doc = serde_json::to_string(&manifest).unwrap();
        assert_eq!(
            SandboxDriverManifest::parse_json(&json_doc).unwrap(),
            manifest
        );
        assert!(
            SandboxDriverManifest::parse_toml(&format!("{toml_doc}extra = 1\n")).is_err(),
            "unknown manifest field must be rejected"
        );

        let cfg = ExternalSandboxDriverConfig {
            path: "drivers/firecracker-driver".to_owned(),
            sha256: digest.clone(),
            manifest_path: Some("drivers/firecracker.toml".to_owned()),
        };
        assert!(cfg.validate("firecracker").is_ok());

        let bad_cfg = ExternalSandboxDriverConfig {
            path: "../outside/driver".to_owned(),
            sha256: digest.clone(),
            manifest_path: None,
        };
        assert!(bad_cfg.validate("firecracker").is_err());

        let spec = SandboxSpec {
            backend: SandboxBackend::External,
            driver: Some("firecracker".to_owned()),
            image: Some("ghcr.io/org/rootfs:1.0".to_owned()),
            image_digest: Some(format!("sha256:{digest}")),
            ..SandboxSpec::default()
        };
        let mount = SandboxMountRequest {
            container_name: "kat0-vm-1".to_owned(),
            workspace_host_path: "/tmp/ws".to_owned(),
            output_host_dir: "/tmp/out".to_owned(),
            artifacts_host_dir: "/tmp/art".to_owned(),
            working_subdir: Some("crates/app".to_owned()),
            command_argv: vec!["cargo".to_owned(), "test".to_owned()],
            env: BTreeMap::from([("VAULT_TOKEN".to_owned(), "super-secret-value".to_owned())]),
            strict_digests: true,
            network_override: None,
        };
        let req = SandboxDriverRequest::from_mount_request(SandboxDriverAction::Run, &spec, &mount)
            .unwrap();
        let encoded = req.encode_line().unwrap();
        assert!(
            !encoded.contains("super-secret-value"),
            "secret value must never appear in RPC request JSON"
        );
        assert!(encoded.contains("VAULT_TOKEN"));
        assert_eq!(SandboxDriverRequest::decode_line(&encoded).unwrap(), req);

        let resp_ok = SandboxDriverResponse::decode_line(
            r#"{"schema_version":1,"status":"passed","message":"ok"}"#,
        )
        .unwrap();
        assert_eq!(resp_ok.status, Status::Passed);

        // `failure_kind` disallowed when status != failed.
        assert!(
            SandboxDriverResponse::decode_line(
                r#"{"schema_version":1,"status":"passed","failure_kind":"execution"}"#
            )
            .is_err()
        );
        // Unknown fields rejected.
        assert!(
            SandboxDriverResponse::decode_line(
                r#"{"schema_version":1,"status":"passed","unknown":true}"#
            )
            .is_err()
        );
    }
}
