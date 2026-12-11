// SPDX-License-Identifier: AGPL-3.0-only

//! Pure, deterministic ephemeral sandbox specification, driver trait, and invocation planner
//! (Layer 1).
//!
//! Keeps `native` execution as the default while supporting:
//! - Generic OCI container engines via [`OciDriver`] (`backend = "oci"` + validated `engine_cli`
//!   such as `podman`, `docker`, `nerdctl`, `finch`, or `lima-nerdctl`), preserving `podman` and
//!   `docker` as ergonomic presets.
//! - Extensible validated OCI runtime plugins via [`OciRuntimeName`] (`krun`, `runsc`, `kata`,
//!   `youki`, `crun`, `runc`, etc.) without recompiling.
//! - Dedicated [`MicrosandboxDriver`] (`msb`) and [`ApptainerDriver`] (rootless `.sif` with
//!   SHA-256 verification).
//! - Pluggable external microVM / sandbox drivers (`backend = "external"` +
//!   [`SandboxDriverManifest`] / [`ExternalSandboxDriverConfig`]) verified by mandatory SHA-256
//!   digests and bounded JSON-line RPC (`SandboxDriverRequest` / `SandboxDriverResponse`).
//!
//! Security invariants:
//! - Zero I/O, zero FFI, and zero `unsafe`: produces validated `(program, argv, env)` plans.
//! - Rejects unknown fields (`deny_unknown_fields`), traversal (`..`), control characters, option
//!   injection (leading `-`), mount-option injection (`:`, `,`, `;`), and malformed SHA-256
//!   digests.
//! - Forwards environment variables by key reference (`-e KEY` / `APPTAINERENV_KEY` / `env_keys`)
//!   so secret values never appear in process `argv` (`/proc/<pid>/cmdline`) or RPC payloads.

mod drivers;
mod manifest;
mod services;

use std::{collections::BTreeMap, fmt};

use kat0_pipeline_protocol::limits::{
    MAX_ID_BYTES, MAX_OCI_RUNTIME_BYTES, MAX_SANDBOX_ARGS, MAX_SANDBOX_CLI_BYTES,
    MAX_SANDBOX_DIGEST_BYTES, MAX_SANDBOX_ENV_KEYS, MAX_SANDBOX_IMAGE_BYTES,
};
use serde::{Deserialize, Deserializer, Serialize};

use crate::{EngineError, validate_safe_rel_path, validate_sha256_hex};

pub use self::{
    drivers::{ApptainerDriver, MicrosandboxDriver, OciDriver},
    manifest::{
        ExternalSandboxDriverConfig, SANDBOX_DRIVER_MANIFEST_SCHEMA_VERSION,
        SANDBOX_DRIVER_PROTOCOL_SCHEMA_VERSION, SandboxDriverAction, SandboxDriverManifest,
        SandboxDriverRequest, SandboxDriverResponse,
    },
    services::{
        DEFAULT_SERVICE_ENGINE_CLI, PlannedService, ServiceCommandPlan, ServiceContainerSpec,
        ServiceLifecyclePlan, ServiceReadyCheck, service_env_prefix, validate_job_services,
        validate_service_name,
    },
};

/// Container mount point where the repository workspace is exposed inside the sandbox.
pub const CONTAINER_WORKSPACE_DIR: &str = "/workspace";
/// Container mount point where the private ephemeral job-output exchange directory is mounted.
pub const CONTAINER_OUTPUT_DIR: &str = "/kat0-out";
/// Container path for the `KAT0_PIPELINE_OUTPUT` file inside [`CONTAINER_OUTPUT_DIR`].
pub const CONTAINER_OUTPUT_FILE: &str = "/kat0-out/output.env";
/// Container mount point where declared artifacts are staged for host extraction.
pub const CONTAINER_ARTIFACTS_DIR: &str = "/kat0-artifacts";

/// Well-known OCI-compatible container engine CLIs supported by [`OciDriver`].
pub const KNOWN_OCI_ENGINE_CLIS: &[&str] =
    &["podman", "docker", "nerdctl", "finch", "lima-nerdctl"];

const MAX_SANDBOX_CPUS: u16 = 256;
const MIN_SANDBOX_MEMORY_MB: u64 = 64;
const MAX_SANDBOX_MEMORY_MB: u64 = 1_048_576;

static OCI_DRIVER: OciDriver = OciDriver;
static MICROSANDBOX_DRIVER: MicrosandboxDriver = MicrosandboxDriver;
static APPTAINER_DRIVER: ApptainerDriver = ApptainerDriver;

/// Supported opt-in sandbox isolation backends.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SandboxBackend {
    /// Direct host execution (default; requires no container or microVM runtime).
    #[default]
    Native,
    /// Rootless Podman OCI container or `libkrun` microVM (`oci_runtime = "krun"`).
    Podman,
    /// Docker OCI container or gVisor (`oci_runtime = "runsc"`).
    Docker,
    /// Generic OCI-compatible container engine selected via `engine_cli` (e.g. `nerdctl`,
    /// `finch`, `lima-nerdctl`, `podman`, `docker`).
    Oci,
    /// MicroSandbox (`msb`) hardware-isolated microVM (`libkrun`).
    Microsandbox,
    /// Rootless Apptainer (`--writable-tmpfs`) over a SHA-256-verified `.sif` image.
    Apptainer,
    /// External SHA-256-verified sandbox driver (e.g. Firecracker, Cloud Hypervisor, `smolvm`,
    /// `apple-container`) declared under `[sandbox_drivers.<name>]`.
    External,
}

impl SandboxBackend {
    /// Returns the canonical lowercase backend identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Podman => "podman",
            Self::Docker => "docker",
            Self::Oci => "oci",
            Self::Microsandbox => "microsandbox",
            Self::Apptainer => "apptainer",
            Self::External => "external",
        }
    }

    /// Returns `true` when this backend runs directly on the host without an external runtime.
    pub fn is_native(self) -> bool {
        self == Self::Native
    }

    /// Returns `true` when this backend targets an OCI-compatible container engine via
    /// [`OciDriver`].
    pub fn is_oci(self) -> bool {
        matches!(self, Self::Podman | Self::Docker | Self::Oci)
    }
}

/// Validated OCI runtime plugin name (`[a-z0-9][a-z0-9._-]{0,31}`, no leading `-`).
///
/// The special value `"default"` (also [`Default::default`]) delegates to the container engine's
/// default runtime without emitting `--runtime=...`. Any other validated name (e.g. `krun`,
/// `runsc`, `kata`, `youki`, `crun`, `runc`) is passed verbatim as `--runtime=<name>`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct OciRuntimeName(String);

impl Default for OciRuntimeName {
    fn default() -> Self {
        Self("default".to_owned())
    }
}

impl OciRuntimeName {
    /// Parses and validates an OCI runtime plugin identifier against [`MAX_OCI_RUNTIME_BYTES`]
    /// and strict ASCII `[a-z0-9][a-z0-9._-]*` rules (rejecting leading `-` and `..`).
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, EngineError> {
        let value = raw.as_ref();
        if value.is_empty() || value.len() > MAX_OCI_RUNTIME_BYTES {
            return Err(EngineError::new(format!(
                "Sandbox `oci_runtime` must be 1..={MAX_OCI_RUNTIME_BYTES} ASCII bytes, got {value:?}"
            )));
        }
        let bytes = value.as_bytes();
        if !bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            return Err(EngineError::new(format!(
                "Sandbox `oci_runtime` {value:?} must start with lowercase ASCII letter or digit"
            )));
        }
        if !bytes.iter().all(|&b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        }) || value.contains("..")
        {
            return Err(EngineError::new(format!(
                "Sandbox `oci_runtime` {value:?} contains invalid characters (expected `[a-z0-9][a-z0-9._-]*` without `..`)"
            )));
        }
        Ok(Self(value.to_owned()))
    }

    /// Returns the validated runtime identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` when this value represents the host engine's default OCI runtime.
    pub fn is_default(&self) -> bool {
        self.0 == "default"
    }

    /// Returns the runtime flag value passed to `--runtime=...`, or `None` for `"default"`.
    pub fn runtime_flag_value(&self) -> Option<&str> {
        (!self.is_default()).then_some(self.0.as_str())
    }
}

impl fmt::Display for OciRuntimeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for OciRuntimeName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Network isolation mode applied to a sandboxed job.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SandboxNetwork {
    /// Full network isolation (`--network=none`, secure default).
    #[default]
    None,
    /// Host network namespace (`--network=host`).
    Host,
    /// Restricted mode (enforces no-new-privileges and dropped capabilities; defaults to isolated network).
    Restricted,
}

impl SandboxNetwork {
    /// Canonical lowercase network mode name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Host => "host",
            Self::Restricted => "restricted",
        }
    }
}

/// Declarative sandbox profile accepted under `[sandbox]` or `[jobs.<id>.sandbox]` in
/// `kat0-pipeline.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxSpec {
    /// Isolation backend (`native` by default).
    #[serde(default)]
    pub backend: SandboxBackend,
    /// OCI container engine CLI name when `backend = "oci"` (e.g. `podman`, `docker`, `nerdctl`,
    /// `finch`, `lima-nerdctl`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_cli: Option<String>,
    /// External sandbox driver name declared under `[sandbox_drivers.<name>]` when
    /// `backend = "external"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
    /// Optional validated OCI runtime plugin (`default`, `krun`, `runsc`, `kata`, `youki`, `crun`,
    /// `runc`, ...) for OCI backends (`podman`, `docker`, `oci`).
    #[serde(default)]
    pub oci_runtime: OciRuntimeName,
    /// OCI image reference (or repository-relative `.sif` path for Apptainer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Optional pinned SHA-256 digest (`sha256:<64 lowercase hex>`), mandatory with `--strict-digests`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<String>,
    /// Network isolation mode (`none` by default).
    #[serde(default)]
    pub network: SandboxNetwork,
    /// Optional vCPU cap (`1..=256`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<u16>,
    /// Optional memory cap in MiB (`64..=1048576`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u64>,
    /// Mount workspace read-only inside the sandbox (defaults to `true`).
    #[serde(default = "default_true")]
    pub read_only_workspace: bool,
    /// Enforce strict ephemeral execution (`--rm` / microVM destruction; must be `true`).
    #[serde(default = "default_true")]
    pub ephemeral: bool,
}

fn default_true() -> bool {
    true
}

impl Default for SandboxSpec {
    fn default() -> Self {
        Self {
            backend: SandboxBackend::Native,
            engine_cli: None,
            driver: None,
            oci_runtime: OciRuntimeName::default(),
            image: None,
            image_digest: None,
            network: SandboxNetwork::None,
            cpu: None,
            memory_mb: None,
            read_only_workspace: true,
            ephemeral: true,
        }
    }
}

impl SandboxSpec {
    /// Validates all sandbox fields, protocol size quotas, CLI/runtime names, image reference
    /// syntax, digest format, and strict-ephemerality invariants.
    pub fn validate(&self, strict_digests: bool) -> Result<(), EngineError> {
        if self.backend == SandboxBackend::Native {
            if self.engine_cli.is_some() {
                return Err(EngineError::new(
                    "Sandbox `engine_cli` cannot be set when `backend = \"native\"`",
                ));
            }
            if self.driver.is_some() {
                return Err(EngineError::new(
                    "Sandbox `driver` cannot be set when `backend = \"native\"`",
                ));
            }
            if !self.oci_runtime.is_default() {
                return Err(EngineError::new(
                    "Sandbox `oci_runtime` cannot be set when `backend = \"native\"`",
                ));
            }
            if self.image.is_some() || self.image_digest.is_some() {
                return Err(EngineError::new(
                    "Sandbox `image` and `image_digest` cannot be set when `backend = \"native\"`",
                ));
            }
            if self.cpu.is_some() || self.memory_mb.is_some() {
                return Err(EngineError::new(
                    "Sandbox `cpu` and `memory_mb` cannot be set when `backend = \"native\"`",
                ));
            }
            return Ok(());
        }

        if !self.ephemeral {
            return Err(EngineError::new(format!(
                "Sandbox backend {:?} requires `ephemeral = true` to guarantee zero host residue",
                self.backend.as_str()
            )));
        }

        match self.backend {
            SandboxBackend::Oci => {
                let Some(cli) = self.engine_cli.as_deref() else {
                    return Err(EngineError::new(
                        "Sandbox `backend = \"oci\"` requires `engine_cli` (e.g. `podman`, `docker`, `nerdctl`, `finch`, `lima-nerdctl`)",
                    ));
                };
                validate_sandbox_cli(cli)?;
                if self.driver.is_some() {
                    return Err(EngineError::new(
                        "Sandbox `driver` is only valid when `backend = \"external\"`",
                    ));
                }
            }
            SandboxBackend::Podman | SandboxBackend::Docker => {
                if let Some(cli) = self.engine_cli.as_deref() {
                    validate_sandbox_cli(cli)?;
                    if cli != self.backend.as_str() {
                        return Err(EngineError::new(format!(
                            "Sandbox preset `backend = {:?}` conflicts with `engine_cli = {cli:?}`; use `backend = \"oci\"` for custom OCI CLIs",
                            self.backend.as_str()
                        )));
                    }
                }
                if self.driver.is_some() {
                    return Err(EngineError::new(
                        "Sandbox `driver` is only valid when `backend = \"external\"`",
                    ));
                }
            }
            SandboxBackend::External => {
                if self.engine_cli.is_some() {
                    return Err(EngineError::new(
                        "Sandbox `engine_cli` cannot be set when `backend = \"external\"`",
                    ));
                }
                let Some(driver_name) = self.driver.as_deref() else {
                    return Err(EngineError::new(
                        "Sandbox `backend = \"external\"` requires `driver = \"<name>\"`",
                    ));
                };
                validate_sandbox_driver_name(driver_name)?;
            }
            SandboxBackend::Microsandbox | SandboxBackend::Apptainer => {
                if self.engine_cli.is_some() {
                    return Err(EngineError::new(format!(
                        "Sandbox `engine_cli` is only valid for OCI backends (got {:?})",
                        self.backend.as_str()
                    )));
                }
                if self.driver.is_some() {
                    return Err(EngineError::new(
                        "Sandbox `driver` is only valid when `backend = \"external\"`",
                    ));
                }
            }
            SandboxBackend::Native => return Ok(()),
        }

        if !self.oci_runtime.is_default() && !self.backend.is_oci() {
            return Err(EngineError::new(format!(
                "Sandbox `oci_runtime` is only supported with OCI backends (`podman`, `docker`, `oci`), got {:?}",
                self.backend.as_str()
            )));
        }

        let Some(image) = self.image.as_deref() else {
            return Err(EngineError::new(format!(
                "Sandbox backend {:?} requires a non-empty `image`",
                self.backend.as_str()
            )));
        };
        validate_sandbox_image(self.backend, image)?;

        let normalized_digest = match self.image_digest.as_deref() {
            Some(raw) => Some(validate_sandbox_digest(raw)?),
            None => {
                if strict_digests {
                    return Err(EngineError::new(format!(
                        "Sandbox backend {:?} image {image:?} requires `image_digest = \"sha256:...\"` under --strict-digests",
                        self.backend.as_str()
                    )));
                }
                None
            }
        };

        // If an OCI image reference already embeds `@sha256:...`, validate it and ensure consistency
        // with `image_digest` when both are provided.
        if self.backend != SandboxBackend::Apptainer
            && let Some((_, embedded)) = image.split_once('@')
        {
            let embedded_hex = validate_sandbox_digest(embedded)?;
            if let Some(explicit_hex) = normalized_digest
                && embedded_hex != explicit_hex
            {
                return Err(EngineError::new(
                    "Sandbox `image` embedded digest does not match `image_digest`",
                ));
            }
        }

        if let Some(cpu) = self.cpu
            && (cpu == 0 || cpu > MAX_SANDBOX_CPUS)
        {
            return Err(EngineError::new(format!(
                "Sandbox `cpu` must be in 1..={MAX_SANDBOX_CPUS}, got {cpu}"
            )));
        }
        if let Some(memory_mb) = self.memory_mb
            && !(MIN_SANDBOX_MEMORY_MB..=MAX_SANDBOX_MEMORY_MB).contains(&memory_mb)
        {
            return Err(EngineError::new(format!(
                "Sandbox `memory_mb` must be in {MIN_SANDBOX_MEMORY_MB}..={MAX_SANDBOX_MEMORY_MB}, got {memory_mb}"
            )));
        }

        Ok(())
    }

    /// Resolves the validated OCI engine executable name for [`SandboxBackend::Podman`],
    /// [`SandboxBackend::Docker`], or [`SandboxBackend::Oci`].
    pub fn resolved_oci_cli(&self) -> Result<&str, EngineError> {
        match self.backend {
            SandboxBackend::Podman => Ok("podman"),
            SandboxBackend::Docker => Ok("docker"),
            SandboxBackend::Oci => {
                let cli = self.engine_cli.as_deref().ok_or_else(|| {
                    EngineError::new("Sandbox `backend = \"oci\"` requires `engine_cli`")
                })?;
                validate_sandbox_cli(cli)?;
                Ok(cli)
            }
            other => Err(EngineError::new(format!(
                "Sandbox backend {:?} is not an OCI container engine",
                other.as_str()
            ))),
        }
    }

    /// Returns the validated 64-hex SHA-256 digest (without the `sha256:` prefix) if pinned via
    /// [`Self::image_digest`] or an embedded `@sha256:...` suffix on [`Self::image`].
    pub fn pinned_sha256_hex(&self) -> Result<Option<String>, EngineError> {
        if let Some(raw) = self.image_digest.as_deref() {
            return Ok(Some(validate_sandbox_digest(raw)?));
        }
        if self.backend != SandboxBackend::Apptainer
            && let Some(image) = self.image.as_deref()
            && let Some((_, embedded)) = image.split_once('@')
        {
            return Ok(Some(validate_sandbox_digest(embedded)?));
        }
        Ok(None)
    }
}

/// Inputs supplied by a Layer 3 runtime (`server`) to build a deterministic
/// [`SandboxInvocationPlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxMountRequest {
    /// Ephemeral container or microVM identifier (`[A-Za-z0-9_-]`, `1..=64` bytes, no leading `-`).
    pub container_name: String,
    /// Host path to the workspace root mounted at `/workspace`.
    pub workspace_host_path: String,
    /// Host path to a private `0700` directory mounted at `/kat0-out` for `KAT0_PIPELINE_OUTPUT`.
    pub output_host_dir: String,
    /// Host path to a private `0700` directory mounted at `/kat0-artifacts` for artifact staging.
    pub artifacts_host_dir: String,
    /// Optional validated repository-relative working subdirectory inside `/workspace`.
    pub working_subdir: Option<String>,
    /// Direct command argv executed inside the sandbox (`1..=MAX_SANDBOX_ARGS`).
    pub command_argv: Vec<String>,
    /// Environment variables forwarded into the sandbox (`<= MAX_SANDBOX_ENV_KEYS`).
    pub env: BTreeMap<String, String>,
    /// Enforce mandatory SHA-256 `image_digest` pinning (`--strict-digests`).
    pub strict_digests: bool,
    /// Optional ephemeral per-job OCI network name (set when declarative service containers are
    /// active for this job so the sandboxed step joins the same isolated network).
    pub network_override: Option<String>,
}

/// Pure, validated process invocation plan ready for execution by `server`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxInvocationPlan {
    /// Selected sandbox backend.
    pub backend: SandboxBackend,
    /// External runtime executable name (`podman`, `docker`, `nerdctl`, `finch`, `msb`, or
    /// `apptainer`).
    pub program: String,
    /// Explicit process `argv` (never passed through a shell, never contains secret values).
    pub args: Vec<String>,
    /// Environment variables passed to the runtime process (carrying secret/env values safely out
    /// of `argv`).
    pub env: BTreeMap<String, String>,
    /// Ephemeral container or microVM name used for forced cleanup on cancellation.
    pub container_name: Option<String>,
    /// Optional forced cleanup command `(program, argv)` invoked on timeout or `SIGINT`/`SIGTERM`.
    pub cleanup_command: Option<(String, Vec<String>)>,
    /// For [`SandboxBackend::Apptainer`], `(relative_sif_path, optional_expected_sha256_hex)` that
    /// the Layer 3 runtime must verify on disk (rejecting symlinks/traversal) before spawning.
    pub verify_sif_sha256: Option<(String, Option<String>)>,
    /// Container path to `KAT0_PIPELINE_OUTPUT` (`"/kat0-out/output.env"`).
    pub container_output_file: String,
    /// Container path to the declared-artifact staging directory (`"/kat0-artifacts"`).
    pub container_artifacts_dir: String,
}

/// Pure Layer 1 driver interface translating a validated [`SandboxSpec`] and
/// [`SandboxMountRequest`] into a deterministic [`SandboxInvocationPlan`].
pub trait SandboxDriver: Send + Sync {
    /// Canonical driver identifier (e.g. `"oci"`, `"microsandbox"`, `"apptainer"`).
    fn name(&self) -> &'static str;

    /// Validates `spec` and `req` and constructs a deterministic, secret-safe
    /// [`SandboxInvocationPlan`] with zero I/O or shell invocation.
    fn build_plan(
        &self,
        spec: &SandboxSpec,
        req: &SandboxMountRequest,
    ) -> Result<SandboxInvocationPlan, EngineError>;
}

/// Returns the built-in pure [`SandboxDriver`] handling `backend`, or `None` for
/// [`SandboxBackend::Native`] and [`SandboxBackend::External`].
pub fn builtin_sandbox_driver(backend: SandboxBackend) -> Option<&'static dyn SandboxDriver> {
    match backend {
        SandboxBackend::Podman | SandboxBackend::Docker | SandboxBackend::Oci => Some(&OCI_DRIVER),
        SandboxBackend::Microsandbox => Some(&MICROSANDBOX_DRIVER),
        SandboxBackend::Apptainer => Some(&APPTAINER_DRIVER),
        SandboxBackend::Native | SandboxBackend::External => None,
    }
}

impl SandboxInvocationPlan {
    /// Validates `spec` and `request` and dispatches to the built-in [`SandboxDriver`] to build a
    /// deterministic [`SandboxInvocationPlan`].
    pub fn build(spec: &SandboxSpec, request: &SandboxMountRequest) -> Result<Self, EngineError> {
        let Some(driver) = builtin_sandbox_driver(spec.backend) else {
            return Err(EngineError::new(format!(
                "SandboxInvocationPlan::build cannot be called directly for {:?} backend",
                spec.backend.as_str()
            )));
        };
        driver.build_plan(spec, request)
    }
}

pub(super) struct ValidatedMountContext {
    pub(super) image: String,
    pub(super) pinned_hex: Option<String>,
    pub(super) container_workdir: String,
}

pub(super) fn validate_mount_context(
    spec: &SandboxSpec,
    request: &SandboxMountRequest,
) -> Result<ValidatedMountContext, EngineError> {
    spec.validate(request.strict_digests)?;
    if spec.backend == SandboxBackend::Native {
        return Err(EngineError::new(
            "Sandbox driver cannot run for `native` backend",
        ));
    }

    validate_container_name(&request.container_name)?;
    validate_host_mount_path(&request.workspace_host_path, "workspace_host_path")?;
    validate_host_mount_path(&request.output_host_dir, "output_host_dir")?;
    validate_host_mount_path(&request.artifacts_host_dir, "artifacts_host_dir")?;

    let container_workdir = match request.working_subdir.as_deref() {
        Some(sub) => {
            validate_safe_rel_path(sub, "working_subdir")?;
            format!("{CONTAINER_WORKSPACE_DIR}/{sub}")
        }
        None => CONTAINER_WORKSPACE_DIR.to_owned(),
    };

    validate_command_argv(&request.command_argv)?;
    validate_sandbox_env(&request.env)?;

    let image = spec
        .image
        .as_deref()
        .ok_or_else(|| EngineError::new("Sandbox spec missing validated image"))?
        .to_owned();
    let pinned_hex = spec.pinned_sha256_hex()?;

    Ok(ValidatedMountContext {
        image,
        pinned_hex,
        container_workdir,
    })
}

/// Validates an OCI container engine CLI executable name (`1..=MAX_SANDBOX_CLI_BYTES`,
/// `[a-z0-9][a-z0-9._-]*`, no path separators, traversal `..`, or leading `-`).
pub fn validate_sandbox_cli(raw: &str) -> Result<(), EngineError> {
    if raw.is_empty() || raw.len() > MAX_SANDBOX_CLI_BYTES {
        return Err(EngineError::new(format!(
            "Sandbox `engine_cli` must be 1..={MAX_SANDBOX_CLI_BYTES} ASCII bytes, got {raw:?}"
        )));
    }
    let bytes = raw.as_bytes();
    if !bytes
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(EngineError::new(format!(
            "Sandbox `engine_cli` {raw:?} must start with lowercase ASCII letter or digit"
        )));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
        || raw.contains("..")
    {
        return Err(EngineError::new(format!(
            "Sandbox `engine_cli` {raw:?} contains disallowed characters (expected binary name without paths, traversal, or flags)"
        )));
    }
    Ok(())
}

pub(super) fn validate_sandbox_driver_name(name: &str) -> Result<(), EngineError> {
    if name.is_empty()
        || name.len() > MAX_ID_BYTES
        || name.starts_with('-')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(EngineError::new(format!(
            "Invalid sandbox driver name {name:?}: expected 1..={MAX_ID_BYTES} ASCII `[A-Za-z0-9_-]` without leading `-`"
        )));
    }
    Ok(())
}

pub(super) fn validate_sandbox_image(
    backend: SandboxBackend,
    image: &str,
) -> Result<(), EngineError> {
    if image.is_empty() || image.len() > MAX_SANDBOX_IMAGE_BYTES {
        return Err(EngineError::new(format!(
            "Sandbox `image` must be 1..={MAX_SANDBOX_IMAGE_BYTES} bytes"
        )));
    }
    if image
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(EngineError::new(
            "Sandbox `image` cannot contain whitespace or control characters",
        ));
    }
    if image.starts_with('-') {
        return Err(EngineError::new(format!(
            "Sandbox `image` {image:?} cannot start with '-'"
        )));
    }
    if backend == SandboxBackend::Apptainer {
        validate_safe_rel_path(image, "sandbox.image")?;
        if !image.ends_with(".sif") {
            return Err(EngineError::new(format!(
                "Apptainer sandbox `image` {image:?} must be a repository-relative `.sif` file"
            )));
        }
        return Ok(());
    }

    if image.starts_with('/') || image.ends_with('/') || image.contains("..") {
        return Err(EngineError::new(format!(
            "Invalid OCI sandbox `image` reference {image:?}"
        )));
    }
    if !image
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':' | b'@'))
    {
        return Err(EngineError::new(format!(
            "Sandbox `image` {image:?} contains unsupported or unsafe characters"
        )));
    }
    Ok(())
}

/// Validates a sandbox digest string (`sha256:<64 lowercase hex>`) and returns the 64-hex digest.
pub fn validate_sandbox_digest(raw: &str) -> Result<String, EngineError> {
    if raw.is_empty() || raw.len() > MAX_SANDBOX_DIGEST_BYTES {
        return Err(EngineError::new(format!(
            "Sandbox `image_digest` must be 1..={MAX_SANDBOX_DIGEST_BYTES} bytes"
        )));
    }
    if raw.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err(EngineError::new(
            "Sandbox `image_digest` cannot contain whitespace or control characters",
        ));
    }
    let Some(hex) = raw.strip_prefix("sha256:") else {
        return Err(EngineError::new(format!(
            "Invalid sandbox `image_digest` {raw:?}: expected `sha256:<64-lowercase-hex>`"
        )));
    };
    validate_sha256_hex(hex)?;
    Ok(hex.to_owned())
}

pub(super) fn validate_container_name(name: &str) -> Result<(), EngineError> {
    if name.is_empty()
        || name.len() > MAX_ID_BYTES
        || name.starts_with('-')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(EngineError::new(format!(
            "Invalid sandbox container name {name:?}"
        )));
    }
    Ok(())
}

pub(super) fn validate_host_mount_path(path: &str, label: &str) -> Result<(), EngineError> {
    if path.is_empty() || path.len() > 1024 {
        return Err(EngineError::new(format!(
            "Sandbox {label} must be 1..=1024 bytes"
        )));
    }
    if path.chars().any(char::is_control) {
        return Err(EngineError::new(format!(
            "Sandbox {label} cannot contain control characters"
        )));
    }
    if path.starts_with('-') {
        return Err(EngineError::new(format!(
            "Sandbox {label} {path:?} cannot start with '-'"
        )));
    }
    // Reject `,` and `;` everywhere, and reject `:` except a Windows drive prefix `X:`.
    if path.contains(',') || path.contains(';') {
        return Err(EngineError::new(format!(
            "Sandbox {label} {path:?} contains forbidden mount option delimiter"
        )));
    }
    let after_drive = match path.as_bytes().split_first_chunk::<2>() {
        Some(([drive, b':'], _)) if drive.is_ascii_alphabetic() => path.get(2..).unwrap_or(""),
        _ => path,
    };
    if after_drive.contains(':') {
        return Err(EngineError::new(format!(
            "Sandbox {label} {path:?} cannot contain ':' (prevents bind-mount option injection)"
        )));
    }
    if path.split(['/', '\\']).any(|segment| segment == "..") {
        return Err(EngineError::new(format!(
            "Sandbox {label} {path:?} cannot contain parent traversal (`..`)"
        )));
    }
    Ok(())
}

pub(super) fn validate_command_argv(argv: &[String]) -> Result<(), EngineError> {
    if argv.is_empty() {
        return Err(EngineError::new(
            "Sandbox command argv must contain at least one element",
        ));
    }
    if argv.len() > MAX_SANDBOX_ARGS {
        return Err(EngineError::new(format!(
            "Sandbox command argv has {} entries (maximum {MAX_SANDBOX_ARGS})",
            argv.len()
        )));
    }
    for (idx, arg) in argv.iter().enumerate() {
        if arg.contains('\0') {
            return Err(EngineError::new(format!(
                "Sandbox command argument at index {idx} contains NUL byte"
            )));
        }
        if idx == 0 && arg.trim().is_empty() {
            return Err(EngineError::new("Sandbox command program cannot be empty"));
        }
    }
    Ok(())
}

pub(super) fn validate_sandbox_env(env: &BTreeMap<String, String>) -> Result<(), EngineError> {
    if env.len() > MAX_SANDBOX_ENV_KEYS {
        return Err(EngineError::new(format!(
            "Sandbox environment exceeds maximum of {MAX_SANDBOX_ENV_KEYS} keys"
        )));
    }
    for (key, value) in env {
        let valid_key = !key.is_empty()
            && key.len() <= 128
            && key
                .as_bytes()
                .first()
                .is_some_and(|&b| b.is_ascii_alphabetic() || b == b'_')
            && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !valid_key {
            return Err(EngineError::new(format!(
                "Invalid sandbox environment variable name {key:?}"
            )));
        }
        if value.contains('\0') {
            return Err(EngineError::new(format!(
                "Sandbox environment variable {key:?} contains NUL byte"
            )));
        }
    }
    Ok(())
}
