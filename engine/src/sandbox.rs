// SPDX-License-Identifier: AGPL-3.0-only

//! Pure, deterministic ephemeral sandbox specification and invocation planner (Layer 1).
//!
//! Keeps `native` execution as the default while allowing workflows or individual jobs to opt into
//! disposable, zero-residue sandboxes (`podman` with optional `--runtime=krun` or `--runtime=runsc`,
//! `docker`, `microsandbox`, or rootless `apptainer` over SHA-256-verified `.sif` images).
//!
//! Security invariants:
//! - Zero I/O, zero FFI, and zero `unsafe`: produces validated `(program, argv, env)` plans.
//! - Rejects unknown fields (`deny_unknown_fields`), traversal (`..`), control characters, option
//!   injection (leading `-`), mount-option injection (`:`, `,`), and malformed SHA-256 digests.
//! - Forwards environment variables by key reference (`-e KEY` / `APPTAINERENV_KEY`) so secret
//!   values never appear in process `argv` (`/proc/<pid>/cmdline`).

use std::collections::BTreeMap;

use kat0_pipeline_protocol::limits::{
    MAX_ID_BYTES, MAX_SANDBOX_ARGS, MAX_SANDBOX_DIGEST_BYTES, MAX_SANDBOX_ENV_KEYS,
    MAX_SANDBOX_IMAGE_BYTES,
};
use serde::{Deserialize, Serialize};

use crate::{EngineError, validate_safe_rel_path, validate_sha256_hex};

/// Container mount point where the repository workspace is exposed inside the sandbox.
pub const CONTAINER_WORKSPACE_DIR: &str = "/workspace";
/// Container mount point where the private ephemeral job-output exchange directory is mounted.
pub const CONTAINER_OUTPUT_DIR: &str = "/kat0-out";
/// Container path for the `KAT0_PIPELINE_OUTPUT` file inside [`CONTAINER_OUTPUT_DIR`].
pub const CONTAINER_OUTPUT_FILE: &str = "/kat0-out/output.env";
/// Container mount point where declared artifacts are staged for host extraction.
pub const CONTAINER_ARTIFACTS_DIR: &str = "/kat0-artifacts";

const MAX_SANDBOX_CPUS: u16 = 256;
const MIN_SANDBOX_MEMORY_MB: u64 = 64;
const MAX_SANDBOX_MEMORY_MB: u64 = 1_048_576;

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
    /// MicroSandbox (`msb`) hardware-isolated microVM (`libkrun`).
    Microsandbox,
    /// Rootless Apptainer (`--writable-tmpfs`) over a SHA-256-verified `.sif` image.
    Apptainer,
}

impl SandboxBackend {
    /// Returns the canonical lowercase backend identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Podman => "podman",
            Self::Docker => "docker",
            Self::Microsandbox => "microsandbox",
            Self::Apptainer => "apptainer",
        }
    }

    /// Returns `true` when this backend runs directly on the host without an external runtime.
    pub fn is_native(self) -> bool {
        self == Self::Native
    }
}

/// Optional OCI runtime plugin selected for [`SandboxBackend::Podman`] or [`SandboxBackend::Docker`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum OciRuntime {
    /// Standard OCI runtime configured on the host (`crun` / `runc`).
    #[default]
    Default,
    /// `libkrun` hardware-isolated microVM runtime (`--runtime=krun`).
    Krun,
    /// gVisor user-space kernel runtime (`--runtime=runsc`) for cloud VMs without nested KVM.
    Runsc,
}

impl OciRuntime {
    /// Returns the runtime flag value passed to `--runtime=...`, or `None` for [`Self::Default`].
    pub fn runtime_flag_value(self) -> Option<&'static str> {
        match self {
            Self::Default => None,
            Self::Krun => Some("krun"),
            Self::Runsc => Some("runsc"),
        }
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
    /// Optional OCI runtime plugin (`default`, `krun`, or `runsc`) for Podman/Docker.
    #[serde(default)]
    pub oci_runtime: OciRuntime,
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
            oci_runtime: OciRuntime::Default,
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
    /// Validates all sandbox fields, protocol size quotas, image reference syntax, digest format,
    /// and strict-ephemerality invariants.
    pub fn validate(&self, strict_digests: bool) -> Result<(), EngineError> {
        if self.backend == SandboxBackend::Native {
            if self.oci_runtime != OciRuntime::Default {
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

        if self.oci_runtime != OciRuntime::Default
            && !matches!(
                self.backend,
                SandboxBackend::Podman | SandboxBackend::Docker
            )
        {
            return Err(EngineError::new(format!(
                "Sandbox `oci_runtime` is only supported with `podman` or `docker` (got {:?})",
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

/// Inputs supplied by a Layer 3 runtime (`server` or `agent`) to build a deterministic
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
}

/// Pure, validated process invocation plan ready for execution by `server` or `agent`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxInvocationPlan {
    /// Selected sandbox backend.
    pub backend: SandboxBackend,
    /// External runtime executable name (`podman`, `docker`, `msb`, or `apptainer`).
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

impl SandboxInvocationPlan {
    /// Validates `spec` and `request` and constructs a deterministic [`SandboxInvocationPlan`].
    pub fn build(spec: &SandboxSpec, request: &SandboxMountRequest) -> Result<Self, EngineError> {
        spec.validate(request.strict_digests)?;
        if spec.backend == SandboxBackend::Native {
            return Err(EngineError::new(
                "SandboxInvocationPlan::build cannot be called for `native` backend",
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
            .ok_or_else(|| EngineError::new("Sandbox spec missing validated image"))?;
        let pinned_hex = spec.pinned_sha256_hex()?;

        match spec.backend {
            SandboxBackend::Podman | SandboxBackend::Docker => build_oci_plan(
                spec,
                request,
                image,
                pinned_hex.as_deref(),
                &container_workdir,
            ),
            SandboxBackend::Microsandbox => build_microsandbox_plan(
                spec,
                request,
                image,
                pinned_hex.as_deref(),
                &container_workdir,
            ),
            SandboxBackend::Apptainer => {
                build_apptainer_plan(spec, request, image, pinned_hex, &container_workdir)
            }
            SandboxBackend::Native => Err(EngineError::new(
                "SandboxInvocationPlan::build cannot be called for `native` backend",
            )),
        }
    }
}

fn build_oci_plan(
    spec: &SandboxSpec,
    request: &SandboxMountRequest,
    image: &str,
    pinned_hex: Option<&str>,
    container_workdir: &str,
) -> Result<SandboxInvocationPlan, EngineError> {
    let program = spec.backend.as_str().to_owned();
    let mut args = vec![
        "run".to_owned(),
        "--rm".to_owned(),
        "--name".to_owned(),
        request.container_name.clone(),
        "--init".to_owned(),
        "--read-only".to_owned(),
        "--tmpfs".to_owned(),
        "/tmp:rw,noexec,nosuid,size=256m".to_owned(),
        "--cap-drop=ALL".to_owned(),
        "--security-opt=no-new-privileges".to_owned(),
    ];

    if let Some(rt) = spec.oci_runtime.runtime_flag_value() {
        args.push(format!("--runtime={rt}"));
    }

    match spec.network {
        SandboxNetwork::None | SandboxNetwork::Restricted => {
            args.push("--network=none".to_owned());
        }
        SandboxNetwork::Host => {
            args.push("--network=host".to_owned());
        }
    }

    if let Some(cpu) = spec.cpu {
        args.push(format!("--cpus={cpu}"));
    }
    if let Some(memory_mb) = spec.memory_mb {
        args.push(format!("--memory={memory_mb}m"));
    }

    let ws_mode = if spec.read_only_workspace { "ro" } else { "rw" };
    args.push("-v".to_owned());
    args.push(format!(
        "{}:{CONTAINER_WORKSPACE_DIR}:{ws_mode}",
        request.workspace_host_path
    ));
    args.push("-v".to_owned());
    args.push(format!(
        "{}:{CONTAINER_OUTPUT_DIR}:rw",
        request.output_host_dir
    ));
    args.push("-v".to_owned());
    args.push(format!(
        "{}:{CONTAINER_ARTIFACTS_DIR}:rw",
        request.artifacts_host_dir
    ));
    args.push("-w".to_owned());
    args.push(container_workdir.to_owned());

    // Forward env vars by key name only (`-e KEY`) so values (including secrets) stay out of argv.
    let mut env = BTreeMap::new();
    env.insert(
        "KAT0_PIPELINE_OUTPUT".to_owned(),
        CONTAINER_OUTPUT_FILE.to_owned(),
    );
    env.insert(
        "KAT0_PIPELINE_ARTIFACTS_DIR".to_owned(),
        CONTAINER_ARTIFACTS_DIR.to_owned(),
    );
    args.push("-e".to_owned());
    args.push("KAT0_PIPELINE_OUTPUT".to_owned());
    args.push("-e".to_owned());
    args.push("KAT0_PIPELINE_ARTIFACTS_DIR".to_owned());

    for (key, value) in &request.env {
        if matches!(
            key.as_str(),
            "KAT0_PIPELINE_OUTPUT" | "KAT0_PIPELINE_ARTIFACTS_DIR"
        ) {
            continue;
        }
        args.push("-e".to_owned());
        args.push(key.clone());
        env.insert(key.clone(), value.clone());
    }

    args.push(pinned_oci_image_ref(image, pinned_hex));
    args.extend(request.command_argv.iter().cloned());

    let cleanup_command = Some((
        program.clone(),
        vec![
            "rm".to_owned(),
            "-f".to_owned(),
            request.container_name.clone(),
        ],
    ));

    Ok(SandboxInvocationPlan {
        backend: spec.backend,
        program,
        args,
        env,
        container_name: Some(request.container_name.clone()),
        cleanup_command,
        verify_sif_sha256: None,
        container_output_file: CONTAINER_OUTPUT_FILE.to_owned(),
        container_artifacts_dir: CONTAINER_ARTIFACTS_DIR.to_owned(),
    })
}

fn build_microsandbox_plan(
    spec: &SandboxSpec,
    request: &SandboxMountRequest,
    image: &str,
    pinned_hex: Option<&str>,
    container_workdir: &str,
) -> Result<SandboxInvocationPlan, EngineError> {
    let program = "msb".to_owned();
    let mut args = vec![
        "run".to_owned(),
        "--ephemeral".to_owned(),
        "--name".to_owned(),
        request.container_name.clone(),
        "--image".to_owned(),
        pinned_oci_image_ref(image, pinned_hex),
        "--network".to_owned(),
        spec.network.as_str().to_owned(),
    ];

    if let Some(cpu) = spec.cpu {
        args.push("--cpus".to_owned());
        args.push(cpu.to_string());
    }
    if let Some(memory_mb) = spec.memory_mb {
        args.push("--memory".to_owned());
        args.push(format!("{memory_mb}M"));
    }

    let ws_mode = if spec.read_only_workspace { "ro" } else { "rw" };
    args.push("--mount".to_owned());
    args.push(format!(
        "{}:{CONTAINER_WORKSPACE_DIR}:{ws_mode}",
        request.workspace_host_path
    ));
    args.push("--mount".to_owned());
    args.push(format!(
        "{}:{CONTAINER_OUTPUT_DIR}:rw",
        request.output_host_dir
    ));
    args.push("--mount".to_owned());
    args.push(format!(
        "{}:{CONTAINER_ARTIFACTS_DIR}:rw",
        request.artifacts_host_dir
    ));
    args.push("--workdir".to_owned());
    args.push(container_workdir.to_owned());

    let mut env = BTreeMap::new();
    env.insert(
        "KAT0_PIPELINE_OUTPUT".to_owned(),
        CONTAINER_OUTPUT_FILE.to_owned(),
    );
    env.insert(
        "KAT0_PIPELINE_ARTIFACTS_DIR".to_owned(),
        CONTAINER_ARTIFACTS_DIR.to_owned(),
    );
    args.push("--env".to_owned());
    args.push("KAT0_PIPELINE_OUTPUT".to_owned());
    args.push("--env".to_owned());
    args.push("KAT0_PIPELINE_ARTIFACTS_DIR".to_owned());

    for (key, value) in &request.env {
        if matches!(
            key.as_str(),
            "KAT0_PIPELINE_OUTPUT" | "KAT0_PIPELINE_ARTIFACTS_DIR"
        ) {
            continue;
        }
        args.push("--env".to_owned());
        args.push(key.clone());
        env.insert(key.clone(), value.clone());
    }

    args.push("--".to_owned());
    args.extend(request.command_argv.iter().cloned());

    let cleanup_command = Some((
        program.clone(),
        vec![
            "stop".to_owned(),
            "--rm".to_owned(),
            request.container_name.clone(),
        ],
    ));

    Ok(SandboxInvocationPlan {
        backend: spec.backend,
        program,
        args,
        env,
        container_name: Some(request.container_name.clone()),
        cleanup_command,
        verify_sif_sha256: None,
        container_output_file: CONTAINER_OUTPUT_FILE.to_owned(),
        container_artifacts_dir: CONTAINER_ARTIFACTS_DIR.to_owned(),
    })
}

fn build_apptainer_plan(
    spec: &SandboxSpec,
    request: &SandboxMountRequest,
    sif_rel_path: &str,
    pinned_hex: Option<String>,
    container_workdir: &str,
) -> Result<SandboxInvocationPlan, EngineError> {
    let program = "apptainer".to_owned();
    let mut args = vec![
        "exec".to_owned(),
        "--containall".to_owned(),
        "--cleanenv".to_owned(),
        "--writable-tmpfs".to_owned(),
    ];

    if matches!(
        spec.network,
        SandboxNetwork::None | SandboxNetwork::Restricted
    ) {
        args.push("--net".to_owned());
        args.push("--network=none".to_owned());
    }

    let ws_mode = if spec.read_only_workspace { "ro" } else { "rw" };
    args.push("--bind".to_owned());
    args.push(format!(
        "{}:{CONTAINER_WORKSPACE_DIR}:{ws_mode}",
        request.workspace_host_path
    ));
    args.push("--bind".to_owned());
    args.push(format!(
        "{}:{CONTAINER_OUTPUT_DIR}:rw",
        request.output_host_dir
    ));
    args.push("--bind".to_owned());
    args.push(format!(
        "{}:{CONTAINER_ARTIFACTS_DIR}:rw",
        request.artifacts_host_dir
    ));
    args.push("--pwd".to_owned());
    args.push(container_workdir.to_owned());

    // Apptainer passes `APPTAINERENV_<KEY>` cleanly through `--cleanenv` without exposing values in argv.
    let mut env = BTreeMap::new();
    env.insert(
        "APPTAINERENV_KAT0_PIPELINE_OUTPUT".to_owned(),
        CONTAINER_OUTPUT_FILE.to_owned(),
    );
    env.insert(
        "APPTAINERENV_KAT0_PIPELINE_ARTIFACTS_DIR".to_owned(),
        CONTAINER_ARTIFACTS_DIR.to_owned(),
    );
    for (key, value) in &request.env {
        if matches!(
            key.as_str(),
            "KAT0_PIPELINE_OUTPUT" | "KAT0_PIPELINE_ARTIFACTS_DIR"
        ) {
            continue;
        }
        env.insert(format!("APPTAINERENV_{key}"), value.clone());
    }

    // The Layer 3 runtime resolves & SHA-256-verifies `sif_rel_path` relative to `workspace_root`
    // and passes the verified path in `args` (kept as `sif_rel_path` here for deterministic plans).
    args.push(sif_rel_path.to_owned());
    args.extend(request.command_argv.iter().cloned());

    Ok(SandboxInvocationPlan {
        backend: spec.backend,
        program,
        args,
        env,
        container_name: Some(request.container_name.clone()),
        cleanup_command: None,
        verify_sif_sha256: Some((sif_rel_path.to_owned(), pinned_hex)),
        container_output_file: CONTAINER_OUTPUT_FILE.to_owned(),
        container_artifacts_dir: CONTAINER_ARTIFACTS_DIR.to_owned(),
    })
}

fn pinned_oci_image_ref(image: &str, pinned_hex: Option<&str>) -> String {
    if image.contains('@') {
        return image.to_owned();
    }
    match pinned_hex {
        Some(hex) => format!("{image}@sha256:{hex}"),
        None => image.to_owned(),
    }
}

fn validate_sandbox_image(backend: SandboxBackend, image: &str) -> Result<(), EngineError> {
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

fn validate_container_name(name: &str) -> Result<(), EngineError> {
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

fn validate_host_mount_path(path: &str, label: &str) -> Result<(), EngineError> {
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
    let after_drive = if path.len() >= 2
        && path.as_bytes()[0].is_ascii_alphabetic()
        && path.as_bytes()[1] == b':'
    {
        &path[2..]
    } else {
        path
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

fn validate_command_argv(argv: &[String]) -> Result<(), EngineError> {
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

fn validate_sandbox_env(env: &BTreeMap<String, String>) -> Result<(), EngineError> {
    if env.len() > MAX_SANDBOX_ENV_KEYS {
        return Err(EngineError::new(format!(
            "Sandbox environment exceeds maximum of {MAX_SANDBOX_ENV_KEYS} keys"
        )));
    }
    for (key, value) in env {
        let valid_key = !key.is_empty()
            && key.len() <= 128
            && (key.as_bytes()[0].is_ascii_alphabetic() || key.as_bytes()[0] == b'_')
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request() -> SandboxMountRequest {
        SandboxMountRequest {
            container_name: "kat0-run-job1-step1".to_owned(),
            workspace_host_path: "/tmp/ws".to_owned(),
            output_host_dir: "/tmp/out".to_owned(),
            artifacts_host_dir: "/tmp/art".to_owned(),
            working_subdir: Some("crates/core".to_owned()),
            command_argv: vec!["cargo".to_owned(), "test".to_owned()],
            env: BTreeMap::from([("API_TOKEN".to_owned(), "super-secret-value".to_owned())]),
            strict_digests: false,
        }
    }

    #[test]
    fn builds_podman_krun_and_docker_runsc_plans_without_exposing_secrets_in_argv() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let spec = SandboxSpec {
            backend: SandboxBackend::Podman,
            oci_runtime: OciRuntime::Krun,
            image: Some("docker.io/library/rust:1.89-slim".to_owned()),
            image_digest: Some(digest.clone()),
            network: SandboxNetwork::None,
            cpu: Some(2),
            memory_mb: Some(2048),
            read_only_workspace: true,
            ephemeral: true,
        };
        let mut req = sample_request();
        req.strict_digests = true;

        let plan = SandboxInvocationPlan::build(&spec, &req).unwrap();
        assert_eq!(plan.program, "podman");
        assert!(plan.args.contains(&"--rm".to_owned()));
        assert!(plan.args.contains(&"--read-only".to_owned()));
        assert!(plan.args.contains(&"--runtime=krun".to_owned()));
        assert!(plan.args.contains(&"--network=none".to_owned()));
        assert!(plan.args.contains(&"--cpus=2".to_owned()));
        assert!(plan.args.contains(&"--memory=2048m".to_owned()));
        assert!(
            plan.args
                .contains(&format!("docker.io/library/rust:1.89-slim@{digest}"))
        );
        // Secret value must NEVER appear in argv — only its key name via `-e API_TOKEN`.
        assert!(plan.args.iter().all(|a| !a.contains("super-secret-value")));
        assert_eq!(
            plan.env.get("API_TOKEN").map(String::as_str),
            Some("super-secret-value")
        );
        assert_eq!(
            plan.cleanup_command,
            Some((
                "podman".to_owned(),
                vec![
                    "rm".to_owned(),
                    "-f".to_owned(),
                    "kat0-run-job1-step1".to_owned()
                ]
            ))
        );

        let docker_runsc = SandboxSpec {
            backend: SandboxBackend::Docker,
            oci_runtime: OciRuntime::Runsc,
            ..spec
        };
        let docker_plan = SandboxInvocationPlan::build(&docker_runsc, &req).unwrap();
        assert_eq!(docker_plan.program, "docker");
        assert!(docker_plan.args.contains(&"--runtime=runsc".to_owned()));
    }

    #[test]
    fn builds_microsandbox_and_apptainer_plans_with_sif_sha256_verification() {
        let hex = "b".repeat(64);
        let msb_spec = SandboxSpec {
            backend: SandboxBackend::Microsandbox,
            image: Some("ghcr.io/org/dev:1.0".to_owned()),
            image_digest: Some(format!("sha256:{hex}")),
            ..SandboxSpec::default()
        };
        let req = sample_request();
        let msb_plan = SandboxInvocationPlan::build(&msb_spec, &req).unwrap();
        assert_eq!(msb_plan.program, "msb");
        assert!(msb_plan.args.contains(&"--ephemeral".to_owned()));
        assert!(
            msb_plan
                .args
                .iter()
                .all(|a| !a.contains("super-secret-value"))
        );

        let sif_spec = SandboxSpec {
            backend: SandboxBackend::Apptainer,
            image: Some("images/ci.sif".to_owned()),
            image_digest: Some(format!("sha256:{hex}")),
            ..SandboxSpec::default()
        };
        let sif_plan = SandboxInvocationPlan::build(&sif_spec, &req).unwrap();
        assert_eq!(sif_plan.program, "apptainer");
        assert!(sif_plan.args.contains(&"--writable-tmpfs".to_owned()));
        assert!(sif_plan.args.contains(&"--containall".to_owned()));
        assert!(
            sif_plan
                .args
                .iter()
                .all(|a| !a.contains("super-secret-value"))
        );
        assert_eq!(
            sif_plan
                .env
                .get("APPTAINERENV_API_TOKEN")
                .map(String::as_str),
            Some("super-secret-value")
        );
        assert_eq!(
            sif_plan.verify_sif_sha256,
            Some(("images/ci.sif".to_owned(), Some(hex)))
        );
    }

    #[test]
    fn rejects_traversal_bad_digests_unknown_fields_and_argument_injection() {
        // Unknown TOML field rejected (deny_unknown_fields).
        assert!(toml::from_str::<SandboxSpec>("backend = \"native\"\nextra = true\n").is_err());

        // Missing digest rejected under strict_digests.
        let no_digest = SandboxSpec {
            backend: SandboxBackend::Podman,
            image: Some("alpine:3.21".to_owned()),
            ..SandboxSpec::default()
        };
        assert!(no_digest.validate(false).is_ok());
        assert!(no_digest.validate(true).is_err());

        // Non-ephemeral rejected.
        let non_ephemeral = SandboxSpec {
            ephemeral: false,
            ..no_digest.clone()
        };
        assert!(non_ephemeral.validate(false).is_err());

        // Option injection in image name rejected.
        let flag_image = SandboxSpec {
            image: Some("--privileged".to_owned()),
            ..no_digest.clone()
        };
        assert!(flag_image.validate(false).is_err());

        // Traversal in Apptainer .sif path rejected.
        let bad_sif = SandboxSpec {
            backend: SandboxBackend::Apptainer,
            image: Some("../escape.sif".to_owned()),
            ..SandboxSpec::default()
        };
        assert!(bad_sif.validate(false).is_err());

        // Bad digest format rejected.
        let bad_digest = SandboxSpec {
            image_digest: Some("md5:deadbeef".to_owned()),
            ..no_digest.clone()
        };
        assert!(bad_digest.validate(false).is_err());

        // Bind-mount option injection via `:` in host path rejected.
        let mut bad_mount = sample_request();
        bad_mount.workspace_host_path = "/tmp/ws:/etc:rw".to_owned();
        assert!(SandboxInvocationPlan::build(&no_digest, &bad_mount).is_err());

        // Traversal in working_subdir rejected.
        let mut bad_sub = sample_request();
        bad_sub.working_subdir = Some("../outside".to_owned());
        assert!(SandboxInvocationPlan::build(&no_digest, &bad_sub).is_err());

        // Exceeding MAX_SANDBOX_ARGS rejected.
        let mut too_many_args = sample_request();
        too_many_args.command_argv = vec!["x".to_owned(); MAX_SANDBOX_ARGS + 1];
        assert!(SandboxInvocationPlan::build(&no_digest, &too_many_args).is_err());

        // Exceeding MAX_SANDBOX_ENV_KEYS rejected.
        let mut too_many_env = sample_request();
        too_many_env.env = (0..=MAX_SANDBOX_ENV_KEYS)
            .map(|i| (format!("K_{i}"), "v".to_owned()))
            .collect();
        assert!(SandboxInvocationPlan::build(&no_digest, &too_many_env).is_err());
    }
}
