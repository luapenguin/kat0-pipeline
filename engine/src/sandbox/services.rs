// SPDX-License-Identifier: AGPL-3.0-only

//! Pure Layer 1 specification and deterministic lifecycle planner for ephemeral per-job
//! service containers (`[jobs.<id>.services.<name>]`).
//!
//! Built directly on top of the generalized OCI engine support (`OciDriver` / `OciRuntimeName`):
//! - Zero I/O, zero async, zero shell invocation, and zero `unsafe`.
//! - Enforces [`MAX_SERVICES_PER_JOB`], [`MAX_SERVICE_PORTS`], [`MAX_SERVICE_ENV_KEYS`], and
//!   [`MAX_SERVICE_STARTUP_TIMEOUT_MS`].
//! - Hardens every service container with `--rm --cap-drop=ALL --security-opt=no-new-privileges`.
//! - Publishes declared ports strictly on `127.0.0.1::<port>` (loopback ephemeral port, never
//!   `0.0.0.0`) so both native jobs and OCI sandbox jobs (via `--network=<job_network>` and
//!   `--network-alias <name>`) reach identical services across desktop and CI.
//! - Passes environment variables strictly by key name (`-e KEY`) so values (including secrets)
//!   never appear in process `argv`.
//! - Generates teardown commands (`rm -f` per service in reverse startup order, followed by
//!   `network rm`) to guarantee zero orphan containers or networks.

use std::collections::{BTreeMap, BTreeSet};

use kat0_pipeline_protocol::limits::{
    MAX_ID_BYTES, MAX_SERVICE_ENV_KEYS, MAX_SERVICE_PORTS, MAX_SERVICE_STARTUP_TIMEOUT_MS,
    MAX_SERVICES_PER_JOB,
};
use serde::{Deserialize, Serialize};

use crate::EngineError;

use super::{
    OciRuntimeName, SandboxBackend, SandboxSpec, drivers::pinned_oci_image_ref,
    validate_command_argv, validate_container_name, validate_sandbox_cli, validate_sandbox_digest,
    validate_sandbox_env, validate_sandbox_image,
};

/// Default OCI engine CLI used for service containers when neither the service nor the job's
/// `[sandbox]` profile specifies one.
const DEFAULT_SERVICE_ENGINE_CLI: &str = "docker";

const DEFAULT_SERVICE_STARTUP_TIMEOUT_MS: u64 = 30_000;
const MIN_SERVICE_STARTUP_TIMEOUT_MS: u64 = 100;
const DEFAULT_READY_INTERVAL_MS: u64 = 250;
const MIN_READY_INTERVAL_MS: u64 = 100;
const MAX_READY_INTERVAL_MS: u64 = 10_000;

/// Readiness probe evaluated after starting a [`ServiceContainerSpec`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceReadyCheck {
    /// Container TCP port probed on `127.0.0.1:<published_port>`. Mutually exclusive with
    /// [`Self::command`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_port: Option<u16>,
    /// Direct `argv` readiness command executed inside the service container via
    /// `<engine_cli> exec <container> <argv...>`. Mutually exclusive with [`Self::tcp_port`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    /// Poll interval in milliseconds between readiness attempts (`100..=10_000`, default `250`).
    #[serde(default = "default_ready_interval_ms")]
    pub interval_ms: u64,
}

fn default_ready_interval_ms() -> u64 {
    DEFAULT_READY_INTERVAL_MS
}

impl ServiceReadyCheck {
    /// Validates mutual exclusivity of `tcp_port` vs `command`, port membership, command argv
    /// bounds, and poll interval bounds.
    pub fn validate(&self, service_name: &str, declared_ports: &[u16]) -> Result<(), EngineError> {
        if !(MIN_READY_INTERVAL_MS..=MAX_READY_INTERVAL_MS).contains(&self.interval_ms) {
            return Err(EngineError::new(format!(
                "Service {service_name:?} `ready_check.interval_ms` must be in {MIN_READY_INTERVAL_MS}..={MAX_READY_INTERVAL_MS}, got {}",
                self.interval_ms
            )));
        }
        match (&self.tcp_port, &self.command) {
            (Some(port), None) => {
                if *port == 0 {
                    return Err(EngineError::new(format!(
                        "Service {service_name:?} `ready_check.tcp_port` must be in 1..=65535"
                    )));
                }
                if !declared_ports.contains(port) {
                    return Err(EngineError::new(format!(
                        "Service {service_name:?} `ready_check.tcp_port` ({port}) must be listed in `ports`"
                    )));
                }
                Ok(())
            }
            (None, Some(argv)) => validate_command_argv(argv).map_err(|err| {
                EngineError::new(format!(
                    "Service {service_name:?} invalid `ready_check.command`: {err}"
                ))
            }),
            (Some(_), Some(_)) => Err(EngineError::new(format!(
                "Service {service_name:?} `ready_check` cannot set both `tcp_port` and `command`"
            ))),
            (None, None) => Err(EngineError::new(format!(
                "Service {service_name:?} `ready_check` must set either `tcp_port` or `command`"
            ))),
        }
    }
}

/// Declarative ephemeral service container attached to a workflow job under
/// `[jobs.<id>.services.<name>]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceContainerSpec {
    /// Required OCI image reference (e.g. `"docker.io/library/postgres:17-alpine"`).
    pub image: String,
    /// Optional pinned SHA-256 digest (`sha256:<64 lowercase hex>`), mandatory under
    /// `--strict-digests`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<String>,
    /// Optional explicit OCI engine CLI (`podman`, `docker`, `nerdctl`, `finch`, ...).
    /// Inherits from the job/workflow OCI `[sandbox]` profile when omitted (defaulting to
    /// `"docker"` on native jobs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_cli: Option<String>,
    /// Optional validated OCI runtime plugin (`default`, `krun`, `runsc`, `kata`, `youki`, ...).
    #[serde(default)]
    pub oci_runtime: OciRuntimeName,
    /// Container TCP ports exposed by the service (`<= MAX_SERVICE_PORTS`, each `1..=65535`).
    #[serde(default)]
    pub ports: Vec<u16>,
    /// Environment variables passed by key reference (`-e KEY`; values never appear in `argv`).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Optional direct `argv` overriding the container image command (no shell).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    /// Optional readiness probe (`tcp_port` or `command`) awaited before job steps run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_check: Option<ServiceReadyCheck>,
    /// Maximum startup readiness wait in milliseconds (`100..=MAX_SERVICE_STARTUP_TIMEOUT_MS`,
    /// default `30_000`).
    #[serde(default = "default_service_startup_timeout_ms")]
    pub startup_timeout_ms: u64,
}

fn default_service_startup_timeout_ms() -> u64 {
    DEFAULT_SERVICE_STARTUP_TIMEOUT_MS
}

impl ServiceContainerSpec {
    /// Validates image syntax, SHA-256 digest pinning, engine CLI, ports, environment keys,
    /// optional command argv, readiness check, and timeout bounds.
    pub fn validate(&self, name: &str, strict_digests: bool) -> Result<(), EngineError> {
        validate_service_name(name)?;
        validate_sandbox_image(SandboxBackend::Oci, &self.image)?;

        let normalized_digest = match self.image_digest.as_deref() {
            Some(raw) => Some(validate_sandbox_digest(raw)?),
            None => {
                if strict_digests {
                    return Err(EngineError::new(format!(
                        "Service {name:?} image {:?} requires `image_digest = \"sha256:...\"` under --strict-digests",
                        self.image
                    )));
                }
                None
            }
        };

        if let Some((_, embedded)) = self.image.split_once('@') {
            let embedded_hex = validate_sandbox_digest(embedded)?;
            if let Some(explicit_hex) = normalized_digest
                && embedded_hex != explicit_hex
            {
                return Err(EngineError::new(format!(
                    "Service {name:?} embedded image digest does not match `image_digest`"
                )));
            }
        }

        if let Some(cli) = self.engine_cli.as_deref() {
            validate_sandbox_cli(cli)?;
        }

        if self.ports.len() > MAX_SERVICE_PORTS {
            return Err(EngineError::new(format!(
                "Service {name:?} declares {} ports (maximum {MAX_SERVICE_PORTS})",
                self.ports.len()
            )));
        }
        let mut seen_ports = BTreeSet::new();
        for &port in &self.ports {
            if port == 0 {
                return Err(EngineError::new(format!(
                    "Service {name:?} port must be in 1..=65535"
                )));
            }
            if !seen_ports.insert(port) {
                return Err(EngineError::new(format!(
                    "Service {name:?} declares duplicate port {port}"
                )));
            }
        }

        if self.env.len() > MAX_SERVICE_ENV_KEYS {
            return Err(EngineError::new(format!(
                "Service {name:?} declares {} env keys (maximum {MAX_SERVICE_ENV_KEYS})",
                self.env.len()
            )));
        }
        validate_sandbox_env(&self.env)?;

        if let Some(cmd) = self.command.as_deref() {
            validate_command_argv(cmd).map_err(|err| {
                EngineError::new(format!("Service {name:?} invalid `command`: {err}"))
            })?;
        }

        if let Some(ready) = &self.ready_check {
            ready.validate(name, &self.ports)?;
        }

        if !(MIN_SERVICE_STARTUP_TIMEOUT_MS..=MAX_SERVICE_STARTUP_TIMEOUT_MS)
            .contains(&self.startup_timeout_ms)
        {
            return Err(EngineError::new(format!(
                "Service {name:?} `startup_timeout_ms` must be in {MIN_SERVICE_STARTUP_TIMEOUT_MS}..={MAX_SERVICE_STARTUP_TIMEOUT_MS}, got {}",
                self.startup_timeout_ms
            )));
        }

        Ok(())
    }

    /// Returns the validated 64-hex SHA-256 digest if pinned via `image_digest` or `@sha256:...`.
    pub fn pinned_sha256_hex(&self) -> Result<Option<String>, EngineError> {
        if let Some(raw) = self.image_digest.as_deref() {
            return Ok(Some(validate_sandbox_digest(raw)?));
        }
        if let Some((_, embedded)) = self.image.split_once('@') {
            return Ok(Some(validate_sandbox_digest(embedded)?));
        }
        Ok(None)
    }
}

/// Validates a service container map declared on a job, checking service count bounds, per-service
/// invariants, and consistent OCI engine CLI resolution across the job's services and sandbox.
pub fn validate_job_services(
    job_id: &str,
    services: &BTreeMap<String, ServiceContainerSpec>,
    job_sandbox: &SandboxSpec,
    strict_digests: bool,
) -> Result<(), EngineError> {
    if services.is_empty() {
        return Ok(());
    }
    if services.len() > MAX_SERVICES_PER_JOB {
        return Err(EngineError::new(format!(
            "Job {job_id:?} declares {} service containers (maximum {MAX_SERVICES_PER_JOB})",
            services.len()
        )));
    }
    let inherited_cli = if job_sandbox.backend.is_oci() {
        Some(job_sandbox.resolved_oci_cli()?.to_owned())
    } else {
        None
    };

    let mut effective_cli: Option<String> = inherited_cli;
    for (name, spec) in services {
        spec.validate(name, strict_digests)?;
        if let Some(explicit_cli) = spec.engine_cli.as_deref() {
            if let Some(existing) = effective_cli.as_deref() {
                if existing != explicit_cli {
                    return Err(EngineError::new(format!(
                        "Job {job_id:?} service {name:?} selects `engine_cli = {explicit_cli:?}`, conflicting with job OCI engine {existing:?}; all services and OCI sandbox in one job must share one engine CLI"
                    )));
                }
            } else {
                effective_cli = Some(explicit_cli.to_owned());
            }
        }
    }
    Ok(())
}

/// Validates a service name (`[a-z0-9][a-z0-9_-]*`, `1..=MAX_ID_BYTES`, safe for both container
/// DNS aliases and `KAT0_SERVICE_<NAME>_*` environment variables).
#[doc(hidden)]
pub fn validate_service_name(name: &str) -> Result<(), EngineError> {
    if name.is_empty() || name.len() > MAX_ID_BYTES {
        return Err(EngineError::new(format!(
            "Service name {name:?} must be 1..={MAX_ID_BYTES} ASCII bytes"
        )));
    }
    let bytes = name.as_bytes();
    if !bytes
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(EngineError::new(format!(
            "Service name {name:?} must start with a lowercase ASCII letter or digit"
        )));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    {
        return Err(EngineError::new(format!(
            "Service name {name:?} must contain only lowercase ASCII `[a-z0-9_-]`"
        )));
    }
    Ok(())
}

/// Converts a validated service name (e.g. `"my-db"`) into its canonical uppercase environment
/// variable prefix (`"KAT0_SERVICE_MY_DB"`).
pub(crate) fn service_env_prefix(name: &str) -> String {
    let normalized: String = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("KAT0_SERVICE_{normalized}")
}

/// Pure process command specification `(program, args, env)` generated by [`ServiceLifecyclePlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceCommandPlan {
    /// Validated OCI CLI executable name (`docker`, `podman`, `nerdctl`, `finch`, ...).
    pub program: String,
    /// Explicit process `argv` (never passed through a shell, never contains secret values).
    pub args: Vec<String>,
    /// Environment variables passed via child process `env`.
    pub env: BTreeMap<String, String>,
}

/// Pure launch, readiness, port-lookup, and cleanup plan for one service container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedService {
    /// Declared service name (also the DNS `--network-alias` inside the per-job network).
    pub name: String,
    /// Canonical environment variable prefix (`KAT0_SERVICE_<UPPER_NAME>`).
    pub env_prefix: String,
    /// Deterministic unique container name (`kat0-svc-...`).
    pub container_name: String,
    /// OCI engine CLI executable used for this service.
    pub engine_cli: String,
    /// Exposed container TCP ports (`1..=65535`).
    pub ports: Vec<u16>,
    /// Detached container startup command (`<cli> run -d --rm --cap-drop=ALL ...`).
    pub start_command: ServiceCommandPlan,
    /// Optional `<cli> exec <container> <argv...>` readiness probe command.
    pub ready_exec_command: Option<ServiceCommandPlan>,
    /// Optional container TCP port probed on `127.0.0.1:<published_port>`.
    pub ready_tcp_port: Option<u16>,
    /// Readiness probe poll interval in milliseconds.
    pub ready_interval_ms: u64,
    /// Maximum startup readiness wait in milliseconds.
    pub startup_timeout_ms: u64,
    /// Loopback port lookup commands `(container_port, <cli> port <container> <port>/tcp)`.
    pub port_lookup_commands: Vec<(u16, ServiceCommandPlan)>,
    /// Forced removal command (`<cli> rm -f <container>`).
    pub stop_command: ServiceCommandPlan,
}

/// Deterministic, pure lifecycle plan for all ephemeral service containers attached to a job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceLifecyclePlan {
    /// Ephemeral isolated per-job bridge network name (e.g. `kat0-net-<run>-<job>`).
    pub network_name: String,
    /// OCI engine CLI managing the per-job network.
    pub network_engine_cli: String,
    /// Command creating the ephemeral per-job network (`<cli> network create <network_name>`).
    pub create_network_command: ServiceCommandPlan,
    /// Ordered service launch and readiness plans.
    pub services: Vec<PlannedService>,
    /// Teardown commands in strict reverse order: `rm -f` for every service container (reverse
    /// startup order), followed by `network rm <network_name>`.
    pub teardown_commands: Vec<ServiceCommandPlan>,
}

impl ServiceLifecyclePlan {
    /// Validates `services` against `job_sandbox` and builds a deterministic
    /// [`ServiceLifecyclePlan`] with zero I/O or shell invocation.
    pub fn build(
        run_id: &str,
        job_id: &str,
        services: &BTreeMap<String, ServiceContainerSpec>,
        job_sandbox: &SandboxSpec,
        strict_digests: bool,
    ) -> Result<Self, EngineError> {
        if services.is_empty() {
            return Err(EngineError::new(
                "ServiceLifecyclePlan::build requires at least one declared service",
            ));
        }
        validate_job_services(job_id, services, job_sandbox, strict_digests)?;

        let network_engine_cli = if job_sandbox.backend.is_oci() {
            job_sandbox.resolved_oci_cli()?.to_owned()
        } else {
            services
                .values()
                .find_map(|spec| spec.engine_cli.clone())
                .unwrap_or_else(|| DEFAULT_SERVICE_ENGINE_CLI.to_owned())
        };
        validate_sandbox_cli(&network_engine_cli)?;

        let network_name = sanitize_oci_identifier(&format!("kat0-net-{run_id}-{job_id}"));
        validate_container_name(&network_name)?;

        let create_network_command = ServiceCommandPlan {
            program: network_engine_cli.clone(),
            args: vec![
                "network".to_owned(),
                "create".to_owned(),
                network_name.clone(),
            ],
            env: BTreeMap::new(),
        };

        let mut planned_services = Vec::with_capacity(services.len());
        let mut used_container_names = BTreeSet::new();

        for (name, spec) in services {
            let cli = spec
                .engine_cli
                .clone()
                .unwrap_or_else(|| network_engine_cli.clone());
            let base_container =
                sanitize_oci_identifier(&format!("kat0-svc-{run_id}-{job_id}-{name}"));
            let container_name = unique_container_name(&base_container, &mut used_container_names);
            validate_container_name(&container_name)?;

            let pinned_hex = spec.pinned_sha256_hex()?;
            let mut args = vec![
                "run".to_owned(),
                "-d".to_owned(),
                "--rm".to_owned(),
                "--name".to_owned(),
                container_name.clone(),
                "--network".to_owned(),
                network_name.clone(),
                "--network-alias".to_owned(),
                name.clone(),
                "--cap-drop=ALL".to_owned(),
                "--security-opt=no-new-privileges".to_owned(),
            ];

            if let Some(rt) = spec.oci_runtime.runtime_flag_value() {
                args.push(format!("--runtime={rt}"));
            }

            let mut port_lookup_commands = Vec::with_capacity(spec.ports.len());
            for &port in &spec.ports {
                // Always bind published host ports strictly on 127.0.0.1 (never 0.0.0.0).
                args.push("-p".to_owned());
                args.push(format!("127.0.0.1::{port}"));
                port_lookup_commands.push((
                    port,
                    ServiceCommandPlan {
                        program: cli.clone(),
                        args: vec![
                            "port".to_owned(),
                            container_name.clone(),
                            format!("{port}/tcp"),
                        ],
                        env: BTreeMap::new(),
                    },
                ));
            }

            // Forward env vars by key name only (`-e KEY`) so values stay strictly out of argv.
            let mut env = BTreeMap::new();
            for (key, value) in &spec.env {
                args.push("-e".to_owned());
                args.push(key.clone());
                env.insert(key.clone(), value.clone());
            }

            args.push(pinned_oci_image_ref(&spec.image, pinned_hex.as_deref()));
            if let Some(cmd) = &spec.command {
                args.extend(cmd.iter().cloned());
            }

            let start_command = ServiceCommandPlan {
                program: cli.clone(),
                args,
                env,
            };

            let (ready_tcp_port, ready_exec_command, ready_interval_ms) = match &spec.ready_check {
                Some(check) => {
                    let exec_cmd = check.command.as_ref().map(|argv| {
                        let mut exec_args = vec!["exec".to_owned(), container_name.clone()];
                        exec_args.extend(argv.iter().cloned());
                        ServiceCommandPlan {
                            program: cli.clone(),
                            args: exec_args,
                            env: BTreeMap::new(),
                        }
                    });
                    (check.tcp_port, exec_cmd, check.interval_ms)
                }
                None => (None, None, DEFAULT_READY_INTERVAL_MS),
            };

            let stop_command = ServiceCommandPlan {
                program: cli.clone(),
                args: vec!["rm".to_owned(), "-f".to_owned(), container_name.clone()],
                env: BTreeMap::new(),
            };

            planned_services.push(PlannedService {
                name: name.clone(),
                env_prefix: service_env_prefix(name),
                container_name,
                engine_cli: cli,
                ports: spec.ports.clone(),
                start_command,
                ready_exec_command,
                ready_tcp_port,
                ready_interval_ms,
                startup_timeout_ms: spec.startup_timeout_ms,
                port_lookup_commands,
                stop_command,
            });
        }

        // Strict reverse teardown: remove every service container in reverse startup order, then
        // remove the ephemeral per-job bridge network.
        let mut teardown_commands = Vec::with_capacity(planned_services.len() + 1);
        for svc in planned_services.iter().rev() {
            teardown_commands.push(svc.stop_command.clone());
        }
        teardown_commands.push(ServiceCommandPlan {
            program: network_engine_cli.clone(),
            args: vec!["network".to_owned(), "rm".to_owned(), network_name.clone()],
            env: BTreeMap::new(),
        });

        Ok(Self {
            network_name,
            network_engine_cli,
            create_network_command,
            services: planned_services,
            teardown_commands,
        })
    }
}

fn sanitize_oci_identifier(raw: &str) -> String {
    let mut sanitized = String::with_capacity(raw.len().min(MAX_ID_BYTES));
    for ch in raw.chars() {
        if sanitized.len() >= MAX_ID_BYTES {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            sanitized.push(ch);
        } else {
            sanitized.push('-');
        }
    }
    if sanitized.is_empty() || sanitized.starts_with('-') {
        "kat0-svc".to_owned()
    } else {
        sanitized
    }
}

fn unique_container_name(base: &str, used: &mut BTreeSet<String>) -> String {
    if used.insert(base.to_owned()) {
        return base.to_owned();
    }
    for idx in 2u32.. {
        let suffix = format!("-{idx}");
        let max_prefix = MAX_ID_BYTES.saturating_sub(suffix.len());
        let prefix = base.get(..base.len().min(max_prefix)).unwrap_or(base);
        let candidate = format!("{prefix}{suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    base.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_pg_service(digest: Option<String>) -> ServiceContainerSpec {
        ServiceContainerSpec {
            image: "docker.io/library/postgres:17-alpine".to_owned(),
            image_digest: digest,
            engine_cli: None,
            oci_runtime: OciRuntimeName::default(),
            ports: vec![5432],
            env: BTreeMap::from([
                ("POSTGRES_USER".to_owned(), "app".to_owned()),
                (
                    "POSTGRES_PASSWORD".to_owned(),
                    "super-secret-pg-pass".to_owned(),
                ),
            ]),
            command: None,
            ready_check: Some(ServiceReadyCheck {
                tcp_port: Some(5432),
                command: None,
                interval_ms: 200,
            }),
            startup_timeout_ms: 15_000,
        }
    }

    #[test]
    fn plans_service_lifecycle_with_hardening_loopback_ports_and_reverse_teardown() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let mut services = BTreeMap::new();
        services.insert(
            "postgres".to_owned(),
            sample_pg_service(Some(digest.clone())),
        );
        services.insert(
            "redis-cache".to_owned(),
            ServiceContainerSpec {
                image: "docker.io/library/redis:7-alpine".to_owned(),
                image_digest: Some(digest.clone()),
                engine_cli: None,
                oci_runtime: OciRuntimeName::parse("runsc").unwrap(),
                ports: vec![6379],
                env: BTreeMap::new(),
                command: Some(vec![
                    "redis-server".to_owned(),
                    "--save".to_owned(),
                    "".to_owned(),
                ]),
                ready_check: Some(ServiceReadyCheck {
                    tcp_port: None,
                    command: Some(vec!["redis-cli".to_owned(), "ping".to_owned()]),
                    interval_ms: 250,
                }),
                startup_timeout_ms: 10_000,
            },
        );

        let oci_sandbox = SandboxSpec {
            backend: SandboxBackend::Oci,
            engine_cli: Some("podman".to_owned()),
            image: Some("docker.io/library/rust:1.89".to_owned()),
            image_digest: Some(digest.clone()),
            ..SandboxSpec::default()
        };

        let plan =
            ServiceLifecyclePlan::build("run1", "integration", &services, &oci_sandbox, true)
                .unwrap();

        assert_eq!(plan.network_engine_cli, "podman");
        assert_eq!(
            plan.create_network_command.args,
            vec!["network", "create", &plan.network_name]
        );
        assert_eq!(plan.services.len(), 2);

        let pg = &plan.services[0];
        assert_eq!(pg.name, "postgres");
        assert_eq!(pg.env_prefix, "KAT0_SERVICE_POSTGRES");
        assert_eq!(pg.engine_cli, "podman");
        assert!(pg.start_command.args.contains(&"--rm".to_owned()));
        assert!(pg.start_command.args.contains(&"--cap-drop=ALL".to_owned()));
        assert!(
            pg.start_command
                .args
                .contains(&"--security-opt=no-new-privileges".to_owned())
        );
        assert!(
            pg.start_command
                .args
                .contains(&"127.0.0.1::5432".to_owned())
        );
        assert!(
            pg.start_command
                .args
                .contains(&format!("docker.io/library/postgres:17-alpine@{digest}"))
        );
        // Secret value must NEVER appear in argv — only `-e POSTGRES_PASSWORD`.
        assert!(
            pg.start_command
                .args
                .iter()
                .all(|arg| !arg.contains("super-secret-pg-pass"))
        );
        assert_eq!(
            pg.start_command
                .env
                .get("POSTGRES_PASSWORD")
                .map(String::as_str),
            Some("super-secret-pg-pass")
        );
        assert_eq!(pg.ready_tcp_port, Some(5432));
        assert!(pg.ready_exec_command.is_none());

        let redis = &plan.services[1];
        assert_eq!(redis.name, "redis-cache");
        assert_eq!(redis.env_prefix, "KAT0_SERVICE_REDIS_CACHE");
        assert!(
            redis
                .start_command
                .args
                .contains(&"--runtime=runsc".to_owned())
        );
        assert_eq!(
            redis.ready_exec_command.as_ref().unwrap().args,
            vec!["exec", &redis.container_name, "redis-cli", "ping"]
        );

        // Teardown must remove services in reverse startup order, then remove the network last.
        assert_eq!(plan.teardown_commands.len(), 3);
        assert_eq!(
            plan.teardown_commands[0].args,
            vec!["rm", "-f", &redis.container_name]
        );
        assert_eq!(
            plan.teardown_commands[1].args,
            vec!["rm", "-f", &pg.container_name]
        );
        assert_eq!(
            plan.teardown_commands[2].args,
            vec!["network", "rm", &plan.network_name]
        );
    }

    #[test]
    fn enforces_strict_digests_quotas_and_rejects_hostile_service_specs() {
        // Unknown TOML field rejected (deny_unknown_fields).
        assert!(
            toml::from_str::<ServiceContainerSpec>("image = \"redis:7\"\nextra_unknown = true\n")
                .is_err()
        );

        // Missing digest rejected under --strict-digests.
        let pg_no_digest = sample_pg_service(None);
        assert!(pg_no_digest.validate("postgres", false).is_ok());
        assert!(pg_no_digest.validate("postgres", true).is_err());

        // Hostile service names rejected.
        for bad in ["", "-evil", "UPPER", "db:5432", "../db", "db.local"] {
            assert!(
                validate_service_name(bad).is_err(),
                "expected bad service name {bad:?} to be rejected"
            );
        }

        // Excess services per job rejected.
        let mut too_many = BTreeMap::new();
        for idx in 0..=MAX_SERVICES_PER_JOB {
            too_many.insert(format!("svc{idx}"), sample_pg_service(None));
        }
        assert!(validate_job_services("j1", &too_many, &SandboxSpec::default(), false).is_err());

        // Excess ports rejected.
        let mut bad_ports = sample_pg_service(None);
        bad_ports.ports = (1..=(MAX_SERVICE_PORTS as u16 + 1)).collect();
        assert!(bad_ports.validate("pg", false).is_err());

        // Excess env keys rejected.
        let mut bad_env = sample_pg_service(None);
        bad_env.env = (0..=MAX_SERVICE_ENV_KEYS)
            .map(|i| (format!("K_{i}"), "v".to_owned()))
            .collect();
        assert!(bad_env.validate("pg", false).is_err());

        // Startup timeout above MAX_SERVICE_STARTUP_TIMEOUT_MS rejected.
        let mut bad_timeout = sample_pg_service(None);
        bad_timeout.startup_timeout_ms = MAX_SERVICE_STARTUP_TIMEOUT_MS + 1;
        assert!(bad_timeout.validate("pg", false).is_err());

        // ready_check.tcp_port not in declared ports rejected.
        let mut mismatched_port = sample_pg_service(None);
        mismatched_port.ready_check = Some(ServiceReadyCheck {
            tcp_port: Some(9999),
            command: None,
            interval_ms: 250,
        });
        assert!(mismatched_port.validate("pg", false).is_err());

        // Conflicting engine_cli between service and job OCI sandbox rejected.
        let mut svc_conflict = sample_pg_service(None);
        svc_conflict.engine_cli = Some("docker".to_owned());
        let podman_sb = SandboxSpec {
            backend: SandboxBackend::Podman,
            image: Some("alpine:3.21".to_owned()),
            ..SandboxSpec::default()
        };
        assert!(
            validate_job_services(
                "j1",
                &BTreeMap::from([("pg".to_owned(), svc_conflict)]),
                &podman_sb,
                false
            )
            .is_err()
        );
    }
}
