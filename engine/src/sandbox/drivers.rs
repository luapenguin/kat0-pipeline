// SPDX-License-Identifier: AGPL-3.0-only

//! Built-in pure [`SandboxDriver`] implementations: [`OciDriver`], [`MicrosandboxDriver`], and
//! [`ApptainerDriver`].

use std::collections::BTreeMap;

use crate::EngineError;

use super::{
    CONTAINER_ARTIFACTS_DIR, CONTAINER_OUTPUT_DIR, CONTAINER_OUTPUT_FILE, CONTAINER_WORKSPACE_DIR,
    SandboxBackend, SandboxDriver, SandboxInvocationPlan, SandboxMountRequest, SandboxNetwork,
    SandboxSpec, validate_container_name, validate_mount_context,
};

/// Pure OCI-compatible container engine driver supporting `podman`, `docker`, `nerdctl`, `finch`,
/// `lima-nerdctl`, and any other validated OCI CLI with arbitrary validated `oci_runtime` plugins
/// (`krun`, `runsc`, `kata`, `youki`, `crun`, `runc`, etc.).
#[derive(Clone, Copy, Debug, Default)]
pub struct OciDriver;

impl SandboxDriver for OciDriver {
    fn name(&self) -> &'static str {
        "oci"
    }

    fn build_plan(
        &self,
        spec: &SandboxSpec,
        request: &SandboxMountRequest,
    ) -> Result<SandboxInvocationPlan, EngineError> {
        if !spec.backend.is_oci() {
            return Err(EngineError::new(format!(
                "OciDriver only supports `podman`, `docker`, or `oci` backends (got {:?})",
                spec.backend.as_str()
            )));
        }
        let validated = validate_mount_context(spec, request)?;
        let program = spec.resolved_oci_cli()?.to_owned();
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

        if let Some(net_name) = request.network_override.as_deref() {
            validate_container_name(net_name)?;
            args.push(format!("--network={net_name}"));
        } else {
            match spec.network {
                SandboxNetwork::None | SandboxNetwork::Restricted => {
                    args.push("--network=none".to_owned());
                }
                SandboxNetwork::Host => {
                    args.push("--network=host".to_owned());
                }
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
        args.push(validated.container_workdir);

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

        args.push(pinned_oci_image_ref(
            &validated.image,
            validated.pinned_hex.as_deref(),
        ));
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
}

/// Pure MicroSandbox (`msb`) hardware-isolated microVM driver.
#[derive(Clone, Copy, Debug, Default)]
pub struct MicrosandboxDriver;

impl SandboxDriver for MicrosandboxDriver {
    fn name(&self) -> &'static str {
        "microsandbox"
    }

    fn build_plan(
        &self,
        spec: &SandboxSpec,
        request: &SandboxMountRequest,
    ) -> Result<SandboxInvocationPlan, EngineError> {
        if spec.backend != SandboxBackend::Microsandbox {
            return Err(EngineError::new(format!(
                "MicrosandboxDriver only supports `microsandbox` backend (got {:?})",
                spec.backend.as_str()
            )));
        }
        let validated = validate_mount_context(spec, request)?;
        let program = "msb".to_owned();
        let mut args = vec![
            "run".to_owned(),
            "--ephemeral".to_owned(),
            "--name".to_owned(),
            request.container_name.clone(),
            "--image".to_owned(),
            pinned_oci_image_ref(&validated.image, validated.pinned_hex.as_deref()),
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
        args.push(validated.container_workdir);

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
}

/// Pure rootless Apptainer driver operating on SHA-256-verified `.sif` images.
#[derive(Clone, Copy, Debug, Default)]
pub struct ApptainerDriver;

impl SandboxDriver for ApptainerDriver {
    fn name(&self) -> &'static str {
        "apptainer"
    }

    fn build_plan(
        &self,
        spec: &SandboxSpec,
        request: &SandboxMountRequest,
    ) -> Result<SandboxInvocationPlan, EngineError> {
        if spec.backend != SandboxBackend::Apptainer {
            return Err(EngineError::new(format!(
                "ApptainerDriver only supports `apptainer` backend (got {:?})",
                spec.backend.as_str()
            )));
        }
        let validated = validate_mount_context(spec, request)?;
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
        args.push(validated.container_workdir);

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
        // and passes the verified path in `args` (kept as `validated.image` here for deterministic plans).
        args.push(validated.image.clone());
        args.extend(request.command_argv.iter().cloned());

        Ok(SandboxInvocationPlan {
            backend: spec.backend,
            program,
            args,
            env,
            container_name: Some(request.container_name.clone()),
            cleanup_command: None,
            verify_sif_sha256: Some((validated.image, validated.pinned_hex)),
            container_output_file: CONTAINER_OUTPUT_FILE.to_owned(),
            container_artifacts_dir: CONTAINER_ARTIFACTS_DIR.to_owned(),
        })
    }
}

pub(super) fn pinned_oci_image_ref(image: &str, pinned_hex: Option<&str>) -> String {
    if image.contains('@') {
        return image.to_owned();
    }
    match pinned_hex {
        Some(hex) => format!("{image}@sha256:{hex}"),
        None => image.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use kat0_pipeline_protocol::limits::{
        MAX_OCI_RUNTIME_BYTES, MAX_SANDBOX_ARGS, MAX_SANDBOX_CLI_BYTES, MAX_SANDBOX_ENV_KEYS,
    };

    use super::*;
    use crate::sandbox::{OciRuntimeName, builtin_sandbox_driver};

    const KNOWN_OCI_ENGINE_CLIS: &[&str] =
        &["podman", "docker", "nerdctl", "finch", "lima-nerdctl"];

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
            network_override: None,
        }
    }

    #[test]
    fn oci_driver_supports_presets_and_generic_oci_engines_with_extensible_runtimes() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let mut req = sample_request();
        req.strict_digests = true;

        // Preset `podman` + `krun`
        let podman_spec = SandboxSpec {
            backend: SandboxBackend::Podman,
            oci_runtime: OciRuntimeName::parse("krun").unwrap(),
            image: Some("docker.io/library/rust:1.89-slim".to_owned()),
            image_digest: Some(digest.clone()),
            network: SandboxNetwork::None,
            cpu: Some(2),
            memory_mb: Some(2048),
            read_only_workspace: true,
            ephemeral: true,
            ..SandboxSpec::default()
        };
        let plan = OciDriver.build_plan(&podman_spec, &req).unwrap();
        assert_eq!(OciDriver.name(), "oci");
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

        // Generic OCI engines (`podman`, `docker`, `nerdctl`, `finch`, `lima-nerdctl`) with
        // extensible OCI runtimes (`krun`, `runsc`, `kata`, `youki`, `crun`, `runc`).
        let runtimes = ["default", "krun", "runsc", "kata", "youki", "crun", "runc"];
        for (idx, cli) in KNOWN_OCI_ENGINE_CLIS.iter().enumerate() {
            let rt_str = runtimes[idx % runtimes.len()];
            let spec = SandboxSpec {
                backend: SandboxBackend::Oci,
                engine_cli: Some((*cli).to_owned()),
                oci_runtime: OciRuntimeName::parse(rt_str).unwrap(),
                image: Some("docker.io/library/alpine:3.21".to_owned()),
                image_digest: Some(digest.clone()),
                ..SandboxSpec::default()
            };
            let built = SandboxInvocationPlan::build(&spec, &req).unwrap();
            assert_eq!(built.program, *cli);
            if rt_str == "default" {
                assert!(built.args.iter().all(|a| !a.starts_with("--runtime=")));
            } else {
                assert!(built.args.contains(&format!("--runtime={rt_str}")));
            }
            assert_eq!(
                built.cleanup_command,
                Some((
                    (*cli).to_owned(),
                    vec![
                        "rm".to_owned(),
                        "-f".to_owned(),
                        "kat0-run-job1-step1".to_owned()
                    ]
                ))
            );
        }
    }

    #[test]
    fn microsandbox_and_apptainer_drivers_build_safe_plans() {
        let hex = "b".repeat(64);
        let req = sample_request();

        let msb_spec = SandboxSpec {
            backend: SandboxBackend::Microsandbox,
            image: Some("ghcr.io/org/dev:1.0".to_owned()),
            image_digest: Some(format!("sha256:{hex}")),
            ..SandboxSpec::default()
        };
        let msb_driver = builtin_sandbox_driver(SandboxBackend::Microsandbox).unwrap();
        assert_eq!(msb_driver.name(), "microsandbox");
        let msb_plan = msb_driver.build_plan(&msb_spec, &req).unwrap();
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
        let app_driver = builtin_sandbox_driver(SandboxBackend::Apptainer).unwrap();
        assert_eq!(app_driver.name(), "apptainer");
        let sif_plan = app_driver.build_plan(&sif_spec, &req).unwrap();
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
    fn rejects_hostile_oci_cli_runtime_names_traversal_and_argument_injection() {
        // Unknown TOML field rejected (deny_unknown_fields).
        assert!(toml::from_str::<SandboxSpec>("backend = \"native\"\nextra = true\n").is_err());

        // Hostile OCI runtime names rejected at deserialization & parse time.
        for bad_rt in [
            "",
            "-krun",
            "--privileged",
            "kata:evil",
            "kata,opts",
            "kata..escape",
            "../runc",
            "KATA",
            &"a".repeat(MAX_OCI_RUNTIME_BYTES + 1),
        ] {
            assert!(
                OciRuntimeName::parse(bad_rt).is_err(),
                "expected hostile oci_runtime {bad_rt:?} to be rejected"
            );
        }

        // Hostile engine_cli values rejected (paths, traversal, flag injection, delimiters, oversize).
        for bad_cli in [
            "",
            "-docker",
            "--help",
            "/usr/bin/docker",
            "../docker",
            "docker:latest",
            "docker,rm",
            "docker;id",
            "podman..evil",
            "DOCKER",
            &"p".repeat(MAX_SANDBOX_CLI_BYTES + 1),
        ] {
            let spec = SandboxSpec {
                backend: SandboxBackend::Oci,
                engine_cli: Some(bad_cli.to_owned()),
                image: Some("alpine:3.21".to_owned()),
                ..SandboxSpec::default()
            };
            assert!(
                spec.validate(false).is_err(),
                "expected hostile engine_cli {bad_cli:?} to be rejected"
            );
        }

        // `backend = "oci"` without `engine_cli` rejected.
        let missing_cli = SandboxSpec {
            backend: SandboxBackend::Oci,
            image: Some("alpine:3.21".to_owned()),
            ..SandboxSpec::default()
        };
        assert!(missing_cli.validate(false).is_err());

        // Preset conflict (`backend = "podman"` with `engine_cli = "docker"`) rejected.
        let conflict = SandboxSpec {
            backend: SandboxBackend::Podman,
            engine_cli: Some("docker".to_owned()),
            image: Some("alpine:3.21".to_owned()),
            ..SandboxSpec::default()
        };
        assert!(conflict.validate(false).is_err());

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
