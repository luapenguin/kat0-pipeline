// SPDX-License-Identifier: AGPL-3.0-only

//! Ephemeral workspace job executor for `kat0-pipeline-agent` with process-group isolation,
//! SHA-256 artifact verification, least-privilege secret redaction, and real-time NDJSON v3 event
//! streaming.

use std::{
    collections::BTreeMap,
    fs,
    io::Read as _,
    path::{Component, Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};

use kat0_pipeline_engine::{
    ArtifactDescriptor, DistributedStepCommand, DistributedStepSpec, JobAssignment,
    LeaseCompleteRequest, LeaseEventBatchRequest, SandboxInvocationPlan, SandboxMountRequest,
    SecretRedactor, SecretString,
    sha256::{Sha256, ct_eq, digest as sha256_digest},
    validate_safe_rel_path,
};
use kat0_pipeline_protocol::{
    limits::{MAX_ARTIFACT_BYTES, MAX_JOB_OUTPUTS, MAX_OUTPUT_VALUE_BYTES},
    model::{FailureKind, Status},
    v3::{Event, TerminalStatus},
};
use tokio::{process::Command, sync::watch};

use crate::client::HubClient;

const JOB_OUTPUT_ENV: &str = "KAT0_PIPELINE_OUTPUT";

/// Executes `assignment` inside an isolated ephemeral workspace, streaming step events back to
/// `client` and returning the terminal [`LeaseCompleteRequest`].
pub async fn execute_assignment(
    client: &HubClient,
    assignment: &JobAssignment,
    mut cancel: watch::Receiver<bool>,
    shutdown_grace: Duration,
) -> Result<LeaseCompleteRequest, String> {
    let workspace = tempfile::tempdir()
        .map_err(|err| format!("Failed to create ephemeral workspace: {err}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(workspace.path(), fs::Permissions::from_mode(0o700));
    }

    let mut redactor = SecretRedactor::new();
    for val in assignment.secrets.values() {
        redactor.register(&SecretString::new(val.clone()));
    }

    // 1. Download and verify pre-authorized upstream `needs` artifacts.
    for dl in &assignment.required_downloads {
        if *cancel.borrow() {
            return Ok(cancelled_completion());
        }
        validate_safe_rel_path(&dl.into, "artifact download target")
            .map_err(|err| err.to_string())?;
        let bytes = client
            .download_artifact(
                &assignment.lease_id,
                &assignment.lease_token,
                &dl.descriptor.sha256,
            )
            .await?;
        let actual_hex = encode_hex(&sha256_digest(&bytes));
        if actual_hex != dl.descriptor.sha256 {
            return Err(format!(
                "Artifact {:?} SHA-256 mismatch: expected {}, got {actual_hex}",
                dl.descriptor.name, dl.descriptor.sha256
            ));
        }
        let dest = resolve_confined_path(workspace.path(), &dl.into)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                format!(
                    "Failed to create artifact destination dir {}: {err}",
                    parent.display()
                )
            })?;
        }
        fs::write(&dest, &bytes).map_err(|err| {
            format!(
                "Failed to write downloaded artifact {}: {err}",
                dest.display()
            )
        })?;
    }

    // 2. Resolve working directory inside the ephemeral workspace.
    let workdir = match &assignment.working_dir {
        Some(rel) => {
            validate_safe_rel_path(rel, "working_dir").map_err(|err| err.to_string())?;
            let dir = resolve_confined_path(workspace.path(), rel)?;
            fs::create_dir_all(&dir)
                .map_err(|err| format!("Failed to create working_dir {}: {err}", dir.display()))?;
            dir
        }
        None => workspace.path().to_path_buf(),
    };

    let output_dir = tempfile::Builder::new()
        .prefix("kat0-agent-out-")
        .tempdir()
        .map_err(|err| format!("Failed to create ephemeral output dir: {err}"))?;
    let artifacts_dir = tempfile::Builder::new()
        .prefix("kat0-agent-art-")
        .tempdir()
        .map_err(|err| format!("Failed to create ephemeral artifacts dir: {err}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(output_dir.path(), fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(artifacts_dir.path(), fs::Permissions::from_mode(0o700));
    }
    let output_path = output_dir.path().join("output.env");
    let started = Instant::now();

    // 3. Execute steps sequentially, streaming real-time NDJSON v3 events back to the hub.
    for step in &assignment.steps {
        if *cancel.borrow() {
            return Ok(cancelled_completion());
        }
        let start_ms = elapsed_ms(started);
        let _ = client
            .send_events(
                &assignment.lease_id,
                &assignment.lease_token,
                &LeaseEventBatchRequest {
                    events: vec![Event::StepStarted {
                        job_id: assignment.job_id.clone(),
                        case_id: None,
                        step_id: step.id.clone(),
                        title: Some(step.title.clone()),
                        at_ms: start_ms,
                        attempt: None,
                    }],
                },
            )
            .await;

        let outcome = if !assignment.sandbox.backend.is_native() {
            match build_agent_sandbox_plan(
                assignment,
                step,
                workspace.path(),
                output_dir.path(),
                artifacts_dir.path(),
            ) {
                Ok(plan) => {
                    run_sandboxed_step(
                        &plan,
                        workspace.path(),
                        step.timeout_ms,
                        &mut cancel,
                        shutdown_grace,
                    )
                    .await
                }
                Err(_) => StepOutcome::Failed(FailureKind::Startup),
            }
        } else {
            run_single_step(
                step,
                &workdir,
                &output_path,
                &assignment.secrets,
                &mut cancel,
                shutdown_grace,
            )
            .await
        };

        let fin_ms = elapsed_ms(started).max(start_ms);
        match outcome {
            StepOutcome::Passed => {
                let _ = client
                    .send_events(
                        &assignment.lease_id,
                        &assignment.lease_token,
                        &LeaseEventBatchRequest {
                            events: vec![Event::StepFinished {
                                job_id: assignment.job_id.clone(),
                                case_id: None,
                                step_id: step.id.clone(),
                                status: TerminalStatus::Passed,
                                at_ms: fin_ms,
                                kind: None,
                                reason: None,
                            }],
                        },
                    )
                    .await;
            }
            StepOutcome::Cancelled => {
                let _ = client
                    .send_events(
                        &assignment.lease_id,
                        &assignment.lease_token,
                        &LeaseEventBatchRequest {
                            events: vec![Event::StepFinished {
                                job_id: assignment.job_id.clone(),
                                case_id: None,
                                step_id: step.id.clone(),
                                status: TerminalStatus::Cancelled,
                                at_ms: fin_ms,
                                kind: None,
                                reason: None,
                            }],
                        },
                    )
                    .await;
                return Ok(cancelled_completion());
            }
            StepOutcome::Failed(kind) => {
                let _ = client
                    .send_events(
                        &assignment.lease_id,
                        &assignment.lease_token,
                        &LeaseEventBatchRequest {
                            events: vec![Event::StepFinished {
                                job_id: assignment.job_id.clone(),
                                case_id: None,
                                step_id: step.id.clone(),
                                status: TerminalStatus::Failed,
                                at_ms: fin_ms,
                                kind: Some(kind),
                                reason: None,
                            }],
                        },
                    )
                    .await;
                let outputs = read_redacted_outputs(&output_path, &redactor);
                return Ok(LeaseCompleteRequest {
                    status: Status::Failed,
                    failure_kind: Some(kind),
                    outputs,
                    uploaded_artifacts: Vec::new(),
                });
            }
        }
    }

    // 4. Upload declared artifacts back to the hub CAS broker (anti-traversal, anti-symlink).
    let mut uploaded_artifacts: Vec<ArtifactDescriptor> = Vec::new();
    for upload in &assignment.declared_uploads {
        validate_safe_rel_path(&upload.path, "artifact upload path")
            .map_err(|err| err.to_string())?;
        let upload_root = if !assignment.sandbox.backend.is_native()
            && artifacts_dir.path().join(&upload.path).exists()
        {
            artifacts_dir.path()
        } else {
            workspace.path()
        };
        let full = resolve_confined_path(upload_root, &upload.path)?;
        let meta = fs::symlink_metadata(&full).map_err(|err| {
            format!(
                "Declared upload artifact {:?} missing at {}: {err}",
                upload.name, upload.path
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "Declared upload artifact {:?} at {:?} must be a regular non-symlink file",
                upload.name, upload.path
            ));
        }
        if meta.len() > MAX_ARTIFACT_BYTES {
            return Err(format!(
                "Declared upload artifact {:?} exceeds maximum of {MAX_ARTIFACT_BYTES} bytes",
                upload.name
            ));
        }
        let bytes = fs::read(&full)
            .map_err(|err| format!("Failed reading upload artifact {}: {err}", upload.path))?;
        let desc = client
            .upload_artifact(
                &assignment.lease_id,
                &assignment.lease_token,
                &upload.name,
                &upload.path,
                bytes,
            )
            .await?;
        uploaded_artifacts.push(desc);
    }

    let outputs = read_redacted_outputs(&output_path, &redactor);
    Ok(LeaseCompleteRequest {
        status: Status::Passed,
        failure_kind: None,
        outputs,
        uploaded_artifacts,
    })
}

enum StepOutcome {
    Passed,
    Failed(FailureKind),
    Cancelled,
}

async fn run_single_step(
    step: &DistributedStepSpec,
    workdir: &Path,
    output_file: &Path,
    secrets: &BTreeMap<String, String>,
    cancel: &mut watch::Receiver<bool>,
    shutdown_grace: Duration,
) -> StepOutcome {
    let mut cmd = match &step.command {
        DistributedStepCommand::Shell { script } => {
            #[cfg(windows)]
            {
                let mut c = Command::new("cmd");
                c.arg("/C").arg(script);
                c
            }
            #[cfg(not(windows))]
            {
                let mut c = Command::new("sh");
                c.arg("-c").arg(script);
                c
            }
        }
        DistributedStepCommand::Argv { program, args } => {
            let mut c = Command::new(program);
            c.args(args);
            c
        }
    };

    cmd.current_dir(workdir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env(JOB_OUTPUT_ENV, output_file)
        .kill_on_drop(true);
    for (k, v) in &step.env {
        cmd.env(k, v);
    }
    for (k, v) in secrets {
        cmd.env(k, v);
    }
    #[cfg(unix)]
    cmd.process_group(0);

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(_) => return StepOutcome::Failed(FailureKind::Startup),
    };
    let pid = child.id();

    let timeout_fut = async {
        match step.timeout_ms {
            Some(ms) => tokio::time::sleep(Duration::from_millis(ms)).await,
            None => std::future::pending::<()>().await,
        }
    };

    tokio::select! {
        biased;
        _ = wait_cancelled(cancel) => {
            terminate_child(&mut child, pid, shutdown_grace).await;
            StepOutcome::Cancelled
        }
        () = timeout_fut => {
            terminate_child(&mut child, pid, shutdown_grace).await;
            StepOutcome::Failed(FailureKind::Timeout)
        }
        status = child.wait() => {
            match status {
                Ok(code) if code.success() => StepOutcome::Passed,
                _ => StepOutcome::Failed(FailureKind::Execution),
            }
        }
    }
}

async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

async fn terminate_child(child: &mut tokio::process::Child, pid: Option<u32>, grace: Duration) {
    #[cfg(unix)]
    if let Some(raw_pid) = pid
        && let Ok(raw) = i32::try_from(raw_pid)
        && let Some(pgid) = rustix::process::Pid::from_raw(raw)
    {
        let _ = rustix::process::kill_process_group(pgid, rustix::process::Signal::TERM);
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }

    if tokio::time::timeout(grace, child.wait()).await.is_err() {
        #[cfg(unix)]
        if let Some(raw_pid) = pid
            && let Ok(raw) = i32::try_from(raw_pid)
            && let Some(pgid) = rustix::process::Pid::from_raw(raw)
        {
            let _ = rustix::process::kill_process_group(pgid, rustix::process::Signal::KILL);
        }
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
}

fn resolve_confined_path(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let mut path = root.to_path_buf();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(part) => {
                path.push(part);
                if let Ok(meta) = fs::symlink_metadata(&path)
                    && meta.file_type().is_symlink()
                {
                    return Err(format!(
                        "Symlink component rejected in workspace path {rel:?}"
                    ));
                }
            }
            _ => {
                return Err(format!("Unsafe path component rejected in {rel:?}"));
            }
        }
    }
    Ok(path)
}

fn read_redacted_outputs(path: &Path, redactor: &SecretRedactor) -> BTreeMap<String, String> {
    let Ok(raw) = fs::read_to_string(path) else {
        return BTreeMap::new();
    };
    let mut outputs = BTreeMap::new();
    for line in raw.lines() {
        if outputs.len() >= MAX_JOB_OUTPUTS {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() || key.len() > 64 {
            continue;
        }
        let redacted = redactor.redact(val.trim());
        let bounded: String = redacted
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_OUTPUT_VALUE_BYTES)
            .collect();
        outputs.insert(key.to_owned(), bounded);
    }
    outputs
}

fn cancelled_completion() -> LeaseCompleteRequest {
    LeaseCompleteRequest {
        status: Status::Cancelled,
        failure_kind: None,
        outputs: BTreeMap::new(),
        uploaded_artifacts: Vec::new(),
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn build_agent_sandbox_plan(
    assignment: &JobAssignment,
    step: &DistributedStepSpec,
    workspace_root: &Path,
    output_host_dir: &Path,
    artifacts_host_dir: &Path,
) -> Result<SandboxInvocationPlan, String> {
    let command_argv = match &step.command {
        DistributedStepCommand::Shell { script } => {
            vec![
                "sh".to_owned(),
                "-e".to_owned(),
                "-c".to_owned(),
                script.clone(),
            ]
        }
        DistributedStepCommand::Argv { program, args } => {
            let mut argv = Vec::with_capacity(1 + args.len());
            argv.push(program.clone());
            argv.extend(args.iter().cloned());
            argv
        }
    };

    let (Some(ws_str), Some(out_str), Some(art_str)) = (
        workspace_root.to_str(),
        output_host_dir.to_str(),
        artifacts_host_dir.to_str(),
    ) else {
        return Err("Agent sandbox mount path is not valid UTF-8".to_owned());
    };

    let mut env = assignment.secrets.clone();
    env.extend(step.env.clone());

    let raw_name = format!(
        "kat0-{}-{}-{}",
        assignment.lease_id, assignment.job_id, step.id
    );
    let container_name: String = raw_name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .take(64)
        .collect();

    let req = SandboxMountRequest {
        container_name,
        workspace_host_path: ws_str.to_owned(),
        output_host_dir: out_str.to_owned(),
        artifacts_host_dir: art_str.to_owned(),
        working_subdir: assignment.working_dir.clone(),
        command_argv,
        env,
        strict_digests: false,
    };

    SandboxInvocationPlan::build(&assignment.sandbox, &req).map_err(|err| err.to_string())
}

async fn run_sandboxed_step(
    plan: &SandboxInvocationPlan,
    workspace_root: &Path,
    timeout_ms: Option<u64>,
    cancel: &mut watch::Receiver<bool>,
    shutdown_grace: Duration,
) -> StepOutcome {
    let mut effective_args = plan.args.clone();
    if let Some((rel_sif_path, expected_hex)) = &plan.verify_sif_sha256 {
        let Ok(resolved_sif) =
            verify_agent_sif(workspace_root, rel_sif_path, expected_hex.as_deref())
        else {
            return StepOutcome::Failed(FailureKind::Startup);
        };
        let Some(sif_str) = resolved_sif.to_str() else {
            return StepOutcome::Failed(FailureKind::Startup);
        };
        if let Some(slot) = effective_args
            .iter_mut()
            .find(|a| a.as_str() == rel_sif_path)
        {
            *slot = sif_str.to_owned();
        }
    }

    let mut cmd = Command::new(&plan.program);
    cmd.args(&effective_args)
        .envs(&plan.env)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(_) => return StepOutcome::Failed(FailureKind::Startup),
    };
    let pid = child.id();

    let timeout_fut = async {
        match timeout_ms {
            Some(ms) => tokio::time::sleep(Duration::from_millis(ms)).await,
            None => std::future::pending::<()>().await,
        }
    };

    let outcome = tokio::select! {
        biased;
        _ = wait_cancelled(cancel) => {
            terminate_child(&mut child, pid, shutdown_grace).await;
            StepOutcome::Cancelled
        }
        () = timeout_fut => {
            terminate_child(&mut child, pid, shutdown_grace).await;
            StepOutcome::Failed(FailureKind::Timeout)
        }
        status = child.wait() => {
            match status {
                Ok(code) if code.success() => StepOutcome::Passed,
                _ => StepOutcome::Failed(FailureKind::Execution),
            }
        }
    };

    if !matches!(outcome, StepOutcome::Passed)
        && let Some((cleanup_prog, cleanup_args)) = &plan.cleanup_command
    {
        let mut cleanup = Command::new(cleanup_prog);
        cleanup
            .args(cleanup_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(unix)]
        cleanup.process_group(0);
        if let Ok(mut cleanup_child) = cleanup.spawn() {
            let _ = tokio::time::timeout(Duration::from_secs(5), cleanup_child.wait()).await;
        }
    }

    outcome
}

fn verify_agent_sif(
    workspace_root: &Path,
    rel_sif_path: &str,
    expected_hex: Option<&str>,
) -> Result<PathBuf, String> {
    let full = resolve_confined_path(workspace_root, rel_sif_path)?;
    let meta = fs::symlink_metadata(&full)
        .map_err(|err| format!("Missing .sif image {rel_sif_path:?}: {err}"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "Apptainer image {rel_sif_path:?} must be a regular non-symlink file"
        ));
    }
    if let Some(expected) = expected_hex {
        let mut file = fs::File::open(&full)
            .map_err(|err| format!("Failed opening .sif image {rel_sif_path:?}: {err}"))?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|err| format!("Failed reading .sif image {rel_sif_path:?}: {err}"))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let actual_hex = encode_hex(&hasher.finalize());
        if !ct_eq(actual_hex.as_bytes(), expected.as_bytes()) {
            return Err(format!(
                "Apptainer .sif image {rel_sif_path:?} SHA-256 mismatch"
            ));
        }
    }
    Ok(full)
}

#[cfg(test)]
mod tests {
    use kat0_pipeline_engine::{OciRuntime, SandboxBackend, SandboxNetwork, SandboxSpec};

    use super::*;

    #[test]
    fn builds_agent_sandbox_plan_and_verifies_apptainer_sif_hash() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let out = dir.path().join("out");
        let art = dir.path().join("art");
        fs::create_dir_all(ws.join("imgs")).unwrap();
        fs::create_dir_all(&out).unwrap();
        fs::create_dir_all(&art).unwrap();

        let sif_bytes = b"agent-sif-data";
        fs::write(ws.join("imgs/ci.sif"), sif_bytes).unwrap();
        let good_hex = encode_hex(&sha256_digest(sif_bytes));

        assert!(verify_agent_sif(&ws, "imgs/ci.sif", Some(&good_hex)).is_ok());
        assert!(verify_agent_sif(&ws, "imgs/ci.sif", Some(&"0".repeat(64))).is_err());

        let assignment = JobAssignment {
            lease_id: "lease-1".into(),
            lease_token: "tok".into(),
            run_id: "run-1".into(),
            job_id: "verify".into(),
            attempt: 1,
            lease_expires_at_ms: 99_999,
            working_dir: None,
            sandbox: SandboxSpec {
                backend: SandboxBackend::Podman,
                oci_runtime: OciRuntime::Krun,
                image: Some("docker.io/library/alpine:3.21".into()),
                image_digest: Some(format!("sha256:{good_hex}")),
                network: SandboxNetwork::None,
                cpu: Some(2),
                memory_mb: Some(512),
                read_only_workspace: true,
                ephemeral: true,
            },
            steps: vec![],
            required_downloads: vec![],
            declared_uploads: vec![],
            secrets: BTreeMap::from([("DEPLOY_KEY".into(), "secret-agent-val".into())]),
        };
        let step = DistributedStepSpec {
            id: "s1".into(),
            title: "Run".into(),
            command: DistributedStepCommand::Argv {
                program: "echo".into(),
                args: vec!["ok".into()],
            },
            timeout_ms: Some(5_000),
            env: BTreeMap::new(),
        };
        let plan = build_agent_sandbox_plan(&assignment, &step, &ws, &out, &art).unwrap();
        assert_eq!(plan.program, "podman");
        assert!(plan.args.contains(&"--runtime=krun".to_owned()));
        assert!(plan.args.iter().all(|a| !a.contains("secret-agent-val")));
        assert_eq!(
            plan.env.get("DEPLOY_KEY").map(String::as_str),
            Some("secret-agent-val")
        );
    }
}
