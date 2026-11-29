// SPDX-License-Identifier: AGPL-3.0-only

//! Ephemeral workspace job executor for `kat0-pipeline-agent` with process-group isolation,
//! SHA-256 artifact verification, least-privilege secret redaction, and real-time NDJSON v3 event
//! streaming.

use std::{
    collections::BTreeMap,
    fs,
    path::{Component, Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};

use kat0_pipeline_engine::{
    ArtifactDescriptor, DistributedStepCommand, DistributedStepSpec, JobAssignment,
    LeaseCompleteRequest, LeaseEventBatchRequest, SecretRedactor, SecretString,
    sha256::digest as sha256_digest, validate_safe_rel_path,
};
use kat0_pipeline_protocol::{
    limits::{MAX_ARTIFACT_BYTES, MAX_JOB_OUTPUTS, MAX_OUTPUT_VALUE_BYTES},
    model::{FailureKind, Status},
    v3::{Event, TerminalStatus},
};
use tempfile::NamedTempFile;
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

    let output_file = NamedTempFile::new_in(workspace.path())
        .map_err(|err| format!("Failed to create job output file: {err}"))?;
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

        let outcome = run_single_step(
            step,
            &workdir,
            output_file.path(),
            &assignment.secrets,
            &mut cancel,
            shutdown_grace,
        )
        .await;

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
                let outputs = read_redacted_outputs(output_file.path(), &redactor);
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
        let full = resolve_confined_path(workspace.path(), &upload.path)?;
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

    let outputs = read_redacted_outputs(output_file.path(), &redactor);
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
