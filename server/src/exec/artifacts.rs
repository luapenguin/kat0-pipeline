// SPDX-License-Identifier: AGPL-3.0-only

//! CAS artifact store initialization, upstream download materialization, and post-job upload
//! handling for `kat0-pipeline exec`.

use std::{path::Path, sync::Arc};

use kat0_pipeline_engine::{ArtifactPutRequest, ArtifactQuota, CompiledJob, CompiledWorkflow};
use kat0_pipeline_protocol::model::FailureKind as ProtocolFailureKind;
use kat0_pipeline_store::LocalCasStore;

use crate::RunResult;

use super::{
    JobRuntimeContext, current_unix_ms,
    diagnostics::{lock_recover, record_step_error_note, scrub_with_redactor},
};

pub(super) fn init_artifact_store(
    explicit_dir: Option<&Path>,
    workflow: &CompiledWorkflow,
) -> RunResult<(Option<tempfile::TempDir>, Option<Arc<LocalCasStore>>)> {
    let needs_artifact_store = explicit_dir.is_some()
        || workflow
            .jobs
            .values()
            .any(|job| !job.artifacts.upload.is_empty() || !job.artifacts.download.is_empty())
        || workflow.dynamic_templates.values().any(|tpl| {
            !tpl.job.artifacts.upload.is_empty() || !tpl.job.artifacts.download.is_empty()
        });
    if let Some(dir) = explicit_dir {
        let store = LocalCasStore::open(dir, ArtifactQuota::default())?;
        Ok((None, Some(Arc::new(store))))
    } else if needs_artifact_store {
        let tmp = tempfile::Builder::new().prefix("kat0-cas-").tempdir()?;
        let store = LocalCasStore::open(tmp.path(), ArtifactQuota::default())?;
        Ok((Some(tmp), Some(Arc::new(store))))
    } else {
        Ok((None, None))
    }
}

pub(super) async fn download_job_artifacts(
    job: &CompiledJob,
    runtime: &Arc<JobRuntimeContext>,
) -> Result<(), ProtocolFailureKind> {
    if job.artifacts.download.is_empty() {
        return Ok(());
    }
    let job_owned = job.clone();
    let runtime_owned = Arc::clone(runtime);
    tokio::task::spawn_blocking(move || download_job_artifacts_sync(&job_owned, &runtime_owned))
        .await
        .map_err(|err| {
            let msg = format!("Artifact download task failed for job {:?}: {err}", job.id);
            eprintln!("[kat0-pipeline] {msg}");
            record_step_error_note(
                &runtime.step_error_notes,
                &runtime.redactor,
                &job.id,
                None,
                &msg,
            );
            ProtocolFailureKind::Startup
        })?
}

fn download_job_artifacts_sync(
    job: &CompiledJob,
    runtime: &JobRuntimeContext,
) -> Result<(), ProtocolFailureKind> {
    let Some(store) = runtime.artifact_store.as_ref() else {
        let msg = format!(
            "Job {:?} requires artifacts but no CAS store is initialized",
            job.id
        );
        eprintln!("[kat0-pipeline] {msg}");
        record_step_error_note(
            &runtime.step_error_notes,
            &runtime.redactor,
            &job.id,
            None,
            &msg,
        );
        return Err(ProtocolFailureKind::Startup);
    };
    for dl in &job.artifacts.download {
        let desc = match store.find_artifact(&runtime.run_id, &dl.from_job, &dl.name) {
            Ok(Some(found)) => found,
            Ok(None) => {
                let msg = format!(
                    "Job {:?} missing upstream artifact {:?} from job {:?}",
                    job.id, dl.name, dl.from_job
                );
                eprintln!("[kat0-pipeline] {msg}");
                record_step_error_note(
                    &runtime.step_error_notes,
                    &runtime.redactor,
                    &job.id,
                    None,
                    &msg,
                );
                return Err(ProtocolFailureKind::Startup);
            }
            Err(err) => {
                let msg = format!(
                    "Failed to look up artifact {:?} for job {:?}: {err}",
                    dl.name, job.id
                );
                eprintln!("[kat0-pipeline] {msg}");
                record_step_error_note(
                    &runtime.step_error_notes,
                    &runtime.redactor,
                    &job.id,
                    None,
                    &msg,
                );
                return Err(ProtocolFailureKind::Startup);
            }
        };
        let target_rel = compose_workspace_rel_path(job.working_dir.as_deref(), &dl.into);
        match store.download_to_workspace(&desc, &runtime.workspace_root, &target_rel) {
            Ok(dest) => {
                #[cfg(unix)]
                if !job.sandbox.backend.is_native()
                    && let Err(err) = chmod_regular_nofollow_0644(&dest)
                {
                    let msg = format!(
                        "Failed to set permissions on downloaded artifact {:?} for job {:?}: {err}",
                        dl.name, job.id
                    );
                    eprintln!(
                        "[kat0-pipeline] {}",
                        scrub_with_redactor(&runtime.redactor, &msg)
                    );
                    record_step_error_note(
                        &runtime.step_error_notes,
                        &runtime.redactor,
                        &job.id,
                        None,
                        &msg,
                    );
                    return Err(ProtocolFailureKind::Startup);
                }
                #[cfg(not(unix))]
                let _ = dest;
            }
            Err(err) => {
                let msg = format!(
                    "Failed to download artifact {:?} into {:?} for job {:?}: {err}",
                    dl.name, dl.into, job.id
                );
                eprintln!("[kat0-pipeline] {msg}");
                record_step_error_note(
                    &runtime.step_error_notes,
                    &runtime.redactor,
                    &job.id,
                    None,
                    &msg,
                );
                return Err(ProtocolFailureKind::Startup);
            }
        }
    }
    Ok(())
}

pub(super) async fn upload_job_artifacts(
    job: &CompiledJob,
    artifacts_dir: Option<&Path>,
    runtime: &Arc<JobRuntimeContext>,
) -> Result<(), ProtocolFailureKind> {
    if job.artifacts.upload.is_empty() {
        return Ok(());
    }
    let job_owned = job.clone();
    let artifacts_dir_owned = artifacts_dir.map(Path::to_path_buf);
    let runtime_owned = Arc::clone(runtime);
    tokio::task::spawn_blocking(move || {
        upload_job_artifacts_sync(&job_owned, artifacts_dir_owned.as_deref(), &runtime_owned)
    })
    .await
    .map_err(|err| {
        let msg = format!("Artifact upload task failed for job {:?}: {err}", job.id);
        eprintln!("[kat0-pipeline] {msg}");
        record_step_error_note(
            &runtime.step_error_notes,
            &runtime.redactor,
            &job.id,
            None,
            &msg,
        );
        ProtocolFailureKind::Execution
    })?
}

fn upload_job_artifacts_sync(
    job: &CompiledJob,
    artifacts_dir: Option<&Path>,
    runtime: &JobRuntimeContext,
) -> Result<(), ProtocolFailureKind> {
    let Some(store) = runtime.artifact_store.as_ref() else {
        let msg = format!(
            "Job {:?} declares artifact uploads but no CAS store is initialized",
            job.id
        );
        eprintln!("[kat0-pipeline] {msg}");
        record_step_error_note(
            &runtime.step_error_notes,
            &runtime.redactor,
            &job.id,
            None,
            &msg,
        );
        return Err(ProtocolFailureKind::Execution);
    };
    let now_ms = current_unix_ms();
    for up in &job.artifacts.upload {
        let ttl_secs = up
            .retention_days
            .map(|days| u64::from(days).saturating_mul(86_400));
        let (upload_root, upload_rel) = match artifacts_dir
            .filter(|dir| std::fs::symlink_metadata(dir.join(&up.path)).is_ok())
        {
            Some(dir) => (dir, up.path.clone()),
            None => (
                runtime.workspace_root.as_path(),
                compose_workspace_rel_path(job.working_dir.as_deref(), &up.path),
            ),
        };
        match store.upload_from_workspace(
            ArtifactPutRequest {
                run_id: &runtime.run_id,
                job_id: &job.id,
                name: &up.name,
                original_rel_path: &upload_rel,
                created_at_ms: now_ms,
                ttl_secs,
            },
            upload_root,
        ) {
            Ok(descriptor) => {
                lock_recover(&runtime.recorded_artifacts).push(descriptor);
            }
            Err(err) => {
                let msg = scrub_with_redactor(&runtime.redactor, &err.to_string());
                eprintln!(
                    "[kat0-pipeline] Failed to upload artifact {:?} from {:?} in job {:?}: {msg}",
                    up.name, up.path, job.id
                );
                record_step_error_note(
                    &runtime.step_error_notes,
                    &runtime.redactor,
                    &job.id,
                    None,
                    &msg,
                );
                return Err(ProtocolFailureKind::Execution);
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn chmod_regular_nofollow_0644(path: &Path) -> std::io::Result<()> {
    use rustix::fs::{Mode, fchmod};

    let file = crate::fs_read::open_regular_read(path)?;
    let mode = Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::ROTH;
    fchmod(&file, mode).map_err(std::io::Error::from)
}

fn compose_workspace_rel_path(working_dir: Option<&str>, rel: &str) -> String {
    match working_dir
        .map(|dir| dir.trim_end_matches('/'))
        .filter(|dir| !dir.is_empty())
    {
        Some(dir) => format!("{dir}/{rel}"),
        None => rel.to_owned(),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use super::chmod_regular_nofollow_0644;

    #[test]
    fn chmod_regular_nofollow_0644_updates_regular_file_and_rejects_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let regular = dir.path().join("artifact.bin");
        std::fs::write(&regular, b"payload").unwrap();
        std::fs::set_permissions(&regular, std::fs::Permissions::from_mode(0o600)).unwrap();

        chmod_regular_nofollow_0644(&regular).unwrap();
        assert_eq!(
            std::fs::metadata(&regular).unwrap().permissions().mode() & 0o777,
            0o644
        );

        let victim = dir.path().join("victim.key");
        std::fs::write(&victim, b"secret").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("link.bin");
        symlink(&victim, &link).unwrap();

        assert!(chmod_regular_nofollow_0644(&link).is_err());
        assert_eq!(
            std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o600,
            "symlink target permissions must remain unchanged"
        );
    }
}
