// SPDX-License-Identifier: AGPL-3.0-only

//! Workflow loading, reusable-workflow resolution, lockfile verification, sharding,
//! `--rerun-failed`, and `--changed-since` selection helpers for `kat0-pipeline exec`.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ffi::OsStr,
    fs as std_fs,
    path::{Path, PathBuf},
    process::Stdio,
};

use kat0_pipeline_engine::{
    CompiledWorkflow, DagPlan, EngineError, ShardItem, ShardSpec, ShardStrategy, WorkflowDoc,
    WorkflowLockfile, WorkflowSource, assign_shard, compute_rerun_plan_for_dag,
    durations_from_snapshot, normalize_workflow_ref, resolve_workflow,
};
use kat0_pipeline_protocol::limits::{MAX_CHANGED_PATHS, MAX_WORKFLOW_BYTES};
use kat0_pipeline_store::HistoryStore;
use tokio::{fs, process::Command};

use crate::{RunResult, wire};

use super::ExecOptions;

pub(super) async fn resolve_rerun_selection(
    options: &ExecOptions,
    workflow: &CompiledWorkflow,
    history_store: Option<&HistoryStore>,
) -> RunResult<(Option<String>, Option<BTreeSet<String>>)> {
    match &options.rerun_failed {
        Some(target) => {
            let (parent_id, prev_path) = if target.as_os_str() == "latest" {
                let store = history_store.ok_or(
                    "--rerun-failed latest requires --history-db <PATH> to resolve the latest run",
                )?;
                let latest = store.latest_run()?.ok_or(
                    "No previous runs recorded in history database for --rerun-failed latest",
                )?;
                let snap_str = latest.snapshot_path.ok_or_else(|| {
                    format!(
                        "Latest run {:?} has no persisted snapshot_path for --rerun-failed latest",
                        latest.run_id
                    )
                })?;
                (Some(latest.run_id), PathBuf::from(snap_str))
            } else {
                (None, target.clone())
            };
            let previous = wire::read(&prev_path).await?;
            let plan = compute_rerun_plan_for_dag(&previous, &workflow.plan)?;
            Ok((parent_id, Some(plan.selected_jobs)))
        }
        None => Ok((None, None)),
    }
}

pub(super) async fn resolve_shard_exclusions(
    plan: &DagPlan,
    shard: Option<ShardSpec>,
    strategy: ShardStrategy,
    timings_path: Option<&Path>,
    history_store: Option<&HistoryStore>,
    selected_jobs: Option<&BTreeSet<String>>,
) -> RunResult<BTreeSet<String>> {
    let Some(shard_spec) = shard else {
        return Ok(BTreeSet::new());
    };
    let durations = match timings_path {
        Some(path) => {
            let snapshot = wire::read(path).await?;
            durations_from_snapshot(&snapshot)
        }
        None if strategy == ShardStrategy::DurationWeighted => match history_store {
            Some(store) => store.recent_job_durations(20)?,
            None => BTreeMap::new(),
        },
        None => BTreeMap::new(),
    };
    let mut items = Vec::new();
    let mut shardable_ids = BTreeSet::new();
    for job_id in plan.topological_order() {
        let Some(spec) = plan.job(job_id) else {
            continue;
        };
        if !spec.is_test {
            continue;
        }
        if let Some(selected) = selected_jobs
            && !selected.contains(job_id)
        {
            continue;
        }
        shardable_ids.insert(job_id.clone());
        let est = durations.get(job_id).copied().unwrap_or(1);
        items.push(ShardItem::new(job_id.clone(), est));
    }
    let mut owned = assign_shard(&items, shard_spec, strategy);
    let mut queue: VecDeque<String> = owned.iter().cloned().collect();
    while let Some(job_id) = queue.pop_front() {
        if let Some(spec) = plan.job(&job_id) {
            for dep in &spec.needs {
                if shardable_ids.contains(dep) && owned.insert(dep.clone()) {
                    queue.push_back(dep.clone());
                }
            }
        }
    }
    Ok(shardable_ids.difference(&owned).cloned().collect())
}

struct FsWorkflowSource {
    workspace_root: PathBuf,
}

impl WorkflowSource for FsWorkflowSource {
    fn load(&self, reference: &str) -> Result<String, EngineError> {
        let normalized = normalize_workflow_ref("", reference)?;
        let canonical_root = std_fs::canonicalize(&self.workspace_root).map_err(|err| {
            EngineError::new(format!(
                "Failed to canonicalize workspace root {}: {err}",
                self.workspace_root.display()
            ))
        })?;
        let mut current = canonical_root.clone();
        for segment in normalized.split('/') {
            current.push(segment);
            let meta = std_fs::symlink_metadata(&current).map_err(|err| {
                EngineError::new(format!(
                    "Reusable workflow {normalized:?} not accessible: {err}"
                ))
            })?;
            if meta.file_type().is_symlink() {
                return Err(EngineError::new(format!(
                    "Reusable workflow {normalized:?} must not traverse a symlink"
                )));
            }
        }
        let meta = std_fs::symlink_metadata(&current)
            .map_err(|err| EngineError::new(format!("Failed to inspect {normalized:?}: {err}")))?;
        if !meta.file_type().is_file() {
            return Err(EngineError::new(format!(
                "Reusable workflow {normalized:?} must be a regular file"
            )));
        }
        if meta.len() > MAX_WORKFLOW_BYTES as u64 {
            return Err(EngineError::new(format!(
                "Reusable workflow {normalized:?} exceeds maximum of {} KiB",
                MAX_WORKFLOW_BYTES / 1024
            )));
        }
        let canonical_file = std_fs::canonicalize(&current).map_err(|err| {
            EngineError::new(format!("Failed to canonicalize {normalized:?}: {err}"))
        })?;
        if !canonical_file.starts_with(&canonical_root) {
            return Err(EngineError::new(format!(
                "Reusable workflow {normalized:?} escapes workspace root"
            )));
        }
        std_fs::read_to_string(&canonical_file).map_err(|err| {
            EngineError::new(format!(
                "Failed to read reusable workflow {normalized:?}: {err}"
            ))
        })
    }
}

async fn load_lockfile(
    workspace_root: &Path,
    explicit_path: Option<&Path>,
) -> RunResult<Option<WorkflowLockfile>> {
    let path = match explicit_path {
        Some(p) => p.to_path_buf(),
        None => {
            let default_path = workspace_root.join(".kat0").join("workflows.lock");
            if !default_path.exists() {
                return Ok(None);
            }
            default_path
        }
    };
    let meta = fs::metadata(&path)
        .await
        .map_err(|err| format!("Failed to inspect lockfile {}: {err}", path.display()))?;
    if meta.len() > MAX_WORKFLOW_BYTES as u64 {
        return Err(format!(
            "Workflow lockfile {} exceeds maximum of {} KiB",
            path.display(),
            MAX_WORKFLOW_BYTES / 1024
        )
        .into());
    }
    let content = fs::read_to_string(&path)
        .await
        .map_err(|err| format!("Failed to read lockfile {}: {err}", path.display()))?;
    let lockfile = if path
        .extension()
        .and_then(OsStr::to_str)
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        WorkflowLockfile::parse_json(&content)?
    } else {
        WorkflowLockfile::parse_toml(&content)?
    };
    Ok(Some(lockfile))
}

pub(crate) async fn load_and_compile_workflow(
    path: &Path,
    workspace_root: &Path,
    lockfile_path: Option<&Path>,
) -> RunResult<CompiledWorkflow> {
    let format = WorkflowDoc::format_from_extension(path.extension().and_then(OsStr::to_str))?;
    let meta = fs::metadata(path)
        .await
        .map_err(|error| format!("Failed to inspect workflow {}: {error}", path.display()))?;
    if meta.len() > MAX_WORKFLOW_BYTES as u64 {
        return Err(format!(
            "Workflow {} exceeds maximum of {} KiB",
            path.display(),
            MAX_WORKFLOW_BYTES / 1024
        )
        .into());
    }
    let content = fs::read_to_string(path)
        .await
        .map_err(|error| format!("Failed to read workflow {}: {error}", path.display()))?;
    let doc = WorkflowDoc::parse(format, &content)?;
    let lockfile = load_lockfile(workspace_root, lockfile_path).await?;
    let source = FsWorkflowSource {
        workspace_root: workspace_root.to_path_buf(),
    };
    let resolved = resolve_workflow(&doc, "", &source, lockfile.as_ref())?;
    Ok(resolved.compile()?)
}

pub(super) async fn resolve_changed_paths(
    workspace_root: &Path,
    git_ref: &str,
) -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
    if git_ref.is_empty()
        || git_ref.len() > 256
        || git_ref.starts_with('-')
        || git_ref
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(format!("Invalid --changed-since Git ref {git_ref:?}").into());
    }

    let output = Command::new("git")
        .arg("-C")
        .arg(workspace_root)
        .args([
            "diff",
            "--name-only",
            "--relative",
            "--no-renames",
            git_ref,
            "--",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|err| format!("Failed to run `git diff` for --changed-since: {err}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "`git diff --name-only {git_ref}` failed ({}): {}",
            output.status,
            stderr.trim()
        )
        .into());
    }

    let max_bytes = MAX_CHANGED_PATHS.saturating_mul(1024);
    if output.stdout.len() > max_bytes {
        return Err(format!(
            "`git diff` output exceeds bounded limit for --changed-since ({max_bytes} bytes)"
        )
        .into());
    }

    let text = String::from_utf8(output.stdout)
        .map_err(|err| format!("`git diff` output is not valid UTF-8: {err}"))?;
    let mut paths = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if paths.len() >= MAX_CHANGED_PATHS {
            return Err(
                format!("`git diff` returned more than {MAX_CHANGED_PATHS} changed paths").into(),
            );
        }
        paths.push(trimmed.replace('\\', "/"));
    }
    Ok(paths)
}
