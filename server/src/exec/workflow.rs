// SPDX-License-Identifier: AGPL-3.0-only

//! Workflow loading, reusable-workflow resolution, lockfile verification, sharding,
//! `--rerun-failed`, and `--changed-since` selection helpers for `kat0-pipeline exec`.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ffi::OsStr,
    fs as std_fs,
    path::{Component, Path, PathBuf},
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

/// Resolves and validates the workspace root and canonical repository-relative POSIX path for
/// `workflow_path`.
///
/// Uses `std::fs::canonicalize` to enforce anti-symlink and containment invariants (ensuring
/// `workflow_path` resides inside the workspace root) and to compute `root_rel_path` for both
/// explicit `--workspace-root` and default modes. Returns `std::path::absolute` for the runtime
/// `workspace_root` so subprocess `cwd` and resolved relative programs are always absolute without
/// Windows UNC verbatim (`\\?\`) prefixes that break `cmd /C`.
pub(crate) fn resolve_workspace_root(
    workflow_path: &Path,
    explicit_root: Option<&Path>,
) -> RunResult<(PathBuf, String)> {
    let candidate_root = match explicit_root {
        Some(root) => root.to_path_buf(),
        None => workflow_path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(".")),
    };

    let root_meta = std_fs::symlink_metadata(&candidate_root).map_err(|err| {
        format!(
            "Failed to access workspace root {}: {err}",
            candidate_root.display()
        )
    })?;
    if root_meta.file_type().is_symlink() {
        return Err(format!(
            "Workspace root {} must not be a symlink",
            candidate_root.display()
        )
        .into());
    }
    if !root_meta.is_dir() {
        return Err(format!(
            "Workspace root {} is not a directory",
            candidate_root.display()
        )
        .into());
    }

    let wf_meta = std_fs::symlink_metadata(workflow_path).map_err(|err| {
        format!(
            "Failed to inspect workflow {}: {err}",
            workflow_path.display()
        )
    })?;
    if wf_meta.file_type().is_symlink() {
        return Err(format!(
            "Refusing to read workflow through symlink: {}",
            workflow_path.display()
        )
        .into());
    }
    if !wf_meta.is_file() {
        return Err(format!(
            "Workflow path {} is not a regular file",
            workflow_path.display()
        )
        .into());
    }

    let abs_root = std::path::absolute(&candidate_root).map_err(|err| {
        format!(
            "Failed to resolve absolute workspace root {}: {err}",
            candidate_root.display()
        )
    })?;
    let abs_workflow = std::path::absolute(workflow_path).map_err(|err| {
        format!(
            "Failed to resolve absolute workflow path {}: {err}",
            workflow_path.display()
        )
    })?;

    if let Ok(lexical_rel) = abs_workflow.strip_prefix(&abs_root) {
        let mut cursor = abs_root.clone();
        for comp in lexical_rel.components() {
            cursor.push(comp);
            let meta = std_fs::symlink_metadata(&cursor).map_err(|err| {
                format!(
                    "Failed to inspect workflow path segment {}: {err}",
                    cursor.display()
                )
            })?;
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Workflow {} must not traverse a symlink ({})",
                    workflow_path.display(),
                    cursor.display()
                )
                .into());
            }
        }
    }

    let canonical_root = std_fs::canonicalize(&candidate_root).map_err(|err| {
        format!(
            "Failed to canonicalize workspace root {}: {err}",
            candidate_root.display()
        )
    })?;
    let canonical_workflow = std_fs::canonicalize(workflow_path).map_err(|err| {
        format!(
            "Failed to canonicalize workflow {}: {err}",
            workflow_path.display()
        )
    })?;
    let rel = canonical_workflow
        .strip_prefix(&canonical_root)
        .map_err(|_| {
            format!(
                "Workflow {} must reside within workspace root {}",
                workflow_path.display(),
                candidate_root.display()
            )
        })?;

    let mut parts = Vec::new();
    for comp in rel.components() {
        let Component::Normal(segment) = comp else {
            return Err(format!(
                "Workflow {} resolves to an invalid relative path inside workspace root {}",
                workflow_path.display(),
                candidate_root.display()
            )
            .into());
        };
        let text = segment.to_str().ok_or_else(|| {
            format!(
                "Workflow {} contains non-UTF-8 path components",
                workflow_path.display()
            )
        })?;
        parts.push(text);
    }
    let root_rel_path = parts.join("/");
    if root_rel_path.is_empty() {
        return Err(format!(
            "Workflow {} must be a file inside workspace root {}",
            workflow_path.display(),
            candidate_root.display()
        )
        .into());
    }
    let normalized_root_rel = normalize_workflow_ref("", &root_rel_path)?;
    Ok((abs_root, normalized_root_rel))
}

pub(crate) async fn load_and_compile_workflow(
    path: &Path,
    workspace_root: &Path,
    root_rel_path: &str,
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
    let resolved = resolve_workflow(&doc, root_rel_path, &source, lockfile.as_ref())?;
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

    let mut cmd = Command::new("git");
    cmd.arg("-C")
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
        .stderr(Stdio::piped());
    crate::signal::scrub_child_env(&mut cmd);
    let output = cmd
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
