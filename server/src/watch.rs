// SPDX-License-Identifier: AGPL-3.0-only

//! Local filesystem watch trigger (`kat0-pipeline watch <workflow.toml> --paths src/`) with
//! configurable debounce, graceful cancellation of in-flight runs, and zero external network
//! exposure.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, UNIX_EPOCH},
};

use kat0_pipeline_protocol::limits::{MAX_WATCH_ENTRIES, MAX_WATCH_PATHS};
use tokio::{sync::watch, time::interval};

use crate::{
    RunResult,
    bundle::Bundle,
    exec::{self, ExecOptions},
    prepare::OutputTarget,
    signal,
    ui::UiMode,
};

/// Default debounce window after detecting a filesystem modification.
pub(crate) const DEFAULT_DEBOUNCE_MS: u64 = 300;
/// Default filesystem polling interval.
pub(crate) const DEFAULT_POLL_MS: u64 = 200;
/// Maximum configurable debounce window (30 seconds).
pub(crate) const MAX_DEBOUNCE_MS: u64 = 30_000;
/// Maximum configurable polling interval (5 seconds).
pub(crate) const MAX_POLL_MS: u64 = 5_000;
/// Maximum directory traversal depth while scanning watched paths.
const MAX_WATCH_DEPTH: usize = 64;

/// Configuration for [`execute`].
#[derive(Clone, Debug)]
pub(crate) struct WatchOptions {
    pub(crate) workflow_path: PathBuf,
    pub(crate) watch_paths: Vec<PathBuf>,
    pub(crate) debounce: Duration,
    pub(crate) poll_interval: Duration,
    pub(crate) max_runs: Option<usize>,
    pub(crate) ui: UiMode,
    pub(crate) write_html: bool,
    pub(crate) open_browser: bool,
    pub(crate) fail_fast: bool,
    pub(crate) workers: Option<u16>,
    pub(crate) history_db: Option<PathBuf>,
    pub(crate) vault_path: Option<PathBuf>,
    pub(crate) vars: BTreeMap<String, String>,
    pub(crate) verbose: bool,
    pub(crate) report_root: PathBuf,
    pub(crate) browser_grace: Duration,
    pub(crate) shutdown_grace: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified_nanos: u128,
}

type WatchSnapshot = BTreeMap<PathBuf, FileStamp>;

/// Executes the workflow immediately and re-runs it whenever watched paths change (with debounce
/// and graceful cancellation of any in-flight run).
pub(crate) async fn execute(options: WatchOptions) -> RunResult {
    let watch_paths = resolve_watch_paths(&options.workflow_path, &options.watch_paths)?;
    let shared_bundle = if options.ui.uses_browser() || options.write_html {
        Some(Arc::new(Bundle::embedded()?))
    } else {
        None
    };
    let mut baseline = scan_paths_async(&watch_paths).await?;
    let mut ticker = interval(options.poll_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut run_index: usize = 0;
    let mut last_changed_path: Option<String> = None;

    loop {
        run_index += 1;
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let exec_opts = build_exec_options(
            &options,
            run_index,
            last_changed_path.as_deref(),
            cancel_rx,
            shared_bundle.as_ref().map(Arc::clone),
        );

        let mut run_fut = Box::pin(exec::execute(exec_opts));
        let mut pending_change_at: Option<Instant> = None;
        let mut restart_requested = false;
        let mut shutdown_requested = false;

        let run_result = loop {
            tokio::select! {
                biased;
                () = signal::next_shutdown_signal(), if !shutdown_requested => {
                    shutdown_requested = true;
                    let _ = cancel_tx.send(true);
                }
                result = &mut run_fut => {
                    break result;
                }
                _ = ticker.tick() => {
                    if let Ok(current) = scan_paths_async(&watch_paths).await
                        && let Some(changed) = first_changed_path(&baseline, &current)
                    {
                        baseline = current;
                        last_changed_path = Some(changed);
                        pending_change_at = Some(Instant::now());
                    }
                    if let Some(since) = pending_change_at
                        && since.elapsed() >= options.debounce
                        && !restart_requested
                    {
                        restart_requested = true;
                        pending_change_at = None;
                        eprintln!(
                            "[kat0-pipeline watch] Change settled ({}); cancelling active run to restart.",
                            last_changed_path.as_deref().unwrap_or("watched path")
                        );
                        let _ = cancel_tx.send(true);
                    }
                }
            }
        };

        if let Err(err) = run_result
            && !restart_requested
            && !shutdown_requested
        {
            eprintln!("[kat0-pipeline watch] Run #{run_index} finished with failure: {err}");
        }

        if shutdown_requested {
            return Ok(());
        }
        if let Some(limit) = options.max_runs
            && run_index >= limit
        {
            return Ok(());
        }

        if restart_requested {
            continue;
        }

        // Idle wait for the next settled change or shutdown signal.
        eprintln!(
            "[kat0-pipeline watch] Watching {} path(s) for changes (Ctrl+C to stop)...",
            watch_paths.len()
        );
        let mut idle_change_at: Option<Instant> = pending_change_at;
        loop {
            tokio::select! {
                biased;
                () = signal::next_shutdown_signal() => {
                    return Ok(());
                }
                _ = ticker.tick() => {
                    if let Ok(current) = scan_paths_async(&watch_paths).await
                        && let Some(changed) = first_changed_path(&baseline, &current)
                    {
                        baseline = current;
                        last_changed_path = Some(changed);
                        idle_change_at = Some(Instant::now());
                    }
                    if let Some(since) = idle_change_at
                        && since.elapsed() >= options.debounce
                    {
                        eprintln!(
                            "[kat0-pipeline watch] Change detected ({}); re-running workflow...",
                            last_changed_path.as_deref().unwrap_or("watched path")
                        );
                        break;
                    }
                }
            }
        }
    }
}

fn build_exec_options(
    options: &WatchOptions,
    run_index: usize,
    changed_path: Option<&str>,
    cancel_rx: watch::Receiver<bool>,
    bundle: Option<Arc<Bundle>>,
) -> ExecOptions {
    let mut exec_opts = ExecOptions::with_output(
        options.workflow_path.clone(),
        OutputTarget::ReportRoot(options.report_root.clone()),
    );
    exec_opts.ui = options.ui;
    exec_opts.write_html = options.write_html;
    exec_opts.open_browser = options.open_browser;
    exec_opts.bundle = bundle;
    if options.fail_fast {
        exec_opts.fail_fast_override = Some(true);
    }
    exec_opts.workers_override = options.workers;
    exec_opts.history_db = options.history_db.clone();
    exec_opts.vault_path = options.vault_path.clone();
    exec_opts.vars_override = options.vars.clone();
    exec_opts.verbose = options.verbose;
    exec_opts.browser_grace = options.browser_grace;
    exec_opts.shutdown_grace = options.shutdown_grace;
    exec_opts.trigger_name = "watch".to_owned();
    exec_opts.external_cancel = Some(cancel_rx);
    exec_opts
        .event_context
        .insert("type".to_owned(), "watch".to_owned());
    exec_opts
        .event_context
        .insert("run_index".to_owned(), run_index.to_string());
    if let Some(path) = changed_path {
        exec_opts
            .event_context
            .insert("changed_path".to_owned(), path.to_owned());
    }
    exec_opts
}

fn resolve_watch_paths(workflow_path: &Path, explicit: &[PathBuf]) -> RunResult<Vec<PathBuf>> {
    let mut paths = if explicit.is_empty() {
        let mut defaults = vec![workflow_path.to_path_buf()];
        if let Some(parent) = workflow_path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
        {
            defaults.push(parent.to_path_buf());
        } else {
            defaults.push(PathBuf::from("."));
        }
        defaults
    } else {
        explicit.to_vec()
    };

    if paths.len() > MAX_WATCH_PATHS {
        return Err(format!(
            "Too many --paths entries ({}, maximum {MAX_WATCH_PATHS})",
            paths.len()
        )
        .into());
    }
    for path in &paths {
        let meta = fs::symlink_metadata(path).map_err(|err| {
            format!(
                "Watch path does not exist or is unreadable ({}): {err}",
                path.display()
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(format!("Watch path must not be a symlink: {}", path.display()).into());
        }
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

async fn scan_paths_async(paths: &[PathBuf]) -> RunResult<WatchSnapshot> {
    let owned = paths.to_vec();
    tokio::task::spawn_blocking(move || scan_paths(&owned))
        .await
        .map_err(|err| format!("Watch directory scan task failed: {err}"))?
}

fn scan_paths(paths: &[PathBuf]) -> RunResult<WatchSnapshot> {
    scan_paths_with_limits(paths, MAX_WATCH_ENTRIES, MAX_WATCH_DEPTH)
}

fn scan_paths_with_limits(
    paths: &[PathBuf],
    max_entries: usize,
    max_depth: usize,
) -> RunResult<WatchSnapshot> {
    let mut snapshot = WatchSnapshot::new();
    let mut visited: usize = 0;
    let mut stack: Vec<(PathBuf, usize)> =
        paths.iter().rev().map(|path| (path.clone(), 0)).collect();

    while let Some((path, depth)) = stack.pop() {
        if visited >= max_entries {
            break;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        visited += 1;
        if meta.is_file() {
            let modified_nanos = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            snapshot.insert(
                path,
                FileStamp {
                    len: meta.len(),
                    modified_nanos,
                },
            );
            continue;
        }
        if meta.is_dir() && depth < max_depth {
            let Ok(entries) = fs::read_dir(&path) else {
                continue;
            };
            for entry in entries.flatten() {
                if visited.saturating_add(stack.len()) >= max_entries {
                    break;
                }
                let name = entry.file_name();
                if should_ignore_dir_name(&name.to_string_lossy()) {
                    continue;
                }
                stack.push((entry.path(), depth + 1));
            }
        }
    }
    Ok(snapshot)
}

fn should_ignore_dir_name(name: &str) -> bool {
    matches!(name, ".git" | "target" | ".kat0" | "node_modules")
}

fn first_changed_path(before: &WatchSnapshot, after: &WatchSnapshot) -> Option<String> {
    for (path, stamp) in after {
        if before.get(path) != Some(stamp) {
            return Some(path.display().to_string());
        }
    }
    for path in before.keys() {
        if !after.contains_key(path) {
            return Some(path.display().to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn watch_reruns_workflow_after_debounced_file_change_and_stops_at_max_runs() {
        let dir = tempfile::tempdir().unwrap();
        let src_dir = dir.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();
        let watched_file = src_dir.join("input.txt");
        fs::write(&watched_file, "v1\n").unwrap();

        let report_root = dir.path().join("reports");
        let history_db = dir.path().join("history.db");
        let workflow = dir.path().join("watch.toml");
        fs::write(
            &workflow,
            r#"
schema_version = 1
title = "Watch test"

[jobs.check]
title = "Check"
[[jobs.check.steps]]
id = "ok"
title = "Echo"
run = "echo watch-ok"
"#,
        )
        .unwrap();

        let watched_clone = watched_file.clone();
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(350)).await;
            fs::write(&watched_clone, "v2-modified\n").unwrap();
        });

        let opts = WatchOptions {
            workflow_path: workflow,
            watch_paths: vec![src_dir],
            debounce: Duration::from_millis(80),
            poll_interval: Duration::from_millis(50),
            max_runs: Some(2),
            ui: UiMode::Terminal,
            write_html: false,
            open_browser: false,
            fail_fast: false,
            workers: Some(1),
            history_db: Some(history_db.clone()),
            vault_path: None,
            vars: BTreeMap::new(),
            verbose: false,
            report_root,
            browser_grace: Duration::ZERO,
            shutdown_grace: Duration::from_millis(500),
        };

        execute(opts).await.unwrap();
        writer.await.unwrap();

        let store = kat0_pipeline_store::HistoryStore::open(&history_db).unwrap();
        let runs = store
            .list_runs(&kat0_pipeline_engine::HistoryFilter::default())
            .unwrap();
        assert_eq!(runs.len(), 2);
        assert!(runs.iter().all(|r| r.trigger == "watch"));
    }

    #[test]
    fn watch_scan_is_iterative_counts_dirs_and_files_and_bounds_depth() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("tree");
        fs::create_dir(&root).unwrap();

        // Create 20 subdirectories each containing one file; capping total entries (dirs + files)
        // to 6 must stop well before visiting all 20 files.
        for idx in 0..20 {
            let sub = root.join(format!("d{idx:02}"));
            fs::create_dir(&sub).unwrap();
            fs::write(sub.join("f.txt"), "x").unwrap();
        }
        let capped =
            scan_paths_with_limits(std::slice::from_ref(&root), 6, MAX_WATCH_DEPTH).unwrap();
        assert!(
            capped.len() < 6,
            "directory + file entry budget must cap visited entries, got {}",
            capped.len()
        );

        // Verify depth bound: file at depth 2 is visible under max_depth=3, depth 6 is ignored.
        let deep_root = dir.path().join("deep");
        fs::create_dir_all(deep_root.join("a/b/c/d/e")).unwrap();
        let shallow_file = deep_root.join("a/ok.txt");
        let deep_file = deep_root.join("a/b/c/d/e/too_deep.txt");
        fs::write(&shallow_file, "ok").unwrap();
        fs::write(&deep_file, "ignored").unwrap();

        let bounded = scan_paths_with_limits(&[deep_root], 1000, 3).unwrap();
        assert!(bounded.contains_key(&shallow_file));
        assert!(!bounded.contains_key(&deep_file));
    }

    #[cfg(unix)]
    #[test]
    fn resolve_watch_paths_rejects_symlink_root() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let real_dir = dir.path().join("real");
        fs::create_dir(&real_dir).unwrap();
        let link_dir = dir.path().join("link");
        symlink(&real_dir, &link_dir).unwrap();
        let wf = dir.path().join("wf.toml");
        fs::write(&wf, "").unwrap();

        let err = resolve_watch_paths(&wf, &[link_dir]).unwrap_err();
        assert!(
            err.to_string().contains("symlink"),
            "expected symlink rejection for root watch path, got: {err}"
        );
    }
}
