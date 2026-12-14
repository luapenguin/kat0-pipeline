// SPDX-License-Identifier: AGPL-3.0-only

//! CLI subcommand `kat0-pipeline history <list|show|diff|prune>`.

use std::{
    env,
    ffi::{OsStr, OsString},
    fs, io,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use kat0_pipeline_engine::{ArtifactQuota, ArtifactStore as _, HistoryFilter};
use kat0_pipeline_protocol::{limits::MAX_HISTORY_QUERY_LIMIT, model::Status};
use kat0_pipeline_store::{HistoryStore, LocalCasStore};

use crate::RunResult;

/// Default local SQLite history path when `--history-db` is omitted in query subcommands.
pub(crate) const DEFAULT_HISTORY_DB: &str = ".kat0/history.db";

pub(super) const HELP: &str = "\
USAGE:
    kat0-pipeline history list [OPTIONS]
    kat0-pipeline history show <RUN_ID> [OPTIONS]
    kat0-pipeline history diff <RUN_A> <RUN_B> [OPTIONS]
    kat0-pipeline history prune [OPTIONS]

Inspects, compares, and prunes persisted pipeline runs stored in SQLite (`history.db`).

COMMON OPTIONS:
    --history-db <PATH>         Path to SQLite history database (default: .kat0/history.db)
    --json                      Emit structured JSON output
    -h, --help                  Print help information

LIST OPTIONS:
    --limit <N>                 Maximum runs to show (1..=500, default 20)
    --status <STATUS>           Filter by status: passed, failed, cancelled, skipped

PRUNE OPTIONS:
    --keep-last <N>             Keep only the N most recent runs
    --max-age <DURATION>        Delete runs older than DURATION (e.g. 30d, 12h, 30m, 3600s)
    --artifact-store <DIR>      Also prune expired CAS blobs in <DIR>";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ParsedHistory {
    Help,
    Command(HistoryCommand),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum HistoryCommand {
    List {
        db_path: PathBuf,
        limit: usize,
        status: Option<Status>,
        json: bool,
    },
    Show {
        db_path: PathBuf,
        run_id: String,
        json: bool,
    },
    Diff {
        db_path: PathBuf,
        run_a: String,
        run_b: String,
        json: bool,
    },
    Prune {
        db_path: PathBuf,
        artifact_store: Option<PathBuf>,
        keep_last: Option<usize>,
        max_age_ms: Option<u64>,
        json: bool,
    },
}

pub(super) fn parse(args: &[OsString]) -> Result<ParsedHistory, String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err(format!("Missing subcommand for `history`.\n\n{HELP}"));
    };
    match sub.to_str() {
        Some("-h" | "--help" | "help") => Ok(ParsedHistory::Help),
        Some("list") => parse_list(rest),
        Some("show") => parse_show(rest),
        Some("diff") => parse_diff(rest),
        Some("prune") => parse_prune(rest),
        Some(other) => Err(format!("Unknown `history` subcommand {other:?}.\n\n{HELP}")),
        None => Err("Non-UTF-8 `history` subcommand".to_owned()),
    }
}

fn parse_list(args: &[OsString]) -> Result<ParsedHistory, String> {
    let mut db_path = PathBuf::from(DEFAULT_HISTORY_DB);
    let mut limit = 20usize;
    let mut status: Option<Status> = None;
    let mut json = false;
    let mut idx = 0;

    while let Some(arg) = args.get(idx) {
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(ParsedHistory::Help),
            Some("--history-db") => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "Missing path for --history-db".to_owned())?;
                db_path = PathBuf::from(val);
                idx += 2;
            }
            Some("--limit") => {
                let raw = args
                    .get(idx + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing integer for --limit".to_owned())?;
                let parsed: usize = raw
                    .parse()
                    .map_err(|_| format!("Invalid --limit value: {raw:?}"))?;
                if parsed == 0 || parsed > MAX_HISTORY_QUERY_LIMIT {
                    return Err(format!(
                        "--limit must be within 1..={MAX_HISTORY_QUERY_LIMIT} (got {parsed})"
                    ));
                }
                limit = parsed;
                idx += 2;
            }
            Some("--status") => {
                let raw = args
                    .get(idx + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing status for --status".to_owned())?;
                status = Some(parse_status(raw)?);
                idx += 2;
            }
            Some("--json") => {
                json = true;
                idx += 1;
            }
            other => {
                return Err(format!(
                    "Unrecognized argument for `history list`: {:?}",
                    other.unwrap_or("<non-utf8>")
                ));
            }
        }
    }

    Ok(ParsedHistory::Command(HistoryCommand::List {
        db_path,
        limit,
        status,
        json,
    }))
}

fn parse_show(args: &[OsString]) -> Result<ParsedHistory, String> {
    let mut db_path = PathBuf::from(DEFAULT_HISTORY_DB);
    let mut run_id: Option<String> = None;
    let mut json = false;
    let mut idx = 0;

    while let Some(arg) = args.get(idx) {
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(ParsedHistory::Help),
            Some("--history-db") => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "Missing path for --history-db".to_owned())?;
                db_path = PathBuf::from(val);
                idx += 2;
            }
            Some("--json") => {
                json = true;
                idx += 1;
            }
            Some(flag) if flag.starts_with('-') => {
                return Err(format!("Unrecognized option for `history show`: {flag}"));
            }
            Some(pos) => {
                if run_id.is_some() {
                    return Err(format!(
                        "Unexpected extra argument for `history show`: {pos}"
                    ));
                }
                run_id = Some(pos.to_owned());
                idx += 1;
            }
            None => return Err("Non-UTF-8 argument for `history show`".to_owned()),
        }
    }

    let run_id = run_id.ok_or_else(|| "Missing <RUN_ID> for `history show`".to_owned())?;
    Ok(ParsedHistory::Command(HistoryCommand::Show {
        db_path,
        run_id,
        json,
    }))
}

fn parse_diff(args: &[OsString]) -> Result<ParsedHistory, String> {
    let mut db_path = PathBuf::from(DEFAULT_HISTORY_DB);
    let mut positionals: Vec<String> = Vec::new();
    let mut json = false;
    let mut idx = 0;

    while let Some(arg) = args.get(idx) {
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(ParsedHistory::Help),
            Some("--history-db") => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "Missing path for --history-db".to_owned())?;
                db_path = PathBuf::from(val);
                idx += 2;
            }
            Some("--json") => {
                json = true;
                idx += 1;
            }
            Some(flag) if flag.starts_with('-') => {
                return Err(format!("Unrecognized option for `history diff`: {flag}"));
            }
            Some(pos) => {
                positionals.push(pos.to_owned());
                idx += 1;
            }
            None => return Err("Non-UTF-8 argument for `history diff`".to_owned()),
        }
    }

    if positionals.len() != 2 {
        return Err("Usage: kat0-pipeline history diff <RUN_A> <RUN_B> [OPTIONS]".to_owned());
    }
    let mut iter = positionals.into_iter();
    let run_a = iter.next().unwrap_or_default();
    let run_b = iter.next().unwrap_or_default();
    Ok(ParsedHistory::Command(HistoryCommand::Diff {
        db_path,
        run_a,
        run_b,
        json,
    }))
}

fn parse_prune(args: &[OsString]) -> Result<ParsedHistory, String> {
    let mut db_path = PathBuf::from(DEFAULT_HISTORY_DB);
    let mut artifact_store: Option<PathBuf> = None;
    let mut keep_last: Option<usize> = None;
    let mut max_age_ms: Option<u64> = None;
    let mut json = false;
    let mut idx = 0;

    while let Some(arg) = args.get(idx) {
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(ParsedHistory::Help),
            Some("--history-db") => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "Missing path for --history-db".to_owned())?;
                db_path = PathBuf::from(val);
                idx += 2;
            }
            Some("--artifact-store") => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "Missing path for --artifact-store".to_owned())?;
                artifact_store = Some(PathBuf::from(val));
                idx += 2;
            }
            Some("--keep-last") => {
                let raw = args
                    .get(idx + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing integer for --keep-last".to_owned())?;
                let parsed: usize = raw
                    .parse()
                    .map_err(|_| format!("Invalid --keep-last value: {raw:?}"))?;
                keep_last = Some(parsed);
                idx += 2;
            }
            Some("--max-age") => {
                let raw = args
                    .get(idx + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing duration for --max-age (e.g. 30d, 12h)".to_owned())?;
                max_age_ms = Some(parse_duration_ms(raw)?);
                idx += 2;
            }
            Some("--json") => {
                json = true;
                idx += 1;
            }
            other => {
                return Err(format!(
                    "Unrecognized option for `history prune`: {:?}",
                    other.unwrap_or("<non-utf8>")
                ));
            }
        }
    }

    if keep_last.is_none() && max_age_ms.is_none() {
        return Err(
            "`history prune` requires --keep-last <N> and/or --max-age <DURATION>".to_owned(),
        );
    }

    Ok(ParsedHistory::Command(HistoryCommand::Prune {
        db_path,
        artifact_store,
        keep_last,
        max_age_ms,
        json,
    }))
}

fn parse_status(raw: &str) -> Result<Status, String> {
    match raw.to_ascii_lowercase().as_str() {
        "passed" => Ok(Status::Passed),
        "failed" => Ok(Status::Failed),
        "cancelled" => Ok(Status::Cancelled),
        "skipped" => Ok(Status::Skipped),
        _ => Err(format!(
            "Invalid --status {raw:?}; expected passed, failed, cancelled, or skipped"
        )),
    }
}

/// Parses human-friendly durations such as `30d`, `12h`, `45m`, or `3600s` into milliseconds.
pub(crate) fn parse_duration_ms(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 {
        return Err(format!(
            "Invalid duration {raw:?}; expected <number><d|h|m|s> (e.g. 30d, 12h)"
        ));
    }
    let Some(unit) = trimmed.chars().next_back() else {
        return Err(format!(
            "Invalid duration {raw:?}; expected <number><d|h|m|s> (e.g. 30d, 12h)"
        ));
    };
    let num_part = trimmed
        .get(..trimmed.len().saturating_sub(unit.len_utf8()))
        .unwrap_or_default();
    let amount: u64 = num_part
        .parse()
        .map_err(|_| format!("Invalid duration number in {raw:?}"))?;
    if amount == 0 {
        return Err(format!("Duration {raw:?} must be greater than zero"));
    }
    let multiplier = match unit {
        's' => 1_000u64,
        'm' => 60_000u64,
        'h' => 3_600_000u64,
        'd' => 86_400_000u64,
        _ => {
            return Err(format!(
                "Unsupported duration unit {unit:?} in {raw:?}; expected s, m, h, or d"
            ));
        }
    };
    amount
        .checked_mul(multiplier)
        .ok_or_else(|| format!("Duration {raw:?} overflows range"))
}

pub(super) async fn execute(cmd: HistoryCommand) -> RunResult {
    tokio::task::spawn_blocking(move || execute_sync(cmd))
        .await
        .map_err(|err| format!("History task failed: {err}"))?
}

fn execute_sync(cmd: HistoryCommand) -> RunResult {
    match cmd {
        HistoryCommand::List {
            db_path,
            limit,
            status,
            json,
        } => {
            let store = open_existing_history(&db_path)?;
            let runs = store.list_runs(&HistoryFilter {
                limit: Some(limit),
                status,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&runs)?);
                return Ok(());
            }
            if runs.is_empty() {
                println!("No recorded runs in {}.", db_path.display());
                return Ok(());
            }
            println!(
                "{:<22} {:<10} {:>8} {:>6} {:>6} {:>6}  TITLE",
                "RUN ID", "STATUS", "DURATION", "PASS", "FAIL", "FLAKY"
            );
            for run in runs {
                println!(
                    "{:<22} {:<10} {:>6}ms {:>6} {:>6} {:>6}  {}",
                    run.run_id,
                    run.status.as_str(),
                    run.duration_ms,
                    run.summary.cases_passed,
                    run.summary.cases_failed,
                    run.summary.cases_flaky,
                    run.title
                );
            }
            Ok(())
        }
        HistoryCommand::Show {
            db_path,
            run_id,
            json,
        } => {
            let store = open_existing_history(&db_path)?;
            let detail = store
                .get_run(&run_id)?
                .ok_or_else(|| format!("Run {run_id:?} not found in {}", db_path.display()))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&detail)?);
                return Ok(());
            }
            println!("Run:      {}", detail.run.run_id);
            println!("Title:    {}", detail.run.title);
            println!(
                "Status:   {} ({}ms)",
                detail.run.status.as_str(),
                detail.run.duration_ms
            );
            println!("Trigger:  {}", detail.run.trigger);
            if let Some(sha) = &detail.run.git_sha {
                println!("Git SHA:  {sha}");
            }
            if let Some(branch) = &detail.run.git_branch {
                println!("Branch:   {branch}");
            }
            if let Some(path) = &detail.run.snapshot_path {
                println!("Snapshot: {path}");
            }
            println!(
                "Summary:  {} passed, {} failed, {} flaky, {} skipped, {} cancelled",
                detail.run.summary.cases_passed,
                detail.run.summary.cases_failed,
                detail.run.summary.cases_flaky,
                detail.run.summary.cases_skipped,
                detail.run.summary.cases_cancelled
            );
            if !detail.jobs.is_empty() {
                println!("\nJobs ({}):", detail.jobs.len());
                for job in &detail.jobs {
                    println!(
                        "  - {} [{}] {}ms (attempts: {})",
                        job.job_id,
                        job.status.as_str(),
                        job.duration_ms.unwrap_or(0),
                        job.attempt_count
                    );
                }
            }
            if !detail.artifacts.is_empty() {
                println!("\nArtifacts ({}):", detail.artifacts.len());
                for art in &detail.artifacts {
                    println!(
                        "  - {}/{} ({} bytes, sha256={})",
                        art.job_id, art.name, art.size_bytes, art.sha256
                    );
                }
            }
            if !detail.secret_audits.is_empty() {
                println!(
                    "\nSecrets accessed (names only, {}):",
                    detail.secret_audits.len()
                );
                for audit in &detail.secret_audits {
                    println!(
                        "  - {} -> {} (provider={})",
                        audit.job_id, audit.secret_name, audit.provider
                    );
                }
            }
            Ok(())
        }
        HistoryCommand::Diff {
            db_path,
            run_a,
            run_b,
            json,
        } => {
            let store = open_existing_history(&db_path)?;
            let diff = store.diff_runs(&run_a, &run_b)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&diff)?);
                return Ok(());
            }
            println!(
                "Diff {} ({}) -> {} ({}) | total duration delta: {:+}ms",
                diff.run_a,
                diff.status_a.as_str(),
                diff.run_b,
                diff.status_b.as_str(),
                diff.total_duration_delta_ms
            );
            println!(
                "Regressions: {} | Fixes: {} | Other status changes: {}",
                diff.regressions.len(),
                diff.fixes.len(),
                diff.other_changes.len()
            );
            for reg in &diff.regressions {
                println!(
                    "  [REGRESSION] {}/{}: {} -> {}",
                    reg.job_id,
                    reg.case_id,
                    reg.before.map_or("none", Status::as_str),
                    reg.after.map_or("none", Status::as_str)
                );
            }
            for fix in &diff.fixes {
                println!(
                    "  [FIXED]      {}/{}: {} -> {}",
                    fix.job_id,
                    fix.case_id,
                    fix.before.map_or("none", Status::as_str),
                    fix.after.map_or("none", Status::as_str)
                );
            }
            for delta in diff.duration_deltas.iter().take(10) {
                println!(
                    "  [DURATION]   {}/{}: {}ms -> {}ms ({:+}ms)",
                    delta.job_id, delta.case_id, delta.before_ms, delta.after_ms, delta.delta_ms
                );
            }
            Ok(())
        }
        HistoryCommand::Prune {
            db_path,
            artifact_store,
            keep_last,
            max_age_ms,
            json,
        } => {
            let store = open_existing_history(&db_path)?;
            let now_ms = current_unix_ms();
            let report = store.prune(keep_last, max_age_ms, now_ms)?;

            // Clean orphaned snapshot files recorded for pruned runs (regular `snapshot.json`
            // files only, no symlinks, confined to expected history/workspace roots).
            let allowed_roots = allowed_snapshot_roots(&db_path);
            let mut removed_snapshots = 0usize;
            for snap_path in &report.pruned_snapshot_paths {
                let path = Path::new(snap_path);
                match try_remove_pruned_snapshot(path, &allowed_roots) {
                    SnapshotCleanupOutcome::Removed => removed_snapshots += 1,
                    SnapshotCleanupOutcome::Missing => {}
                    SnapshotCleanupOutcome::Skipped(reason) => {
                        eprintln!(
                            "[kat0] warning: skipped pruned snapshot {}: {reason}",
                            path.display()
                        );
                    }
                    SnapshotCleanupOutcome::Failed(err) => {
                        eprintln!(
                            "[kat0] warning: failed to remove pruned snapshot {}: {err}",
                            path.display()
                        );
                    }
                }
            }

            let pruned_blobs = match &artifact_store {
                Some(dir) if dir.exists() => {
                    let cas = LocalCasStore::open(dir, ArtifactQuota::default())?;
                    cas.prune_expired(now_ms)?
                }
                _ => 0,
            };

            if json {
                let payload = serde_json::json!({
                    "runs_deleted": report.runs_deleted,
                    "removed_snapshots": removed_snapshots,
                    "pruned_cas_blobs": pruned_blobs,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!(
                    "Pruned {} run(s), removed {} orphaned snapshot(s), garbage-collected {} CAS blob(s).",
                    report.runs_deleted, removed_snapshots, pruned_blobs
                );
            }
            Ok(())
        }
    }
}

#[derive(Debug)]
enum SnapshotCleanupOutcome {
    Removed,
    Missing,
    Skipped(&'static str),
    Failed(io::Error),
}

fn allowed_snapshot_roots(db_path: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut push_canonical = |candidate: &Path| {
        let dir = if candidate.as_os_str().is_empty() {
            Path::new(".")
        } else {
            candidate
        };
        if let Ok(canonical) = fs::canonicalize(dir)
            && !roots.contains(&canonical)
        {
            roots.push(canonical);
        }
    };

    if let Ok(cwd) = env::current_dir() {
        push_canonical(&cwd);
    }
    if let Some(parent) = db_path.parent() {
        push_canonical(parent);
        if parent.file_name() == Some(OsStr::new(".kat0"))
            && let Some(grandparent) = parent.parent()
        {
            push_canonical(grandparent);
        }
    }
    roots
}

fn try_remove_pruned_snapshot(path: &Path, allowed_roots: &[PathBuf]) -> SnapshotCleanupOutcome {
    if path.file_name() != Some(OsStr::new("snapshot.json")) {
        return SnapshotCleanupOutcome::Skipped("filename is not snapshot.json");
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return SnapshotCleanupOutcome::Skipped("not a regular file (symlinks rejected)");
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return SnapshotCleanupOutcome::Missing;
        }
        Err(err) => return SnapshotCleanupOutcome::Failed(err),
    }
    let Some(parent) = path.parent() else {
        return SnapshotCleanupOutcome::Skipped("missing parent directory");
    };
    let parent_dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let canonical_parent = match fs::canonicalize(parent_dir) {
        Ok(canonical) => canonical,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return SnapshotCleanupOutcome::Missing;
        }
        Err(err) => return SnapshotCleanupOutcome::Failed(err),
    };
    if !allowed_roots
        .iter()
        .any(|root| canonical_parent.starts_with(root))
    {
        return SnapshotCleanupOutcome::Skipped("outside allowed history/workspace roots");
    }
    let target = canonical_parent.join("snapshot.json");
    match fs::symlink_metadata(&target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return SnapshotCleanupOutcome::Skipped("not a regular file (symlinks rejected)");
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return SnapshotCleanupOutcome::Missing;
        }
        Err(err) => return SnapshotCleanupOutcome::Failed(err),
    }
    match fs::remove_file(&target) {
        Ok(()) => SnapshotCleanupOutcome::Removed,
        Err(err) if err.kind() == io::ErrorKind::NotFound => SnapshotCleanupOutcome::Missing,
        Err(err) => SnapshotCleanupOutcome::Failed(err),
    }
}

pub(crate) fn open_existing_history(path: &Path) -> RunResult<HistoryStore> {
    Ok(HistoryStore::open_existing(path)?)
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_history_subcommands_and_durations() {
        assert_eq!(parse_duration_ms("30d").unwrap(), 30 * 86_400_000);
        assert_eq!(parse_duration_ms("12h").unwrap(), 12 * 3_600_000);
        assert!(parse_duration_ms("0d").is_err());
        assert!(parse_duration_ms("10w").is_err());
        assert!(parse_duration_ms("30é").is_err());

        assert_eq!(
            parse(&os(&[
                "list", "--limit", "10", "--status", "failed", "--json"
            ]))
            .unwrap(),
            ParsedHistory::Command(HistoryCommand::List {
                db_path: PathBuf::from(DEFAULT_HISTORY_DB),
                limit: 10,
                status: Some(Status::Failed),
                json: true,
            })
        );
        assert_eq!(
            parse(&os(&["diff", "run-1", "run-2"])).unwrap(),
            ParsedHistory::Command(HistoryCommand::Diff {
                db_path: PathBuf::from(DEFAULT_HISTORY_DB),
                run_a: "run-1".into(),
                run_b: "run-2".into(),
                json: false,
            })
        );
        assert!(parse(&os(&["prune"])).is_err());
    }

    #[test]
    fn open_existing_history_rejects_missing_db_without_creating_files() {
        let dir = tempfile::tempdir().unwrap();
        let missing_dir = dir.path().join("missing-kat0");
        let db_path = missing_dir.join("history.db");

        let err = open_existing_history(&db_path).unwrap_err();
        assert!(
            err.to_string().contains("does not exist yet"),
            "unexpected error: {err}"
        );
        assert!(!db_path.exists());
        assert!(!missing_dir.exists());
    }

    #[test]
    fn pruned_snapshot_cleanup_only_removes_regular_snapshot_json_in_allowed_roots() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();

        let kat0_dir = workspace.path().join(".kat0");
        fs::create_dir_all(&kat0_dir).unwrap();
        let db_path = kat0_dir.join("history.db");
        let _store = HistoryStore::open(&db_path).unwrap();

        let run_dir = workspace.path().join("reports/run-1");
        fs::create_dir_all(&run_dir).unwrap();
        let valid_snap = run_dir.join("snapshot.json");
        fs::write(&valid_snap, "{}").unwrap();
        let non_snap = run_dir.join("notes.txt");
        fs::write(&non_snap, "keep").unwrap();

        let outside_snap = outside.path().join("snapshot.json");
        fs::write(&outside_snap, "{}").unwrap();

        let allowed_roots = allowed_snapshot_roots(&db_path);

        assert!(matches!(
            try_remove_pruned_snapshot(&valid_snap, &allowed_roots),
            SnapshotCleanupOutcome::Removed
        ));
        assert!(!valid_snap.exists());

        assert!(matches!(
            try_remove_pruned_snapshot(&non_snap, &allowed_roots),
            SnapshotCleanupOutcome::Skipped(_)
        ));
        assert!(non_snap.exists());

        assert!(matches!(
            try_remove_pruned_snapshot(&outside_snap, &allowed_roots),
            SnapshotCleanupOutcome::Skipped(_)
        ));
        assert!(outside_snap.exists());

        assert!(matches!(
            try_remove_pruned_snapshot(&run_dir.join("snapshot.json"), &allowed_roots),
            SnapshotCleanupOutcome::Missing
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let victim = workspace.path().join("reports/run-1/victim.txt");
            fs::write(&victim, "do-not-delete").unwrap();
            let link_dir = workspace.path().join("reports/run-2");
            fs::create_dir_all(&link_dir).unwrap();
            let link_snap = link_dir.join("snapshot.json");
            symlink(&victim, &link_snap).unwrap();

            assert!(matches!(
                try_remove_pruned_snapshot(&link_snap, &allowed_roots),
                SnapshotCleanupOutcome::Skipped(_)
            ));
            assert!(victim.exists());
            assert!(fs::symlink_metadata(&link_snap).is_ok());
        }
    }
}
