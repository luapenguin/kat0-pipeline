// SPDX-License-Identifier: AGPL-3.0-only

use std::{collections::BTreeMap, ffi::OsString, fs, path::PathBuf, time::Duration};

use kat0_pipeline_engine::{ShardSpec, ShardStrategy};
use kat0_pipeline_protocol::limits::{MAX_EVENT_FIELDS, MAX_EVENT_VALUE_BYTES};

use crate::{
    RunResult,
    exec::{self, ExecOptions},
    prepare::OutputTarget,
    signal::{DEFAULT_SHUTDOWN_GRACE, MAX_SHUTDOWN_GRACE_MS},
    ui::{UiMode, browser::DEFAULT_GRACE_PERIOD},
};

use super::publication::report_root;

const MAX_GRACE_MS: u64 = 60_000;

pub(super) const HELP: &str = "\
USAGE:
    kat0-pipeline exec [OPTIONS] <WORKFLOW_FILE>

Executes a declarative TOML (.toml) or JSON (.json) workflow DAG with dependencies,
conditional expressions, automatic retries, live terminal/browser progress, and reports.

OPTIONS:
    --ui <MODE>                 UI presenter: terminal (default), browser, or both
    --no-html                   Skip standalone HTML report generation (still writes snapshot.json)
    --no-open                   Do not open a browser automatically in browser/both mode
    --report-dir <DIR>          Root directory where run-*/ artifacts are created
    --output-dir <DIR>          Write index.html and snapshot.json directly into <DIR> (must be empty/new; mutually exclusive with --report-dir)
    --junit <FILE>              Also export results as JUnit XML to <FILE> (refuses overwriting existing files)
    --workers <N>               Override maximum parallel jobs (>= 1)
    --fail-fast                 Stop starting non-always() jobs after the first failure
    --shard <K/N>               Run only deterministic shard K of N (e.g. 2/4)
    --shard-strategy <MODE>     Sharding strategy: hash (default), round-robin, or duration
    --shard-timings <SNAPSHOT>  Prior v2 snapshot JSON supplying durations for --shard-strategy duration
    --rerun-failed <SNAPSHOT>   Rerun only failed/cancelled jobs from a prior v2 snapshot (or `latest` with --history-db)
    --changed-since <GIT_REF>   Run only jobs impacted by files changed since <GIT_REF> (preserving transitive needs)
    --strict-digests            Require explicit SHA-256 `image_digest` on all sandbox profiles and service containers
    --json                      Emit compact pre-flight JSON summary to stdout (ideal for CI scripts and AI agents)
    --artifact-store <DIR>      Directory for the local content-addressed artifact store (CAS)
    --workspace-root <DIR>      Repository/workspace root directory containing the workflow (defaults to workflow parent dir)
    --lockfile <FILE>           SHA-256 lockfile pinning reusable workflows (defaults to .kat0/workflows.lock if present)
    --history-db <PATH>         Persist run metrics/audit into SQLite history DB (e.g. .kat0/history.db; stateless if omitted)
    --vault <FILE>              Encrypted local secrets vault (ChaCha20-Poly1305; key via KAT0_PIPELINE_VAULT_KEY)
    --var <KEY=VALUE>           Set or override a workflow variable exposed via vars.<KEY> (repeatable)
    --event <KEY=VALUE>         Set an event context field exposed via event.<KEY> (repeatable)
    --event-file <FILE>         Load bounded JSON object of event.<KEY> fields from <FILE>
    --trigger <NAME>            Trigger label stored in SQLite history (default: exec)
    --verbose                   Show individual step lines in terminal output
    --grace-ms <MS>             Loopback server grace period after completion (0..=60000, default 2000)
    --shutdown-grace-ms <MS>    Grace period after SIGINT/SIGTERM before SIGKILL (0..=120000, default 15000)
    -h, --help                  Print help information";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ParsedExec {
    Help,
    Command(Box<ExecCommand>),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct ExecCommand {
    pub(super) ui: UiMode,
    pub(super) write_html: bool,
    pub(super) no_open: bool,
    pub(super) fail_fast: bool,
    pub(super) workers: Option<u16>,
    pub(super) shard: Option<ShardSpec>,
    pub(super) shard_strategy: ShardStrategy,
    pub(super) shard_timings: Option<PathBuf>,
    pub(super) rerun_failed: Option<PathBuf>,
    pub(super) changed_since: Option<String>,
    pub(super) strict_digests: bool,
    pub(super) json_output: bool,
    pub(super) artifact_store: Option<PathBuf>,
    pub(super) workspace_root: Option<PathBuf>,
    pub(super) lockfile_path: Option<PathBuf>,
    pub(super) history_db: Option<PathBuf>,
    pub(super) vault_path: Option<PathBuf>,
    pub(super) vars: BTreeMap<String, String>,
    pub(super) event: BTreeMap<String, String>,
    pub(super) event_file: Option<PathBuf>,
    pub(super) trigger_name: String,
    pub(super) verbose: bool,
    pub(super) grace: Duration,
    pub(super) shutdown_grace: Duration,
    pub(super) output: OutputTarget,
    pub(super) junit_path: Option<PathBuf>,
    pub(super) workflow_path: PathBuf,
}

pub(super) fn parse(args: &[OsString]) -> Result<ParsedExec, String> {
    let mut ui = UiMode::Terminal;
    let mut write_html = true;
    let mut no_open = false;
    let mut fail_fast = false;
    let mut workers: Option<u16> = None;
    let mut shard: Option<ShardSpec> = None;
    let mut shard_strategy = ShardStrategy::ConsistentHash;
    let mut shard_timings: Option<PathBuf> = None;
    let mut rerun_failed: Option<PathBuf> = None;
    let mut changed_since: Option<String> = None;
    let mut strict_digests = false;
    let mut json_output = false;
    let mut artifact_store: Option<PathBuf> = None;
    let mut workspace_root: Option<PathBuf> = None;
    let mut lockfile_path: Option<PathBuf> = None;
    let mut history_db: Option<PathBuf> = None;
    let mut vault_path: Option<PathBuf> = None;
    let mut vars = BTreeMap::new();
    let mut event = BTreeMap::new();
    let mut event_file: Option<PathBuf> = None;
    let mut trigger_name = "exec".to_owned();
    let mut verbose = false;
    let mut grace = DEFAULT_GRACE_PERIOD;
    let mut shutdown_grace = DEFAULT_SHUTDOWN_GRACE;
    let mut root: Option<PathBuf> = None;
    let mut flat_dir: Option<PathBuf> = None;
    let mut junit_path: Option<PathBuf> = None;
    let mut workflow_path: Option<PathBuf> = None;
    let mut index = 0;

    while index < args.len() {
        let flag = &args[index];
        match flag.to_str() {
            Some("-h" | "--help") => return Ok(ParsedExec::Help),
            Some("--ui") => {
                let value = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| {
                        "Missing value for --ui (expected terminal, browser, or both)".to_owned()
                    })?;
                ui = UiMode::parse(value)?;
                index += 2;
            }
            Some("--no-html") => {
                write_html = false;
                index += 1;
            }
            Some("--no-open") => {
                no_open = true;
                index += 1;
            }
            Some("--fail-fast") => {
                fail_fast = true;
                index += 1;
            }
            Some("--verbose") => {
                verbose = true;
                index += 1;
            }
            Some("--workers") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| "Missing integer value for --workers".to_owned())?;
                let parsed: u16 = raw
                    .parse()
                    .map_err(|_| format!("Invalid --workers value: {raw:?}"))?;
                if parsed == 0 {
                    return Err("--workers must be at least 1".to_owned());
                }
                workers = Some(parsed);
                index += 2;
            }
            Some("--shard") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| "Missing <index>/<total> for --shard".to_owned())?;
                shard = Some(ShardSpec::parse(raw).map_err(|error| error.to_string())?);
                index += 2;
            }
            Some("--shard-strategy") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| {
                        "Missing strategy for --shard-strategy (round-robin, hash, duration)"
                            .to_owned()
                    })?;
                shard_strategy = ShardStrategy::parse(raw).map_err(|error| error.to_string())?;
                index += 2;
            }
            Some("--shard-timings") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing snapshot path for --shard-timings".to_owned())?;
                shard_timings = Some(PathBuf::from(value));
                index += 2;
            }
            Some("--rerun-failed") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing snapshot path for --rerun-failed".to_owned())?;
                rerun_failed = Some(PathBuf::from(value));
                index += 2;
            }
            Some("--changed-since") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| "Missing Git ref after --changed-since".to_owned())?;
                validate_git_ref(raw)?;
                changed_since = Some(raw.to_owned());
                index += 2;
            }
            Some("--strict-digests") => {
                strict_digests = true;
                index += 1;
            }
            Some("--json") => {
                json_output = true;
                index += 1;
            }
            Some("--artifact-store") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing directory path for --artifact-store".to_owned())?;
                artifact_store = Some(PathBuf::from(value));
                index += 2;
            }
            Some("--workspace-root") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing directory path for --workspace-root".to_owned())?;
                workspace_root = Some(PathBuf::from(value));
                index += 2;
            }
            Some("--lockfile") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing path for --lockfile".to_owned())?;
                lockfile_path = Some(PathBuf::from(value));
                index += 2;
            }
            Some("--history-db") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing path for --history-db".to_owned())?;
                history_db = Some(PathBuf::from(value));
                index += 2;
            }
            Some("--vault") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing path for --vault".to_owned())?;
                vault_path = Some(PathBuf::from(value));
                index += 2;
            }
            Some("--var") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| "Missing KEY=VALUE after --var".to_owned())?;
                let Some((key, value)) = raw.split_once('=') else {
                    return Err(format!("Invalid --var {raw:?}; expected KEY=VALUE"));
                };
                if key.is_empty() {
                    return Err("Empty variable name in --var".to_owned());
                }
                vars.insert(key.to_owned(), value.to_owned());
                index += 2;
            }
            Some("--event") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| "Missing KEY=VALUE after --event".to_owned())?;
                let Some((key, value)) = raw.split_once('=') else {
                    return Err(format!("Invalid --event {raw:?}; expected KEY=VALUE"));
                };
                validate_event_kv(key, value)?;
                if event.len() >= MAX_EVENT_FIELDS && !event.contains_key(key) {
                    return Err(format!(
                        "--event exceeds maximum of {MAX_EVENT_FIELDS} fields"
                    ));
                }
                event.insert(key.to_owned(), value.to_owned());
                index += 2;
            }
            Some("--event-file") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing path for --event-file".to_owned())?;
                event_file = Some(PathBuf::from(value));
                index += 2;
            }
            Some("--trigger") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| "Missing name for --trigger".to_owned())?;
                if raw.is_empty()
                    || raw.len() > 64
                    || !raw
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                {
                    return Err(format!("Invalid --trigger value {raw:?}"));
                }
                trigger_name = raw.to_owned();
                index += 2;
            }
            Some("--report-dir") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing path for --report-dir".to_owned())?;
                root = Some(PathBuf::from(value));
                index += 2;
            }
            Some("--output-dir") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing path for --output-dir".to_owned())?;
                flat_dir = Some(PathBuf::from(value));
                index += 2;
            }
            Some("--junit") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing path for --junit".to_owned())?;
                junit_path = Some(PathBuf::from(value));
                index += 2;
            }
            Some("--grace-ms") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| "Missing integer value for --grace-ms".to_owned())?;
                let ms: u64 = raw
                    .parse()
                    .map_err(|_| format!("Invalid --grace-ms value: {raw:?}"))?;
                if ms > MAX_GRACE_MS {
                    return Err(format!(
                        "--grace-ms must be at most {MAX_GRACE_MS} ms (got {ms})"
                    ));
                }
                grace = Duration::from_millis(ms);
                index += 2;
            }
            Some("--shutdown-grace-ms") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| "Missing integer value for --shutdown-grace-ms".to_owned())?;
                let ms: u64 = raw
                    .parse()
                    .map_err(|_| format!("Invalid --shutdown-grace-ms value: {raw:?}"))?;
                if ms > MAX_SHUTDOWN_GRACE_MS {
                    return Err(format!(
                        "--shutdown-grace-ms must be at most {MAX_SHUTDOWN_GRACE_MS} ms (got {ms})"
                    ));
                }
                shutdown_grace = Duration::from_millis(ms);
                index += 2;
            }
            Some(other) if other.starts_with('-') => {
                return Err(format!("Unrecognized option for `exec`: {other}"));
            }
            _ => {
                if workflow_path.is_some() {
                    return Err(format!(
                        "Unexpected extra positional argument for `exec`: {}",
                        PathBuf::from(flag).display()
                    ));
                }
                workflow_path = Some(PathBuf::from(flag));
                index += 1;
            }
        }
    }

    let output = match (root, flat_dir) {
        (Some(_), Some(_)) => {
            return Err(
                "--report-dir and --output-dir are mutually exclusive; specify only one".to_owned(),
            );
        }
        (None, Some(dir)) => OutputTarget::FlatDir(dir),
        (Some(dir), None) => OutputTarget::ReportRoot(dir),
        (None, None) => OutputTarget::ReportRoot(report_root()),
    };

    let Some(workflow_path) = workflow_path else {
        return Err(
            "Missing workflow file path. Usage: kat0-pipeline exec [OPTIONS] <kat0-pipeline.toml|workflow.json>"
                .to_owned(),
        );
    };

    Ok(ParsedExec::Command(Box::new(ExecCommand {
        ui,
        write_html,
        no_open,
        fail_fast,
        workers,
        shard,
        shard_strategy,
        shard_timings,
        rerun_failed,
        changed_since,
        strict_digests,
        json_output,
        artifact_store,
        workspace_root,
        lockfile_path,
        history_db,
        vault_path,
        vars,
        event,
        event_file,
        trigger_name,
        verbose,
        grace,
        shutdown_grace,
        output,
        junit_path,
        workflow_path,
    })))
}

pub(super) async fn execute(parsed: ExecCommand) -> RunResult {
    let mut options = ExecOptions::with_output(parsed.workflow_path, parsed.output);
    options.ui = parsed.ui;
    options.write_html = parsed.write_html;
    if parsed.fail_fast {
        options.fail_fast_override = Some(true);
    }
    options.workers_override = parsed.workers;
    options.shard = parsed.shard;
    options.shard_strategy = parsed.shard_strategy;
    options.shard_timings = parsed.shard_timings;
    options.rerun_failed = parsed.rerun_failed;
    options.changed_since = parsed.changed_since;
    options.strict_digests = parsed.strict_digests;
    options.json_output = parsed.json_output;
    options.artifact_store = parsed.artifact_store;
    options.workspace_root = parsed.workspace_root;
    options.lockfile_path = parsed.lockfile_path;
    options.history_db = parsed.history_db;
    options.vault_path = parsed.vault_path;
    options.vars_override = parsed.vars;
    let mut event_ctx = BTreeMap::new();
    if let Some(path) = &parsed.event_file {
        let raw = fs::read(path)
            .map_err(|err| format!("Failed to read --event-file {}: {err}", path.display()))?;
        if raw.len() > 64 * 1024 {
            return Err("--event-file exceeds maximum size of 64 KiB".into());
        }
        let map: BTreeMap<String, String> = serde_json::from_slice(&raw)
            .map_err(|err| format!("Invalid JSON object in --event-file: {err}"))?;
        if map.len() > MAX_EVENT_FIELDS {
            return Err(format!(
                "--event-file contains {} fields (maximum {MAX_EVENT_FIELDS})",
                map.len()
            )
            .into());
        }
        for (k, v) in map {
            validate_event_kv(&k, &v)?;
            event_ctx.insert(k, v);
        }
    }
    for (k, v) in parsed.event {
        if event_ctx.len() >= MAX_EVENT_FIELDS && !event_ctx.contains_key(&k) {
            return Err(format!(
                "Combined event context exceeds maximum of {MAX_EVENT_FIELDS} fields"
            )
            .into());
        }
        event_ctx.insert(k, v);
    }
    options.event_context = event_ctx;
    options.trigger_name = parsed.trigger_name;
    options.verbose = parsed.verbose;
    options.junit_path = parsed.junit_path;
    if parsed.no_open {
        options.open_browser = false;
    }
    options.browser_grace = parsed.grace;
    options.shutdown_grace = parsed.shutdown_grace;
    exec::execute(options).await
}

fn validate_git_ref(raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw.len() > 256 {
        return Err("--changed-since ref must be 1..=256 bytes".to_owned());
    }
    if raw.starts_with('-') {
        return Err(format!(
            "Invalid --changed-since ref {raw:?}: cannot start with '-'"
        ));
    }
    if raw.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err(format!(
            "Invalid --changed-since ref {raw:?}: cannot contain whitespace or control characters"
        ));
    }
    Ok(())
}

fn validate_event_kv(key: &str, value: &str) -> Result<(), String> {
    if key.is_empty()
        || key.len() > 64
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!("Invalid event field name {key:?}"));
    }
    if value.len() > MAX_EVENT_VALUE_BYTES {
        return Err(format!(
            "Event field {key:?} exceeds maximum of {MAX_EVENT_VALUE_BYTES} bytes"
        ));
    }
    if value.chars().any(char::is_control) {
        return Err(format!(
            "Event field {key:?} cannot contain control characters"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_exec_flags_vars_and_workflow_path() {
        let ParsedExec::Command(parsed) = parse(&os(&[
            "--ui",
            "both",
            "--no-open",
            "--workers",
            "3",
            "--fail-fast",
            "--var",
            "env=staging",
            "--changed-since",
            "origin/main",
            "--strict-digests",
            "--json",
            "--workspace-root",
            ".",
            "--output-dir",
            "/tmp/out",
            "workflows/kat0-pipeline.toml",
        ]))
        .unwrap() else {
            panic!("expected exec command");
        };
        assert_eq!(parsed.ui, UiMode::Both);
        assert!(parsed.no_open);
        assert_eq!(parsed.workers, Some(3));
        assert!(parsed.fail_fast);
        assert_eq!(parsed.changed_since.as_deref(), Some("origin/main"));
        assert!(parsed.strict_digests);
        assert!(parsed.json_output);
        assert_eq!(parsed.workspace_root, Some(PathBuf::from(".")));
        assert_eq!(parsed.vars.get("env").map(String::as_str), Some("staging"));
        assert_eq!(
            parsed.workflow_path,
            PathBuf::from("workflows/kat0-pipeline.toml")
        );

        assert!(parse(&os(&[])).is_err());
        assert!(parse(&os(&["--workspace-root"])).is_err());
        assert!(parse(&os(&["--workers", "0", "a.toml"])).is_err());
        assert!(parse(&os(&["--var", "noequals", "a.toml"])).is_err());
        assert!(parse(&os(&["--changed-since", "--upload-pack=evil", "a.toml"])).is_err());
        assert!(parse(&os(&["--changed-since", "bad ref", "a.toml"])).is_err());
        assert!(parse(&os(&["--report-dir", "a", "--output-dir", "b", "c.toml"])).is_err());
    }
}
