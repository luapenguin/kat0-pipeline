// SPDX-License-Identifier: AGPL-3.0-only

use std::{collections::BTreeMap, ffi::OsString, path::PathBuf, time::Duration};

use crate::{
    RunResult,
    signal::{DEFAULT_SHUTDOWN_GRACE, MAX_SHUTDOWN_GRACE_MS},
    ui::{UiMode, browser::DEFAULT_GRACE_PERIOD},
    watch::{
        self, DEFAULT_DEBOUNCE_MS, DEFAULT_POLL_MS, MAX_DEBOUNCE_MS, MAX_POLL_MS, WatchOptions,
    },
};

use super::publication::report_root;

const MAX_GRACE_MS: u64 = 60_000;

pub(super) const HELP: &str = "\
USAGE:
    kat0-pipeline watch [OPTIONS] <WORKFLOW_FILE>

Watches local files/directories (zero network exposure), debounces edits, gracefully cancels
any in-flight run when new changes settle, and re-executes the workflow DAG live.

OPTIONS:
    --paths <PATH>              File or directory to watch (repeatable; defaults to workflow directory)
    --debounce-ms <MS>          Debounce delay before restarting (50..=30000, default 300)
    --poll-ms <MS>              Filesystem polling interval (50..=5000, default 200)
    --max-runs <N>              Exit cleanly after N completed runs (optional)
    --ui <MODE>                 UI presenter: terminal (default), browser, or both
    --no-html                   Skip standalone HTML report generation (still writes snapshot.json)
    --no-open                   Do not open a browser automatically in browser/both mode
    --report-dir <DIR>          Root directory where run-*/ artifacts are created
    --workers <N>               Override maximum parallel jobs (>= 1)
    --fail-fast                 Stop starting non-always() jobs after the first failure
    --history-db <PATH>         Persist watch runs into SQLite history DB
    --vault <FILE>              Encrypted local secrets vault (ChaCha20-Poly1305)
    --var <KEY=VALUE>           Set or override a workflow variable exposed via vars.<KEY> (repeatable)
    --verbose                   Show individual step lines in terminal output
    --grace-ms <MS>             Loopback server grace period after completion (0..=60000, default 2000)
    --shutdown-grace-ms <MS>    Grace period after SIGINT/SIGTERM before SIGKILL (0..=120000, default 15000)
    -h, --help                  Print help information";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ParsedWatch {
    Help,
    Command(Box<WatchCommand>),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct WatchCommand {
    pub(super) workflow_path: PathBuf,
    pub(super) watch_paths: Vec<PathBuf>,
    pub(super) debounce: Duration,
    pub(super) poll_interval: Duration,
    pub(super) max_runs: Option<usize>,
    pub(super) ui: UiMode,
    pub(super) write_html: bool,
    pub(super) no_open: bool,
    pub(super) fail_fast: bool,
    pub(super) workers: Option<u16>,
    pub(super) history_db: Option<PathBuf>,
    pub(super) vault_path: Option<PathBuf>,
    pub(super) vars: BTreeMap<String, String>,
    pub(super) verbose: bool,
    pub(super) report_root: PathBuf,
    pub(super) grace: Duration,
    pub(super) shutdown_grace: Duration,
}

pub(super) fn parse(args: &[OsString]) -> Result<ParsedWatch, String> {
    let mut watch_paths = Vec::new();
    let mut debounce = Duration::from_millis(DEFAULT_DEBOUNCE_MS);
    let mut poll_interval = Duration::from_millis(DEFAULT_POLL_MS);
    let mut max_runs: Option<usize> = None;
    let mut ui = UiMode::Terminal;
    let mut write_html = true;
    let mut no_open = false;
    let mut fail_fast = false;
    let mut workers: Option<u16> = None;
    let mut history_db: Option<PathBuf> = None;
    let mut vault_path: Option<PathBuf> = None;
    let mut vars = BTreeMap::new();
    let mut verbose = false;
    let mut root: Option<PathBuf> = None;
    let mut grace = DEFAULT_GRACE_PERIOD;
    let mut shutdown_grace = DEFAULT_SHUTDOWN_GRACE;
    let mut workflow_path: Option<PathBuf> = None;
    let mut index = 0;

    while index < args.len() {
        let flag = &args[index];
        match flag.to_str() {
            Some("-h" | "--help") => return Ok(ParsedWatch::Help),
            Some("--paths" | "--path") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing path after --paths".to_owned())?;
                watch_paths.push(PathBuf::from(value));
                index += 2;
            }
            Some("--debounce-ms") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing integer value for --debounce-ms".to_owned())?;
                let ms: u64 = raw
                    .parse()
                    .map_err(|_| format!("Invalid --debounce-ms value: {raw:?}"))?;
                if !(50..=MAX_DEBOUNCE_MS).contains(&ms) {
                    return Err(format!(
                        "--debounce-ms must be within 50..={MAX_DEBOUNCE_MS} (got {ms})"
                    ));
                }
                debounce = Duration::from_millis(ms);
                index += 2;
            }
            Some("--poll-ms") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing integer value for --poll-ms".to_owned())?;
                let ms: u64 = raw
                    .parse()
                    .map_err(|_| format!("Invalid --poll-ms value: {raw:?}"))?;
                if !(50..=MAX_POLL_MS).contains(&ms) {
                    return Err(format!(
                        "--poll-ms must be within 50..={MAX_POLL_MS} (got {ms})"
                    ));
                }
                poll_interval = Duration::from_millis(ms);
                index += 2;
            }
            Some("--max-runs") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing integer value for --max-runs".to_owned())?;
                let n: usize = raw
                    .parse()
                    .map_err(|_| format!("Invalid --max-runs value: {raw:?}"))?;
                if n == 0 {
                    return Err("--max-runs must be at least 1".to_owned());
                }
                max_runs = Some(n);
                index += 2;
            }
            Some("--ui") => {
                let value = args
                    .get(index + 1)
                    .and_then(|v| v.to_str())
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
                    .and_then(|v| v.to_str())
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
                    .and_then(|v| v.to_str())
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
            Some("--report-dir") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing path for --report-dir".to_owned())?;
                root = Some(PathBuf::from(value));
                index += 2;
            }
            Some("--grace-ms") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|v| v.to_str())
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
                    .and_then(|v| v.to_str())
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
                return Err(format!("Unknown flag for `watch`: {other:?}"));
            }
            _ => {
                if workflow_path.is_some() {
                    return Err(format!(
                        "Unexpected extra positional argument for `watch`: {}",
                        PathBuf::from(flag).display()
                    ));
                }
                workflow_path = Some(PathBuf::from(flag));
                index += 1;
            }
        }
    }

    let Some(workflow_path) = workflow_path else {
        return Err(
            "Missing workflow file path. Usage: kat0-pipeline watch [OPTIONS] <kat0-pipeline.toml>"
                .to_owned(),
        );
    };

    Ok(ParsedWatch::Command(Box::new(WatchCommand {
        workflow_path,
        watch_paths,
        debounce,
        poll_interval,
        max_runs,
        ui,
        write_html,
        no_open,
        fail_fast,
        workers,
        history_db,
        vault_path,
        vars,
        verbose,
        report_root: root.unwrap_or_else(report_root),
        grace,
        shutdown_grace,
    })))
}

pub(super) async fn execute(parsed: WatchCommand) -> RunResult {
    let open_browser =
        !parsed.no_open && std::env::var_os("PIPELINE_NO_OPEN").as_deref() != Some("1".as_ref());
    watch::execute(WatchOptions {
        workflow_path: parsed.workflow_path,
        watch_paths: parsed.watch_paths,
        debounce: parsed.debounce,
        poll_interval: parsed.poll_interval,
        max_runs: parsed.max_runs,
        ui: parsed.ui,
        write_html: parsed.write_html,
        open_browser,
        fail_fast: parsed.fail_fast,
        workers: parsed.workers,
        history_db: parsed.history_db,
        vault_path: parsed.vault_path,
        vars: parsed.vars,
        verbose: parsed.verbose,
        report_root: parsed.report_root,
        browser_grace: parsed.grace,
        shutdown_grace: parsed.shutdown_grace,
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_watch_flags_paths_and_bounds() {
        let ParsedWatch::Command(cmd) = parse(&os(&[
            "--paths",
            "src",
            "--paths",
            "tests",
            "--debounce-ms",
            "250",
            "--poll-ms",
            "100",
            "--max-runs",
            "3",
            "--no-html",
            "kat0-pipeline.toml",
        ]))
        .unwrap() else {
            panic!("expected watch command");
        };
        assert_eq!(
            cmd.watch_paths,
            vec![PathBuf::from("src"), PathBuf::from("tests")]
        );
        assert_eq!(cmd.debounce, Duration::from_millis(250));
        assert_eq!(cmd.poll_interval, Duration::from_millis(100));
        assert_eq!(cmd.max_runs, Some(3));
        assert!(!cmd.write_html);

        assert!(parse(&os(&["--debounce-ms", "10", "a.toml"])).is_err());
        assert!(parse(&os(&["--max-runs", "0", "a.toml"])).is_err());
        assert!(parse(&os(&[])).is_err());
    }
}
