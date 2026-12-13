// SPDX-License-Identifier: AGPL-3.0-only

use std::{ffi::OsString, path::PathBuf, time::Duration};

use kat0_pipeline_engine::ShardSpec;

use crate::{
    RunResult,
    prepare::OutputTarget,
    runner::{self, RunOptions},
    signal::{DEFAULT_SHUTDOWN_GRACE, MAX_SHUTDOWN_GRACE_MS},
    ui::{UiMode, browser::DEFAULT_GRACE_PERIOD},
};

use super::publication::report_root;

const MAX_GRACE_MS: u64 = 60_000;

pub(super) const HELP: &str = "\
USAGE:
    kat0-pipeline run [OPTIONS] -- <COMMAND> [ARGS...]

OPTIONS:
    --ui <MODE>                 UI presenter: terminal (default), browser, or both
    --no-html                   Skip standalone HTML report generation (still writes snapshot.json)
    --no-open                   Do not open a browser automatically in browser/both mode
    --report-dir <DIR>          Root directory where run-*/ artifacts are created
    --output-dir <DIR>          Write index.html and snapshot.json directly into <DIR> (must be empty/new; mutually exclusive with --report-dir)
    --junit <FILE>              Also export results as JUnit XML to <FILE> (refuses overwriting existing files)
    --fail-fast                 Set KAT0_PIPELINE_FAIL_FAST=1 so producers stop on the first failure
    --shard <K/N>               Set KAT0_PIPELINE_SHARD=<K/N> for deterministic sharded execution
    --rerun-failed <SNAPSHOT>   Compute a rerun plan from a prior v2 snapshot (or `latest` with --history-db) and pass it via KAT0_PIPELINE_SELECTION_FILE
    --history-db <PATH>         Persist run metrics into SQLite history DB (stateless if omitted)
    --verbose                   Show individual step lines in terminal output
    --grace-ms <MS>             Loopback server grace period after completion (0..=60000, default 2000)
    --shutdown-grace-ms <MS>    Grace period after SIGINT/SIGTERM for child Cleanup (0..=120000, default 15000)
    -h, --help                  Print help information";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ParsedRun {
    Help,
    Command(RunCommand),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct RunCommand {
    pub(super) ui: UiMode,
    pub(super) write_html: bool,
    pub(super) no_open: bool,
    pub(super) fail_fast: bool,
    pub(super) shard: Option<ShardSpec>,
    pub(super) rerun_failed: Option<PathBuf>,
    pub(super) history_db: Option<PathBuf>,
    pub(super) verbose: bool,
    pub(super) grace: Duration,
    pub(super) shutdown_grace: Duration,
    pub(super) output: OutputTarget,
    pub(super) junit_path: Option<PathBuf>,
    pub(super) command: OsString,
    pub(super) args: Vec<OsString>,
}

pub(super) fn parse(args: &[OsString]) -> Result<ParsedRun, String> {
    let mut ui = UiMode::Terminal;
    let mut write_html = true;
    let mut no_open = false;
    let mut fail_fast = false;
    let mut shard: Option<ShardSpec> = None;
    let mut rerun_failed: Option<PathBuf> = None;
    let mut history_db: Option<PathBuf> = None;
    let mut verbose = false;
    let mut grace = DEFAULT_GRACE_PERIOD;
    let mut shutdown_grace = DEFAULT_SHUTDOWN_GRACE;
    let mut root: Option<PathBuf> = None;
    let mut flat_dir: Option<PathBuf> = None;
    let mut junit_path: Option<PathBuf> = None;
    let mut index = 0;

    while let Some(flag) = args.get(index) {
        if flag == "--" {
            index += 1;
            break;
        }
        match flag.to_str() {
            Some("-h" | "--help") => return Ok(ParsedRun::Help),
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
            Some("--shard") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| "Missing <index>/<total> for --shard".to_owned())?;
                shard = Some(ShardSpec::parse(raw).map_err(|error| error.to_string())?);
                index += 2;
            }
            Some("--rerun-failed") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing snapshot path for --rerun-failed".to_owned())?;
                rerun_failed = Some(PathBuf::from(value));
                index += 2;
            }
            Some("--history-db") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing path for --history-db".to_owned())?;
                history_db = Some(PathBuf::from(value));
                index += 2;
            }
            Some("--verbose") => {
                verbose = true;
                index += 1;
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
                return Err(format!("Unrecognized option for `run`: {other}"));
            }
            _ => break,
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

    let Some(command) = args.get(index).cloned() else {
        return Err(
            "Missing command to execute. Usage: kat0-pipeline run [--ui terminal|browser|both] [--no-html] [--no-open] [--fail-fast] [--verbose] [--report-dir DIR | --output-dir DIR] [--junit FILE] [--grace-ms MS] [--shutdown-grace-ms MS] -- <cmd> [args...]"
                .to_owned(),
        );
    };
    let child_args = args.get(index + 1..).unwrap_or_default().to_vec();
    Ok(ParsedRun::Command(RunCommand {
        ui,
        write_html,
        no_open,
        fail_fast,
        shard,
        rerun_failed,
        history_db,
        verbose,
        grace,
        shutdown_grace,
        output,
        junit_path,
        command,
        args: child_args,
    }))
}

pub(super) async fn execute(parsed: RunCommand) -> RunResult {
    let mut options = RunOptions::with_output(parsed.command, parsed.args, parsed.output);
    options.ui = parsed.ui;
    options.write_html = parsed.write_html;
    options.fail_fast = parsed.fail_fast;
    options.shard = parsed.shard;
    options.rerun_failed = parsed.rerun_failed;
    options.history_db = parsed.history_db;
    options.verbose = parsed.verbose;
    options.junit_path = parsed.junit_path;
    if parsed.no_open {
        options.open_browser = false;
    }
    options.browser_grace = parsed.grace;
    options.shutdown_grace = parsed.shutdown_grace;
    runner::execute(options).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_run_flags_and_passthrough_command() {
        let ParsedRun::Command(parsed) = parse(&os(&[
            "--ui",
            "browser",
            "--no-html",
            "--no-open",
            "--grace-ms",
            "500",
            "--report-dir",
            "/tmp/out",
            "--",
            "cargo",
            "run",
            "--",
            "--filter",
            "orgs",
        ]))
        .unwrap() else {
            panic!("expected command");
        };
        assert_eq!(parsed.ui, UiMode::Browser);
        assert!(!parsed.write_html);
        assert!(parsed.no_open);
        assert_eq!(parsed.grace, Duration::from_millis(500));
        assert_eq!(
            parsed.output,
            OutputTarget::ReportRoot(PathBuf::from("/tmp/out"))
        );
        assert_eq!(parsed.command, OsString::from("cargo"));
        assert_eq!(parsed.args, os(&["run", "--", "--filter", "orgs"]));

        let ParsedRun::Command(flat) = parse(&os(&[
            "--output-dir",
            "/tmp/flat",
            "--fail-fast",
            "--verbose",
            "--shutdown-grace-ms",
            "5000",
            "--",
            "echo",
            "ok",
        ]))
        .unwrap() else {
            panic!("expected flat command");
        };
        assert_eq!(
            flat.output,
            OutputTarget::FlatDir(PathBuf::from("/tmp/flat"))
        );
        assert!(flat.fail_fast);
        assert!(flat.verbose);
        assert_eq!(flat.shutdown_grace, Duration::from_millis(5000));

        let ParsedRun::Command(default) = parse(&os(&["--", "echo", "ok"])).unwrap() else {
            panic!("expected default command");
        };
        assert_eq!(default.ui, UiMode::Terminal);
        assert!(default.write_html);
        assert!(!default.no_open);
        assert!(!default.fail_fast);
        assert!(!default.verbose);
        assert_eq!(default.grace, DEFAULT_GRACE_PERIOD);
        assert_eq!(default.shutdown_grace, DEFAULT_SHUTDOWN_GRACE);
    }

    #[test]
    fn rejects_invalid_ui_grace_or_missing_command() {
        assert!(parse(&os(&["--ui", "invalid", "--", "echo"])).is_err());
        assert!(parse(&os(&["--ui", "terminal", "--"])).is_err());
        assert!(parse(&os(&["--grace-ms", "999999", "--", "echo"])).is_err());
        assert!(parse(&os(&["--grace-ms", "abc", "--", "echo"])).is_err());
        assert!(parse(&os(&["--shutdown-grace-ms", "999999", "--", "echo"])).is_err());
        assert!(parse(&os(&["--shutdown-grace-ms", "abc", "--", "echo"])).is_err());
        assert!(parse(&os(&["--unknown", "--", "echo"])).is_err());
        assert!(
            parse(&os(&[
                "--report-dir",
                "/tmp/a",
                "--output-dir",
                "/tmp/b",
                "--",
                "echo"
            ]))
            .is_err()
        );
    }
}
