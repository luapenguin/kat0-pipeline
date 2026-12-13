// SPDX-License-Identifier: AGPL-3.0-only

//! CLI subcommand `kat0-pipeline stats --flaky [--window 20] [--quarantine-file <FILE>] [--json]`.

use std::{ffi::OsString, fs, path::PathBuf};

use kat0_pipeline_engine::{
    DEFAULT_FLAKY_THRESHOLD, DEFAULT_FLAKY_WINDOW, QuarantinePolicy, analyze_flaky_history,
};
use kat0_pipeline_protocol::limits::{MAX_FLAKY_WINDOW, MAX_WORKFLOW_BYTES};

use crate::RunResult;

use super::history::{DEFAULT_HISTORY_DB, open_existing_history};

pub(super) const HELP: &str = "\
USAGE:
    kat0-pipeline stats --flaky [OPTIONS]

Analyzes multi-run SQLite history to compute deterministic FlakeScore statistics across a
sliding window of recent executions.

OPTIONS:
    --flaky                     Compute historical flaky test scores (required)
    --history-db <PATH>         Path to SQLite history database (default: .kat0/history.db)
    --window <N>                Sliding window size in runs (1..=200, default 20)
    --threshold <F>             Minimum FlakeScore (0.0..=1.0, default 0.15)
    --quarantine-file <FILE>    Optional TOML/JSON informational quarantine policy file
    --json                      Emit structured JSON report
    -h, --help                  Print help information";

#[derive(Debug, PartialEq)]
pub(super) enum ParsedStats {
    Help,
    Command(StatsCommand),
}

#[derive(Debug, PartialEq)]
pub(super) struct StatsCommand {
    pub(super) db_path: PathBuf,
    pub(super) window: usize,
    pub(super) threshold: f64,
    pub(super) quarantine_file: Option<PathBuf>,
    pub(super) json: bool,
}

pub(super) fn parse(args: &[OsString]) -> Result<ParsedStats, String> {
    let mut flaky = false;
    let mut db_path = PathBuf::from(DEFAULT_HISTORY_DB);
    let mut window = DEFAULT_FLAKY_WINDOW;
    let mut threshold = DEFAULT_FLAKY_THRESHOLD;
    let mut quarantine_file: Option<PathBuf> = None;
    let mut json = false;
    let mut idx = 0;

    while let Some(arg) = args.get(idx) {
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(ParsedStats::Help),
            Some("--flaky") => {
                flaky = true;
                idx += 1;
            }
            Some("--history-db") => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "Missing path for --history-db".to_owned())?;
                db_path = PathBuf::from(val);
                idx += 2;
            }
            Some("--window") => {
                let raw = args
                    .get(idx + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing integer for --window".to_owned())?;
                let parsed: usize = raw
                    .parse()
                    .map_err(|_| format!("Invalid --window value: {raw:?}"))?;
                if parsed == 0 || parsed > MAX_FLAKY_WINDOW {
                    return Err(format!(
                        "--window must be in 1..={MAX_FLAKY_WINDOW} (got {parsed})"
                    ));
                }
                window = parsed;
                idx += 2;
            }
            Some("--threshold") => {
                let raw = args
                    .get(idx + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing float for --threshold".to_owned())?;
                let parsed: f64 = raw
                    .parse()
                    .map_err(|_| format!("Invalid --threshold value: {raw:?}"))?;
                if !parsed.is_finite() || !(0.0..=1.0).contains(&parsed) {
                    return Err(format!(
                        "--threshold must be within 0.0..=1.0 (got {parsed})"
                    ));
                }
                threshold = parsed;
                idx += 2;
            }
            Some("--quarantine-file") => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "Missing file path for --quarantine-file".to_owned())?;
                quarantine_file = Some(PathBuf::from(val));
                idx += 2;
            }
            Some("--json") => {
                json = true;
                idx += 1;
            }
            other => {
                return Err(format!(
                    "Unrecognized option for `stats`: {:?}",
                    other.unwrap_or("<non-utf8>")
                ));
            }
        }
    }

    if !flaky {
        return Err(format!(
            "Specify `--flaky` to compute flaky test statistics.\n\n{HELP}"
        ));
    }

    Ok(ParsedStats::Command(StatsCommand {
        db_path,
        window,
        threshold,
        quarantine_file,
        json,
    }))
}

pub(super) async fn execute(cmd: StatsCommand) -> RunResult {
    let store = open_existing_history(&cmd.db_path)?;
    let quarantine = match &cmd.quarantine_file {
        Some(path) => {
            let meta = fs::metadata(path).map_err(|err| {
                format!(
                    "Failed to inspect quarantine file {}: {err}",
                    path.display()
                )
            })?;
            if meta.len() > MAX_WORKFLOW_BYTES as u64 {
                return Err(format!(
                    "Quarantine file {} exceeds maximum size ({} KiB)",
                    path.display(),
                    MAX_WORKFLOW_BYTES / 1024
                )
                .into());
            }
            let raw = fs::read_to_string(path).map_err(|err| {
                format!("Failed to read quarantine file {}: {err}", path.display())
            })?;
            let policy = if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            {
                QuarantinePolicy::parse_json(&raw)?
            } else {
                QuarantinePolicy::parse_toml(&raw)?
            };
            Some(policy)
        }
        None => None,
    };

    let observations = store.recent_case_observations(cmd.window)?;
    let report = analyze_flaky_history(
        &observations,
        cmd.window,
        cmd.threshold,
        quarantine.as_ref(),
    )?;

    if cmd.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!(
        "Flaky test report (window={}, threshold={:.2}, cases analyzed={}, flagged={}):",
        report.window,
        report.threshold,
        report.total_cases_analyzed,
        report.flaky_cases.len()
    );
    if report.flaky_cases.is_empty() {
        println!("  No flaky cases detected above threshold.");
        return Ok(());
    }
    println!(
        "{:<34} {:>7} {:>6} {:>6} {:>7} {:>8}  NOTE",
        "JOB / CASE", "SCORE", "PASS", "FAIL", "FLIPS", "RETRIES"
    );
    for item in &report.flaky_cases {
        let label = if item.job_id == item.case_id {
            item.job_id.clone()
        } else {
            format!("{}/{}", item.job_id, item.case_id)
        };
        let note = if item.quarantined {
            match &item.quarantine_reason {
                Some(reason) if !reason.is_empty() => format!("[quarantined: {reason}]"),
                _ => "[quarantined]".to_owned(),
            }
        } else {
            String::new()
        };
        println!(
            "{:<34} {:>7.3} {:>6} {:>6} {:>7} {:>8}  {}",
            label,
            item.flake_score,
            item.pass_count,
            item.fail_count,
            item.oscillation_count,
            item.retry_pass_count,
            note
        );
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
    fn parses_stats_flaky_flags() {
        let ParsedStats::Command(cmd) = parse(&os(&[
            "--flaky",
            "--window",
            "30",
            "--threshold",
            "0.25",
            "--json",
        ]))
        .unwrap() else {
            panic!("expected stats command");
        };
        assert_eq!(cmd.window, 30);
        assert!((cmd.threshold - 0.25).abs() < f64::EPSILON);
        assert!(cmd.json);

        assert!(parse(&os(&[])).is_err());
        assert!(parse(&os(&["--flaky", "--window", "0"])).is_err());
        assert!(parse(&os(&["--flaky", "--threshold", "2.0"])).is_err());
    }
}
