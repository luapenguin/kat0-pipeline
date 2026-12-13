// SPDX-License-Identifier: AGPL-3.0-only

//! CLI argument parsing and test-case filter matching for [`super::PipelineHarness`].

use std::{ffi::OsString, path::PathBuf};

use kat0_pipeline_engine::{ShardSpec, ShardStrategy};
use kat0_pipeline_protocol::limits::MAX_RETRIES_PER_ITEM;

use crate::reporter::{SELECTION_FILE_ENV, SHARD_ENV};

/// CLI options supported by [`super::PipelineHarness::run`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HarnessArgs {
    /// Case-insensitive substring filters matched against job/case IDs and titles.
    pub filters: Vec<String>,
    /// Print matching test cases and exit without running `prepare` or opening IPC.
    pub list: bool,
    /// Stop dispatching further cases after the first failure.
    pub fail_fast: bool,
    /// Optional root directory for standalone `snapshot.json` persistence.
    pub report_dir: Option<PathBuf>,
    /// Maximum concurrent test jobs (`>= 1`, defaults to 1).
    pub workers: Option<u16>,
    /// Optional default retry count for failed test cases (`0..=MAX_RETRIES_PER_ITEM`).
    pub retries: Option<u16>,
    /// Optional deterministic shard partition (`<index>/<total>`, falls back to `KAT0_PIPELINE_SHARD`).
    pub shard: Option<ShardSpec>,
    /// Strategy used when [`Self::shard`] is active (defaults to [`ShardStrategy::ConsistentHash`]).
    pub shard_strategy: ShardStrategy,
    /// Optional prior v2 snapshot supplying historical durations for [`ShardStrategy::DurationWeighted`].
    pub shard_timings: Option<PathBuf>,
    /// Optional prior v2 snapshot to rerun only failed/cancelled cases and their transitive `needs`.
    pub rerun_failed: Option<PathBuf>,
    /// Optional JSON selection file path (defaults to `KAT0_PIPELINE_SELECTION_FILE` when set).
    pub selection_file: Option<PathBuf>,
}

impl HarnessArgs {
    /// Parses harness arguments from `std::env::args_os().skip(1)` and picks up `KAT0_PIPELINE_SHARD`
    /// and `KAT0_PIPELINE_SELECTION_FILE` when not explicitly set via CLI flags.
    pub fn from_env() -> Result<Self, String> {
        let args: Vec<OsString> = std::env::args_os().skip(1).collect();
        let mut parsed = Self::parse(&args)?;
        if parsed.shard.is_none()
            && let Ok(raw) = std::env::var(SHARD_ENV)
            && !raw.trim().is_empty()
        {
            parsed.shard = Some(ShardSpec::parse(&raw).map_err(|e| e.to_string())?);
        }
        if parsed.rerun_failed.is_none()
            && parsed.selection_file.is_none()
            && let Some(path) = std::env::var_os(SELECTION_FILE_ENV)
            && !path.is_empty()
        {
            parsed.selection_file = Some(PathBuf::from(path));
        }
        Ok(parsed)
    }

    /// Parses harness arguments (`--filter`, `--list`, `--fail-fast`, `--report-dir`, `--workers`,
    /// `--retries`, `--shard`, `--shard-strategy`, `--shard-timings`, `--rerun-failed`).
    pub fn parse(args: &[OsString]) -> Result<Self, String> {
        let mut parsed = Self::default();
        let mut index = 0;
        while let Some(arg) = args.get(index) {
            match arg.to_str() {
                Some("--list") => {
                    parsed.list = true;
                    index += 1;
                }
                Some("--fail-fast") => {
                    parsed.fail_fast = true;
                    index += 1;
                }
                Some("--filter") => {
                    let value = args
                        .get(index + 1)
                        .and_then(|value| value.to_str())
                        .ok_or_else(|| "Missing pattern after --filter".to_owned())?;
                    if !value.is_empty() {
                        parsed.filters.push(value.to_owned());
                    }
                    index += 2;
                }
                Some("--report-dir") => {
                    let value = args
                        .get(index + 1)
                        .ok_or_else(|| "Missing path after --report-dir".to_owned())?;
                    parsed.report_dir = Some(PathBuf::from(value));
                    index += 2;
                }
                Some("--workers") => {
                    let raw = args
                        .get(index + 1)
                        .and_then(|value| value.to_str())
                        .ok_or_else(|| "Missing integer after --workers".to_owned())?;
                    let workers: u16 = raw
                        .parse()
                        .map_err(|_| format!("Invalid --workers value: {raw:?}"))?;
                    if workers == 0 {
                        return Err("--workers must be at least 1".to_owned());
                    }
                    parsed.workers = Some(workers);
                    index += 2;
                }
                Some("--retries") => {
                    let raw = args
                        .get(index + 1)
                        .and_then(|value| value.to_str())
                        .ok_or_else(|| "Missing integer after --retries".to_owned())?;
                    let retries: u16 = raw
                        .parse()
                        .map_err(|_| format!("Invalid --retries value: {raw:?}"))?;
                    if usize::from(retries) > MAX_RETRIES_PER_ITEM {
                        return Err(format!(
                            "--retries must be at most {MAX_RETRIES_PER_ITEM} (got {retries})"
                        ));
                    }
                    parsed.retries = Some(retries);
                    index += 2;
                }
                Some("--shard") => {
                    let raw = args
                        .get(index + 1)
                        .and_then(|value| value.to_str())
                        .ok_or_else(|| "Missing <index>/<total> after --shard".to_owned())?;
                    parsed.shard = Some(ShardSpec::parse(raw).map_err(|e| e.to_string())?);
                    index += 2;
                }
                Some("--shard-strategy") => {
                    let raw = args
                        .get(index + 1)
                        .and_then(|value| value.to_str())
                        .ok_or_else(|| {
                            "Missing strategy after --shard-strategy (round-robin, hash, duration)"
                                .to_owned()
                        })?;
                    parsed.shard_strategy = ShardStrategy::parse(raw).map_err(|e| e.to_string())?;
                    index += 2;
                }
                Some("--shard-timings") => {
                    let value = args
                        .get(index + 1)
                        .ok_or_else(|| "Missing snapshot path after --shard-timings".to_owned())?;
                    parsed.shard_timings = Some(PathBuf::from(value));
                    index += 2;
                }
                Some("--rerun-failed") => {
                    let value = args
                        .get(index + 1)
                        .ok_or_else(|| "Missing snapshot path after --rerun-failed".to_owned())?;
                    parsed.rerun_failed = Some(PathBuf::from(value));
                    index += 2;
                }
                Some(other) => {
                    return Err(format!(
                        "Unrecognized harness option {other:?}. Supported: --filter <PAT>, --list, --fail-fast, --report-dir <DIR>, --workers <N>, --retries <N>, --shard <K/N>, --shard-strategy <MODE>, --shard-timings <SNAPSHOT>, --rerun-failed <SNAPSHOT>"
                    ));
                }
                None => return Err("Non-UTF-8 harness argument".to_owned()),
            }
        }
        Ok(parsed)
    }

    pub(super) fn matches(
        &self,
        job_id: &str,
        job_title: &str,
        case_id: &str,
        case_title: &str,
    ) -> bool {
        if self.filters.is_empty() {
            return true;
        }
        let haystack = format!("{job_id} {job_title} {case_id} {case_title}").to_ascii_lowercase();
        self.filters
            .iter()
            .any(|pattern| haystack.contains(&pattern.to_ascii_lowercase()))
    }
}
