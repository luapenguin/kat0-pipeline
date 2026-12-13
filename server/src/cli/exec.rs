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

struct ExecParseState {
    ui: UiMode,
    write_html: bool,
    no_open: bool,
    fail_fast: bool,
    workers: Option<u16>,
    shard: Option<ShardSpec>,
    shard_strategy: ShardStrategy,
    shard_timings: Option<PathBuf>,
    rerun_failed: Option<PathBuf>,
    changed_since: Option<String>,
    strict_digests: bool,
    json_output: bool,
    artifact_store: Option<PathBuf>,
    workspace_root: Option<PathBuf>,
    lockfile_path: Option<PathBuf>,
    history_db: Option<PathBuf>,
    vault_path: Option<PathBuf>,
    vars: BTreeMap<String, String>,
    event: BTreeMap<String, String>,
    event_file: Option<PathBuf>,
    trigger_name: String,
    verbose: bool,
    grace: Duration,
    shutdown_grace: Duration,
    root: Option<PathBuf>,
    flat_dir: Option<PathBuf>,
    junit_path: Option<PathBuf>,
    workflow_path: Option<PathBuf>,
}

impl ExecParseState {
    fn new() -> Self {
        Self {
            ui: UiMode::Terminal,
            write_html: true,
            no_open: false,
            fail_fast: false,
            workers: None,
            shard: None,
            shard_strategy: ShardStrategy::ConsistentHash,
            shard_timings: None,
            rerun_failed: None,
            changed_since: None,
            strict_digests: false,
            json_output: false,
            artifact_store: None,
            workspace_root: None,
            lockfile_path: None,
            history_db: None,
            vault_path: None,
            vars: BTreeMap::new(),
            event: BTreeMap::new(),
            event_file: None,
            trigger_name: "exec".to_owned(),
            verbose: false,
            grace: DEFAULT_GRACE_PERIOD,
            shutdown_grace: DEFAULT_SHUTDOWN_GRACE,
            root: None,
            flat_dir: None,
            junit_path: None,
            workflow_path: None,
        }
    }

    fn try_parse_toggle(&mut self, flag: &str) -> bool {
        match flag {
            "--no-html" => self.write_html = false,
            "--no-open" => self.no_open = true,
            "--fail-fast" => self.fail_fast = true,
            "--verbose" => self.verbose = true,
            "--strict-digests" => self.strict_digests = true,
            "--json" => self.json_output = true,
            _ => return false,
        }
        true
    }

    fn try_parse_path_flag(
        &mut self,
        flag: &str,
        args: &[OsString],
        index: usize,
    ) -> Result<bool, String> {
        let (slot, missing_msg): (&mut Option<PathBuf>, &str) = match flag {
            "--shard-timings" => (
                &mut self.shard_timings,
                "Missing snapshot path for --shard-timings",
            ),
            "--rerun-failed" => (
                &mut self.rerun_failed,
                "Missing snapshot path for --rerun-failed",
            ),
            "--artifact-store" => (
                &mut self.artifact_store,
                "Missing directory path for --artifact-store",
            ),
            "--workspace-root" => (
                &mut self.workspace_root,
                "Missing directory path for --workspace-root",
            ),
            "--lockfile" => (&mut self.lockfile_path, "Missing path for --lockfile"),
            "--history-db" => (&mut self.history_db, "Missing path for --history-db"),
            "--vault" => (&mut self.vault_path, "Missing path for --vault"),
            "--event-file" => (&mut self.event_file, "Missing path for --event-file"),
            "--report-dir" => (&mut self.root, "Missing path for --report-dir"),
            "--output-dir" => (&mut self.flat_dir, "Missing path for --output-dir"),
            "--junit" => (&mut self.junit_path, "Missing path for --junit"),
            _ => return Ok(false),
        };
        let value = args.get(index + 1).ok_or_else(|| missing_msg.to_owned())?;
        *slot = Some(PathBuf::from(value));
        Ok(true)
    }

    fn try_parse_value_flag(
        &mut self,
        flag: &str,
        args: &[OsString],
        index: usize,
    ) -> Result<bool, String> {
        match flag {
            "--ui" => {
                let raw = next_str(
                    args,
                    index,
                    "Missing value for --ui (expected terminal, browser, or both)",
                )?;
                self.ui = UiMode::parse(raw)?;
            }
            "--workers" => {
                let raw = next_str(args, index, "Missing integer value for --workers")?;
                let parsed: u16 = raw
                    .parse()
                    .map_err(|_| format!("Invalid --workers value: {raw:?}"))?;
                if parsed == 0 {
                    return Err("--workers must be at least 1".to_owned());
                }
                self.workers = Some(parsed);
            }
            "--shard" => {
                let raw = next_str(args, index, "Missing <index>/<total> for --shard")?;
                self.shard = Some(ShardSpec::parse(raw).map_err(|error| error.to_string())?);
            }
            "--shard-strategy" => {
                let raw = next_str(
                    args,
                    index,
                    "Missing strategy for --shard-strategy (round-robin, hash, duration)",
                )?;
                self.shard_strategy =
                    ShardStrategy::parse(raw).map_err(|error| error.to_string())?;
            }
            "--changed-since" => {
                let raw = next_str(args, index, "Missing Git ref after --changed-since")?;
                validate_git_ref(raw)?;
                self.changed_since = Some(raw.to_owned());
            }
            "--var" => self.parse_var(args, index)?,
            "--event" => self.parse_event_kv(args, index)?,
            "--trigger" => self.parse_trigger(args, index)?,
            "--grace-ms" => {
                self.grace = parse_bounded_ms(args, index, "--grace-ms", MAX_GRACE_MS)?;
            }
            "--shutdown-grace-ms" => {
                self.shutdown_grace =
                    parse_bounded_ms(args, index, "--shutdown-grace-ms", MAX_SHUTDOWN_GRACE_MS)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn parse_var(&mut self, args: &[OsString], index: usize) -> Result<(), String> {
        let raw = next_str(args, index, "Missing KEY=VALUE after --var")?;
        let Some((key, value)) = raw.split_once('=') else {
            return Err(format!("Invalid --var {raw:?}; expected KEY=VALUE"));
        };
        if key.is_empty() {
            return Err("Empty variable name in --var".to_owned());
        }
        self.vars.insert(key.to_owned(), value.to_owned());
        Ok(())
    }

    fn parse_event_kv(&mut self, args: &[OsString], index: usize) -> Result<(), String> {
        let raw = next_str(args, index, "Missing KEY=VALUE after --event")?;
        let Some((key, value)) = raw.split_once('=') else {
            return Err(format!("Invalid --event {raw:?}; expected KEY=VALUE"));
        };
        validate_event_kv(key, value)?;
        if self.event.len() >= MAX_EVENT_FIELDS && !self.event.contains_key(key) {
            return Err(format!(
                "--event exceeds maximum of {MAX_EVENT_FIELDS} fields"
            ));
        }
        self.event.insert(key.to_owned(), value.to_owned());
        Ok(())
    }

    fn parse_trigger(&mut self, args: &[OsString], index: usize) -> Result<(), String> {
        let raw = next_str(args, index, "Missing name for --trigger")?;
        if raw.is_empty()
            || raw.len() > 64
            || !raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(format!("Invalid --trigger value {raw:?}"));
        }
        self.trigger_name = raw.to_owned();
        Ok(())
    }

    fn finalize(self) -> Result<ExecCommand, String> {
        let output = match (self.root, self.flat_dir) {
            (Some(_), Some(_)) => {
                return Err(
                    "--report-dir and --output-dir are mutually exclusive; specify only one"
                        .to_owned(),
                );
            }
            (None, Some(dir)) => OutputTarget::FlatDir(dir),
            (Some(dir), None) => OutputTarget::ReportRoot(dir),
            (None, None) => OutputTarget::ReportRoot(report_root()),
        };

        let Some(workflow_path) = self.workflow_path else {
            return Err(
                "Missing workflow file path. Usage: kat0-pipeline exec [OPTIONS] <kat0-pipeline.toml|workflow.json>"
                    .to_owned(),
            );
        };

        Ok(ExecCommand {
            ui: self.ui,
            write_html: self.write_html,
            no_open: self.no_open,
            fail_fast: self.fail_fast,
            workers: self.workers,
            shard: self.shard,
            shard_strategy: self.shard_strategy,
            shard_timings: self.shard_timings,
            rerun_failed: self.rerun_failed,
            changed_since: self.changed_since,
            strict_digests: self.strict_digests,
            json_output: self.json_output,
            artifact_store: self.artifact_store,
            workspace_root: self.workspace_root,
            lockfile_path: self.lockfile_path,
            history_db: self.history_db,
            vault_path: self.vault_path,
            vars: self.vars,
            event: self.event,
            event_file: self.event_file,
            trigger_name: self.trigger_name,
            verbose: self.verbose,
            grace: self.grace,
            shutdown_grace: self.shutdown_grace,
            output,
            junit_path: self.junit_path,
            workflow_path,
        })
    }
}

fn next_str<'a>(args: &'a [OsString], index: usize, missing_msg: &str) -> Result<&'a str, String> {
    args.get(index + 1)
        .and_then(|value| value.to_str())
        .ok_or_else(|| missing_msg.to_owned())
}

fn parse_bounded_ms(
    args: &[OsString],
    index: usize,
    flag: &str,
    max_ms: u64,
) -> Result<Duration, String> {
    let raw = args
        .get(index + 1)
        .and_then(|value| value.to_str())
        .ok_or_else(|| format!("Missing integer value for {flag}"))?;
    let ms: u64 = raw
        .parse()
        .map_err(|_| format!("Invalid {flag} value: {raw:?}"))?;
    if ms > max_ms {
        return Err(format!("{flag} must be at most {max_ms} ms (got {ms})"));
    }
    Ok(Duration::from_millis(ms))
}

pub(super) fn parse(args: &[OsString]) -> Result<ParsedExec, String> {
    let mut state = ExecParseState::new();
    let mut index = 0;

    while let Some(flag) = args.get(index) {
        if let Some(flag_str) = flag.to_str() {
            if matches!(flag_str, "-h" | "--help") {
                return Ok(ParsedExec::Help);
            }
            if state.try_parse_toggle(flag_str) {
                index += 1;
                continue;
            }
            if state.try_parse_path_flag(flag_str, args, index)?
                || state.try_parse_value_flag(flag_str, args, index)?
            {
                index += 2;
                continue;
            }
            if flag_str.starts_with('-') {
                return Err(format!("Unrecognized option for `exec`: {flag_str}"));
            }
        }
        if state.workflow_path.is_some() {
            return Err(format!(
                "Unexpected extra positional argument for `exec`: {}",
                PathBuf::from(flag).display()
            ));
        }
        state.workflow_path = Some(PathBuf::from(flag));
        index += 1;
    }

    Ok(ParsedExec::Command(Box::new(state.finalize()?)))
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
