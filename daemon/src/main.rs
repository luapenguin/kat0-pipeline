// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

use std::{
    ffi::OsString, net::SocketAddr, path::PathBuf, process::ExitCode, sync::Arc, time::Duration,
};

use kat0_pipeline_daemon::{CliRunDispatcher, DaemonConfig, DaemonState, RunQueue, serve};
use kat0_pipeline_protocol::limits::MAX_QUEUED_RUNS;
use kat0_pipeline_store::HistoryStore;
use tokio::net::TcpListener;

const VERSION_LINE: &str = concat!("kat0-pipeline-daemon ", env!("CARGO_PKG_VERSION"));

const HELP: &str = "\
kat0-pipeline-daemon — opt-in cron scheduler and signed webhook ingestion service

USAGE:
    kat0-pipeline-daemon --workflow <FILE> [--workflow <FILE>...] --history-db <PATH> [OPTIONS]
    kat0-pipeline-daemon --version | --help

OPTIONS:
    --workflow <FILE>           Declarative workflow TOML/JSON file to manage (repeatable, required)
    --history-db <PATH>         SQLite history/state database path (required)
    --bind <ADDR:PORT>          HTTP listen address (default: 127.0.0.1:8787)
    --cli-bin <PATH>            Path to `kat0-pipeline` executable (default: kat0-pipeline)
    --vault <FILE>              Encrypted local secrets vault forwarded to `kat0-pipeline exec`
    --report-dir <DIR>          Report root directory forwarded to `kat0-pipeline exec`
    --max-queued <N>            Maximum queued runs for backpressure (1..=64, default: 64)
    --max-concurrent <N>        Maximum concurrent workflow runs (1..=32, default: 2)
    --rate-limit <N>            Per-source webhook requests allowed per minute (default: 60)
    --replay-ttl-secs <SECS>    Webhook delivery anti-replay retention TTL (default: 3600)
    --skew-secs <SECS>          Generic webhook timestamp skew window (default: 300)
    --cron-poll-secs <SECS>     Cron evaluation polling interval in seconds (default: 10)
    --shutdown-grace-ms <MS>    Graceful shutdown drain timeout in ms (default: 15000)
    -h, --help                  Print help information
    -V, --version               Print version

WEBHOOK SECRETS (explicit opt-in; endpoints reject with 403 if unconfigured):
    KAT0_GITHUB_WEBHOOK_SECRET  Default HMAC-SHA256 secret for POST /webhooks/github
    KAT0_GITLAB_WEBHOOK_TOKEN   Default secret token for POST /webhooks/gitlab
    KAT0_GENERIC_WEBHOOK_SECRET Default HMAC-SHA256 secret for POST /webhooks/generic
    (Or declare `secret_env = \"MY_SECRET\"` on individual `triggers.webhooks` rules.)";

enum ParsedCli {
    Print(&'static str),
    Run(Box<DaemonConfig>),
}

fn parse_args(args: &[OsString]) -> Result<ParsedCli, String> {
    if args.is_empty() {
        return Err(HELP.to_owned());
    }
    let mut workflows = Vec::new();
    let mut history_db: Option<PathBuf> = None;
    let mut bind: Option<SocketAddr> = None;
    let mut cli_bin: Option<PathBuf> = None;
    let mut vault_path: Option<PathBuf> = None;
    let mut report_root: Option<PathBuf> = None;
    let mut max_queued: Option<usize> = None;
    let mut max_concurrent: Option<usize> = None;
    let mut rate_limit: Option<u32> = None;
    let mut replay_ttl: Option<u64> = None;
    let mut skew_secs: Option<u64> = None;
    let mut cron_poll_secs: Option<u64> = None;
    let mut shutdown_grace_ms: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("-h" | "--help") => return Ok(ParsedCli::Print(HELP)),
            Some("-V" | "--version") => return Ok(ParsedCli::Print(VERSION_LINE)),
            Some("--workflow") => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "Missing path after --workflow".to_owned())?;
                workflows.push(PathBuf::from(value));
                i += 2;
            }
            Some("--history-db") => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "Missing path after --history-db".to_owned())?;
                history_db = Some(PathBuf::from(value));
                i += 2;
            }
            Some("--bind") => {
                let raw = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing ADDR:PORT after --bind".to_owned())?;
                bind = Some(
                    raw.parse::<SocketAddr>()
                        .map_err(|_| format!("Invalid --bind socket address {raw:?}"))?,
                );
                i += 2;
            }
            Some("--cli-bin") => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "Missing path after --cli-bin".to_owned())?;
                cli_bin = Some(PathBuf::from(value));
                i += 2;
            }
            Some("--vault") => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "Missing path after --vault".to_owned())?;
                vault_path = Some(PathBuf::from(value));
                i += 2;
            }
            Some("--report-dir") => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "Missing path after --report-dir".to_owned())?;
                report_root = Some(PathBuf::from(value));
                i += 2;
            }
            Some("--max-queued") => {
                let raw = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing integer after --max-queued".to_owned())?;
                let n: usize = raw
                    .parse()
                    .map_err(|_| format!("Invalid --max-queued value {raw:?}"))?;
                if n == 0 || n > MAX_QUEUED_RUNS {
                    return Err(format!("--max-queued must be within 1..={MAX_QUEUED_RUNS}"));
                }
                max_queued = Some(n);
                i += 2;
            }
            Some("--max-concurrent") => {
                let raw = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing integer after --max-concurrent".to_owned())?;
                let n: usize = raw
                    .parse()
                    .map_err(|_| format!("Invalid --max-concurrent value {raw:?}"))?;
                max_concurrent = Some(n);
                i += 2;
            }
            Some("--rate-limit") => {
                let raw = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing integer after --rate-limit".to_owned())?;
                let n: u32 = raw
                    .parse()
                    .map_err(|_| format!("Invalid --rate-limit value {raw:?}"))?;
                rate_limit = Some(n);
                i += 2;
            }
            Some("--replay-ttl-secs") => {
                let raw = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing integer after --replay-ttl-secs".to_owned())?;
                let n: u64 = raw
                    .parse()
                    .map_err(|_| format!("Invalid --replay-ttl-secs value {raw:?}"))?;
                replay_ttl = Some(n);
                i += 2;
            }
            Some("--skew-secs") => {
                let raw = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing integer after --skew-secs".to_owned())?;
                let n: u64 = raw
                    .parse()
                    .map_err(|_| format!("Invalid --skew-secs value {raw:?}"))?;
                skew_secs = Some(n);
                i += 2;
            }
            Some("--cron-poll-secs") => {
                let raw = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing integer after --cron-poll-secs".to_owned())?;
                let n: u64 = raw
                    .parse()
                    .map_err(|_| format!("Invalid --cron-poll-secs value {raw:?}"))?;
                if n == 0 || n > 3_600 {
                    return Err("--cron-poll-secs must be within 1..=3600".to_owned());
                }
                cron_poll_secs = Some(n);
                i += 2;
            }
            Some("--shutdown-grace-ms") => {
                let raw = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing integer after --shutdown-grace-ms".to_owned())?;
                let n: u64 = raw
                    .parse()
                    .map_err(|_| format!("Invalid --shutdown-grace-ms value {raw:?}"))?;
                if n > 120_000 {
                    return Err("--shutdown-grace-ms must be at most 120000".to_owned());
                }
                shutdown_grace_ms = Some(n);
                i += 2;
            }
            Some(other) => {
                return Err(format!("Unknown argument {other:?}.\n\n{HELP}"));
            }
            None => {
                return Err(format!("Non-UTF-8 argument.\n\n{HELP}"));
            }
        }
    }

    let Some(history_db) = history_db else {
        return Err("Missing required --history-db <PATH>".to_owned());
    };
    let mut cfg = DaemonConfig::new(workflows, history_db);
    if let Some(v) = bind {
        cfg.bind = v;
    }
    if let Some(v) = cli_bin {
        cfg.cli_bin = v;
    }
    cfg.vault_path = vault_path;
    cfg.report_root = report_root;
    if let Some(v) = max_queued {
        cfg.max_queued_runs = v;
    }
    if let Some(v) = max_concurrent {
        cfg.max_concurrent_runs = v;
    }
    if let Some(v) = rate_limit {
        cfg.rate_limit_per_minute = v;
    }
    if let Some(v) = replay_ttl {
        cfg.webhook_replay_ttl_secs = v;
    }
    if let Some(v) = skew_secs {
        cfg.webhook_max_skew_secs = v;
    }
    if let Some(v) = cron_poll_secs {
        cfg.cron_poll_interval = Duration::from_secs(v);
    }
    if let Some(v) = shutdown_grace_ms {
        cfg.shutdown_grace = Duration::from_millis(v);
    }
    cfg.validate().map_err(|err| err.to_string())?;
    Ok(ParsedCli::Run(Box::new(cfg)))
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        match sigterm.as_mut() {
            Some(term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            None => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let cfg = match parse_args(&args)? {
        ParsedCli::Print(text) => {
            println!("{text}");
            return Ok(());
        }
        ParsedCli::Run(cfg) => *cfg,
    };

    let workflows = cfg.load_workflows()?;
    let history = HistoryStore::open(&cfg.history_db)?;
    let dispatcher = Arc::new(CliRunDispatcher {
        cli_bin: cfg.cli_bin.clone(),
        history_db: cfg.history_db.clone(),
        vault_path: cfg.vault_path.clone(),
        report_root: cfg.report_root.clone(),
        shutdown_grace: cfg.shutdown_grace,
    });
    let queue = Arc::new(RunQueue::start(
        cfg.max_queued_runs,
        cfg.max_concurrent_runs,
        dispatcher,
    ));
    let bind_addr = cfg.bind;
    let state = Arc::new(DaemonState::new(cfg, workflows, history, queue));

    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    println!(
        "kat0-pipeline-daemon listening on http://{local_addr} ({} workflow(s) loaded)",
        state.workflows.len()
    );
    serve(listener, state, wait_shutdown_signal()).await?;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_daemon_cli_flags_and_validates_bounds() {
        let ParsedCli::Run(cfg) = parse_args(&os(&[
            "--workflow",
            "ci.toml",
            "--history-db",
            ".kat0/history.db",
            "--bind",
            "127.0.0.1:9000",
            "--max-queued",
            "16",
            "--max-concurrent",
            "4",
            "--rate-limit",
            "30",
        ]))
        .unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(cfg.workflows, vec![PathBuf::from("ci.toml")]);
        assert_eq!(cfg.bind, "127.0.0.1:9000".parse().unwrap());
        assert_eq!(cfg.max_queued_runs, 16);
        assert_eq!(cfg.max_concurrent_runs, 4);
        assert_eq!(cfg.rate_limit_per_minute, 30);

        assert!(parse_args(&os(&["--history-db", "h.db"])).is_err());
        assert!(parse_args(&os(&["--workflow", "ci.toml"])).is_err());
        assert!(
            parse_args(&os(&[
                "--workflow",
                "ci.toml",
                "--history-db",
                "h.db",
                "--max-queued",
                "0"
            ]))
            .is_err()
        );
    }
}
