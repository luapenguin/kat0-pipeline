// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

use std::{
    ffi::OsString, net::SocketAddr, path::PathBuf, process::ExitCode, sync::Arc, time::Duration,
};

use kat0_pipeline_engine::SecretString;
use kat0_pipeline_hub::{HubConfig, HubState, HubTlsConfig, serve};
use tokio::net::TcpListener;

const VERSION_LINE: &str = concat!("kat0-pipeline-hub ", env!("CARGO_PKG_VERSION"));

const HELP: &str = "\
kat0-pipeline-hub — opt-in distributed control plane for kat0-pipeline runners

USAGE:
    kat0-pipeline-hub --artifact-store <DIR> [OPTIONS]
    kat0-pipeline-hub --version | --help

OPTIONS:
    --bind <ADDR:PORT>          HTTP/TLS listen address (default: 127.0.0.1:8844)
    --artifact-store <DIR>      Directory for the CAS artifact broker (required)
    --history-db <PATH>         Optional SQLite history DB to persist completed runs
    --vault <FILE>              Optional encrypted secrets vault for per-job secret brokering
    --tls-cert <PEM>            Server TLS certificate chain (PEM)
    --tls-key <PEM>             Server TLS private key (PEM)
    --tls-client-ca <PEM>       Client CA bundle enabling mandatory mutual TLS (mTLS)
    --lease-ttl-ms <MS>         Lease expiration TTL in ms (default: 30000)
    --heartbeat-ms <MS>         Recommended agent heartbeat interval in ms (default: 5000)
    --reaper-ms <MS>            Lease reaper interval in ms (default: 1000)
    --shutdown-grace-ms <MS>    Graceful shutdown timeout in ms (default: 15000)
    -h, --help                  Print help information
    -V, --version               Print version

AUTHENTICATION ENVIRONMENT VARIABLES:
    KAT0_HUB_ADMIN_TOKEN        Bearer token required for admin APIs (/v1/runs, /v1/agents)
    KAT0_HUB_REGISTRATION_TOKEN Registration token required for /v1/agents/register (optional if mTLS is active)";

enum ParsedCli {
    Print(&'static str),
    Run(Box<CliArgs>),
}

struct CliArgs {
    config: HubConfig,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    tls_client_ca: Option<PathBuf>,
}

fn parse_args(args: &[OsString]) -> Result<ParsedCli, String> {
    if args.is_empty() {
        return Err(HELP.to_owned());
    }
    let mut artifact_store: Option<PathBuf> = None;
    let mut bind: Option<SocketAddr> = None;
    let mut history_db: Option<PathBuf> = None;
    let mut vault_path: Option<PathBuf> = None;
    let mut tls_cert: Option<PathBuf> = None;
    let mut tls_key: Option<PathBuf> = None;
    let mut tls_client_ca: Option<PathBuf> = None;
    let mut lease_ttl_ms: Option<u64> = None;
    let mut heartbeat_ms: Option<u64> = None;
    let mut reaper_ms: Option<u64> = None;
    let mut shutdown_grace_ms: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("-h" | "--help") => return Ok(ParsedCli::Print(HELP)),
            Some("-V" | "--version") => return Ok(ParsedCli::Print(VERSION_LINE)),
            Some("--artifact-store") => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "Missing path after --artifact-store".to_owned())?;
                artifact_store = Some(PathBuf::from(value));
                i += 2;
            }
            Some("--bind") => {
                let raw = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing ADDR:PORT after --bind".to_owned())?;
                bind = Some(
                    raw.parse::<SocketAddr>()
                        .map_err(|_| format!("Invalid --bind address {raw:?}"))?,
                );
                i += 2;
            }
            Some("--history-db") => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "Missing path after --history-db".to_owned())?;
                history_db = Some(PathBuf::from(value));
                i += 2;
            }
            Some("--vault") => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "Missing path after --vault".to_owned())?;
                vault_path = Some(PathBuf::from(value));
                i += 2;
            }
            Some("--tls-cert") => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "Missing path after --tls-cert".to_owned())?;
                tls_cert = Some(PathBuf::from(value));
                i += 2;
            }
            Some("--tls-key") => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "Missing path after --tls-key".to_owned())?;
                tls_key = Some(PathBuf::from(value));
                i += 2;
            }
            Some("--tls-client-ca") => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "Missing path after --tls-client-ca".to_owned())?;
                tls_client_ca = Some(PathBuf::from(value));
                i += 2;
            }
            Some("--lease-ttl-ms") => {
                let raw = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing integer after --lease-ttl-ms".to_owned())?;
                lease_ttl_ms = Some(
                    raw.parse()
                        .map_err(|_| format!("Invalid --lease-ttl-ms {raw:?}"))?,
                );
                i += 2;
            }
            Some("--heartbeat-ms") => {
                let raw = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing integer after --heartbeat-ms".to_owned())?;
                heartbeat_ms = Some(
                    raw.parse()
                        .map_err(|_| format!("Invalid --heartbeat-ms {raw:?}"))?,
                );
                i += 2;
            }
            Some("--reaper-ms") => {
                let raw = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing integer after --reaper-ms".to_owned())?;
                reaper_ms = Some(
                    raw.parse()
                        .map_err(|_| format!("Invalid --reaper-ms {raw:?}"))?,
                );
                i += 2;
            }
            Some("--shutdown-grace-ms") => {
                let raw = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing integer after --shutdown-grace-ms".to_owned())?;
                shutdown_grace_ms = Some(
                    raw.parse()
                        .map_err(|_| format!("Invalid --shutdown-grace-ms {raw:?}"))?,
                );
                i += 2;
            }
            Some(other) => return Err(format!("Unknown argument {other:?}.\n\n{HELP}")),
            None => return Err(format!("Non-UTF-8 argument.\n\n{HELP}")),
        }
    }

    let Some(artifact_store) = artifact_store else {
        return Err("Missing required --artifact-store <DIR>".to_owned());
    };
    if tls_cert.is_some() != tls_key.is_some() {
        return Err("--tls-cert and --tls-key must be supplied together".to_owned());
    }
    if tls_client_ca.is_some() && tls_cert.is_none() {
        return Err("--tls-client-ca requires --tls-cert and --tls-key".to_owned());
    }

    let mut config = HubConfig::new(artifact_store);
    if let Some(addr) = bind {
        config.bind = addr;
    }
    config.history_db = history_db;
    config.vault_path = vault_path;
    if let Some(v) = lease_ttl_ms {
        config.coordinator.lease_ttl_ms = v;
    }
    if let Some(v) = heartbeat_ms {
        config.coordinator.heartbeat_interval_ms = v;
    }
    if let Some(v) = reaper_ms {
        config.reaper_interval = Duration::from_millis(v.max(50));
    }
    if let Some(v) = shutdown_grace_ms {
        config.shutdown_grace = Duration::from_millis(v.min(120_000));
    }
    if let Ok(tok) = std::env::var("KAT0_HUB_ADMIN_TOKEN")
        && !tok.is_empty()
    {
        config.admin_token = Some(SecretString::new(tok));
    }
    if let Ok(tok) = std::env::var("KAT0_HUB_REGISTRATION_TOKEN")
        && !tok.is_empty()
    {
        config.registration_tokens.push(SecretString::new(tok));
    }

    Ok(ParsedCli::Run(Box::new(CliArgs {
        config,
        tls_cert,
        tls_key,
        tls_client_ca,
    })))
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
    let mut parsed = match parse_args(&args)? {
        ParsedCli::Print(text) => {
            println!("{text}");
            return Ok(());
        }
        ParsedCli::Run(cli) => *cli,
    };

    let acceptor = match (&parsed.tls_cert, &parsed.tls_key) {
        (Some(cert), Some(key)) => {
            let tls_cfg = HubTlsConfig::from_files(cert, key, parsed.tls_client_ca.as_deref())?;
            let acceptor = tls_cfg.build_acceptor()?;
            parsed.config.tls = Some(tls_cfg);
            Some(acceptor)
        }
        _ => None,
    };

    let bind_addr = parsed.config.bind;
    let scheme = if acceptor.is_some() { "https" } else { "http" };
    let state = Arc::new(HubState::from_config(parsed.config)?);

    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    println!("kat0-pipeline-hub listening on {scheme}://{local_addr}");
    serve(listener, state, acceptor, wait_shutdown_signal()).await?;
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
    fn parses_hub_cli_flags_and_validates_tls_pairing() {
        let ParsedCli::Run(cli) = parse_args(&os(&[
            "--artifact-store",
            "/tmp/cas",
            "--bind",
            "127.0.0.1:9944",
            "--lease-ttl-ms",
            "5000",
        ]))
        .unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(cli.config.bind, "127.0.0.1:9944".parse().unwrap());
        assert_eq!(cli.config.coordinator.lease_ttl_ms, 5_000);

        assert!(parse_args(&os(&["--bind", "127.0.0.1:8844"])).is_err());
        assert!(
            parse_args(&os(&[
                "--artifact-store",
                "/tmp/cas",
                "--tls-cert",
                "c.pem"
            ]))
            .is_err()
        );
        assert!(
            parse_args(&os(&[
                "--artifact-store",
                "/tmp/cas",
                "--tls-client-ca",
                "ca.pem"
            ]))
            .is_err()
        );
    }
}
