// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

use std::{ffi::OsString, path::PathBuf, process::ExitCode, time::Duration};

use kat0_pipeline_agent::{AgentConfig, AgentTlsConfig, run_agent};
use kat0_pipeline_engine::SecretString;

const VERSION_LINE: &str = concat!("kat0-pipeline-agent ", env!("CARGO_PKG_VERSION"));

const HELP: &str = "\
kat0-pipeline-agent — opt-in outbound-only distributed runner worker for kat0-pipeline-hub

USAGE:
    kat0-pipeline-agent --hub <URL> --name <NAME> [--label <LABEL>...] [OPTIONS]
    kat0-pipeline-agent --version | --help

OPTIONS:
    --hub <URL>                 Hub base URL (https://host:port or http://host:port, required)
    --name <NAME>               Agent name (required)
    --label <LABEL>             Capability label advertised to hub (repeatable, e.g. linux, x86_64)
    --concurrency <N>           Maximum concurrent job leases (1..=32, default: 1)
    --ca-cert <PEM>             CA bundle trusting the hub TLS certificate (required for https://)
    --client-cert <PEM>         Client certificate chain for mutual TLS (mTLS)
    --client-key <PEM>          Client private key for mutual TLS (mTLS)
    --poll-ms <MS>              Idle poll interval in ms (50..=30000, default: 500)
    --shutdown-grace-ms <MS>    Graceful drain timeout on SIGINT/SIGTERM in ms (default: 10000)
    -h, --help                  Print help information
    -V, --version               Print version

ENVIRONMENT VARIABLES:
    KAT0_HUB_REGISTRATION_TOKEN Optional registration token exchanged for a rotatable agent token";

enum ParsedCli {
    Print(&'static str),
    Run(Box<CliArgs>),
}

struct CliArgs {
    config: AgentConfig,
    ca_cert: Option<PathBuf>,
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
}

fn parse_args(args: &[OsString]) -> Result<ParsedCli, String> {
    if args.is_empty() {
        return Err(HELP.to_owned());
    }
    let mut hub_url: Option<String> = None;
    let mut name: Option<String> = None;
    let mut labels = Vec::new();
    let mut concurrency: u16 = 1;
    let mut ca_cert: Option<PathBuf> = None;
    let mut client_cert: Option<PathBuf> = None;
    let mut client_key: Option<PathBuf> = None;
    let mut poll_ms: u64 = 500;
    let mut shutdown_grace_ms: u64 = 10_000;

    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("-h" | "--help") => return Ok(ParsedCli::Print(HELP)),
            Some("-V" | "--version") => return Ok(ParsedCli::Print(VERSION_LINE)),
            Some("--hub") => {
                let value = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing URL after --hub".to_owned())?;
                hub_url = Some(value.to_owned());
                i += 2;
            }
            Some("--name") => {
                let value = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing name after --name".to_owned())?;
                name = Some(value.to_owned());
                i += 2;
            }
            Some("--label") => {
                let value = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing label after --label".to_owned())?;
                labels.push(value.to_owned());
                i += 2;
            }
            Some("--concurrency") => {
                let raw = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing integer after --concurrency".to_owned())?;
                concurrency = raw
                    .parse()
                    .map_err(|_| format!("Invalid --concurrency {raw:?}"))?;
                i += 2;
            }
            Some("--ca-cert") => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "Missing path after --ca-cert".to_owned())?;
                ca_cert = Some(PathBuf::from(value));
                i += 2;
            }
            Some("--client-cert") => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "Missing path after --client-cert".to_owned())?;
                client_cert = Some(PathBuf::from(value));
                i += 2;
            }
            Some("--client-key") => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "Missing path after --client-key".to_owned())?;
                client_key = Some(PathBuf::from(value));
                i += 2;
            }
            Some("--poll-ms") => {
                let raw = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing integer after --poll-ms".to_owned())?;
                poll_ms = raw
                    .parse()
                    .map_err(|_| format!("Invalid --poll-ms {raw:?}"))?;
                if !(50..=30_000).contains(&poll_ms) {
                    return Err("--poll-ms must be within 50..=30000".to_owned());
                }
                i += 2;
            }
            Some("--shutdown-grace-ms") => {
                let raw = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing integer after --shutdown-grace-ms".to_owned())?;
                shutdown_grace_ms = raw
                    .parse()
                    .map_err(|_| format!("Invalid --shutdown-grace-ms {raw:?}"))?;
                if shutdown_grace_ms > 120_000 {
                    return Err("--shutdown-grace-ms must be at most 120000".to_owned());
                }
                i += 2;
            }
            Some(other) => return Err(format!("Unknown argument {other:?}.\n\n{HELP}")),
            None => return Err(format!("Non-UTF-8 argument.\n\n{HELP}")),
        }
    }

    let Some(hub_url) = hub_url else {
        return Err("Missing required --hub <URL>".to_owned());
    };
    let Some(name) = name else {
        return Err("Missing required --name <NAME>".to_owned());
    };
    if client_cert.is_some() != client_key.is_some() {
        return Err("--client-cert and --client-key must be supplied together".to_owned());
    }

    let mut config = AgentConfig::new(hub_url, name, labels);
    config.max_concurrency = concurrency;
    config.poll_interval = Duration::from_millis(poll_ms);
    config.shutdown_grace = Duration::from_millis(shutdown_grace_ms);
    if let Ok(tok) = std::env::var("KAT0_HUB_REGISTRATION_TOKEN")
        && !tok.is_empty()
    {
        config.registration_token = Some(SecretString::new(tok));
    }
    config.validate()?;

    Ok(ParsedCli::Run(Box::new(CliArgs {
        config,
        ca_cert,
        client_cert,
        client_key,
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

    if let Some(ca) = &parsed.ca_cert {
        let tls_cfg = AgentTlsConfig::from_files(
            ca,
            parsed.client_cert.as_deref(),
            parsed.client_key.as_deref(),
        )?;
        parsed.config.tls = Some(tls_cfg);
    }

    println!(
        "kat0-pipeline-agent {:?} connecting to {} (labels: {:?})",
        parsed.config.name, parsed.config.hub_url, parsed.config.labels
    );
    run_agent(parsed.config, wait_shutdown_signal()).await?;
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
    fn parses_agent_cli_flags_and_validates_mtls_pairing() {
        let ParsedCli::Run(cli) = parse_args(&os(&[
            "--hub",
            "https://127.0.0.1:8844",
            "--name",
            "worker-linux-1",
            "--label",
            "linux",
            "--label",
            "x86_64",
            "--concurrency",
            "2",
            "--ca-cert",
            "ca.pem",
            "--client-cert",
            "client.pem",
            "--client-key",
            "client.key",
        ]))
        .unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(cli.config.name, "worker-linux-1");
        assert_eq!(cli.config.labels, vec!["linux", "x86_64"]);
        assert_eq!(cli.config.max_concurrency, 2);
        assert!(cli.ca_cert.is_some());

        assert!(parse_args(&os(&["--name", "w1"])).is_err());
        assert!(
            parse_args(&os(&[
                "--hub",
                "https://127.0.0.1:8844",
                "--name",
                "w1",
                "--client-cert",
                "c.pem"
            ]))
            .is_err()
        );
    }
}
