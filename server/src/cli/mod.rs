// SPDX-License-Identifier: AGPL-3.0-only

use std::{ffi::OsString, path::Path};

use crate::RunResult;

mod check;
mod exec;
mod export;
mod export_ci;
mod export_common;
mod export_release;
mod history;
mod ingest;
mod init;
mod live;
mod merge;
pub(crate) mod output;
mod preview;
mod publication;
mod run;
mod stats;
mod vault;
mod watch;

const VERSION_LINE: &str = concat!(
    "kat0-pipeline ",
    env!("CARGO_PKG_VERSION"),
    " (protocol v2/v3)"
);

const MAIN_HELP: &str = "\
kat0-pipeline — live terminal/browser pipeline runner and standalone HTML report generator

USAGE:
    kat0-pipeline <COMMAND> [OPTIONS]
    kat0-pipeline --version | --help

COMMANDS:
    init      Generate a starter kat0-pipeline.toml workflow from a built-in template
    check     Validate a workflow (DAG, lockfile SHA-256, digests) and lint cross-platform portability
    output    Write validated KEY=VALUE job outputs to KAT0_PIPELINE_OUTPUT without shell syntax
    export-ci      Generate or verify a thin GitHub Actions or GitLab CI wrapper synced with kat0-pipeline.toml
    export-release Generate or verify a hardened release workflow synced with release.toml and [ci.release]
    ingest    Translate external test reports (nextest, JUnit XML, pytest, vitest/jest) into NDJSON v3 or HTML
    run       Orchestrate a command over NDJSON v3 IPC and render live/offline progress
    exec      Execute a declarative TOML or JSON workflow DAG with matrix, sharding, conditions, and retries
    watch     Watch local paths with debounce and re-run a declarative workflow on changes
    merge     Merge multiple sharded v2 snapshot JSON files into a single snapshot, HTML report, and JUnit XML
    export    Export a validated v2 snapshot JSON file to CI formats (JUnit XML)
    history   List, inspect, diff, and prune persisted SQLite run history
    stats     Compute historical flaky test scores across recent runs
    vault     Manage encrypted local secrets (ChaCha20-Poly1305)
    sample    Generate a standalone offline sample HTML report (no tests executed)
    import    Import a finished v2 JSON snapshot into a standalone HTML report
    serve     Serve a v2 snapshot JSON file on loopback with SSE live updates

OPTIONS:
    -h, --help       Print help information (also works after any subcommand)
    -V, --version    Print version and supported protocol versions";

const SAMPLE_HELP: &str = "\
USAGE:
    kat0-pipeline sample

Generates a standalone offline HTML report from the bundled sample fixture without
executing any jobs or making network requests.";

const IMPORT_HELP: &str = "\
USAGE:
    kat0-pipeline import <FILE>

Validates a finished v2 JSON snapshot file and writes a standalone offline HTML report.";

const SERVE_HELP: &str = "\
USAGE:
    kat0-pipeline serve <FILE>

Validates a v2 snapshot JSON file, serves the interactive panel over loopback HTTP/SSE,
prints the origin URL to stdout, and shuts down cleanly on stdin EOF.";

#[derive(Debug, PartialEq)]
enum Action {
    Print(&'static str),
    Init(init::InitCommand),
    Check(check::CheckCommand),
    Output(output::OutputCommand),
    ExportCi(Box<export_ci::ExportCiCommand>),
    ExportRelease(Box<export_release::ExportReleaseCommand>),
    Ingest(Box<ingest::IngestCommand>),
    Run(Box<run::RunCommand>),
    Exec(Box<exec::ExecCommand>),
    Watch(Box<watch::WatchCommand>),
    Merge(merge::MergeCommand),
    Export(export::ExportCommand),
    History(history::HistoryCommand),
    Stats(stats::StatsCommand),
    Vault(vault::VaultCommand),
    Sample,
    Import(OsString),
    Serve(OsString),
}

pub(crate) async fn dispatch() -> RunResult {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match parse(&args)? {
        Action::Print(text) => {
            println!("{text}");
            Ok(())
        }
        Action::Init(command) => init::execute(command).await,
        Action::Check(command) => check::execute(command).await,
        Action::Output(command) => output::execute(command).await,
        Action::ExportCi(command) => export_ci::execute(*command).await,
        Action::ExportRelease(command) => export_release::execute(*command).await,
        Action::Ingest(command) => ingest::execute(*command).await,
        Action::Run(command) => run::execute(*command).await,
        Action::Exec(command) => exec::execute(*command).await,
        Action::Watch(command) => watch::execute(*command).await,
        Action::Merge(command) => merge::execute(command).await,
        Action::Export(command) => export::execute(command).await,
        Action::History(command) => history::execute(command).await,
        Action::Stats(command) => stats::execute(command).await,
        Action::Vault(command) => vault::execute(command).await,
        Action::Sample => preview::report().await,
        Action::Import(path) => publication::import_report(Path::new(&path)).await,
        Action::Serve(path) => live::serve(Path::new(&path)).await,
    }
}

fn is_help(flag: &OsString) -> bool {
    matches!(flag.to_str(), Some("-h" | "--help"))
}

fn parse(args: &[OsString]) -> Result<Action, String> {
    match args {
        [] => Err(MAIN_HELP.to_owned()),
        [flag] if is_help(flag) || flag == "help" => Ok(Action::Print(MAIN_HELP)),
        [flag] if matches!(flag.to_str(), Some("-V" | "--version")) => {
            Ok(Action::Print(VERSION_LINE))
        }
        [cmd, rest @ ..] if cmd == "help" => match rest {
            [sub] if sub == "init" => Ok(Action::Print(init::HELP)),
            [sub] if sub == "check" => Ok(Action::Print(check::HELP)),
            [sub] if sub == "output" => Ok(Action::Print(output::HELP)),
            [sub] if sub == "export-ci" => Ok(Action::Print(export_ci::HELP)),
            [sub] if sub == "export-release" => Ok(Action::Print(export_release::HELP)),
            [sub] if sub == "ingest" => Ok(Action::Print(ingest::HELP)),
            [sub] if sub == "run" => Ok(Action::Print(run::HELP)),
            [sub] if sub == "exec" => Ok(Action::Print(exec::HELP)),
            [sub] if sub == "watch" => Ok(Action::Print(watch::HELP)),
            [sub] if sub == "merge" => Ok(Action::Print(merge::HELP)),
            [sub] if sub == "export" => Ok(Action::Print(export::HELP)),
            [sub] if sub == "history" => Ok(Action::Print(history::HELP)),
            [sub] if sub == "stats" => Ok(Action::Print(stats::HELP)),
            [sub] if sub == "vault" => Ok(Action::Print(vault::HELP)),
            [sub] if sub == "sample" => Ok(Action::Print(SAMPLE_HELP)),
            [sub] if sub == "import" => Ok(Action::Print(IMPORT_HELP)),
            [sub] if sub == "serve" => Ok(Action::Print(SERVE_HELP)),
            _ => Err(MAIN_HELP.to_owned()),
        },
        [cmd, rest @ ..] if cmd == "init" => match init::parse(rest)? {
            init::ParsedInit::Help => Ok(Action::Print(init::HELP)),
            init::ParsedInit::Command(parsed) => Ok(Action::Init(parsed)),
        },
        [cmd, rest @ ..] if cmd == "check" => match check::parse(rest)? {
            check::ParsedCheck::Help => Ok(Action::Print(check::HELP)),
            check::ParsedCheck::Command(parsed) => Ok(Action::Check(parsed)),
        },
        [cmd, rest @ ..] if cmd == "output" => match output::parse(rest)? {
            output::ParsedOutput::Help => Ok(Action::Print(output::HELP)),
            output::ParsedOutput::Command(parsed) => Ok(Action::Output(parsed)),
        },
        [cmd, rest @ ..] if cmd == "export-ci" => match export_ci::parse(rest)? {
            export_ci::ParsedExportCi::Help => Ok(Action::Print(export_ci::HELP)),
            export_ci::ParsedExportCi::Command(parsed) => Ok(Action::ExportCi(Box::new(parsed))),
        },
        [cmd, rest @ ..] if cmd == "export-release" => match export_release::parse(rest)? {
            export_release::ParsedExportRelease::Help => Ok(Action::Print(export_release::HELP)),
            export_release::ParsedExportRelease::Command(parsed) => {
                Ok(Action::ExportRelease(Box::new(parsed)))
            }
        },
        [cmd, rest @ ..] if cmd == "ingest" => match ingest::parse(rest)? {
            ingest::ParsedIngest::Help => Ok(Action::Print(ingest::HELP)),
            ingest::ParsedIngest::Command(parsed) => Ok(Action::Ingest(Box::new(parsed))),
        },
        [cmd, rest @ ..] if cmd == "run" => match run::parse(rest)? {
            run::ParsedRun::Help => Ok(Action::Print(run::HELP)),
            run::ParsedRun::Command(parsed) => Ok(Action::Run(Box::new(parsed))),
        },
        [cmd, rest @ ..] if cmd == "exec" => match exec::parse(rest)? {
            exec::ParsedExec::Help => Ok(Action::Print(exec::HELP)),
            exec::ParsedExec::Command(parsed) => Ok(Action::Exec(parsed)),
        },
        [cmd, rest @ ..] if cmd == "watch" => match watch::parse(rest)? {
            watch::ParsedWatch::Help => Ok(Action::Print(watch::HELP)),
            watch::ParsedWatch::Command(parsed) => Ok(Action::Watch(parsed)),
        },
        [cmd, rest @ ..] if cmd == "merge" => match merge::parse(rest)? {
            merge::ParsedMerge::Help => Ok(Action::Print(merge::HELP)),
            merge::ParsedMerge::Command(parsed) => Ok(Action::Merge(parsed)),
        },
        [cmd, rest @ ..] if cmd == "export" => match export::parse(rest)? {
            export::ParsedExport::Help => Ok(Action::Print(export::HELP)),
            export::ParsedExport::Command(parsed) => Ok(Action::Export(parsed)),
        },
        [cmd, rest @ ..] if cmd == "history" => match history::parse(rest)? {
            history::ParsedHistory::Help => Ok(Action::Print(history::HELP)),
            history::ParsedHistory::Command(parsed) => Ok(Action::History(parsed)),
        },
        [cmd, rest @ ..] if cmd == "stats" => match stats::parse(rest)? {
            stats::ParsedStats::Help => Ok(Action::Print(stats::HELP)),
            stats::ParsedStats::Command(parsed) => Ok(Action::Stats(parsed)),
        },
        [cmd, rest @ ..] if cmd == "vault" => match vault::parse(rest)? {
            vault::ParsedVault::Help => Ok(Action::Print(vault::HELP)),
            vault::ParsedVault::Command(parsed) => Ok(Action::Vault(parsed)),
        },
        [cmd] if cmd == "sample" => Ok(Action::Sample),
        [cmd, flag] if cmd == "sample" && is_help(flag) => Ok(Action::Print(SAMPLE_HELP)),
        [cmd, flag] if cmd == "import" && is_help(flag) => Ok(Action::Print(IMPORT_HELP)),
        [cmd, path] if cmd == "import" => Ok(Action::Import(path.clone())),
        [cmd, flag] if cmd == "serve" && is_help(flag) => Ok(Action::Print(SERVE_HELP)),
        [cmd, path] if cmd == "serve" => Ok(Action::Serve(path.clone())),
        _ => Err(format!("Invalid arguments.\n\n{MAIN_HELP}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_version_help_and_subcommands() {
        assert_eq!(parse(&os(&["--version"])), Ok(Action::Print(VERSION_LINE)));
        assert_eq!(parse(&os(&["-V"])), Ok(Action::Print(VERSION_LINE)));
        assert_eq!(parse(&os(&["--help"])), Ok(Action::Print(MAIN_HELP)));
        assert_eq!(parse(&os(&["-h"])), Ok(Action::Print(MAIN_HELP)));
        assert_eq!(parse(&os(&["help", "init"])), Ok(Action::Print(init::HELP)));
        assert_eq!(
            parse(&os(&["init", "--help"])),
            Ok(Action::Print(init::HELP))
        );
        assert_eq!(
            parse(&os(&["help", "check"])),
            Ok(Action::Print(check::HELP))
        );
        assert_eq!(
            parse(&os(&["check", "--help"])),
            Ok(Action::Print(check::HELP))
        );
        assert_eq!(
            parse(&os(&["help", "output"])),
            Ok(Action::Print(output::HELP))
        );
        assert_eq!(
            parse(&os(&["output", "--help"])),
            Ok(Action::Print(output::HELP))
        );
        assert_eq!(
            parse(&os(&["help", "export-ci"])),
            Ok(Action::Print(export_ci::HELP))
        );
        assert_eq!(
            parse(&os(&["export-ci", "--help"])),
            Ok(Action::Print(export_ci::HELP))
        );
        assert_eq!(
            parse(&os(&["help", "export-release"])),
            Ok(Action::Print(export_release::HELP))
        );
        assert_eq!(
            parse(&os(&["export-release", "--help"])),
            Ok(Action::Print(export_release::HELP))
        );
        assert_eq!(
            parse(&os(&["help", "ingest"])),
            Ok(Action::Print(ingest::HELP))
        );
        assert_eq!(
            parse(&os(&["ingest", "--help"])),
            Ok(Action::Print(ingest::HELP))
        );
        assert_eq!(parse(&os(&["help", "run"])), Ok(Action::Print(run::HELP)));
        assert_eq!(parse(&os(&["run", "--help"])), Ok(Action::Print(run::HELP)));
        assert_eq!(
            parse(&os(&["help", "export"])),
            Ok(Action::Print(export::HELP))
        );
        assert_eq!(
            parse(&os(&["export", "--help"])),
            Ok(Action::Print(export::HELP))
        );
        assert_eq!(
            parse(&os(&["sample", "-h"])),
            Ok(Action::Print(SAMPLE_HELP))
        );
        assert_eq!(
            parse(&os(&["import", "--help"])),
            Ok(Action::Print(IMPORT_HELP))
        );
        assert_eq!(
            parse(&os(&["serve", "--help"])),
            Ok(Action::Print(SERVE_HELP))
        );
        assert_eq!(parse(&os(&["sample"])), Ok(Action::Sample));
        assert_eq!(
            parse(&os(&["import", "result.json"])),
            Ok(Action::Import(OsString::from("result.json")))
        );
        assert_eq!(
            parse(&os(&["serve", "snapshot.json"])),
            Ok(Action::Serve(OsString::from("snapshot.json")))
        );
    }

    #[test]
    fn rejects_removed_legacy_flags_and_missing_args() {
        assert!(parse(&os(&[])).is_err());
        assert!(parse(&os(&["--sample-report"])).is_err());
        assert!(parse(&os(&["--import-e2e", "a.json"])).is_err());
        assert!(parse(&os(&["--serve", "a.json"])).is_err());
        assert!(parse(&os(&["unknown"])).is_err());
    }
}
