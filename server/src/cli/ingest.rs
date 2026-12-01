// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    ffi::OsString,
    io::{self, Write as _},
    path::{Path, PathBuf},
};

use kat0_pipeline_engine::{
    DiagnosticContext, IngestFormat, IngestOptions, diagnose_failures, ingest_report_ndjson,
    ingest_report_with_diagnostics,
};
use kat0_pipeline_protocol::{limits::MAX_INGEST_BYTES, model::Status, v3::RunState};

use crate::{
    RunResult,
    bundle::Bundle,
    junit,
    prepare::{OutputTarget, prepare_output, validate_flat_output_dir},
    runner::write_snapshot_atomic,
};

use super::publication::report_root;

pub(super) const HELP: &str = "\
USAGE:
    kat0-pipeline ingest --format <FORMAT> [OPTIONS] <REPORT_FILE>

Translates an external test runner report into NDJSON v3 events (Job -> Case -> Step)
or publishes a standalone offline HTML report, snapshot.json, and optional JUnit XML.

FORMATS:
    nextest | libtest    cargo-nextest / cargo test --format json output
    junit                JUnit XML 1.0 report
    pytest               pytest-json-report JSON output
    vitest | jest        vitest --reporter=json / jest --json output

OPTIONS:
    --format <FORMAT>    Input report format (required)
    --title <TITLE>      Pipeline title for the generated run
    --job-id <ID>        Default job identifier for flat reports (default: tests)
    --job-title <TITLE>  Default job title for flat reports (default: Test Suite)
    --stdout             Emit NDJSON v3 event lines directly to stdout (no HTML/snapshot files)
    --ndjson <FILE>      Atomically write NDJSON v3 event lines to <FILE> (refuses overwriting)
    --report-dir <DIR>   Root directory where run-*/ artifacts are created
    --output-dir <DIR>   Write index.html and snapshot.json directly into <DIR> (must be empty/new)
    --no-html            Skip standalone HTML report generation (still writes snapshot.json)
    --junit <FILE>       Also export results as JUnit XML to <FILE> (refuses overwriting)
    -h, --help           Print help information";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ParsedIngest {
    Help,
    Command(IngestCommand),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum IngestDestination {
    StdoutNdjson,
    FileNdjson(PathBuf),
    Report {
        output: OutputTarget,
        write_html: bool,
        junit_path: Option<PathBuf>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct IngestCommand {
    pub(super) format: IngestFormat,
    pub(super) input_path: PathBuf,
    pub(super) options: IngestOptions,
    pub(super) destination: IngestDestination,
}

pub(super) fn parse(args: &[OsString]) -> Result<ParsedIngest, String> {
    let mut format: Option<IngestFormat> = None;
    let mut input_path: Option<PathBuf> = None;
    let mut options = IngestOptions::default();
    let mut stdout_ndjson = false;
    let mut ndjson_file: Option<PathBuf> = None;
    let mut root: Option<PathBuf> = None;
    let mut flat_dir: Option<PathBuf> = None;
    let mut write_html = true;
    let mut junit_path: Option<PathBuf> = None;
    let mut index = 0usize;

    while index < args.len() {
        let arg = &args[index];
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(ParsedIngest::Help),
            Some("--format") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| "Missing format name after --format".to_owned())?;
                format = Some(IngestFormat::parse(raw).map_err(|err| err.to_string())?);
                index += 2;
            }
            Some("--title") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| "Missing title after --title".to_owned())?;
                options.pipeline_title = raw.to_owned();
                index += 2;
            }
            Some("--job-id") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| "Missing identifier after --job-id".to_owned())?;
                options.default_job_id = raw.to_owned();
                index += 2;
            }
            Some("--job-title") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| "Missing title after --job-title".to_owned())?;
                options.default_job_title = raw.to_owned();
                index += 2;
            }
            Some("--stdout") => {
                stdout_ndjson = true;
                index += 1;
            }
            Some("--ndjson") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing file path after --ndjson".to_owned())?;
                ndjson_file = Some(PathBuf::from(value));
                index += 2;
            }
            Some("--report-dir") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing path after --report-dir".to_owned())?;
                root = Some(PathBuf::from(value));
                index += 2;
            }
            Some("--output-dir") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing path after --output-dir".to_owned())?;
                flat_dir = Some(PathBuf::from(value));
                index += 2;
            }
            Some("--no-html") => {
                write_html = false;
                index += 1;
            }
            Some("--junit") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing path after --junit".to_owned())?;
                junit_path = Some(PathBuf::from(value));
                index += 2;
            }
            Some(other) if other.starts_with('-') => {
                return Err(format!("Unrecognized option for `ingest`: {other}"));
            }
            _ => {
                if input_path.is_some() {
                    return Err("Unexpected extra positional argument for `ingest`".to_owned());
                }
                input_path = Some(PathBuf::from(arg));
                index += 1;
            }
        }
    }

    let Some(format) = format else {
        return Err(format!("Missing required --format <FORMAT>.\n\n{HELP}"));
    };
    let Some(input_path) = input_path else {
        return Err(format!("Missing required <REPORT_FILE>.\n\n{HELP}"));
    };
    if stdout_ndjson && ndjson_file.is_some() {
        return Err("--stdout and --ndjson are mutually exclusive".to_owned());
    }
    if (stdout_ndjson || ndjson_file.is_some())
        && (root.is_some() || flat_dir.is_some() || junit_path.is_some() || !write_html)
    {
        return Err(
            "--stdout/--ndjson cannot be combined with report publication flags (--report-dir, --output-dir, --no-html, --junit)"
                .to_owned(),
        );
    }

    let destination = if stdout_ndjson {
        IngestDestination::StdoutNdjson
    } else if let Some(path) = ndjson_file {
        IngestDestination::FileNdjson(path)
    } else {
        let output = match (root, flat_dir) {
            (Some(_), Some(_)) => {
                return Err("--report-dir and --output-dir are mutually exclusive".to_owned());
            }
            (None, Some(dir)) => OutputTarget::FlatDir(dir),
            (Some(dir), None) => OutputTarget::ReportRoot(dir),
            (None, None) => OutputTarget::ReportRoot(report_root()),
        };
        IngestDestination::Report {
            output,
            write_html,
            junit_path,
        }
    };

    Ok(ParsedIngest::Command(IngestCommand {
        format,
        input_path,
        options,
        destination,
    }))
}

pub(super) async fn execute(command: IngestCommand) -> RunResult {
    let bytes = read_bounded_input(&command.input_path).await?;
    match command.destination {
        IngestDestination::StdoutNdjson => {
            let ndjson = ingest_report_ndjson(command.format, &bytes, &command.options)?;
            print!("{ndjson}");
            Ok(())
        }
        IngestDestination::FileNdjson(path) => {
            let ndjson = ingest_report_ndjson(command.format, &bytes, &command.options)?;
            write_ndjson_atomic(&path, &ndjson).await?;
            println!(
                "NDJSON v3 ({}): {}",
                command.format.as_str(),
                path.display()
            );
            Ok(())
        }
        IngestDestination::Report {
            output,
            write_html,
            junit_path,
        } => {
            if let OutputTarget::FlatDir(dir) = &output {
                validate_flat_output_dir(dir).await?;
            }
            if let Some(junit_file) = &junit_path {
                junit::validate_target(junit_file).await?;
            }
            let ingested =
                ingest_report_with_diagnostics(command.format, &bytes, &command.options)?;
            let mut iter = ingested.events.into_iter();
            let first = iter
                .next()
                .ok_or("Ingest produced an empty NDJSON v3 event stream")?;
            let mut state = RunState::start(first)?;
            for event in iter {
                state.apply(event)?;
            }
            if state.snapshot().status != Status::Passed {
                let diag_ctx = DiagnosticContext {
                    case_meta: ingested.case_meta,
                    ..DiagnosticContext::default()
                };
                let hints = diagnose_failures(state.snapshot(), state.failures(), &diag_ctx);
                if !hints.is_empty() {
                    let _ = state.attach_diagnostics(hints);
                }
            }

            let html_target = prepare_output(&output).await?;
            let snapshot_path = html_target
                .parent()
                .ok_or("Reserved report path is missing a parent directory")?
                .join("snapshot.json");
            write_snapshot_atomic(&snapshot_path, state.snapshot()).await?;
            if let Some(junit_file) = &junit_path {
                let xml = junit::render(state.snapshot(), state.failures());
                junit::write_atomic(junit_file, &xml).await?;
            }
            if write_html {
                let bundle = Bundle::embedded()?;
                bundle.save(state.snapshot(), &html_target).await?;
                println!("Report: {}", html_target.display());
            } else {
                println!("Snapshot: {}", snapshot_path.display());
            }
            Ok(())
        }
    }
}

async fn read_bounded_input(
    path: &Path,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    let meta = tokio::fs::symlink_metadata(path)
        .await
        .map_err(|err| format!("Failed to access report {}: {err}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("Refusing to read symlinked report: {}", path.display()).into());
    }
    if meta.len() > MAX_INGEST_BYTES as u64 {
        return Err(format!(
            "Report {} exceeds maximum ingest size of {MAX_INGEST_BYTES} bytes",
            path.display()
        )
        .into());
    }
    let bytes = tokio::fs::read(path)
        .await
        .map_err(|err| format!("Failed to read report {}: {err}", path.display()))?;
    Ok(bytes)
}

async fn write_ndjson_atomic(path: &Path, ndjson: &str) -> RunResult {
    let path = path.to_owned();
    let bytes = ndjson.as_bytes().to_vec();
    tokio::task::spawn_blocking(move || -> io::Result<()> {
        if path.file_name().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Invalid --ndjson file path: {}", path.display()),
            ));
        }
        let parent = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::create_dir_all(parent)?;
        let mut staged = tempfile::Builder::new()
            .prefix(".kat0-ingest-")
            .tempfile_in(parent)?;
        staged.write_all(&bytes)?;
        staged.as_file().sync_all()?;
        staged.persist_noclobber(&path).map_err(|err| err.error)?;
        Ok(())
    })
    .await??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_ingest_arguments_and_rejects_conflicting_destinations() {
        assert_eq!(parse(&os(&["--help"])), Ok(ParsedIngest::Help));
        let ParsedIngest::Command(cmd) =
            parse(&os(&["--format", "nextest", "--stdout", "report.jsonl"])).unwrap()
        else {
            panic!("expected ingest command");
        };
        assert_eq!(cmd.format, IngestFormat::NextestJson);
        assert_eq!(cmd.destination, IngestDestination::StdoutNdjson);

        assert!(parse(&os(&["--format", "junit"])).is_err());
        assert!(parse(&os(&["report.xml"])).is_err());
        assert!(
            parse(&os(&[
                "--format",
                "junit",
                "--stdout",
                "--ndjson",
                "out.ndjson",
                "a.xml"
            ]))
            .is_err()
        );
        assert!(
            parse(&os(&[
                "--format",
                "junit",
                "--stdout",
                "--no-html",
                "a.xml"
            ]))
            .is_err()
        );
    }

    #[tokio::test]
    async fn ingests_junit_xml_to_ndjson_file_and_offline_report() {
        let dir = tempfile::tempdir().unwrap();
        let junit_in = dir.path().join("results.xml");
        std::fs::write(
            &junit_in,
            r#"<testsuite name="api"><testcase classname="api" name="ok" time="0.05"/></testsuite>"#,
        )
        .unwrap();

        let ndjson_out = dir.path().join("events.ndjson");
        execute(IngestCommand {
            format: IngestFormat::JunitXml,
            input_path: junit_in.clone(),
            options: IngestOptions::default(),
            destination: IngestDestination::FileNdjson(ndjson_out.clone()),
        })
        .await
        .unwrap();
        let lines = std::fs::read_to_string(&ndjson_out).unwrap();
        assert!(lines.contains("\"run_started\""));
        assert!(lines.contains("\"run_finished\""));

        let report_dir = dir.path().join("report");
        execute(IngestCommand {
            format: IngestFormat::JunitXml,
            input_path: junit_in,
            options: IngestOptions::default(),
            destination: IngestDestination::Report {
                output: OutputTarget::FlatDir(report_dir.clone()),
                write_html: false,
                junit_path: None,
            },
        })
        .await
        .unwrap();
        assert!(report_dir.join("snapshot.json").is_file());
    }

    #[tokio::test]
    async fn ingests_failed_junit_xml_with_diagnostics_and_source_location() {
        let dir = tempfile::tempdir().unwrap();
        let junit_in = dir.path().join("failed.xml");
        std::fs::write(
            &junit_in,
            r#"<testsuite name="api">
                 <testcase classname="api" name="checks_auth" file="src/auth.rs" line="88" time="0.12">
                   <failure message="assertion failed: expected 200">panicked at src/auth.rs:88:9: expected 200</failure>
                 </testcase>
               </testsuite>"#,
        )
        .unwrap();

        let report_dir = dir.path().join("report-failed");
        execute(IngestCommand {
            format: IngestFormat::JunitXml,
            input_path: junit_in,
            options: IngestOptions::default(),
            destination: IngestDestination::Report {
                output: OutputTarget::FlatDir(report_dir.clone()),
                write_html: false,
                junit_path: None,
            },
        })
        .await
        .unwrap();

        let snapshot_raw = std::fs::read(report_dir.join("snapshot.json")).unwrap();
        let snapshot = kat0_pipeline_protocol::v2::decode(&snapshot_raw).unwrap();
        assert_eq!(snapshot.status, Status::Failed);
        assert_eq!(snapshot.diagnostics().len(), 1);
        let hint = &snapshot.diagnostics()[0];
        assert_eq!(hint.source_file.as_deref(), Some("src/auth.rs"));
        assert_eq!(hint.source_line, Some(88));
    }
}
