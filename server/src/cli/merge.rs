// SPDX-License-Identifier: AGPL-3.0-only

use std::{ffi::OsString, path::PathBuf};

use kat0_pipeline_engine::merge_snapshots;
use kat0_pipeline_protocol::{limits::MAX_MERGE_SNAPSHOTS, model::Status};

use crate::{
    RunResult,
    bundle::Bundle,
    junit,
    prepare::{OutputTarget, prepare_output, validate_flat_output_dir},
    runner::write_snapshot_atomic,
    validate::{self, Failure, FailureSite, ValidationFailureKind},
    wire,
};

use super::publication::report_root;

pub(super) const HELP: &str = "\
USAGE:
    kat0-pipeline merge [OPTIONS] <SNAPSHOT_1.json> [<SNAPSHOT_2.json> ...]

Validates and merges multiple sharded v2 snapshot JSON files into a single unified
snapshot.json, standalone offline index.html report, and optional JUnit XML file.

OPTIONS:
    --report-dir <DIR>    Root directory where run-*/ artifacts are created
    --output-dir <DIR>    Write index.html and snapshot.json directly into <DIR> (must be empty/new; mutually exclusive with --report-dir)
    --junit <FILE>        Also export merged results as JUnit XML to <FILE> (refuses overwriting existing files)
    --no-html             Skip standalone HTML report generation (still writes snapshot.json)
    -h, --help            Print help information";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ParsedMerge {
    Help,
    Command(MergeCommand),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct MergeCommand {
    pub(super) snapshots: Vec<PathBuf>,
    pub(super) output: OutputTarget,
    pub(super) junit_path: Option<PathBuf>,
    pub(super) write_html: bool,
}

pub(super) fn parse(args: &[OsString]) -> Result<ParsedMerge, String> {
    let mut snapshots = Vec::new();
    let mut root: Option<PathBuf> = None;
    let mut flat_dir: Option<PathBuf> = None;
    let mut junit_path: Option<PathBuf> = None;
    let mut write_html = true;
    let mut index = 0;

    while let Some(arg) = args.get(index) {
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(ParsedMerge::Help),
            Some("--no-html") => {
                write_html = false;
                index += 1;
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
            Some("--junit") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing path after --junit".to_owned())?;
                junit_path = Some(PathBuf::from(value));
                index += 2;
            }
            Some(other) if other.starts_with('-') => {
                return Err(format!("Unrecognized option for `merge`: {other}"));
            }
            _ => {
                snapshots.push(PathBuf::from(arg));
                index += 1;
            }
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

    if snapshots.is_empty() {
        return Err(format!("Missing snapshot files to merge.\n\n{HELP}"));
    }
    if snapshots.len() > MAX_MERGE_SNAPSHOTS {
        return Err(format!(
            "Too many snapshot files ({}); maximum is {MAX_MERGE_SNAPSHOTS}",
            snapshots.len()
        ));
    }

    Ok(ParsedMerge::Command(MergeCommand {
        snapshots,
        output,
        junit_path,
        write_html,
    }))
}

pub(super) async fn execute(command: MergeCommand) -> RunResult {
    execute_with_bundle(command, None).await
}

async fn execute_with_bundle(command: MergeCommand, bundle: Option<Bundle>) -> RunResult {
    if let OutputTarget::FlatDir(dir) = &command.output {
        validate_flat_output_dir(dir).await?;
    }
    if let Some(junit_path) = &command.junit_path {
        junit::validate_target(junit_path).await?;
    }

    let mut loaded = Vec::with_capacity(command.snapshots.len());
    for path in &command.snapshots {
        loaded.push(wire::read(path).await?);
    }

    let merged = merge_snapshots(&loaded)?;

    let html_target = prepare_output(&command.output).await?;
    let snapshot_path = html_target
        .parent()
        .ok_or("Reserved report path is missing a parent directory")?
        .join("snapshot.json");

    let mut failures = Vec::new();
    match merged.status {
        Status::Failed => failures.push(Failure {
            kind: ValidationFailureKind::Execution,
            site: FailureSite::Run,
            cause: "Merged shard snapshots contain failures".into(),
        }),
        Status::Cancelled => failures.push(Failure {
            kind: ValidationFailureKind::Execution,
            site: FailureSite::Run,
            cause: "Merged shard snapshots contain cancelled runs".into(),
        }),
        _ => {}
    }

    if let Err(error) = write_snapshot_atomic(&snapshot_path, &merged).await {
        failures.push(Failure {
            kind: ValidationFailureKind::ReportWrite,
            site: FailureSite::Report(snapshot_path.clone()),
            cause: error,
        });
    }
    if let Some(junit_path) = &command.junit_path {
        let xml = junit::render(&merged, &[]);
        if let Err(error) = junit::write_atomic(junit_path, &xml).await {
            failures.push(Failure {
                kind: ValidationFailureKind::ReportWrite,
                site: FailureSite::Report(junit_path.clone()),
                cause: error,
            });
        } else {
            println!("JUnit XML: {}", junit_path.display());
        }
    }

    if command.write_html {
        let saved = async {
            let bundle = match bundle {
                Some(prebuilt) => prebuilt,
                None => Bundle::embedded()?,
            };
            bundle.save(&merged, &html_target).await
        }
        .await;
        let validation = validate::run(failures, &html_target, saved).await;
        if let Some(path) = validation.report_path {
            println!("Merged report: {}", path.display());
        }
        validation.result?;
        Ok(())
    } else {
        println!("Merged snapshot: {}", snapshot_path.display());
        if failures.is_empty() {
            Ok(())
        } else {
            let combined = failures
                .into_iter()
                .map(|failure| failure.to_string())
                .collect::<Vec<_>>()
                .join("\nAlso: ");
            Err(combined.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use kat0_pipeline_protocol::{
        builder::PipelineBuilder,
        model::{CaseState, JobState, Row, SkipReason, Snapshot},
        v2,
    };

    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_merge_args_and_rejects_conflicts() {
        assert_eq!(parse(&os(&["--help"])), Ok(ParsedMerge::Help));
        let ParsedMerge::Command(cmd) = parse(&os(&[
            "s1.json",
            "s2.json",
            "--output-dir",
            "/tmp/merged",
            "--junit",
            "/tmp/junit.xml",
            "--no-html",
        ]))
        .unwrap() else {
            panic!("expected command");
        };
        assert_eq!(
            cmd.snapshots,
            vec![PathBuf::from("s1.json"), PathBuf::from("s2.json")]
        );
        assert_eq!(
            cmd.output,
            OutputTarget::FlatDir(PathBuf::from("/tmp/merged"))
        );
        assert_eq!(cmd.junit_path, Some(PathBuf::from("/tmp/junit.xml")));
        assert!(!cmd.write_html);

        assert!(parse(&os(&[])).is_err());
        assert!(parse(&os(&["--report-dir", "a", "--output-dir", "b", "s1.json"])).is_err());
        assert!(parse(&os(&["--unknown", "s1.json"])).is_err());
    }

    #[tokio::test]
    async fn merge_subcommand_writes_unified_snapshot_html_and_junit() {
        let dir = tempfile::tempdir().unwrap();
        let def = PipelineBuilder::new("Sharded", "Merge CLI test")
            .stage("Tests", |s| {
                s.test_job("suite", "Suite", |j| {
                    j.case("c1", "Case 1", |_| {}).case("c2", "Case 2", |_| {});
                });
            })
            .build()
            .unwrap();

        let s1 = Snapshot::from_parts(
            def.clone(),
            Status::Passed,
            40,
            BTreeMap::from([(
                "suite".into(),
                JobState {
                    row: Row::completed(Status::Passed, 0, 40),
                    steps: BTreeMap::new(),
                    cases: BTreeMap::from([
                        (
                            "c1".into(),
                            CaseState {
                                row: Row::completed(Status::Passed, 0, 40),
                                steps: BTreeMap::new(),
                            },
                        ),
                        (
                            "c2".into(),
                            CaseState {
                                row: Row::skipped(Some(SkipReason::ShardExcluded)),
                                steps: BTreeMap::new(),
                            },
                        ),
                    ]),
                },
            )]),
        )
        .unwrap();

        let s2 = Snapshot::from_parts(
            def,
            Status::Passed,
            55,
            BTreeMap::from([(
                "suite".into(),
                JobState {
                    row: Row::completed(Status::Passed, 0, 55),
                    steps: BTreeMap::new(),
                    cases: BTreeMap::from([
                        (
                            "c1".into(),
                            CaseState {
                                row: Row::skipped(Some(SkipReason::ShardExcluded)),
                                steps: BTreeMap::new(),
                            },
                        ),
                        (
                            "c2".into(),
                            CaseState {
                                row: Row::completed(Status::Passed, 0, 55),
                                steps: BTreeMap::new(),
                            },
                        ),
                    ]),
                },
            )]),
        )
        .unwrap();

        let p1 = dir.path().join("shard1.json");
        let p2 = dir.path().join("shard2.json");
        tokio::fs::write(&p1, v2::encode(&s1).unwrap())
            .await
            .unwrap();
        tokio::fs::write(&p2, v2::encode(&s2).unwrap())
            .await
            .unwrap();

        let out_dir = dir.path().join("merged");
        let junit_path = dir.path().join("merged.xml");
        execute_with_bundle(
            MergeCommand {
                snapshots: vec![p1, p2],
                output: OutputTarget::FlatDir(out_dir.clone()),
                junit_path: Some(junit_path.clone()),
                write_html: true,
            },
            Some(Bundle::for_test()),
        )
        .await
        .unwrap();

        assert!(out_dir.join("index.html").is_file());
        assert!(out_dir.join("snapshot.json").is_file());
        assert!(junit_path.is_file());
        let merged = v2::decode(
            &tokio::fs::read(out_dir.join("snapshot.json"))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(merged.status, Status::Passed);
        assert_eq!(merged.summary().cases_passed, 2);
        assert_eq!(merged.summary().cases_skipped, 0);
    }
}
