// SPDX-License-Identifier: AGPL-3.0-only

use std::{ffi::OsString, path::PathBuf};

use crate::{RunResult, junit, wire};

pub(super) const HELP: &str = "\
USAGE:
    kat0-pipeline export --junit <OUTPUT_XML> <SNAPSHOT_JSON>

Validates a v2 snapshot JSON file and exports its results as JUnit XML for CI panels.";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ParsedExport {
    Help,
    Command(ExportCommand),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct ExportCommand {
    pub(super) junit_path: PathBuf,
    pub(super) snapshot_path: PathBuf,
}

pub(super) fn parse(args: &[OsString]) -> Result<ParsedExport, String> {
    let mut junit_path: Option<PathBuf> = None;
    let mut snapshot_path: Option<PathBuf> = None;
    let mut index = 0;

    while index < args.len() {
        let arg = &args[index];
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(ParsedExport::Help),
            Some("--junit") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing output path after --junit".to_owned())?;
                junit_path = Some(PathBuf::from(value));
                index += 2;
            }
            Some(other) if other.starts_with('-') => {
                return Err(format!("Unrecognized option for `export`: {other}"));
            }
            _ => {
                if snapshot_path.is_some() {
                    return Err("Unexpected extra positional argument for `export`".to_owned());
                }
                snapshot_path = Some(PathBuf::from(arg));
                index += 1;
            }
        }
    }

    let Some(junit_path) = junit_path else {
        return Err(format!("Missing required --junit <OUTPUT_XML>.\n\n{HELP}"));
    };
    let Some(snapshot_path) = snapshot_path else {
        return Err(format!("Missing required <SNAPSHOT_JSON>.\n\n{HELP}"));
    };
    Ok(ParsedExport::Command(ExportCommand {
        junit_path,
        snapshot_path,
    }))
}

pub(super) async fn execute(command: ExportCommand) -> RunResult {
    let snapshot = wire::read(&command.snapshot_path).await?;
    let xml = junit::render(&snapshot, &[]);
    junit::write_atomic(&command.junit_path, &xml).await?;
    println!("JUnit XML: {}", command.junit_path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_export_junit_args_and_rejects_missing_parts() {
        assert_eq!(parse(&os(&["--help"])), Ok(ParsedExport::Help));
        assert_eq!(
            parse(&os(&["--junit", "out.xml", "snapshot.json"])),
            Ok(ParsedExport::Command(ExportCommand {
                junit_path: PathBuf::from("out.xml"),
                snapshot_path: PathBuf::from("snapshot.json"),
            }))
        );
        assert_eq!(
            parse(&os(&["snapshot.json", "--junit", "out.xml"])),
            Ok(ParsedExport::Command(ExportCommand {
                junit_path: PathBuf::from("out.xml"),
                snapshot_path: PathBuf::from("snapshot.json"),
            }))
        );
        assert!(parse(&os(&["snapshot.json"])).is_err());
        assert!(parse(&os(&["--junit", "out.xml"])).is_err());
        assert!(parse(&os(&["--junit"])).is_err());
        assert!(parse(&os(&["--unknown", "a", "b"])).is_err());
    }
}
