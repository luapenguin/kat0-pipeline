// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    ffi::OsString,
    fs::{self, OpenOptions},
    io::Write as _,
    path::{Path, PathBuf},
};

use kat0_pipeline_engine::validate_output_entry;

use crate::{RunResult, exec::JOB_OUTPUT_ENV};

pub(super) const HELP: &str = "\
USAGE:
    kat0-pipeline output set [--file <PATH>] <KEY> <VALUE>

Writes a validated single-line KEY=VALUE job output entry to $KAT0_PIPELINE_OUTPUT
(or --file <PATH>) without relying on OS-specific shell redirection or quoting.

OPTIONS:
    --file <PATH>    Explicit output file path (defaults to KAT0_PIPELINE_OUTPUT env var)
    -h, --help       Print help information";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ParsedOutput {
    Help,
    Command(OutputCommand),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct OutputCommand {
    pub(super) file: Option<PathBuf>,
    pub(super) key: String,
    pub(super) value: String,
}

pub(super) fn parse(args: &[OsString]) -> Result<ParsedOutput, String> {
    match args {
        [] => Err(format!("Missing subcommand for `output`.\n\n{HELP}")),
        [flag] if matches!(flag.to_str(), Some("-h" | "--help")) => Ok(ParsedOutput::Help),
        [sub, rest @ ..] if sub == "set" => parse_set(rest),
        [other, ..] => Err(format!(
            "Unknown `output` subcommand: {} (expected `set`)",
            PathBuf::from(other).display()
        )),
    }
}

fn parse_set(args: &[OsString]) -> Result<ParsedOutput, String> {
    let mut file: Option<PathBuf> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut index = 0usize;

    while let Some(arg) = args.get(index) {
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(ParsedOutput::Help),
            Some("--file") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing file path after --file".to_owned())?;
                file = Some(PathBuf::from(value));
                index += 2;
            }
            Some("--") => {
                for tail in args.get(index + 1..).unwrap_or_default() {
                    let text = tail
                        .to_str()
                        .ok_or_else(|| "Output key/value must be valid UTF-8".to_owned())?;
                    positional.push(text.to_owned());
                }
                break;
            }
            Some(other) if other.starts_with('-') && positional.is_empty() => {
                return Err(format!("Unrecognized option for `output set`: {other}"));
            }
            Some(text) => {
                positional.push(text.to_owned());
                index += 1;
            }
            None => return Err("Output key and value must be valid UTF-8".to_owned()),
        }
    }

    if positional.len() != 2 {
        return Err(format!(
            "`output set` requires exactly <KEY> <VALUE>, got {} positional argument(s)",
            positional.len()
        ));
    }
    let key = positional.remove(0);
    let value = positional.remove(0);
    validate_output_entry(&key, &value).map_err(|err| err.to_string())?;

    Ok(ParsedOutput::Command(OutputCommand { file, key, value }))
}

pub(super) async fn execute(command: OutputCommand) -> RunResult {
    let target = match command.file {
        Some(path) => path,
        None => std::env::var_os(JOB_OUTPUT_ENV)
            .map(PathBuf::from)
            .ok_or_else(|| {
                format!(
                    "Environment variable {JOB_OUTPUT_ENV} is not set (pass --file <PATH> or run inside `kat0-pipeline exec`)"
                )
            })?,
    };
    write_output_entry(&target, &command.key, &command.value)
}

/// Validates `(key, value)` and appends `KEY=VALUE\n` safely to `path` (refusing symlinks).
pub(crate) fn write_output_entry(path: &Path, key: &str, value: &str) -> RunResult {
    validate_output_entry(key, value)?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing to write job output through symlink: {}",
                path.display()
            )
            .into());
        }
        if meta.is_dir() {
            return Err(format!(
                "Job output target is a directory, not a file: {}",
                path.display()
            )
            .into());
        }
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(file, "{key}={value}")?;
    file.sync_data()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_output_set_and_writes_validated_entries() {
        assert_eq!(parse(&os(&["--help"])), Ok(ParsedOutput::Help));
        assert_eq!(parse(&os(&["set", "--help"])), Ok(ParsedOutput::Help));
        assert!(parse(&os(&[])).is_err());
        assert!(parse(&os(&["set", "only_key"])).is_err());
        assert!(parse(&os(&["set", "bad key", "val"])).is_err());
        assert!(parse(&os(&["set", "k", "bad\nline"])).is_err());

        let parsed = parse(&os(&[
            "set",
            "--file",
            "out.env",
            "matrix",
            r#"{"include":[{"pkg":"core"}]}"#,
        ]))
        .unwrap();
        assert_eq!(
            parsed,
            ParsedOutput::Command(OutputCommand {
                file: Some(PathBuf::from("out.env")),
                key: "matrix".into(),
                value: r#"{"include":[{"pkg":"core"}]}"#.into(),
            })
        );

        let dir = tempfile::tempdir().unwrap();
        let out_file = dir.path().join("output.env");
        write_output_entry(&out_file, "matrix", r#"{"include":[{"pkg":"core"}]}"#).unwrap();
        write_output_entry(&out_file, "target", "staging").unwrap();
        let contents = fs::read_to_string(&out_file).unwrap();
        assert_eq!(
            contents,
            "matrix={\"include\":[{\"pkg\":\"core\"}]}\ntarget=staging\n"
        );
    }
}
