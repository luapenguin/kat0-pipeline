// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    ffi::OsString,
    io::{self, Write as _},
    path::{Path, PathBuf},
};

use kat0_pipeline_engine::{InitTemplate, render_init_template};

use crate::RunResult;

const DEFAULT_OUTPUT_PATH: &str = "kat0-pipeline.toml";

pub(super) const HELP: &str = "\
USAGE:
    kat0-pipeline init [OPTIONS]

Generates a ready-to-run kat0-pipeline.toml workflow from a built-in starter template.
Refuses to overwrite an existing file unless --force is provided (atomic persist_noclobber).

OPTIONS:
    --template <NAME>    Starter template (default: rust):
                           rust                  Rust workspace verification (fmt, clippy, test)
                           playwright-e2e        Playwright browser E2E suite
                           monorepo-shard-merge  Monorepo DAG with path filters, sharding, and merge
                           ephemeral-sandbox     Ephemeral rootless Podman/Docker sandbox (zero residue)
                           hub-agent-mtls        Distributed mTLS workflow targeting runs_on agents
    --out <FILE>         Target workflow path (default: kat0-pipeline.toml)
    --force              Atomically replace an existing non-symlink file
    -h, --help           Print help information";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ParsedInit {
    Help,
    Command(InitCommand),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct InitCommand {
    pub(super) template: InitTemplate,
    pub(super) output_path: PathBuf,
    pub(super) force: bool,
}

pub(super) fn parse(args: &[OsString]) -> Result<ParsedInit, String> {
    let mut template = InitTemplate::Rust;
    let mut output_path = PathBuf::from(DEFAULT_OUTPUT_PATH);
    let mut force = false;
    let mut index = 0usize;

    while index < args.len() {
        let arg = &args[index];
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(ParsedInit::Help),
            Some("--template") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| "Missing template name after --template".to_owned())?;
                template = InitTemplate::parse(raw).map_err(|err| err.to_string())?;
                index += 2;
            }
            Some("--out") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing file path after --out".to_owned())?;
                output_path = PathBuf::from(value);
                index += 2;
            }
            Some("--force") => {
                force = true;
                index += 1;
            }
            Some(other) if other.starts_with('-') => {
                return Err(format!("Unrecognized option for `init`: {other}"));
            }
            _ => {
                return Err(format!(
                    "Unexpected positional argument for `init`: {}",
                    PathBuf::from(arg).display()
                ));
            }
        }
    }

    if output_path.file_name().is_none() {
        return Err(format!(
            "Invalid --out file path: {}",
            output_path.display()
        ));
    }

    Ok(ParsedInit::Command(InitCommand {
        template,
        output_path,
        force,
    }))
}

pub(super) async fn execute(command: InitCommand) -> RunResult {
    let content = render_init_template(command.template);
    write_workflow_atomic(&command.output_path, &content, command.force).await?;
    println!(
        "Created {} (template: {} — {})",
        command.output_path.display(),
        command.template.as_str(),
        command.template.description()
    );
    println!(
        "Next: kat0-pipeline exec {}  |  kat0-pipeline export-ci --github",
        command.output_path.display()
    );
    Ok(())
}

pub(super) async fn write_workflow_atomic(path: &Path, content: &str, force: bool) -> RunResult {
    let path = path.to_owned();
    let bytes = content.as_bytes().to_vec();
    tokio::task::spawn_blocking(move || -> io::Result<()> {
        if path.file_name().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Invalid target file path: {}", path.display()),
            ));
        }
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Refusing to write through symlink: {}", path.display()),
                ));
            }
            Ok(meta) if meta.is_dir() => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("Target path is a directory: {}", path.display()),
                ));
            }
            Ok(_) if !force => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "Refusing to overwrite existing file {} (pass --force to replace)",
                        path.display()
                    ),
                ));
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }

        let parent = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::create_dir_all(parent)?;

        let mut staged = tempfile::Builder::new()
            .prefix(".kat0-init-")
            .tempfile_in(parent)?;
        staged.write_all(&bytes)?;
        staged.as_file().sync_all()?;

        if force {
            staged.persist(&path).map_err(|err| err.error)?;
        } else {
            staged.persist_noclobber(&path).map_err(|err| err.error)?;
        }
        Ok(())
    })
    .await??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use kat0_pipeline_engine::WorkflowDoc;

    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_init_options_and_rejects_invalid_args() {
        assert_eq!(parse(&os(&["--help"])), Ok(ParsedInit::Help));
        assert_eq!(
            parse(&os(&[])),
            Ok(ParsedInit::Command(InitCommand {
                template: InitTemplate::Rust,
                output_path: PathBuf::from(DEFAULT_OUTPUT_PATH),
                force: false,
            }))
        );
        assert_eq!(
            parse(&os(&[
                "--template",
                "monorepo-shard-merge",
                "--out",
                "ci/pipeline.toml",
                "--force",
            ])),
            Ok(ParsedInit::Command(InitCommand {
                template: InitTemplate::MonorepoShardMerge,
                output_path: PathBuf::from("ci/pipeline.toml"),
                force: true,
            }))
        );
        assert!(parse(&os(&["--template", "bogus"])).is_err());
        assert!(parse(&os(&["--template"])).is_err());
        assert!(parse(&os(&["--out"])).is_err());
        assert!(parse(&os(&["--unknown"])).is_err());
        assert!(parse(&os(&["extra"])).is_err());
    }

    #[tokio::test]
    async fn init_writes_valid_workflow_and_enforces_no_clobber_without_force() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("kat0-pipeline.toml");

        execute(InitCommand {
            template: InitTemplate::Rust,
            output_path: target.clone(),
            force: false,
        })
        .await
        .unwrap();

        let written = std::fs::read_to_string(&target).unwrap();
        WorkflowDoc::parse_toml(&written)
            .unwrap()
            .compile()
            .unwrap();

        // Second init without --force must refuse to clobber.
        let err = execute(InitCommand {
            template: InitTemplate::PlaywrightE2e,
            output_path: target.clone(),
            force: false,
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("overwrite"), "unexpected: {err}");

        // With --force it atomically replaces the file.
        execute(InitCommand {
            template: InitTemplate::PlaywrightE2e,
            output_path: target.clone(),
            force: true,
        })
        .await
        .unwrap();
        let replaced = std::fs::read_to_string(&target).unwrap();
        assert!(replaced.contains("Playwright"));
        WorkflowDoc::parse_toml(&replaced)
            .unwrap()
            .compile()
            .unwrap();
    }
}
