// SPDX-License-Identifier: AGPL-3.0-only

use std::{ffi::OsString, path::PathBuf};

use kat0_pipeline_engine::PortabilityIssue;
use serde::Serialize;

use crate::{
    RunResult,
    exec::{load_and_compile_workflow, resolve_workspace_root},
};

const DEFAULT_WORKFLOW_PATH: &str = "kat0-pipeline.toml";

pub(super) const HELP: &str = "\
USAGE:
    kat0-pipeline check [OPTIONS] [WORKFLOW_FILE]

Validates a declarative TOML/JSON workflow (schema, DAG acyclicity, lockfile SHA-256,
adapters, dynamic templates) and audits native steps for cross-platform shell portability.

OPTIONS:
    --workspace-root <DIR>  Repository/workspace root directory containing the workflow (defaults to workflow parent dir)
    --lockfile <FILE>       SHA-256 lockfile pinning reusable workflows (defaults to .kat0/workflows.lock if present)
    --strict-digests        Require explicit SHA-256 `image_digest` on all sandbox profiles and service containers
    --strict-portable       Fail if any native (non-sandboxed) step uses OS-specific shell syntax
    --json                  Emit compact machine-readable JSON validation report to stdout
    -h, --help              Print help information";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ParsedCheck {
    Help,
    Command(CheckCommand),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct CheckCommand {
    pub(super) workflow_path: PathBuf,
    pub(super) workspace_root: Option<PathBuf>,
    pub(super) lockfile_path: Option<PathBuf>,
    pub(super) strict_digests: bool,
    pub(super) strict_portable: bool,
    pub(super) json_output: bool,
}

#[derive(Serialize)]
struct CheckReportJson {
    ok: bool,
    workflow: String,
    jobs: usize,
    dynamic_templates: usize,
    portability_issues: Vec<PortabilityIssue>,
}

pub(super) fn parse(args: &[OsString]) -> Result<ParsedCheck, String> {
    let mut workflow_path: Option<PathBuf> = None;
    let mut workspace_root: Option<PathBuf> = None;
    let mut lockfile_path: Option<PathBuf> = None;
    let mut strict_digests = false;
    let mut strict_portable = false;
    let mut json_output = false;
    let mut index = 0usize;

    while index < args.len() {
        let arg = &args[index];
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(ParsedCheck::Help),
            Some("--workspace-root") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing directory path after --workspace-root".to_owned())?;
                workspace_root = Some(PathBuf::from(value));
                index += 2;
            }
            Some("--lockfile") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing file path after --lockfile".to_owned())?;
                lockfile_path = Some(PathBuf::from(value));
                index += 2;
            }
            Some("--strict-digests") => {
                strict_digests = true;
                index += 1;
            }
            Some("--strict-portable") => {
                strict_portable = true;
                index += 1;
            }
            Some("--json") => {
                json_output = true;
                index += 1;
            }
            Some(other) if other.starts_with('-') => {
                return Err(format!("Unrecognized option for `check`: {other}"));
            }
            _ => {
                if workflow_path.is_some() {
                    return Err(format!(
                        "Unexpected extra positional argument for `check`: {}",
                        PathBuf::from(arg).display()
                    ));
                }
                workflow_path = Some(PathBuf::from(arg));
                index += 1;
            }
        }
    }

    Ok(ParsedCheck::Command(CheckCommand {
        workflow_path: workflow_path.unwrap_or_else(|| PathBuf::from(DEFAULT_WORKFLOW_PATH)),
        workspace_root,
        lockfile_path,
        strict_digests,
        strict_portable,
        json_output,
    }))
}

pub(super) async fn execute(command: CheckCommand) -> RunResult {
    let (workspace_root, root_rel_path) =
        resolve_workspace_root(&command.workflow_path, command.workspace_root.as_deref())?;

    let workflow = load_and_compile_workflow(
        &command.workflow_path,
        &workspace_root,
        &root_rel_path,
        command.lockfile_path.as_deref(),
    )
    .await?;

    if command.strict_digests {
        workflow.validate_strict_digests()?;
    }

    let issues = workflow.check_portability();
    let failed_portability = command.strict_portable && !issues.is_empty();

    if command.json_output {
        let report = CheckReportJson {
            ok: !failed_portability,
            workflow: command.workflow_path.display().to_string(),
            jobs: workflow.jobs.len(),
            dynamic_templates: workflow.dynamic_templates.len(),
            portability_issues: issues,
        };
        println!("{}", serde_json::to_string(&report)?);
    } else {
        println!(
            "Workflow OK: {} ({} static job(s), {} dynamic template(s))",
            command.workflow_path.display(),
            workflow.jobs.len(),
            workflow.dynamic_templates.len()
        );
        if issues.is_empty() {
            println!("Portability: 0 issues detected.");
        } else {
            let level = if command.strict_portable {
                "ERROR"
            } else {
                "WARN"
            };
            for issue in &issues {
                eprintln!(
                    "[{level}] [{}] {}.{}: {}",
                    issue.code, issue.job_id, issue.step_id, issue.message
                );
                eprintln!("        fix: {}", issue.suggestion);
            }
        }
    }

    if failed_portability {
        return Err("Workflow failed --strict-portable check".into());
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
    fn parses_check_flags_and_defaults() {
        assert_eq!(parse(&os(&["--help"])), Ok(ParsedCheck::Help));
        let default = parse(&os(&[])).unwrap();
        assert_eq!(
            default,
            ParsedCheck::Command(CheckCommand {
                workflow_path: PathBuf::from(DEFAULT_WORKFLOW_PATH),
                workspace_root: None,
                lockfile_path: None,
                strict_digests: false,
                strict_portable: false,
                json_output: false,
            })
        );
        let strict = parse(&os(&[
            "--workspace-root",
            ".",
            "--strict-digests",
            "--strict-portable",
            "--json",
            "--lockfile",
            ".kat0/workflows.lock",
            "workflows/ci.toml",
        ]))
        .unwrap();
        assert_eq!(
            strict,
            ParsedCheck::Command(CheckCommand {
                workflow_path: PathBuf::from("workflows/ci.toml"),
                workspace_root: Some(PathBuf::from(".")),
                lockfile_path: Some(PathBuf::from(".kat0/workflows.lock")),
                strict_digests: true,
                strict_portable: true,
                json_output: true,
            })
        );
        assert!(parse(&os(&["--workspace-root"])).is_err());
        assert!(parse(&os(&["a.toml", "b.toml"])).is_err());
        assert!(parse(&os(&["--bogus"])).is_err());
    }

    #[tokio::test]
    async fn check_rejects_invalid_ci_github_config() {
        let dir = tempfile::tempdir().unwrap();
        let wf = dir.path().join("kat0-pipeline.toml");
        std::fs::write(
            &wf,
            r#"
schema_version = 1
title = "Invalid CI"

[ci.github.triggers]
push = false
pull_request = false
workflow_dispatch = false

[jobs.verify]
title = "Verify"
steps = [{ id = "s1", title = "Step", command = ["echo", "ok"] }]
"#,
        )
        .unwrap();

        let err = execute(CheckCommand {
            workflow_path: wf,
            workspace_root: None,
            lockfile_path: None,
            strict_digests: false,
            strict_portable: false,
            json_output: true,
        })
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("at least one event"),
            "unexpected: {err}"
        );
    }
}
