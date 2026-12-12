// SPDX-License-Identifier: AGPL-3.0-only

//! CLI subcommand `kat0-pipeline export-release (--github | --gitlab)` generating and drift-checking
//! deterministic release workflows synchronized with `release.toml` and its reusable sub-workflows.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

use kat0_pipeline_engine::{
    CiProvider, DEFAULT_RELEASE_REPO, GENERATED_RELEASE_CI_HEADER, ReleaseCiConfig,
    ReleaseExportOptions, ReleaseKat0Source, export_release_yaml,
};

use super::export_common;
use crate::RunResult;

const DEFAULT_RELEASE_WORKFLOW_PATH: &str = "release.toml";

pub(super) const HELP: &str = "\
USAGE:
    kat0-pipeline export-release (--github | --gitlab) [OPTIONS]

Generates or verifies a deterministic, SHA-pinned GitHub Actions or GitLab CI release workflow
synchronized with a declarative release.toml and its reusable sub-workflows under [ci.release].

OPTIONS:
    --github                    Generate/check .github/workflows/release.yml
    --gitlab                    Generate/check .gitlab/release.yml
    --workflow <PATH>           Root release workflow path (default: release.toml)
    --out <PATH>                Override output YAML file path
    --kat0-from <release|source>
                                Override [ci.release].kat0_from strategy
    --version <SEMVER>          Pin kat0-pipeline version when kat0_from = release (default: current binary version)
    --repo <OWNER/REPO>         Release repository slug for kat0-pipeline downloads (default: luapenguin/kat0-pipeline)
    --check                     Fail if the target release YAML is missing or out of sync (ideal for CI)
    --force                     Allow replacing an existing hand-written YAML file
    -h, --help                  Print help information";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ParsedExportRelease {
    Help,
    Command(ExportReleaseCommand),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct ExportReleaseCommand {
    pub(super) provider: CiProvider,
    pub(super) workflow_path: PathBuf,
    pub(super) workflow_rel_path: String,
    pub(super) output_path: PathBuf,
    pub(super) kat0_from_override: Option<ReleaseKat0Source>,
    pub(super) kat0_version: String,
    pub(super) release_repo: String,
    pub(super) check: bool,
    pub(super) force: bool,
}

pub(super) fn parse(args: &[OsString]) -> Result<ParsedExportRelease, String> {
    let mut provider: Option<CiProvider> = None;
    let mut workflow_path = PathBuf::from(DEFAULT_RELEASE_WORKFLOW_PATH);
    let mut output_path: Option<PathBuf> = None;
    let mut kat0_from_override: Option<ReleaseKat0Source> = None;
    let mut kat0_version = env!("CARGO_PKG_VERSION").to_owned();
    let mut release_repo = DEFAULT_RELEASE_REPO.to_owned();
    let mut check = false;
    let mut force = false;
    let mut index = 0usize;

    while index < args.len() {
        let arg = &args[index];
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(ParsedExportRelease::Help),
            Some("--github") => {
                if provider.is_some_and(|p| p != CiProvider::Github) {
                    return Err("--github and --gitlab are mutually exclusive".to_owned());
                }
                provider = Some(CiProvider::Github);
                index += 1;
            }
            Some("--gitlab") => {
                if provider.is_some_and(|p| p != CiProvider::Gitlab) {
                    return Err("--github and --gitlab are mutually exclusive".to_owned());
                }
                provider = Some(CiProvider::Gitlab);
                index += 1;
            }
            Some("--workflow") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing path after --workflow".to_owned())?;
                workflow_path = PathBuf::from(value);
                index += 2;
            }
            Some("--out") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "Missing path after --out".to_owned())?;
                output_path = Some(PathBuf::from(value));
                index += 2;
            }
            Some("--kat0-from") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| {
                        "Missing strategy after --kat0-from (release|source)".to_owned()
                    })?;
                kat0_from_override =
                    Some(ReleaseKat0Source::parse(raw).map_err(|err| err.to_string())?);
                index += 2;
            }
            Some("--version") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| "Missing version after --version".to_owned())?;
                kat0_version = raw.to_owned();
                index += 2;
            }
            Some("--repo") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| "Missing owner/repo after --repo".to_owned())?;
                release_repo = raw.to_owned();
                index += 2;
            }
            Some("--check") => {
                check = true;
                index += 1;
            }
            Some("--force") => {
                force = true;
                index += 1;
            }
            Some(other) if other.starts_with('-') => {
                return Err(format!("Unrecognized option for `export-release`: {other}"));
            }
            _ => {
                return Err(format!(
                    "Unexpected positional argument for `export-release`: {}",
                    PathBuf::from(arg).display()
                ));
            }
        }
    }

    let Some(provider) = provider else {
        return Err(format!("Missing required --github or --gitlab.\n\n{HELP}"));
    };
    if check && force {
        return Err("--check and --force cannot be used together".to_owned());
    }

    let workflow_rel_path = export_common::workflow_rel_path_for_ci(&workflow_path)?;
    let output_path =
        output_path.unwrap_or_else(|| PathBuf::from(provider.default_release_output_path()));
    if output_path.file_name().is_none() {
        return Err(format!(
            "Invalid --out file path: {}",
            output_path.display()
        ));
    }

    Ok(ParsedExportRelease::Command(ExportReleaseCommand {
        provider,
        workflow_path,
        workflow_rel_path,
        output_path,
        kat0_from_override,
        kat0_version,
        release_repo,
        check,
        force,
    }))
}

pub(super) async fn execute(command: ExportReleaseCommand) -> RunResult {
    let doc = export_common::load_workflow_doc(&command.workflow_path).await?;
    let release_cfg = doc
        .ci
        .as_ref()
        .and_then(|ci| ci.release.as_ref())
        .ok_or("Release workflow must declare a [ci.release] section for export-release")?;
    if let Some(ci) = &doc.ci {
        ci.validate()?;
    }

    // Validate that every declared release sub-workflow exists inside the workspace root (no
    // symlinks or traversal), parses cleanly, and compiles without errors before generating YAML.
    validate_release_subworkflows(&command.workflow_path, release_cfg).await?;

    let export_opts = ReleaseExportOptions {
        workflow_path: command.workflow_rel_path.clone(),
        kat0_version: command.kat0_version.clone(),
        kat0_from_override: command.kat0_from_override,
        release_repo: command.release_repo.clone(),
    };
    let expected_yaml = export_release_yaml(&doc, command.provider, &export_opts)?;

    if command.check {
        let regen = format!(
            "kat0-pipeline export-release {}",
            command.provider.cli_flag()
        );
        export_common::verify_ci_file_sync(&command.output_path, &expected_yaml, &regen).await?;
        println!(
            "Release CI workflow is up to date: {}",
            command.output_path.display()
        );
        return Ok(());
    }

    export_common::write_ci_file_atomic(
        &command.output_path,
        &expected_yaml,
        GENERATED_RELEASE_CI_HEADER,
        command.force,
    )
    .await?;
    println!(
        "Exported release CI workflow: {}",
        command.output_path.display()
    );
    Ok(())
}

async fn validate_release_subworkflows(
    root_workflow_path: &Path,
    release_cfg: &ReleaseCiConfig,
) -> RunResult {
    let base_dir = root_workflow_path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let canonical_root = tokio::fs::canonicalize(base_dir).await.map_err(|err| {
        format!(
            "Failed to resolve workspace directory {} for {}: {err}",
            base_dir.display(),
            root_workflow_path.display()
        )
    })?;

    for (role, rel_path) in release_cfg.workflows.declared_entries() {
        let candidate = base_dir.join(rel_path);
        // Reject symlinks anywhere along the relative path before canonicalizing.
        let mut cursor = base_dir.to_path_buf();
        for segment in rel_path.split('/') {
            cursor.push(segment);
            let meta = tokio::fs::symlink_metadata(&cursor).await.map_err(|err| {
                format!(
                    "Release sub-workflow [{role}] ({rel_path}) is missing or unreadable at {}: {err}",
                    cursor.display()
                )
            })?;
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Refusing symlink in release sub-workflow [{role}] path: {}",
                    cursor.display()
                )
                .into());
            }
        }
        let canonical_sub = tokio::fs::canonicalize(&candidate).await.map_err(|err| {
            format!("Failed to resolve release sub-workflow [{role}] ({rel_path}): {err}")
        })?;
        if !canonical_sub.starts_with(&canonical_root) {
            return Err(format!(
                "Release sub-workflow [{role}] ({rel_path}) escapes workspace root {}",
                canonical_root.display()
            )
            .into());
        }
        export_common::load_workflow_doc(&candidate)
            .await
            .map_err(|err| format!("Invalid release sub-workflow [{role}] ({rel_path}): {err}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    fn write_minimal_subworkflow(dir: &Path, rel: &str) {
        let full = dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(
            &full,
            r#"
schema_version = 1
title = "Sub Workflow"

[jobs.run]
title = "Run"
timeout_ms = 60000
steps = [{ id = "s1", title = "Step", command = ["echo", "ok"] }]
"#,
        )
        .unwrap();
    }

    #[test]
    fn parses_export_release_args_and_rejects_conflicts() {
        assert_eq!(parse(&os(&["--help"])), Ok(ParsedExportRelease::Help));

        let ParsedExportRelease::Command(gh) =
            parse(&os(&["--github", "--kat0-from", "source"])).unwrap()
        else {
            panic!("expected github command");
        };
        assert_eq!(gh.provider, CiProvider::Github);
        assert_eq!(gh.workflow_path, PathBuf::from("release.toml"));
        assert_eq!(
            gh.output_path,
            PathBuf::from(".github/workflows/release.yml")
        );
        assert_eq!(gh.kat0_from_override, Some(ReleaseKat0Source::Source));
        assert!(!gh.check);
        assert!(!gh.force);

        let ParsedExportRelease::Command(gl) =
            parse(&os(&["--gitlab", "--check", "--version", "0.21.0"])).unwrap()
        else {
            panic!("expected gitlab command");
        };
        assert_eq!(gl.provider, CiProvider::Gitlab);
        assert_eq!(gl.output_path, PathBuf::from(".gitlab/release.yml"));
        assert!(gl.check);
        assert_eq!(gl.kat0_version, "0.21.0");

        assert!(parse(&os(&[])).is_err());
        assert!(parse(&os(&["--github", "--gitlab"])).is_err());
        assert!(parse(&os(&["--github", "--check", "--force"])).is_err());
        assert!(parse(&os(&["--github", "--kat0-from", "invalid"])).is_err());
        assert!(parse(&os(&["--github", "--unknown"])).is_err());
        assert!(parse(&os(&["--github", "extra.toml"])).is_err());
    }

    #[tokio::test]
    async fn export_release_round_trips_check_drift_noclobber_and_subworkflow_validation() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        for rel in [
            "workflows/release-verify.toml",
            "workflows/release-build.toml",
            "workflows/release-gate.toml",
            "workflows/github/release-publish-draft.toml",
            "workflows/github/release-promote.toml",
            "workflows/gitlab/release-publish.toml",
        ] {
            write_minimal_subworkflow(root, rel);
        }

        let release_toml = root.join("release.toml");
        std::fs::write(
            &release_toml,
            r#"
schema_version = 1
title = "Demo Release"

[ci.release]
provider_environment = "release"
kat0_from = "source"
publish_github = true
publish_gitlab = true
publish_crates = false

[ci.release.workflows]
verify = "workflows/release-verify.toml"
build = "workflows/release-build.toml"
gate = "workflows/release-gate.toml"
publish_draft = "workflows/github/release-publish-draft.toml"
promote = "workflows/github/release-promote.toml"
publish_gitlab = "workflows/gitlab/release-publish.toml"

[[ci.release.targets]]
triple = "x86_64-unknown-linux-gnu"
os = "linux"
archive = "tar.gz"

[jobs.verify]
title = "Verify"
uses = "./workflows/release-verify.toml"
"#,
        )
        .unwrap();

        let gh_out = root.join(".github/workflows/release.yml");
        let gl_out = root.join(".gitlab/release.yml");
        let make_cmd = |provider: CiProvider, output_path: PathBuf, check: bool, force: bool| {
            ExportReleaseCommand {
                provider,
                workflow_path: release_toml.clone(),
                workflow_rel_path: "release.toml".into(),
                output_path,
                kat0_from_override: None,
                kat0_version: "0.21.0".into(),
                release_repo: DEFAULT_RELEASE_REPO.into(),
                check,
                force,
            }
        };

        // Missing file fails --check.
        assert!(
            execute(make_cmd(CiProvider::Github, gh_out.clone(), true, false))
                .await
                .is_err()
        );

        // Hand-written non-generated file refused without --force.
        std::fs::create_dir_all(gh_out.parent().unwrap()).unwrap();
        std::fs::write(&gh_out, "name: Hand Written\n").unwrap();
        let clobber = execute(make_cmd(CiProvider::Github, gh_out.clone(), false, false))
            .await
            .unwrap_err();
        assert!(clobber.to_string().contains("non-generated"));

        // With --force overwrites cleanly and subsequent --check passes (GitHub + GitLab).
        execute(make_cmd(CiProvider::Github, gh_out.clone(), false, true))
            .await
            .unwrap();
        execute(make_cmd(CiProvider::Github, gh_out.clone(), true, false))
            .await
            .unwrap();

        execute(make_cmd(CiProvider::Gitlab, gl_out.clone(), false, false))
            .await
            .unwrap();
        execute(make_cmd(CiProvider::Gitlab, gl_out.clone(), true, false))
            .await
            .unwrap();

        let rendered_gh = std::fs::read_to_string(&gh_out).unwrap();
        assert!(rendered_gh.starts_with(GENERATED_RELEASE_CI_HEADER));
        assert!(rendered_gh.contains("workflows/github/release-publish-draft.toml"));
        assert!(rendered_gh.contains("workflows/github/release-promote.toml"));
        assert!(!rendered_gh.contains("publish-crates:"));

        let rendered_gl = std::fs::read_to_string(&gl_out).unwrap();
        assert!(rendered_gl.starts_with(GENERATED_RELEASE_CI_HEADER));
        assert!(rendered_gl.contains("release_publish_gitlab:"));
        assert!(rendered_gl.contains("workflows/gitlab/release-publish.toml"));
        assert!(!rendered_gl.contains("release_publish_crates:"));

        // Drift makes --check fail.
        std::fs::write(&gh_out, format!("{rendered_gh}# drift\n")).unwrap();
        let drift = execute(make_cmd(CiProvider::Github, gh_out.clone(), true, false))
            .await
            .unwrap_err();
        assert!(drift.to_string().contains("out of sync"));

        // Missing or broken sub-workflow fails before writing.
        std::fs::write(root.join("workflows/release-gate.toml"), "invalid = [toml").unwrap();
        let invalid_sub = execute(make_cmd(CiProvider::Github, gh_out, false, true))
            .await
            .unwrap_err();
        assert!(invalid_sub.to_string().contains("release-gate.toml"));
    }
}
