// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    ffi::OsString,
    io::{self, Write as _},
    path::{Path, PathBuf},
};

use kat0_pipeline_engine::{
    CiExportOptions, CiProvider, DEFAULT_RELEASE_REPO, GENERATED_CI_HEADER, ShardStrategy,
    WorkflowDoc, export_ci_yaml,
};
use kat0_pipeline_protocol::limits::{MAX_SHARDS, MAX_WORKFLOW_BYTES};

use crate::RunResult;

const DEFAULT_WORKFLOW_PATH: &str = "kat0-pipeline.toml";
const MAX_CI_YAML_BYTES: u64 = 256 * 1024;

pub(super) const HELP: &str = "\
USAGE:
    kat0-pipeline export-ci (--github | --gitlab) [OPTIONS]

Generates or verifies a minimal, SHA-256-verified GitHub Actions or GitLab CI wrapper
synchronized with a declarative kat0-pipeline.toml workflow.

OPTIONS:
    --github                    Generate/check .github/workflows/kat0-pipeline.yml
    --gitlab                    Generate/check .gitlab-ci.yml
    --workflow <PATH>           Repository-relative workflow path (default: kat0-pipeline.toml)
    --out <PATH>                Override output YAML file path
    --shards <N>                Emit deterministic shard matrix + merge stage (1..=256, default: 1)
    --shard-strategy <MODE>     Shard strategy when --shards > 1: hash (default), round-robin, or duration
    --version <SEMVER>          Pin kat0-pipeline release version (default: current binary version)
    --sha256 <HEX>              Pin 64-hex SHA-256 digest of the release tarball (optional)
    --repo <OWNER/REPO>         Release repository slug (default: luapenguin/kat0-pipeline)
    --check                     Fail if the target YAML file is missing or out of sync (ideal for CI)
    --force                     Allow replacing an existing non-generated YAML file
    -h, --help                  Print help information";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ParsedExportCi {
    Help,
    Command(ExportCiCommand),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct ExportCiCommand {
    pub(super) provider: CiProvider,
    pub(super) workflow_path: PathBuf,
    pub(super) workflow_rel_path: String,
    pub(super) output_path: PathBuf,
    pub(super) shards: u16,
    pub(super) shard_strategy: ShardStrategy,
    pub(super) kat0_version: String,
    pub(super) binary_sha256: Option<String>,
    pub(super) release_repo: String,
    pub(super) check: bool,
    pub(super) force: bool,
}

pub(super) fn parse(args: &[OsString]) -> Result<ParsedExportCi, String> {
    let mut provider: Option<CiProvider> = None;
    let mut workflow_path = PathBuf::from(DEFAULT_WORKFLOW_PATH);
    let mut output_path: Option<PathBuf> = None;
    let mut shards: u16 = 1;
    let mut shard_strategy = ShardStrategy::ConsistentHash;
    let mut kat0_version = env!("CARGO_PKG_VERSION").to_owned();
    let mut binary_sha256: Option<String> = None;
    let mut release_repo = DEFAULT_RELEASE_REPO.to_owned();
    let mut check = false;
    let mut force = false;
    let mut index = 0usize;

    while index < args.len() {
        let arg = &args[index];
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(ParsedExportCi::Help),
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
            Some("--shards") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| "Missing shard count after --shards".to_owned())?;
                let parsed: u16 = raw
                    .parse()
                    .map_err(|_| format!("Invalid --shards value {raw:?}"))?;
                if parsed == 0 || parsed > MAX_SHARDS {
                    return Err(format!(
                        "--shards must be in 1..={MAX_SHARDS}, got {parsed}"
                    ));
                }
                shards = parsed;
                index += 2;
            }
            Some("--shard-strategy") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| "Missing strategy after --shard-strategy".to_owned())?;
                shard_strategy = ShardStrategy::parse(raw).map_err(|err| err.to_string())?;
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
            Some("--sha256") => {
                let raw = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| "Missing 64-hex digest after --sha256".to_owned())?;
                binary_sha256 = Some(raw.to_owned());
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
                return Err(format!("Unrecognized option for `export-ci`: {other}"));
            }
            _ => {
                return Err(format!(
                    "Unexpected positional argument for `export-ci`: {}",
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

    let workflow_rel_path = workflow_rel_path_for_ci(&workflow_path)?;
    let output_path = output_path.unwrap_or_else(|| PathBuf::from(provider.default_output_path()));
    if output_path.file_name().is_none() {
        return Err(format!(
            "Invalid --out file path: {}",
            output_path.display()
        ));
    }

    Ok(ParsedExportCi::Command(ExportCiCommand {
        provider,
        workflow_path,
        workflow_rel_path,
        output_path,
        shards,
        shard_strategy,
        kat0_version,
        binary_sha256,
        release_repo,
        check,
        force,
    }))
}

fn workflow_rel_path_for_ci(path: &Path) -> Result<String, String> {
    if path.is_absolute() {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| format!("Invalid --workflow path: {}", path.display()))?;
        return Ok(name.to_owned());
    }
    let raw = path
        .to_str()
        .ok_or_else(|| format!("--workflow path is not valid UTF-8: {}", path.display()))?;
    let normalized = raw.replace('\\', "/");
    let stripped = normalized.strip_prefix("./").unwrap_or(&normalized);
    Ok(stripped.to_owned())
}

pub(super) async fn execute(command: ExportCiCommand) -> RunResult {
    let doc = load_workflow_doc(&command.workflow_path).await?;
    let export_opts = CiExportOptions {
        workflow_path: command.workflow_rel_path.clone(),
        shards: command.shards,
        shard_strategy: command.shard_strategy,
        kat0_version: command.kat0_version.clone(),
        binary_sha256: command.binary_sha256.clone(),
        release_repo: command.release_repo.clone(),
    };
    let expected_yaml = export_ci_yaml(&doc, command.provider, &export_opts)?;

    if command.check {
        verify_ci_file_sync(&command.output_path, &expected_yaml, command.provider).await?;
        println!(
            "CI wrapper is up to date: {}",
            command.output_path.display()
        );
        return Ok(());
    }

    write_ci_file_atomic(&command.output_path, &expected_yaml, command.force).await?;
    println!("Exported CI wrapper: {}", command.output_path.display());
    Ok(())
}

async fn load_workflow_doc(
    path: &Path,
) -> Result<WorkflowDoc, Box<dyn std::error::Error + Send + Sync>> {
    let ext = path.extension().and_then(|ext| ext.to_str());
    let format = WorkflowDoc::format_from_extension(ext)?;
    let meta = tokio::fs::symlink_metadata(path)
        .await
        .map_err(|err| format!("Failed to access workflow {}: {err}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "Refusing to read workflow through symlink: {}",
            path.display()
        )
        .into());
    }
    if meta.len() > MAX_WORKFLOW_BYTES as u64 {
        return Err(format!(
            "Workflow {} exceeds maximum size of {MAX_WORKFLOW_BYTES} bytes",
            path.display()
        )
        .into());
    }
    let text = tokio::fs::read_to_string(path)
        .await
        .map_err(|err| format!("Failed to read workflow {}: {err}", path.display()))?;
    let doc = WorkflowDoc::parse(format, &text)?;
    // Validate concrete workflows immediately; reusable-workflow roots still have `schema_version`
    // and non-empty `jobs` validated by `export_ci_yaml`.
    if !doc.jobs.values().any(|job| job.uses.is_some()) {
        doc.compile()?;
    }
    Ok(doc)
}

async fn verify_ci_file_sync(path: &Path, expected: &str, provider: CiProvider) -> RunResult {
    let meta = tokio::fs::symlink_metadata(path).await.map_err(|err| {
        format!(
            "CI wrapper {} is missing or unreadable ({err}). Generate it with: kat0-pipeline export-ci {}",
            path.display(),
            provider.cli_flag()
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(format!("Refusing to check symlinked CI file: {}", path.display()).into());
    }
    if meta.len() > MAX_CI_YAML_BYTES {
        return Err(format!(
            "Existing CI file {} exceeds maximum size of {MAX_CI_YAML_BYTES} bytes",
            path.display()
        )
        .into());
    }
    let actual = tokio::fs::read_to_string(path)
        .await
        .map_err(|err| format!("Failed to read {}: {err}", path.display()))?;
    if actual != expected {
        return Err(format!(
            "CI wrapper {} is out of sync with workflow. Regenerate with: kat0-pipeline export-ci {}",
            path.display(),
            provider.cli_flag()
        )
        .into());
    }
    Ok(())
}

async fn write_ci_file_atomic(path: &Path, content: &str, force: bool) -> RunResult {
    let path = path.to_owned();
    let bytes = content.as_bytes().to_vec();
    tokio::task::spawn_blocking(move || -> io::Result<()> {
        if path.file_name().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Invalid CI output path: {}", path.display()),
            ));
        }

        let mut existed = false;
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
                    format!("CI output path is a directory: {}", path.display()),
                ));
            }
            Ok(meta) => {
                existed = true;
                if !force {
                    if meta.len() > MAX_CI_YAML_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            format!(
                                "Refusing to overwrite hand-written file {} (pass --force to replace)",
                                path.display()
                            ),
                        ));
                    }
                    let existing = std::fs::read_to_string(&path)?;
                    if !existing.starts_with(GENERATED_CI_HEADER) {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            format!(
                                "Refusing to overwrite non-generated file {} (pass --force to replace)",
                                path.display()
                            ),
                        ));
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }

        let parent = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::create_dir_all(parent)?;

        let mut staged = tempfile::Builder::new()
            .prefix(".kat0-ci-")
            .tempfile_in(parent)?;
        staged.write_all(&bytes)?;
        staged.as_file().sync_all()?;

        if existed {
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
    use kat0_pipeline_engine::{InitTemplate, render_init_template};

    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_export_ci_args_and_rejects_conflicts() {
        assert_eq!(parse(&os(&["--help"])), Ok(ParsedExportCi::Help));

        let ParsedExportCi::Command(gh) = parse(&os(&["--github", "--shards", "4"])).unwrap()
        else {
            panic!("expected github command");
        };
        assert_eq!(gh.provider, CiProvider::Github);
        assert_eq!(gh.shards, 4);
        assert_eq!(
            gh.output_path,
            PathBuf::from(".github/workflows/kat0-pipeline.yml")
        );

        let ParsedExportCi::Command(gl) = parse(&os(&["--gitlab", "--check"])).unwrap() else {
            panic!("expected gitlab command");
        };
        assert_eq!(gl.provider, CiProvider::Gitlab);
        assert!(gl.check);
        assert_eq!(gl.output_path, PathBuf::from(".gitlab-ci.yml"));

        assert!(parse(&os(&[])).is_err());
        assert!(parse(&os(&["--github", "--gitlab"])).is_err());
        assert!(parse(&os(&["--github", "--check", "--force"])).is_err());
        assert!(parse(&os(&["--github", "--shards", "0"])).is_err());
        assert!(parse(&os(&["--github", "--unknown"])).is_err());
    }

    #[tokio::test]
    async fn export_ci_round_trips_github_and_gitlab_check_and_blocks_drift_and_clobber() {
        let dir = tempfile::tempdir().unwrap();
        let workflow_path = dir.path().join("kat0-pipeline.toml");
        std::fs::write(&workflow_path, render_init_template(InitTemplate::Rust)).unwrap();

        let gh_out = dir.path().join(".github/workflows/kat0-pipeline.yml");
        let gl_out = dir.path().join(".gitlab-ci.yml");

        // Export GitHub Actions wrapper and verify --check passes.
        execute(ExportCiCommand {
            provider: CiProvider::Github,
            workflow_path: workflow_path.clone(),
            workflow_rel_path: "kat0-pipeline.toml".into(),
            output_path: gh_out.clone(),
            shards: 2,
            shard_strategy: ShardStrategy::ConsistentHash,
            kat0_version: "0.9.0".into(),
            binary_sha256: None,
            release_repo: DEFAULT_RELEASE_REPO.into(),
            check: false,
            force: false,
        })
        .await
        .unwrap();

        execute(ExportCiCommand {
            provider: CiProvider::Github,
            workflow_path: workflow_path.clone(),
            workflow_rel_path: "kat0-pipeline.toml".into(),
            output_path: gh_out.clone(),
            shards: 2,
            shard_strategy: ShardStrategy::ConsistentHash,
            kat0_version: "0.9.0".into(),
            binary_sha256: None,
            release_repo: DEFAULT_RELEASE_REPO.into(),
            check: true,
            force: false,
        })
        .await
        .unwrap();

        // Drift detection: modifying YAML makes --check fail.
        let mut drifted = std::fs::read_to_string(&gh_out).unwrap();
        drifted.push_str("# drifted\n");
        std::fs::write(&gh_out, drifted).unwrap();
        let err = execute(ExportCiCommand {
            provider: CiProvider::Github,
            workflow_path: workflow_path.clone(),
            workflow_rel_path: "kat0-pipeline.toml".into(),
            output_path: gh_out.clone(),
            shards: 2,
            shard_strategy: ShardStrategy::ConsistentHash,
            kat0_version: "0.9.0".into(),
            binary_sha256: None,
            release_repo: DEFAULT_RELEASE_REPO.into(),
            check: true,
            force: false,
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("out of sync"), "unexpected: {err}");

        // No-clobber on hand-written GitLab CI file without --force.
        std::fs::write(&gl_out, "stages: [custom]\n").unwrap();
        let clobber_err = execute(ExportCiCommand {
            provider: CiProvider::Gitlab,
            workflow_path: workflow_path.clone(),
            workflow_rel_path: "kat0-pipeline.toml".into(),
            output_path: gl_out.clone(),
            shards: 1,
            shard_strategy: ShardStrategy::ConsistentHash,
            kat0_version: "0.9.0".into(),
            binary_sha256: None,
            release_repo: DEFAULT_RELEASE_REPO.into(),
            check: false,
            force: false,
        })
        .await
        .unwrap_err();
        assert!(
            clobber_err.to_string().contains("non-generated"),
            "unexpected: {clobber_err}"
        );

        // With --force, overwrites and passes --gitlab --check.
        execute(ExportCiCommand {
            provider: CiProvider::Gitlab,
            workflow_path: workflow_path.clone(),
            workflow_rel_path: "kat0-pipeline.toml".into(),
            output_path: gl_out.clone(),
            shards: 1,
            shard_strategy: ShardStrategy::ConsistentHash,
            kat0_version: "0.9.0".into(),
            binary_sha256: None,
            release_repo: DEFAULT_RELEASE_REPO.into(),
            check: false,
            force: true,
        })
        .await
        .unwrap();
        execute(ExportCiCommand {
            provider: CiProvider::Gitlab,
            workflow_path,
            workflow_rel_path: "kat0-pipeline.toml".into(),
            output_path: gl_out,
            shards: 1,
            shard_strategy: ShardStrategy::ConsistentHash,
            kat0_version: "0.9.0".into(),
            binary_sha256: None,
            release_repo: DEFAULT_RELEASE_REPO.into(),
            check: true,
            force: false,
        })
        .await
        .unwrap();
    }
}
