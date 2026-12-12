// SPDX-License-Identifier: AGPL-3.0-only

//! Idempotent GitLab Release publisher backed by the persistent GitLab Generic Package Registry
//! and `glab release create`.
//!
//! Security & integrity guarantees:
//! - Verifies local `dist/SHA256SUMS.txt` and every local file before touching GitLab.
//! - Honors `[ci.release].publish_crates` from `release.toml`: when `true`, requires all 6 crates
//!   in `PUBLISHABLE_CRATES` to be `Published` (non-yanked) in the crates.io sparse index before
//!   creating the public GitLab release.
//! - Passes GitLab authentication headers via a private temporary `curl --config` file (`0600`)
//!   instead of command-line arguments so tokens never appear in process listings.
//! - Downloads every uploaded Generic Package Registry asset back into a temporary directory and
//!   verifies its SHA-256 digest against `SHA256SUMS.txt` before creating the GitLab Release with
//!   permanent package links.

use std::{io::Write as _, time::Duration};

use serde::Serialize;

use crate::ci::PUBLISHABLE_CRATES;

use super::{
    command::{CommandOutput, CommandRunner, SystemCommandRunner, format_command_failure},
    crates::sparse_index::{
        self, CrateIndexStatus, DEFAULT_INDEX_RETRY_DELAYS, parse_curl_http_response,
    },
    model::{
        ReleasePaths, ReleaseResult, load_verified_expected_assets, path_utf8,
        read_workspace_version, resolve_require_crates_published, sha256_file_hex,
        verify_regular_nonempty_file,
    },
};

const GITLAB_PACKAGE_NAME: &str = "kat0-pipeline";

/// Validated GitLab CI / API context resolved from environment variables.
#[derive(Clone, Debug)]
pub(super) struct GitlabPublishContext {
    pub(super) api_v4_url: String,
    pub(super) project_id: String,
    pub(super) auth_header_name: &'static str,
    pub(super) auth_token: String,
}

impl GitlabPublishContext {
    pub(super) fn from_env() -> ReleaseResult<Self> {
        let api_v4_url = std::env::var("CI_API_V4_URL")
            .map_err(|_| "Missing required CI_API_V4_URL for GitLab release publication")?;
        let project_id = std::env::var("CI_PROJECT_ID")
            .map_err(|_| "Missing required CI_PROJECT_ID for GitLab release publication")?;

        let (auth_header_name, auth_token) = match std::env::var("GITLAB_TOKEN") {
            Ok(token) if !token.trim().is_empty() => ("PRIVATE-TOKEN", token),
            _ => match std::env::var("CI_JOB_TOKEN") {
                Ok(token) if !token.trim().is_empty() => ("JOB-TOKEN", token),
                _ => {
                    return Err(
                        "Missing GitLab credentials: set GITLAB_TOKEN or CI_JOB_TOKEN".into(),
                    );
                }
            },
        };

        Self::new(api_v4_url, project_id, auth_header_name, auth_token)
    }

    pub(super) fn new(
        api_v4_url: String,
        project_id: String,
        auth_header_name: &'static str,
        auth_token: String,
    ) -> ReleaseResult<Self> {
        let api_trimmed = api_v4_url.trim().trim_end_matches('/');
        if !api_trimmed.starts_with("https://")
            || api_trimmed.len() <= "https://".len()
            || api_trimmed.len() > 256
            || api_trimmed
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(format!(
                "Invalid CI_API_V4_URL {api_v4_url:?}: must be a clean https:// URL without whitespace or control characters"
            )
            .into());
        }

        let proj_trimmed = project_id.trim();
        if proj_trimmed.is_empty()
            || proj_trimmed.len() > 128
            || !proj_trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'%'))
        {
            return Err(format!(
                "Invalid CI_PROJECT_ID {project_id:?}: expected numeric or URL-encoded project identifier"
            )
            .into());
        }

        if auth_token.is_empty() || auth_token.chars().any(char::is_control) {
            return Err("Invalid GitLab auth token (empty or contains control characters)".into());
        }

        Ok(Self {
            api_v4_url: api_trimmed.to_owned(),
            project_id: proj_trimmed.to_owned(),
            auth_header_name,
            auth_token,
        })
    }

    pub(super) fn generic_package_url(&self, version: &str, filename: &str) -> String {
        format!(
            "{}/projects/{}/packages/generic/{GITLAB_PACKAGE_NAME}/{version}/{filename}",
            self.api_v4_url, self.project_id
        )
    }
}

#[derive(Serialize)]
struct GitlabAssetLink {
    name: String,
    url: String,
    link_type: &'static str,
}

/// Entrypoint for `xtask release publish-gitlab`.
pub(super) fn run(paths: &ReleasePaths) -> ReleaseResult {
    let ctx = GitlabPublishContext::from_env()?;
    let runner = SystemCommandRunner;
    publish_gitlab_with(paths, &ctx, &runner, DEFAULT_INDEX_RETRY_DELAYS)
}

pub(super) fn publish_gitlab_with(
    paths: &ReleasePaths,
    ctx: &GitlabPublishContext,
    runner: &dyn CommandRunner,
    index_retry_delays: &[Duration],
) -> ReleaseResult {
    let version = read_workspace_version(paths)?;
    let tag = version.expected_tag();
    let cwd = paths.workspace_root();

    let notes_path = paths.notes_path();
    verify_regular_nonempty_file(&notes_path, "release notes")?;
    let notes_path_str = path_utf8(&notes_path)?;

    let expected_assets = load_verified_expected_assets(paths)?;

    if resolve_require_crates_published(paths)? {
        let crate_statuses = sparse_index::query_workspace_crates(
            runner,
            cwd,
            version.as_str(),
            index_retry_delays,
        )?;
        let mut missing_crates: Vec<&str> = Vec::new();
        let mut yanked_crates: Vec<&str> = Vec::new();
        for crate_name in PUBLISHABLE_CRATES {
            match crate_statuses.get(crate_name).copied() {
                Some(CrateIndexStatus::Published) => {}
                Some(CrateIndexStatus::Yanked) => yanked_crates.push(crate_name),
                Some(CrateIndexStatus::Missing) | None => missing_crates.push(crate_name),
            }
        }
        if !yanked_crates.is_empty() {
            return Err(format!(
                "Refusing to publish GitLab release {}: crates.io version {} is YANKED for [{}]. \
                 Human decision required (cut a patch version instead).",
                tag.as_str(),
                version.as_str(),
                yanked_crates.join(", ")
            )
            .into());
        }
        if !missing_crates.is_empty() {
            return Err(format!(
                "Refusing to publish GitLab release {}: crates.io version {} is still missing for [{}]. \
                 Re-run publish-crates first.",
                tag.as_str(),
                version.as_str(),
                missing_crates.join(", ")
            )
            .into());
        }
    } else {
        println!(
            "Skipping crates.io sparse-index check because [ci.release].publish_crates = false in release.toml."
        );
    }

    // Write auth header into a private temporary curl config file (`0600`) so tokens never appear
    // in process argument lists (`ps` / `/proc/<pid>/cmdline`).
    let mut curl_cfg = tempfile::Builder::new()
        .prefix("kat0-gl-auth-")
        .tempfile()?;
    writeln!(
        curl_cfg,
        "header = \"{}: {}\"",
        ctx.auth_header_name,
        escape_curl_config_value(&ctx.auth_token)
    )?;
    curl_cfg.as_file().sync_all()?;
    let curl_cfg_str = path_utf8(curl_cfg.path())?;

    let verify_tmp = tempfile::Builder::new()
        .prefix("kat0-gl-verify-")
        .tempdir()?;
    let dist_dir = paths.dist_dir();
    let mut asset_links = Vec::with_capacity(expected_assets.len());

    for (filename, expected_hex) in &expected_assets {
        let local_path = dist_dir.join(filename);
        let local_path_str = path_utf8(&local_path)?;
        let package_url = ctx.generic_package_url(version.as_str(), filename);

        let upload_args = [
            "-sS",
            "--proto",
            "=https",
            "--max-time",
            "120",
            "--config",
            curl_cfg_str,
            "--upload-file",
            local_path_str,
            "-w",
            "\n%{http_code}",
            package_url.as_str(),
        ];
        let upload_out = runner.run_capture(cwd, "curl", &upload_args)?;
        if !upload_out.success {
            return Err(format_command_failure("curl", &upload_args, &upload_out).into());
        }
        let (_, upload_code) = parse_curl_http_response(&upload_out.stdout)?;
        if !matches!(upload_code, 200 | 201) {
            return Err(format!(
                "GitLab Generic Package Registry upload failed for {filename:?} (HTTP {upload_code})"
            )
            .into());
        }

        let downloaded_path = verify_tmp.path().join(filename);
        let downloaded_str = path_utf8(&downloaded_path)?;
        let dl_args = [
            "-sS",
            "--proto",
            "=https",
            "--max-time",
            "120",
            "--config",
            curl_cfg_str,
            "-o",
            downloaded_str,
            "-w",
            "\n%{http_code}",
            package_url.as_str(),
        ];
        let dl_out = runner.run_capture(cwd, "curl", &dl_args)?;
        if !dl_out.success {
            return Err(format_command_failure("curl", &dl_args, &dl_out).into());
        }
        let (_, dl_code) = parse_curl_http_response(&dl_out.stdout)?;
        if dl_code != 200 {
            return Err(format!(
                "GitLab Generic Package Registry verification download failed for {filename:?} (HTTP {dl_code})"
            )
            .into());
        }
        verify_regular_nonempty_file(&downloaded_path, filename)?;
        let remote_hex = sha256_file_hex(&downloaded_path)?;
        if remote_hex != *expected_hex {
            return Err(format!(
                "SHA-256 mismatch for GitLab Generic Package Registry asset {filename:?}: \
                 expected {expected_hex}, remote has {remote_hex}"
            )
            .into());
        }

        asset_links.push(GitlabAssetLink {
            name: filename.clone(),
            url: package_url,
            link_type: "package",
        });
    }

    // Check if the GitLab release already exists (idempotent resume).
    let view_args = ["release", "view", tag.as_str()];
    let view_out = runner.run_capture(cwd, "glab", &view_args)?;
    if view_out.success {
        println!(
            "GitLab release {} already exists and all {} Generic Package Registry asset(s) match SHA256SUMS.txt (no-op).",
            tag.as_str(),
            asset_links.len()
        );
        return Ok(());
    }
    if !is_gitlab_release_not_found(&view_out) {
        return Err(format_command_failure("glab", &view_args, &view_out).into());
    }

    let links_json = serde_json::to_string(&asset_links)?;
    let title = format!("kat0-pipeline {}", tag.as_str());
    let create_args = [
        "release",
        "create",
        tag.as_str(),
        "--name",
        title.as_str(),
        "--notes-file",
        notes_path_str,
        "--assets-links",
        links_json.as_str(),
    ];
    let create_out = runner.run_capture(cwd, "glab", &create_args)?;
    if !create_out.success {
        return Err(format_command_failure("glab", &create_args, &create_out).into());
    }

    println!(
        "Published GitLab release {} with {} verified Generic Package Registry link(s).",
        tag.as_str(),
        asset_links.len()
    );
    Ok(())
}

fn is_gitlab_release_not_found(output: &CommandOutput) -> bool {
    let combined = format!("{}\n{}", output.stderr, output.stdout).to_ascii_lowercase();
    combined.contains("404")
        || combined.contains("not found")
        || combined.contains("release not found")
}

fn escape_curl_config_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, fs, path::Path};

    use kat0_pipeline_engine::{ci_export::release_layout, sha256};

    use super::*;

    type CommandHandler = Box<dyn FnMut(&str, &[&str]) -> ReleaseResult<CommandOutput>>;

    struct MockRunner {
        handler: RefCell<CommandHandler>,
        calls: RefCell<Vec<(String, Vec<String>)>>,
    }

    impl MockRunner {
        fn new<F>(f: F) -> Self
        where
            F: FnMut(&str, &[&str]) -> ReleaseResult<CommandOutput> + 'static,
        {
            Self {
                handler: RefCell::new(Box::new(f)),
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl CommandRunner for MockRunner {
        fn run_capture(
            &self,
            _cwd: &Path,
            program: &str,
            args: &[&str],
        ) -> ReleaseResult<CommandOutput> {
            self.calls.borrow_mut().push((
                program.to_owned(),
                args.iter().map(|arg| (*arg).to_owned()).collect(),
            ));
            (self.handler.borrow_mut())(program, args)
        }
    }

    fn ok_stdout(stdout: impl Into<String>) -> CommandOutput {
        CommandOutput {
            success: true,
            code: Some(0),
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    fn err_stderr(stderr: impl Into<String>) -> CommandOutput {
        CommandOutput {
            success: false,
            code: Some(1),
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }

    fn setup_gitlab_fixture(
        version: &str,
        publish_crates: bool,
    ) -> (tempfile::TempDir, ReleasePaths, String, Vec<u8>, Vec<u8>) {
        let dir = tempfile::tempdir().unwrap();
        let paths = ReleasePaths::new(dir.path().to_path_buf());
        fs::write(
            paths.cargo_toml_path(),
            format!("[workspace.package]\nversion = \"{version}\"\n"),
        )
        .unwrap();
        fs::write(
            paths.workspace_root().join("release.toml"),
            format!(
                r#"
schema_version = 1
title = "GitLab Release"

[ci.release]
publish_github = false
publish_gitlab = true
publish_crates = {publish_crates}

[ci.release.workflows]
verify = "workflows/release-verify.toml"
build = "workflows/release-build.toml"
gate = "workflows/release-gate.toml"
publish_gitlab = "workflows/gitlab/release-publish.toml"
publish_crates = "workflows/release-publish-crates.toml"

[[ci.release.targets]]
triple = "x86_64-unknown-linux-gnu"
os = "linux"
archive = "tar.gz"

[jobs.noop]
title = "Noop"
steps = [{{ id = "s1", title = "s1", command = ["echo", "ok"] }}]
"#
            ),
        )
        .unwrap();

        fs::create_dir_all(paths.dist_dir()).unwrap();
        fs::write(paths.notes_path(), b"### Added\n- GitLab release\n").unwrap();

        let archive_name = format!("kat0-pipeline-v{version}-x86_64-unknown-linux-gnu.tar.gz");
        let archive_bytes = b"gitlab-archive-bytes".to_vec();
        let archive_hex = sha256::hex_prefix(&archive_bytes, 32);
        fs::write(paths.dist_dir().join(&archive_name), &archive_bytes).unwrap();

        let sums_bytes =
            release_layout::format_checksum_line(&archive_hex, &archive_name).into_bytes();
        fs::write(paths.sha256sums_path(), &sums_bytes).unwrap();

        (dir, paths, archive_name, archive_bytes, sums_bytes)
    }

    #[test]
    fn validates_gitlab_context_and_rejects_insecure_api_url() {
        let ctx = GitlabPublishContext::new(
            "https://gitlab.example.com/api/v4/".into(),
            "42".into(),
            "PRIVATE-TOKEN",
            "glpat-secret".into(),
        )
        .unwrap();
        assert_eq!(
            ctx.generic_package_url("0.21.0", "SHA256SUMS.txt"),
            "https://gitlab.example.com/api/v4/projects/42/packages/generic/kat0-pipeline/0.21.0/SHA256SUMS.txt"
        );

        assert!(
            GitlabPublishContext::new(
                "http://gitlab.example.com/api/v4".into(),
                "42".into(),
                "PRIVATE-TOKEN",
                "tok".into(),
            )
            .is_err()
        );
        assert!(
            GitlabPublishContext::new(
                "https://gitlab.example.com/api/v4".into(),
                "../evil".into(),
                "PRIVATE-TOKEN",
                "tok".into(),
            )
            .is_err()
        );
    }

    #[test]
    fn publish_gitlab_uploads_verifies_sha256_and_creates_release_with_permanent_links() {
        let (_dir, paths, archive_name, archive_bytes, sums_bytes) =
            setup_gitlab_fixture("0.21.0", false);
        let ctx = GitlabPublishContext::new(
            "https://gitlab.com/api/v4".into(),
            "12345".into(),
            "PRIVATE-TOKEN",
            "glpat-super-secret-value".into(),
        )
        .unwrap();

        let runner = MockRunner::new(move |program, args| match program {
            "curl" => {
                // Token must never appear in curl argv (passed only via --config file).
                assert!(
                    !args
                        .iter()
                        .any(|arg| arg.contains("glpat-super-secret-value"))
                );
                assert!(args.contains(&"--config"));
                if args.contains(&"--upload-file") {
                    Ok(ok_stdout("{\"message\":\"201 Created\"}\n201"))
                } else {
                    let out_idx = args.iter().position(|a| *a == "-o").unwrap();
                    let dest = Path::new(args[out_idx + 1]);
                    let url = args.last().copied().unwrap_or_default();
                    let bytes = if url.ends_with("SHA256SUMS.txt") {
                        &sums_bytes
                    } else {
                        &archive_bytes
                    };
                    fs::write(dest, bytes)?;
                    Ok(ok_stdout("\n200"))
                }
            }
            "glab" if args == ["release", "view", "v0.21.0"] => {
                Ok(err_stderr("404 Release Not Found"))
            }
            "glab" if args.first() == Some(&"release") && args.get(1) == Some(&"create") => {
                let links_idx = args.iter().position(|a| *a == "--assets-links").unwrap();
                let links = args[links_idx + 1];
                assert!(links.contains(&archive_name));
                assert!(links.contains("SHA256SUMS.txt"));
                assert!(links.contains("packages/generic/kat0-pipeline/0.21.0/"));
                Ok(ok_stdout("created"))
            }
            other => Err(format!("unexpected call: {other} {args:?}").into()),
        });

        publish_gitlab_with(&paths, &ctx, &runner, &[]).unwrap();
        assert!(runner.calls.borrow().iter().any(
            |(prog, args)| prog == "glab" && args.get(1).map(String::as_str) == Some("create")
        ));
    }

    #[test]
    fn publish_gitlab_rejects_corrupted_registry_asset_and_blocks_yanked_crates() {
        let (_dir, paths, _archive_name, _archive_bytes, sums_bytes) =
            setup_gitlab_fixture("0.21.0", false);
        let ctx = GitlabPublishContext::new(
            "https://gitlab.com/api/v4".into(),
            "12345".into(),
            "JOB-TOKEN",
            "job-secret-token".into(),
        )
        .unwrap();

        let tampered_runner = MockRunner::new(move |program, args| {
            assert_eq!(
                program, "curl",
                "glab must never be called after SHA-256 mismatch"
            );
            if args.contains(&"--upload-file") {
                Ok(ok_stdout("\n201"))
            } else {
                let out_idx = args.iter().position(|a| *a == "-o").unwrap();
                let dest = Path::new(args[out_idx + 1]);
                let url = args.last().copied().unwrap_or_default();
                let bytes: &[u8] = if url.ends_with("SHA256SUMS.txt") {
                    &sums_bytes
                } else {
                    b"corrupted-remote-bytes"
                };
                fs::write(dest, bytes)?;
                Ok(ok_stdout("\n200"))
            }
        });
        let err = publish_gitlab_with(&paths, &ctx, &tampered_runner, &[]).unwrap_err();
        assert!(err.to_string().contains("SHA-256 mismatch"));

        // When publish_crates = true, a yanked crate blocks GitLab publication before any upload.
        let (_dir2, paths2, _, _, _) = setup_gitlab_fixture("0.21.0", true);
        let yanked_runner = MockRunner::new(|program, args| {
            assert_eq!(program, "curl");
            let url = args.last().copied().unwrap_or_default();
            let crate_name = url.rsplit('/').next().unwrap_or_default();
            let yanked = crate_name == "kat0-pipeline-store";
            Ok(ok_stdout(format!(
                "{{\"name\":\"{crate_name}\",\"vers\":\"0.21.0\",\"yanked\":{yanked}}}\n200"
            )))
        });
        let yanked_err = publish_gitlab_with(&paths2, &ctx, &yanked_runner, &[]).unwrap_err();
        assert!(yanked_err.to_string().contains("YANKED"));
    }

    #[test]
    fn publish_gitlab_is_idempotent_when_release_already_exists() {
        let (_dir, paths, _archive_name, archive_bytes, sums_bytes) =
            setup_gitlab_fixture("0.21.0", false);
        let ctx = GitlabPublishContext::new(
            "https://gitlab.com/api/v4".into(),
            "12345".into(),
            "JOB-TOKEN",
            "job-secret".into(),
        )
        .unwrap();

        let runner = MockRunner::new(move |program, args| match program {
            "curl" if args.contains(&"--upload-file") => Ok(ok_stdout("\n201")),
            "curl" => {
                let out_idx = args.iter().position(|a| *a == "-o").unwrap();
                let dest = Path::new(args[out_idx + 1]);
                let url = args.last().copied().unwrap_or_default();
                fs::write(
                    dest,
                    if url.ends_with("SHA256SUMS.txt") {
                        &sums_bytes
                    } else {
                        &archive_bytes
                    },
                )?;
                Ok(ok_stdout("\n200"))
            }
            "glab" if args == ["release", "view", "v0.21.0"] => Ok(ok_stdout("v0.21.0")),
            other => Err(format!("should not call {other} {args:?}").into()),
        });

        publish_gitlab_with(&paths, &ctx, &runner, &[]).unwrap();
    }
}
