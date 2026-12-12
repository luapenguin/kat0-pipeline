// SPDX-License-Identifier: AGPL-3.0-only

//! Atomic, idempotent GitHub Release staging (`publish-draft`) and promotion (`promote`).
//!
//! Order of operations:
//! 1. `publish-draft`: creates or reuses a draft release (`--verify-tag`), uploads only missing
//!    assets (`archives` + `SHA256SUMS.txt`), and verifies every uploaded asset's SHA-256 digest
//!    against `SHA256SUMS.txt`. Never promotes.
//! 2. `promote`: requires all 6 crates in `PUBLISHABLE_CRATES` to be `Published` (non-yanked) in
//!    the crates.io sparse index, re-verifies every draft asset digest against `SHA256SUMS.txt`,
//!    and only then promotes via `gh release edit <tag> --draft=false`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use kat0_pipeline_engine::{WorkflowDoc, ci_export::release_layout, validate_sha256_hex};
use serde::Deserialize;

use crate::ci::PUBLISHABLE_CRATES;

use super::{
    command::{CommandOutput, CommandRunner, SystemCommandRunner, format_command_failure},
    crates::sparse_index::{self, CrateIndexStatus, DEFAULT_INDEX_RETRY_DELAYS},
    model::{
        ReleasePaths, ReleaseResult, parse_checksum_line, read_workspace_version, sha256_file_hex,
    },
};

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GhReleaseView {
    is_draft: bool,
    #[serde(default)]
    assets: Vec<GhReleaseAsset>,
}

#[derive(Clone, Debug, Deserialize)]
struct GhReleaseAsset {
    name: String,
    #[serde(default)]
    digest: Option<String>,
}

#[derive(Deserialize)]
struct GhApiRelease {
    tag_name: String,
    draft: bool,
    #[serde(default)]
    assets: Vec<GhReleaseAsset>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum GhApiReleasesPages {
    Slurped(Vec<Vec<GhApiRelease>>),
    Flat(Vec<GhApiRelease>),
}

/// Entrypoint for `xtask release publish-draft`.
pub(super) fn run_publish_draft(paths: &ReleasePaths) -> ReleaseResult {
    let runner = SystemCommandRunner;
    publish_draft_with(paths, &runner)
}

/// Entrypoint for `xtask release promote`.
pub(super) fn run_promote(paths: &ReleasePaths) -> ReleaseResult {
    let runner = SystemCommandRunner;
    promote_with(paths, &runner, DEFAULT_INDEX_RETRY_DELAYS)
}

pub(super) fn publish_draft_with(
    paths: &ReleasePaths,
    runner: &dyn CommandRunner,
) -> ReleaseResult {
    let version = read_workspace_version(paths)?;
    let tag = version.expected_tag();
    let cwd = paths.workspace_root();

    let notes_path = paths.notes_path();
    verify_regular_nonempty_file(&notes_path, "release notes")?;
    let notes_path_str = path_utf8(&notes_path)?;

    let expected_assets = load_verified_expected_assets(paths)?;

    let existing = fetch_github_release(runner, cwd, tag.as_str())?;
    let existing_names: BTreeSet<String> = match existing {
        Some(release) if !release.is_draft => {
            verify_remote_release_assets(
                runner,
                cwd,
                tag.as_str(),
                &release.assets,
                &expected_assets,
            )?;
            println!(
                "GitHub release {} is already published with matching digests (no-op).",
                tag.as_str()
            );
            return Ok(());
        }
        Some(draft) => {
            println!(
                "Reusing existing draft GitHub release {} ({} asset(s) present).",
                tag.as_str(),
                draft.assets.len()
            );
            draft.assets.into_iter().map(|asset| asset.name).collect()
        }
        None => {
            let title = format!("kat0-pipeline {}", tag.as_str());
            let mut create_args: Vec<&str> =
                vec!["release", "create", tag.as_str(), "--draft", "--verify-tag"];
            if version.is_prerelease() {
                create_args.push("--prerelease");
            }
            create_args.extend(["--title", title.as_str(), "--notes-file", notes_path_str]);

            let output = runner.run_capture(cwd, "gh", &create_args)?;
            if !output.success {
                return Err(format_command_failure("gh", &create_args, &output).into());
            }
            println!("Created draft GitHub release {}.", tag.as_str());
            BTreeSet::new()
        }
    };

    let dist_dir = paths.dist_dir();
    let missing_paths: Vec<PathBuf> = expected_assets
        .keys()
        .filter(|name| !existing_names.contains(*name))
        .map(|name| dist_dir.join(name))
        .collect();

    if !missing_paths.is_empty() {
        let mut owned_paths: Vec<String> = Vec::with_capacity(missing_paths.len());
        for path in &missing_paths {
            owned_paths.push(path_utf8(path)?.to_owned());
        }
        let mut upload_args: Vec<&str> = vec!["release", "upload", tag.as_str()];
        for path_str in &owned_paths {
            upload_args.push(path_str.as_str());
        }
        let output = runner.run_capture(cwd, "gh", &upload_args)?;
        if !output.success {
            return Err(format_command_failure("gh", &upload_args, &output).into());
        }
        println!(
            "Uploaded {} missing asset(s) to draft release {}.",
            missing_paths.len(),
            tag.as_str()
        );
    }

    let verified_release = fetch_github_release(runner, cwd, tag.as_str())?.ok_or_else(|| {
        format!(
            "Draft GitHub release {} could not be queried after upload",
            tag.as_str()
        )
    })?;
    if !verified_release.is_draft {
        return Err(format!(
            "Expected GitHub release {} to remain in draft state during publish-draft, but it is already public",
            tag.as_str()
        )
        .into());
    }
    verify_remote_release_assets(
        runner,
        cwd,
        tag.as_str(),
        &verified_release.assets,
        &expected_assets,
    )?;

    println!(
        "Verified {} draft asset(s) for {} against SHA256SUMS.txt (draft NOT promoted).",
        expected_assets.len(),
        tag.as_str()
    );
    Ok(())
}

pub(super) fn promote_with(
    paths: &ReleasePaths,
    runner: &dyn CommandRunner,
    index_retry_delays: &[Duration],
) -> ReleaseResult {
    let version = read_workspace_version(paths)?;
    let tag = version.expected_tag();
    let cwd = paths.workspace_root();

    let expected_assets = load_verified_expected_assets(paths)?;
    let require_crates = resolve_require_crates_published(paths)?;

    if require_crates {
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
                "Refusing to promote GitHub release {}: crates.io version {} is YANKED for [{}]. \
                 Human decision required (do not promote an inconsistent release; cut a patch version instead).",
                tag.as_str(),
                version.as_str(),
                yanked_crates.join(", ")
            )
            .into());
        }
        if !missing_crates.is_empty() {
            return Err(format!(
                "Refusing to promote GitHub release {}: crates.io version {} is still missing for [{}]. \
                 Re-run publish-crates before promoting.",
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

    let release = fetch_github_release(runner, cwd, tag.as_str())?.ok_or_else(|| {
        format!(
            "Cannot promote GitHub release {}: no draft or published release exists (run publish-draft first)",
            tag.as_str()
        )
    })?;

    verify_remote_release_assets(runner, cwd, tag.as_str(), &release.assets, &expected_assets)?;

    if !release.is_draft {
        println!(
            "GitHub release {} is already public with matching digests (no-op).",
            tag.as_str()
        );
        return Ok(());
    }

    let edit_args = ["release", "edit", tag.as_str(), "--draft=false"];
    let output = runner.run_capture(cwd, "gh", &edit_args)?;
    if !output.success {
        return Err(format_command_failure("gh", &edit_args, &output).into());
    }

    if require_crates {
        println!(
            "Promoted GitHub release {} to public after verifying all 6 crates and {} asset digest(s).",
            tag.as_str(),
            expected_assets.len()
        );
    } else {
        println!(
            "Promoted GitHub release {} to public after verifying {} asset digest(s) (GitHub-only mode).",
            tag.as_str(),
            expected_assets.len()
        );
    }
    Ok(())
}

/// Reads `[ci.release].publish_crates` from `<workspace_root>/release.toml`.
/// Defaults fail-closed to `true` when `release.toml` or `[ci.release]` is absent.
fn resolve_require_crates_published(paths: &ReleasePaths) -> ReleaseResult<bool> {
    let release_toml = paths.workspace_root().join("release.toml");
    let meta = match fs::symlink_metadata(&release_toml) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(err) => {
            return Err(format!("Failed to access {}: {err}", release_toml.display()).into());
        }
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "Refusing symlink for release.toml: {}",
            release_toml.display()
        )
        .into());
    }
    let raw = fs::read_to_string(&release_toml)
        .map_err(|err| format!("Failed to read {}: {err}", release_toml.display()))?;
    let doc = WorkflowDoc::parse_toml(&raw)
        .map_err(|err| format!("Failed to parse {}: {err}", release_toml.display()))?;
    if let Some(ci) = &doc.ci {
        ci.validate()
            .map_err(|err| format!("Invalid [ci] in {}: {err}", release_toml.display()))?;
        if let Some(release_cfg) = &ci.release {
            return Ok(release_cfg.publish_crates);
        }
    }
    Ok(true)
}

/// Loads `dist/SHA256SUMS.txt`, validates every local file's SHA-256 digest on disk, and returns
/// the full expected remote asset digest map (all listed archives plus `SHA256SUMS.txt` itself).
fn load_verified_expected_assets(paths: &ReleasePaths) -> ReleaseResult<BTreeMap<String, String>> {
    let sums_path = paths.sha256sums_path();
    verify_regular_nonempty_file(&sums_path, "SHA256SUMS.txt")?;
    let raw = fs::read_to_string(&sums_path)
        .map_err(|err| format!("Failed to read {}: {err}", sums_path.display()))?;

    let dist_dir = paths.dist_dir();
    let mut expected = BTreeMap::new();
    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let (expected_hex, filename) = parse_checksum_line(line)?;
        if filename == release_layout::RELEASE_SHA256SUMS_FILE {
            return Err("SHA256SUMS.txt must not list itself as an archive entry".into());
        }
        if expected.contains_key(&filename) {
            return Err(format!("Duplicate asset {filename:?} in SHA256SUMS.txt").into());
        }
        let local_path = dist_dir.join(&filename);
        verify_regular_nonempty_file(&local_path, &filename)?;
        let actual_hex = sha256_file_hex(&local_path)?;
        if actual_hex != expected_hex {
            return Err(format!(
                "Local SHA-256 mismatch for {filename}: SHA256SUMS.txt expects {expected_hex}, disk has {actual_hex}"
            )
            .into());
        }
        expected.insert(filename, expected_hex);
    }

    if expected.is_empty() {
        return Err(format!(
            "{} contains no release archive entries",
            sums_path.display()
        )
        .into());
    }

    let sums_hex = sha256_file_hex(&sums_path)?;
    expected.insert(release_layout::RELEASE_SHA256SUMS_FILE.to_owned(), sums_hex);
    Ok(expected)
}

fn fetch_github_release(
    runner: &dyn CommandRunner,
    cwd: &Path,
    tag: &str,
) -> ReleaseResult<Option<GhReleaseView>> {
    let view_args = ["release", "view", tag, "--json", "isDraft,assets"];
    let output = runner.run_capture(cwd, "gh", &view_args)?;
    if output.success {
        let parsed: GhReleaseView = serde_json::from_str(&output.stdout)
            .map_err(|err| format!("Failed to parse JSON from `gh release view {tag}`: {err}"))?;
        return Ok(Some(parsed));
    }

    if !is_release_not_found(&output) {
        return Err(format_command_failure("gh", &view_args, &output).into());
    }

    // Fallback: `GET /repos/{owner}/{repo}/releases` via `gh api` always includes drafts even if
    // `gh release view <tag>` cannot resolve an unpublished draft tag.
    let api_args = [
        "api",
        "--paginate",
        "--slurp",
        "repos/{owner}/{repo}/releases",
    ];
    let api_output = runner.run_capture(cwd, "gh", &api_args)?;
    if !api_output.success {
        return Err(format_command_failure("gh", &api_args, &api_output).into());
    }
    let pages: GhApiReleasesPages = serde_json::from_str(&api_output.stdout)
        .map_err(|err| format!("Failed to parse JSON from `gh api releases`: {err}"))?;
    let releases = match pages {
        GhApiReleasesPages::Slurped(nested) => nested.into_iter().flatten().collect::<Vec<_>>(),
        GhApiReleasesPages::Flat(flat) => flat,
    };

    Ok(releases
        .into_iter()
        .find(|rel| rel.tag_name == tag)
        .map(|rel| GhReleaseView {
            is_draft: rel.draft,
            assets: rel.assets,
        }))
}

fn is_release_not_found(output: &CommandOutput) -> bool {
    let combined = format!("{}\n{}", output.stderr, output.stdout).to_ascii_lowercase();
    combined.contains("release not found")
        || combined.contains("not found")
        || combined.contains("http 404")
}

fn verify_remote_release_assets(
    runner: &dyn CommandRunner,
    cwd: &Path,
    tag: &str,
    remote_assets: &[GhReleaseAsset],
    expected_assets: &BTreeMap<String, String>,
) -> ReleaseResult {
    let mut remote_map: BTreeMap<&str, &GhReleaseAsset> = BTreeMap::new();
    for asset in remote_assets {
        if remote_map.insert(asset.name.as_str(), asset).is_some() {
            return Err(format!(
                "GitHub release {tag} contains duplicate remote asset {:?}",
                asset.name
            )
            .into());
        }
    }

    for remote_name in remote_map.keys() {
        if !expected_assets.contains_key(*remote_name) {
            return Err(format!(
                "GitHub release {tag} contains unexpected asset {remote_name:?} not present in SHA256SUMS.txt"
            )
            .into());
        }
    }

    let mut fallback_download_dir: Option<tempfile::TempDir> = None;

    for (name, expected_hex) in expected_assets {
        let Some(remote) = remote_map.get(name.as_str()) else {
            return Err(format!(
                "GitHub release {tag} is missing required asset {name:?} from SHA256SUMS.txt"
            )
            .into());
        };

        let remote_hex = match parse_github_asset_digest(remote.digest.as_deref(), name)? {
            Some(digest) => digest,
            None => {
                let tmp = match fallback_download_dir.as_ref() {
                    Some(existing) => existing,
                    None => {
                        let created = tempfile::Builder::new()
                            .prefix("kat0-gh-verify-")
                            .tempdir()?;
                        fallback_download_dir.insert(created)
                    }
                };
                let tmp_str = path_utf8(tmp.path())?;
                let dl_args = [
                    "release",
                    "download",
                    tag,
                    "--pattern",
                    name.as_str(),
                    "--dir",
                    tmp_str,
                ];
                let dl_output = runner.run_capture(cwd, "gh", &dl_args)?;
                if !dl_output.success {
                    return Err(format_command_failure("gh", &dl_args, &dl_output).into());
                }
                let downloaded = tmp.path().join(name);
                verify_regular_nonempty_file(&downloaded, name)?;
                sha256_file_hex(&downloaded)?
            }
        };

        if remote_hex != *expected_hex {
            return Err(format!(
                "SHA-256 mismatch for remote GitHub release asset {name:?} on {tag}: \
                 expected {expected_hex}, remote has {remote_hex}"
            )
            .into());
        }
    }

    Ok(())
}

fn parse_github_asset_digest(raw: Option<&str>, asset_name: &str) -> ReleaseResult<Option<String>> {
    let Some(value) = raw.map(str::trim).filter(|val| !val.is_empty()) else {
        return Ok(None);
    };
    let Some(hex_raw) = value.strip_prefix("sha256:") else {
        return Err(format!(
            "Unsupported digest format {value:?} for GitHub asset {asset_name:?} (expected `sha256:<64-hex>`)"
        )
        .into());
    };
    let normalized = hex_raw.to_ascii_lowercase();
    validate_sha256_hex(&normalized).map_err(|err| {
        format!("Invalid sha256 digest {value:?} for GitHub asset {asset_name:?}: {err}")
    })?;
    Ok(Some(normalized))
}

fn verify_regular_nonempty_file(path: &Path, label: &str) -> ReleaseResult {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| format!("Required {label} missing at {}: {err}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("Refusing symlink for {label}: {}", path.display()).into());
    }
    if !meta.is_file() {
        return Err(format!("Expected regular file for {label}: {}", path.display()).into());
    }
    if meta.len() == 0 {
        return Err(format!("Required {label} is empty: {}", path.display()).into());
    }
    Ok(())
}

fn path_utf8(path: &Path) -> ReleaseResult<&str> {
    path.to_str()
        .ok_or_else(|| format!("Path is not valid UTF-8: {}", path.display()).into())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use kat0_pipeline_engine::sha256;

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

    struct Fixture {
        _dir: tempfile::TempDir,
        paths: ReleasePaths,
        archive_name: String,
        archive_bytes: Vec<u8>,
        archive_hex: String,
        sums_bytes: Vec<u8>,
        sums_hex: String,
    }

    fn setup_fixture(version: &str) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let paths = ReleasePaths::new(dir.path().to_path_buf());
        fs::write(
            paths.cargo_toml_path(),
            format!("[workspace.package]\nversion = \"{version}\"\n"),
        )
        .unwrap();
        fs::create_dir_all(paths.dist_dir()).unwrap();
        fs::write(paths.notes_path(), b"### Added\n- Release notes\n").unwrap();

        let archive_name = format!("kat0-pipeline-v{version}-x86_64-unknown-linux-gnu.tar.gz");
        let archive_bytes = b"archive-binary-payload".to_vec();
        let archive_hex = sha256::hex_prefix(&archive_bytes, 32);
        fs::write(paths.dist_dir().join(&archive_name), &archive_bytes).unwrap();

        let sums_str = release_layout::format_checksum_line(&archive_hex, &archive_name);
        let sums_bytes = sums_str.into_bytes();
        let sums_hex = sha256::hex_prefix(&sums_bytes, 32);
        fs::write(paths.sha256sums_path(), &sums_bytes).unwrap();

        Fixture {
            _dir: dir,
            paths,
            archive_name,
            archive_bytes,
            archive_hex,
            sums_bytes,
            sums_hex,
        }
    }

    fn all_crates_index_json(
        version: &str,
        yanked_crate: Option<&str>,
        missing_crate: Option<&str>,
    ) -> impl Fn(&str, &[&str]) -> Option<CommandOutput> + 'static {
        let version = version.to_owned();
        let yanked = yanked_crate.map(str::to_owned);
        let missing = missing_crate.map(str::to_owned);
        move |program: &str, args: &[&str]| {
            if program != "curl" {
                return None;
            }
            let url = args.last().copied().unwrap_or_default();
            let crate_name = url.rsplit('/').next().unwrap_or_default();
            if missing.as_deref() == Some(crate_name) {
                return Some(ok_stdout("Not Found\n404"));
            }
            let is_yanked = yanked.as_deref() == Some(crate_name);
            Some(ok_stdout(format!(
                "{{\"name\":\"{crate_name}\",\"vers\":\"{version}\",\"yanked\":{is_yanked}}}\n200"
            )))
        }
    }

    #[test]
    fn publish_draft_creates_verifies_and_never_promotes() {
        let fx = setup_fixture("0.18.0-rc.1");
        let archive_name = fx.archive_name.clone();
        let archive_hex = fx.archive_hex.clone();
        let sums_hex = fx.sums_hex.clone();
        let mut created = false;
        let mut uploaded = false;

        let runner = MockRunner::new(move |program, args| {
            assert_eq!(program, "gh");
            match args {
                [
                    "release",
                    "view",
                    "v0.18.0-rc.1",
                    "--json",
                    "isDraft,assets",
                ] => {
                    if !created {
                        Ok(err_stderr("release not found"))
                    } else if uploaded {
                        Ok(ok_stdout(format!(
                            "{{\"isDraft\":true,\"assets\":[\
                             {{\"name\":\"{archive_name}\",\"digest\":\"sha256:{archive_hex}\"}},\
                             {{\"name\":\"SHA256SUMS.txt\",\"digest\":\"sha256:{sums_hex}\"}}\
                             ]}}"
                        )))
                    } else {
                        Ok(ok_stdout("{\"isDraft\":true,\"assets\":[]}"))
                    }
                }
                [
                    "api",
                    "--paginate",
                    "--slurp",
                    "repos/{owner}/{repo}/releases",
                ] => Ok(ok_stdout("[[]]")),
                ["release", "create", ..] => {
                    assert!(args.contains(&"--draft"));
                    assert!(args.contains(&"--verify-tag"));
                    assert!(args.contains(&"--prerelease"));
                    created = true;
                    Ok(ok_stdout(""))
                }
                ["release", "upload", "v0.18.0-rc.1", ..] => {
                    assert_eq!(args.len(), 5);
                    uploaded = true;
                    Ok(ok_stdout(""))
                }
                other => Err(format!("unexpected gh call: {other:?}").into()),
            }
        });

        publish_draft_with(&fx.paths, &runner).unwrap();
        assert!(
            !runner
                .calls
                .borrow()
                .iter()
                .any(
                    |(_, args)| args.first().map(String::as_str) == Some("release")
                        && args.get(1).map(String::as_str) == Some("edit")
                )
        );
    }

    #[test]
    fn publish_draft_reuses_draft_via_api_fallback_and_verifies_via_download_fallback() {
        let fx = setup_fixture("0.18.0");
        let archive_name = fx.archive_name.clone();
        let archive_bytes = fx.archive_bytes.clone();
        let sums_bytes = fx.sums_bytes.clone();
        let mut uploaded_sums = false;

        let runner = MockRunner::new(move |program, args| {
            assert_eq!(program, "gh");
            match args {
                // Simulate `gh release view` failing to resolve a draft tag -> fallback `gh api`.
                ["release", "view", "v0.18.0", "--json", "isDraft,assets"] => {
                    Ok(err_stderr("release not found"))
                }
                [
                    "api",
                    "--paginate",
                    "--slurp",
                    "repos/{owner}/{repo}/releases",
                ] => {
                    if !uploaded_sums {
                        Ok(ok_stdout(format!(
                            "[[{{\"tag_name\":\"v0.18.0\",\"draft\":true,\"assets\":[\
                              {{\"name\":\"{archive_name}\",\"digest\":null}}\
                            ]}}]]"
                        )))
                    } else {
                        Ok(ok_stdout(format!(
                            "[[{{\"tag_name\":\"v0.18.0\",\"draft\":true,\"assets\":[\
                              {{\"name\":\"{archive_name}\",\"digest\":null}},\
                              {{\"name\":\"SHA256SUMS.txt\",\"digest\":null}}\
                            ]}}]]"
                        )))
                    }
                }
                ["release", "upload", "v0.18.0", path] => {
                    // Only the missing SHA256SUMS.txt should be uploaded!
                    assert!(path.ends_with("SHA256SUMS.txt"));
                    uploaded_sums = true;
                    Ok(ok_stdout(""))
                }
                [
                    "release",
                    "download",
                    "v0.18.0",
                    "--pattern",
                    name,
                    "--dir",
                    dir,
                ] => {
                    let data = if *name == "SHA256SUMS.txt" {
                        &sums_bytes
                    } else {
                        &archive_bytes
                    };
                    fs::write(Path::new(dir).join(name), data)?;
                    Ok(ok_stdout(""))
                }
                other => Err(format!("unexpected gh call: {other:?}").into()),
            }
        });

        publish_draft_with(&fx.paths, &runner).unwrap();
        assert!(runner.calls.borrow().iter().any(|(prog, args)| prog == "gh"
            && args.first().map(String::as_str) == Some("release")
            && args.get(1).map(String::as_str) == Some("upload")));
    }

    #[test]
    fn publish_draft_published_release_is_noop_if_digests_match_and_errors_on_mismatch() {
        let fx = setup_fixture("0.18.0");
        let archive_name = fx.archive_name.clone();
        let archive_hex = fx.archive_hex.clone();
        let sums_hex = fx.sums_hex.clone();

        // Matching published release -> no-op.
        let matching_runner = MockRunner::new(move |_, _| {
            Ok(ok_stdout(format!(
                "{{\"isDraft\":false,\"assets\":[\
                 {{\"name\":\"{archive_name}\",\"digest\":\"sha256:{archive_hex}\"}},\
                 {{\"name\":\"SHA256SUMS.txt\",\"digest\":\"sha256:{sums_hex}\"}}\
                 ]}}"
            )))
        });
        publish_draft_with(&fx.paths, &matching_runner).unwrap();
        assert_eq!(matching_runner.calls.borrow().len(), 1);

        // Published release with different hash -> immediate error.
        let archive_name2 = fx.archive_name.clone();
        let sums_hex2 = fx.sums_hex.clone();
        let wrong_hex = "0".repeat(64);
        let mismatch_runner = MockRunner::new(move |_, _| {
            Ok(ok_stdout(format!(
                "{{\"isDraft\":false,\"assets\":[\
                 {{\"name\":\"{archive_name2}\",\"digest\":\"sha256:{wrong_hex}\"}},\
                 {{\"name\":\"SHA256SUMS.txt\",\"digest\":\"sha256:{sums_hex2}\"}}\
                 ]}}"
            )))
        });
        let err = publish_draft_with(&fx.paths, &mismatch_runner).unwrap_err();
        assert!(err.to_string().contains("SHA-256 mismatch"));
    }

    #[test]
    fn publish_draft_rejects_corrupted_draft_asset_digest() {
        let fx = setup_fixture("0.18.0");
        let archive_name = fx.archive_name.clone();
        let sums_hex = fx.sums_hex.clone();
        let bad_hex = "f".repeat(64);

        let runner = MockRunner::new(move |_, _| {
            Ok(ok_stdout(format!(
                "{{\"isDraft\":true,\"assets\":[\
                 {{\"name\":\"{archive_name}\",\"digest\":\"sha256:{bad_hex}\"}},\
                 {{\"name\":\"SHA256SUMS.txt\",\"digest\":\"sha256:{sums_hex}\"}}\
                 ]}}"
            )))
        });

        let err = publish_draft_with(&fx.paths, &runner).unwrap_err();
        assert!(err.to_string().contains("SHA-256 mismatch"));
    }

    #[test]
    fn promote_requires_all_six_crates_published_blocks_yanked_and_promotes_verified_draft() {
        let fx = setup_fixture("0.18.0");

        // 1. Yanked crate blocks promote with human-decision message and never touches gh.
        let yanked_curl = all_crates_index_json("0.18.0", Some("kat0-pipeline-engine"), None);
        let yanked_runner = MockRunner::new(move |program, args| {
            yanked_curl(program, args)
                .ok_or_else(|| format!("should not invoke {program} {args:?}").into())
        });
        let err = promote_with(&fx.paths, &yanked_runner, &[]).unwrap_err();
        assert!(err.to_string().contains("YANKED"));
        assert!(err.to_string().contains("kat0-pipeline-engine"));

        // 2. Missing crate blocks promote and never touches gh.
        let missing_curl = all_crates_index_json("0.18.0", None, Some("kat0-pipeline"));
        let missing_runner = MockRunner::new(move |program, args| {
            missing_curl(program, args)
                .ok_or_else(|| format!("should not invoke {program} {args:?}").into())
        });
        let err = promote_with(&fx.paths, &missing_runner, &[]).unwrap_err();
        assert!(err.to_string().contains("missing"));
        assert!(err.to_string().contains("kat0-pipeline"));

        // 3. All 6 crates published + verified draft -> calls `gh release edit v0.18.0 --draft=false`.
        let ok_curl = all_crates_index_json("0.18.0", None, None);
        let archive_name = fx.archive_name.clone();
        let archive_hex = fx.archive_hex.clone();
        let sums_hex = fx.sums_hex.clone();
        let promote_runner = MockRunner::new(move |program, args| {
            if let Some(resp) = ok_curl(program, args) {
                return Ok(resp);
            }
            match args {
                ["release", "view", "v0.18.0", "--json", "isDraft,assets"] => {
                    Ok(ok_stdout(format!(
                        "{{\"isDraft\":true,\"assets\":[\
                         {{\"name\":\"{archive_name}\",\"digest\":\"sha256:{archive_hex}\"}},\
                         {{\"name\":\"SHA256SUMS.txt\",\"digest\":\"sha256:{sums_hex}\"}}\
                         ]}}"
                    )))
                }
                ["release", "edit", "v0.18.0", "--draft=false"] => Ok(ok_stdout("")),
                other => Err(format!("unexpected gh call: {other:?}").into()),
            }
        });
        promote_with(&fx.paths, &promote_runner, &[]).unwrap();
        assert!(
            promote_runner
                .calls
                .borrow()
                .iter()
                .any(|(prog, args)| prog == "gh"
                    && args == &["release", "edit", "v0.18.0", "--draft=false"])
        );

        // 4. Already public with matching digests -> idempotent no-op without calling edit.
        let ok_curl2 = all_crates_index_json("0.18.0", None, None);
        let archive_name2 = fx.archive_name.clone();
        let archive_hex2 = fx.archive_hex.clone();
        let sums_hex2 = fx.sums_hex.clone();
        let already_public_runner = MockRunner::new(move |program, args| {
            if let Some(resp) = ok_curl2(program, args) {
                return Ok(resp);
            }
            match args {
                ["release", "view", "v0.18.0", "--json", "isDraft,assets"] => {
                    Ok(ok_stdout(format!(
                        "{{\"isDraft\":false,\"assets\":[\
                         {{\"name\":\"{archive_name2}\",\"digest\":\"sha256:{archive_hex2}\"}},\
                         {{\"name\":\"SHA256SUMS.txt\",\"digest\":\"sha256:{sums_hex2}\"}}\
                         ]}}"
                    )))
                }
                other => Err(format!("unexpected gh call: {other:?}").into()),
            }
        });
        promote_with(&fx.paths, &already_public_runner, &[]).unwrap();
    }

    #[test]
    fn promote_skips_crates_index_when_release_toml_disables_publish_crates_and_still_verifies_digests()
     {
        let fx = setup_fixture("0.21.0");
        fs::write(
            fx.paths.workspace_root().join("release.toml"),
            r#"
schema_version = 1
title = "GitHub-Only Release"

[ci.release]
publish_github = true
publish_gitlab = false
publish_crates = false

[ci.release.workflows]
verify = "workflows/release-verify.toml"
build = "workflows/release-build.toml"
gate = "workflows/release-gate.toml"
publish_draft = "workflows/github/release-publish-draft.toml"
promote = "workflows/github/release-promote.toml"

[[ci.release.targets]]
triple = "x86_64-unknown-linux-gnu"
os = "linux"
archive = "tar.gz"

[jobs.noop]
title = "Noop"
steps = [{ id = "s1", title = "s1", command = ["echo", "ok"] }]
"#,
        )
        .unwrap();

        let archive_name = fx.archive_name.clone();
        let archive_hex = fx.archive_hex.clone();
        let sums_hex = fx.sums_hex.clone();
        let ok_runner = MockRunner::new(move |program, args| {
            assert_eq!(
                program, "gh",
                "curl must not be called when publish_crates = false"
            );
            match args {
                ["release", "view", "v0.21.0", "--json", "isDraft,assets"] => {
                    Ok(ok_stdout(format!(
                        "{{\"isDraft\":true,\"assets\":[\
                         {{\"name\":\"{archive_name}\",\"digest\":\"sha256:{archive_hex}\"}},\
                         {{\"name\":\"SHA256SUMS.txt\",\"digest\":\"sha256:{sums_hex}\"}}\
                         ]}}"
                    )))
                }
                ["release", "edit", "v0.21.0", "--draft=false"] => Ok(ok_stdout("")),
                other => Err(format!("unexpected gh call: {other:?}").into()),
            }
        });
        promote_with(&fx.paths, &ok_runner, &[]).unwrap();
        assert!(
            ok_runner
                .calls
                .borrow()
                .iter()
                .any(|(prog, args)| prog == "gh"
                    && args == &["release", "edit", "v0.21.0", "--draft=false"])
        );

        // Corrupted digest is still rejected even when publish_crates = false.
        let archive_name2 = fx.archive_name.clone();
        let sums_hex2 = fx.sums_hex.clone();
        let bad_hex = "0".repeat(64);
        let bad_runner = MockRunner::new(move |program, _| {
            assert_eq!(program, "gh");
            Ok(ok_stdout(format!(
                "{{\"isDraft\":true,\"assets\":[\
                 {{\"name\":\"{archive_name2}\",\"digest\":\"sha256:{bad_hex}\"}},\
                 {{\"name\":\"SHA256SUMS.txt\",\"digest\":\"sha256:{sums_hex2}\"}}\
                 ]}}"
            )))
        });
        let err = promote_with(&fx.paths, &bad_runner, &[]).unwrap_err();
        assert!(err.to_string().contains("SHA-256 mismatch"));
    }
}
