// SPDX-License-Identifier: AGPL-3.0-only

//! Release automation subcommands (`cargo run --locked -p xtask -- release <subcommand>`).
//!
//! All paths derive from `panel::workspace_root()` + `kat0_pipeline_engine::ci_export::release_layout`.

mod adapter_rpc;
mod build;
mod checksums;
mod clean;
mod command;
mod crates;
mod github;
mod gitlab;
mod lock;
mod model;
mod notes;
mod package;
mod sbom;
mod version;

use model::{ReleasePaths, ReleaseResult};

const RELEASE_USAGE: &str = "\
Usage:
    cargo run --locked -p xtask -- release clean [--runs]
    cargo run --locked -p xtask -- release validate-version
    cargo run --locked -p xtask -- release tool-versions
    cargo run --locked -p xtask -- release notes
    cargo run --locked -p xtask -- release build
    cargo run --locked -p xtask -- release package
    cargo run --locked -p xtask -- release sbom
    cargo run --locked -p xtask -- release checksums
    cargo run --locked -p xtask -- release lock [--check]
    cargo run --locked -p xtask -- release publish-draft
    cargo run --locked -p xtask -- release publish-crates
    cargo run --locked -p xtask -- release promote
    cargo run --locked -p xtask -- release publish-gitlab
    cargo run --locked -p xtask -- release adapter-rpc";

/// Parsed subcommand for `xtask release`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReleaseAction {
    Clean { include_runs: bool },
    ValidateVersion,
    ToolVersions,
    Notes,
    Build,
    Package,
    Sbom,
    Checksums,
    Lock { check: bool },
    PublishDraft,
    PublishCrates,
    Promote,
    PublishGitlab,
    AdapterRpc,
}

/// Parses arguments passed after `release`.
pub(crate) fn parse_args(args: &[&str]) -> ReleaseResult<ReleaseAction> {
    match args {
        ["clean"] => Ok(ReleaseAction::Clean {
            include_runs: false,
        }),
        ["clean", "--runs"] => Ok(ReleaseAction::Clean { include_runs: true }),
        ["validate-version"] => Ok(ReleaseAction::ValidateVersion),
        ["tool-versions"] => Ok(ReleaseAction::ToolVersions),
        ["notes"] => Ok(ReleaseAction::Notes),
        ["build"] => Ok(ReleaseAction::Build),
        ["package"] => Ok(ReleaseAction::Package),
        ["sbom"] => Ok(ReleaseAction::Sbom),
        ["checksums"] => Ok(ReleaseAction::Checksums),
        ["lock"] => Ok(ReleaseAction::Lock { check: false }),
        ["lock", "--check"] => Ok(ReleaseAction::Lock { check: true }),
        ["publish-draft"] => Ok(ReleaseAction::PublishDraft),
        ["publish-crates"] => Ok(ReleaseAction::PublishCrates),
        ["promote"] => Ok(ReleaseAction::Promote),
        ["publish-gitlab"] => Ok(ReleaseAction::PublishGitlab),
        ["adapter-rpc"] => Ok(ReleaseAction::AdapterRpc),
        _ => Err(RELEASE_USAGE.into()),
    }
}

/// Executes the parsed `release` subcommand against the workspace root.
pub(crate) fn execute(action: ReleaseAction) -> ReleaseResult {
    let paths = ReleasePaths::from_workspace();
    match action {
        ReleaseAction::Clean { include_runs } => clean::run(&paths, include_runs),
        ReleaseAction::ValidateVersion => version::validate_version(&paths),
        ReleaseAction::ToolVersions => version::record_tool_versions(&paths),
        ReleaseAction::Notes => notes::run(&paths),
        ReleaseAction::Build => build::run(&paths),
        ReleaseAction::Package => package::run(&paths),
        ReleaseAction::Sbom => sbom::run(&paths),
        ReleaseAction::Checksums => checksums::run(&paths),
        ReleaseAction::Lock { check } => lock::run(&paths, check),
        ReleaseAction::PublishDraft => github::run_publish_draft(&paths),
        ReleaseAction::PublishCrates => crates::run(&paths),
        ReleaseAction::Promote => github::run_promote(&paths),
        ReleaseAction::PublishGitlab => gitlab::run(&paths),
        ReleaseAction::AdapterRpc => adapter_rpc::run(&paths),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use kat0_pipeline_engine::{ci_export::release_layout, sha256};

    use super::*;

    #[test]
    fn parses_release_subcommands() {
        assert_eq!(
            parse_args(&["clean"]).unwrap(),
            ReleaseAction::Clean {
                include_runs: false
            }
        );
        assert_eq!(
            parse_args(&["clean", "--runs"]).unwrap(),
            ReleaseAction::Clean { include_runs: true }
        );
        assert_eq!(
            parse_args(&["validate-version"]).unwrap(),
            ReleaseAction::ValidateVersion
        );
        assert_eq!(
            parse_args(&["tool-versions"]).unwrap(),
            ReleaseAction::ToolVersions
        );
        assert_eq!(parse_args(&["notes"]).unwrap(), ReleaseAction::Notes);
        assert_eq!(parse_args(&["build"]).unwrap(), ReleaseAction::Build);
        assert_eq!(parse_args(&["package"]).unwrap(), ReleaseAction::Package);
        assert_eq!(parse_args(&["sbom"]).unwrap(), ReleaseAction::Sbom);
        assert_eq!(
            parse_args(&["checksums"]).unwrap(),
            ReleaseAction::Checksums
        );
        assert_eq!(
            parse_args(&["lock"]).unwrap(),
            ReleaseAction::Lock { check: false }
        );
        assert_eq!(
            parse_args(&["lock", "--check"]).unwrap(),
            ReleaseAction::Lock { check: true }
        );
        assert_eq!(
            parse_args(&["publish-draft"]).unwrap(),
            ReleaseAction::PublishDraft
        );
        assert_eq!(
            parse_args(&["publish-crates"]).unwrap(),
            ReleaseAction::PublishCrates
        );
        assert_eq!(parse_args(&["promote"]).unwrap(), ReleaseAction::Promote);
        assert_eq!(
            parse_args(&["publish-gitlab"]).unwrap(),
            ReleaseAction::PublishGitlab
        );
        assert_eq!(
            parse_args(&["adapter-rpc"]).unwrap(),
            ReleaseAction::AdapterRpc
        );
        assert!(parse_args(&[]).is_err());
        assert!(parse_args(&["unknown"]).is_err());
        assert!(parse_args(&["clean", "--extra"]).is_err());
        assert!(parse_args(&["lock", "--extra"]).is_err());
    }

    #[test]
    fn clean_removes_only_derived_artifacts_and_preserves_local_runs_unless_runs_flag_set() {
        let dir = tempfile::tempdir().unwrap();
        let paths = ReleasePaths::new(dir.path().to_path_buf());
        let local_run = dir
            .path()
            .join(release_layout::RELEASE_LOCAL_RUNS_DIR)
            .join("run-123");
        fs::create_dir_all(&local_run).unwrap();
        fs::write(local_run.join("snapshot.json"), b"{}").unwrap();

        model::write_atomic_noclobber(&paths.notes_path(), b"notes").unwrap();
        model::write_atomic_noclobber(&paths.tool_versions_path(), b"{}").unwrap();
        model::write_atomic_noclobber(&paths.dist_dir().join("a.tar.gz"), b"abc").unwrap();

        clean::run(&paths, false).unwrap();

        assert!(!paths.dist_dir().exists());
        assert!(!paths.notes_path().exists());
        assert!(!paths.tool_versions_path().exists());
        assert!(local_run.join("snapshot.json").is_file());

        // Second clean is an idempotent no-op.
        clean::run(&paths, false).unwrap();
        assert!(local_run.join("snapshot.json").is_file());

        // Explicit `clean --runs` purges `local-runs/`.
        clean::run(&paths, true).unwrap();
        assert!(!paths.local_runs_dir().exists());
    }

    #[test]
    fn extracts_changelog_section_with_strict_and_unreleased_fallback_modes() {
        let changelog = "\
# Changelog

## [Unreleased]

### Added
- Pending feature

## [0.17.2] - 2026-12-11

### Added
- Shipped feature
";
        let (shipped, kind) = notes::extract_changelog_section(changelog, "0.17.2", false).unwrap();
        assert_eq!(kind, "version");
        assert!(shipped.contains("Shipped feature"));

        let (unreleased, kind) =
            notes::extract_changelog_section(changelog, "0.18.0", true).unwrap();
        assert_eq!(kind, "Unreleased");
        assert!(unreleased.contains("Pending feature"));

        // Strict tagged release mode rejects missing explicit version section.
        assert!(notes::extract_changelog_section(changelog, "0.18.0", false).is_err());
    }

    #[test]
    fn checksums_verifies_sidecars_rejects_orphans_and_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let paths = ReleasePaths::new(dir.path().to_path_buf());
        let dist = paths.dist_dir();
        fs::create_dir_all(&dist).unwrap();

        let archive_a = "kat0-pipeline-v0.18.0-aarch64-apple-darwin.tar.gz";
        let archive_b = "kat0-pipeline-v0.18.0-x86_64-unknown-linux-gnu.tar.gz";
        let bytes_a = b"archive-a-bytes";
        let bytes_b = b"archive-b-bytes";
        let hash_a = sha256::hex_prefix(bytes_a, 32);
        let hash_b = sha256::hex_prefix(bytes_b, 32);

        fs::write(dist.join(archive_b), bytes_b).unwrap();
        fs::write(
            dist.join(release_layout::release_digest_filename(archive_b)),
            release_layout::format_checksum_line(&hash_b, archive_b),
        )
        .unwrap();
        fs::write(dist.join(archive_a), bytes_a).unwrap();
        fs::write(
            dist.join(release_layout::release_digest_filename(archive_a)),
            release_layout::format_checksum_line(&hash_a, archive_a),
        )
        .unwrap();

        checksums::verify_and_write_sums(&paths, "v0.18.0").unwrap();
        let sums = fs::read_to_string(paths.sha256sums_path()).unwrap();
        assert_eq!(
            sums,
            format!("{hash_a}  {archive_a}\n{hash_b}  {archive_b}\n")
        );

        // Stale archive from older version is rejected fail-closed.
        fs::remove_file(paths.sha256sums_path()).unwrap();
        fs::write(
            dist.join("kat0-pipeline-v0.17.2-x86_64-unknown-linux-gnu.tar.gz"),
            b"old",
        )
        .unwrap();
        assert!(checksums::verify_and_write_sums(&paths, "v0.18.0").is_err());

        // Tampered archive digest is rejected.
        fs::remove_file(dist.join("kat0-pipeline-v0.17.2-x86_64-unknown-linux-gnu.tar.gz"))
            .unwrap();
        fs::write(dist.join(archive_a), b"tampered").unwrap();
        assert!(checksums::verify_and_write_sums(&paths, "v0.18.0").is_err());
    }

    #[test]
    fn load_verified_expected_assets_includes_valid_cosign_bundle_and_rejects_malformed_json() {
        let dir = tempfile::tempdir().unwrap();
        let paths = ReleasePaths::new(dir.path().to_path_buf());
        let dist = paths.dist_dir();
        fs::create_dir_all(&dist).unwrap();

        let archive = "kat0-pipeline-v0.21.0-x86_64-unknown-linux-gnu.tar.gz";
        let archive_bytes = b"verified-release-archive";
        let archive_hex = sha256::hex_prefix(archive_bytes, 32);
        fs::write(dist.join(archive), archive_bytes).unwrap();
        fs::write(
            paths.sha256sums_path(),
            release_layout::format_checksum_line(&archive_hex, archive),
        )
        .unwrap();

        // Without Cosign bundle: only archive + SHA256SUMS.txt.
        let base_assets = model::load_verified_expected_assets(&paths).unwrap();
        assert_eq!(base_assets.len(), 2);
        assert!(!base_assets.contains_key(release_layout::RELEASE_SHA256SUMS_BUNDLE_FILE));

        // With valid Cosign Sigstore bundle JSON: included with exact SHA-256.
        let bundle_bytes = br#"{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}"#;
        fs::write(paths.sha256sums_bundle_path(), bundle_bytes).unwrap();
        let with_bundle = model::load_verified_expected_assets(&paths).unwrap();
        assert_eq!(with_bundle.len(), 3);
        assert_eq!(
            with_bundle.get(release_layout::RELEASE_SHA256SUMS_BUNDLE_FILE),
            Some(&sha256::hex_prefix(bundle_bytes, 32))
        );

        // Corrupted JSON bundle is rejected fail-closed.
        fs::write(paths.sha256sums_bundle_path(), b"{not-valid-json").unwrap();
        assert!(model::load_verified_expected_assets(&paths).is_err());
    }
}
