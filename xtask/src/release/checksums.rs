// SPDX-License-Identifier: AGPL-3.0-only

//! Release gate checksum verification: validates every per-archive `.sha256` sidecar, rejects
//! orphan or stale-version files in `dist/`, and writes deterministic `SHA256SUMS.txt`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

use kat0_pipeline_engine::ci_export::release_layout;

use super::model::{
    ReleasePaths, ReleaseResult, parse_checksum_line, read_workspace_version, sha256_file_hex,
    write_atomic_noclobber,
};

/// Verifies all `dist/*.sha256` sidecars against their archives and emits `dist/SHA256SUMS.txt`
/// in deterministic `LC_ALL=C` filename order.
pub(super) fn run(paths: &ReleasePaths) -> ReleaseResult {
    let version = read_workspace_version(paths)?;
    let tag = version.expected_tag();
    verify_and_write_sums(paths, tag.as_str())
}

pub(super) fn verify_and_write_sums(paths: &ReleasePaths, tag: &str) -> ReleaseResult {
    let dist_dir = paths.dist_dir();
    if !dist_dir.is_dir() {
        return Err(format!(
            "Release dist directory {} does not exist (run `xtask release package` first)",
            dist_dir.display()
        )
        .into());
    }

    let expected_prefix = format!("kat0-pipeline-{tag}-");
    let mut archives: BTreeSet<String> = BTreeSet::new();
    let mut artifacts: BTreeSet<String> = BTreeSet::new();
    let mut sidecars: BTreeMap<String, String> = BTreeMap::new();

    for entry in fs::read_dir(&dist_dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(format!("Refusing symlink inside dist/: {}", path.display()).into());
        }
        if !meta.is_file() {
            return Err(
                format!("Unexpected non-file entry inside dist/: {}", path.display()).into(),
            );
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| format!("Non-UTF-8 filename in dist/: {}", path.display()))?;

        if name == release_layout::RELEASE_SHA256SUMS_FILE {
            return Err(format!(
                "{} already exists in dist/ (run `xtask release clean` first)",
                path.display()
            )
            .into());
        }
        if let Some(artifact_name) = name.strip_suffix(".sha256") {
            if !is_expected_dist_artifact(artifact_name, &expected_prefix) {
                return Err(format!(
                    "Unexpected or stale sidecar {name:?} in dist/ (expected prefix {expected_prefix:?})"
                )
                .into());
            }
            sidecars.insert(artifact_name.to_owned(), name);
        } else if is_expected_dist_artifact(&name, &expected_prefix) {
            if is_expected_archive(&name, &expected_prefix) {
                archives.insert(name.clone());
            }
            artifacts.insert(name);
        } else {
            return Err(format!(
                "Unexpected or stale file {name:?} in dist/ (expected prefix {expected_prefix:?})"
            )
            .into());
        }
    }

    if archives.is_empty() {
        return Err(format!(
            "No release archives matching {expected_prefix}* found in {}",
            dist_dir.display()
        )
        .into());
    }

    for artifact_name in &artifacts {
        if !sidecars.contains_key(artifact_name) {
            return Err(format!(
                "Missing .sha256 sidecar for artifact {artifact_name:?} in {}",
                dist_dir.display()
            )
            .into());
        }
    }
    for artifact_name in sidecars.keys() {
        if !artifacts.contains(artifact_name) {
            return Err(format!(
                "Orphan .sha256 sidecar for missing artifact {artifact_name:?} in {}",
                dist_dir.display()
            )
            .into());
        }
    }

    // BTreeSet yields strict byte-lexicographic (`LC_ALL=C`) deterministic ordering.
    let mut manifest = String::new();
    for artifact_name in &artifacts {
        let sidecar_name = release_layout::release_digest_filename(artifact_name);
        let sidecar_raw = fs::read_to_string(dist_dir.join(&sidecar_name))?;
        let lines: Vec<&str> = sidecar_raw.lines().collect();
        let [line] = lines.as_slice() else {
            return Err(format!(
                "Sidecar {sidecar_name:?} must contain exactly 1 checksum line, found {}",
                lines.len()
            )
            .into());
        };
        let (expected_hex, recorded_name) = parse_checksum_line(line)?;
        if recorded_name != *artifact_name {
            return Err(format!(
                "Sidecar {sidecar_name:?} references {recorded_name:?}, expected {artifact_name:?}"
            )
            .into());
        }
        let actual_hex = sha256_file_hex(&dist_dir.join(artifact_name))?;
        if actual_hex != expected_hex {
            return Err(format!(
                "SHA-256 mismatch for {artifact_name}: sidecar expects {expected_hex}, actual {actual_hex}"
            )
            .into());
        }
        manifest.push_str(&release_layout::format_checksum_line(
            &actual_hex,
            artifact_name,
        ));
    }

    let out_path = paths.sha256sums_path();
    write_atomic_noclobber(&out_path, manifest.as_bytes())?;
    println!(
        "Verified {} release artifact(s) ({} archive(s)) and wrote {}",
        artifacts.len(),
        archives.len(),
        out_path.display()
    );
    Ok(())
}

fn is_expected_dist_artifact(name: &str, expected_prefix: &str) -> bool {
    is_expected_archive(name, expected_prefix) || name == release_layout::RELEASE_SBOM_FILE
}

fn is_expected_archive(name: &str, expected_prefix: &str) -> bool {
    name.starts_with(expected_prefix) && (name.ends_with(".tar.gz") || name.ends_with(".zip"))
}
