// SPDX-License-Identifier: AGPL-3.0-only

//! Validated release domain types, layout path resolver, atomic file writer, and streaming SHA-256.

use std::{
    error::Error,
    fmt::Write as _,
    fs::{self, File},
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
};

use kat0_pipeline_engine::{
    ReleaseArchiveFormat, ci_export::release_layout, sha256::Sha256, validate_sha256_hex,
    validate_target_triple,
};
use serde::Deserialize;

use crate::panel;

pub(super) type ReleaseResult<T = ()> = Result<T, Box<dyn Error>>;

/// Canonical workspace-anchored paths derived from `panel::workspace_root()` and
/// `kat0_pipeline_engine::ci_export::release_layout` (never relative to `current_dir()`).
#[derive(Clone, Debug)]
pub(super) struct ReleasePaths {
    workspace_root: PathBuf,
}

impl ReleasePaths {
    pub(super) fn from_workspace() -> Self {
        Self::new(panel::workspace_root())
    }

    pub(super) fn new(workspace_root: PathBuf) -> Self {
        Self { workspace_root }
    }

    pub(super) fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub(super) fn dist_dir(&self) -> PathBuf {
        self.workspace_root.join(release_layout::RELEASE_DIST_DIR)
    }

    pub(super) fn sha256sums_path(&self) -> PathBuf {
        self.workspace_root
            .join(release_layout::RELEASE_SHA256SUMS_PATH)
    }

    pub(super) fn notes_path(&self) -> PathBuf {
        self.workspace_root.join(release_layout::RELEASE_NOTES_PATH)
    }

    pub(super) fn tool_versions_path(&self) -> PathBuf {
        self.workspace_root
            .join(release_layout::RELEASE_TOOL_VERSIONS_PATH)
    }

    pub(super) fn cargo_toml_path(&self) -> PathBuf {
        self.workspace_root.join("Cargo.toml")
    }

    pub(super) fn changelog_path(&self) -> PathBuf {
        self.workspace_root.join("CHANGELOG.md")
    }
}

/// Validated SemVer workspace version (without leading `v`, e.g. `0.18.0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ReleaseVersion(String);

impl ReleaseVersion {
    pub(super) fn parse(raw: &str) -> ReleaseResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > 64
            || !trimmed.as_bytes().first().is_some_and(u8::is_ascii_digit)
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
        {
            return Err(format!("Invalid workspace version {raw:?}").into());
        }
        Ok(Self(trimmed.to_owned()))
    }

    pub(super) fn as_str(&self) -> &str {
        &self.0
    }

    pub(super) fn expected_tag(&self) -> ReleaseTag {
        ReleaseTag(format!("v{}", self.0))
    }

    pub(super) fn is_prerelease(&self) -> bool {
        self.0.contains('-')
    }
}

/// Validated git release tag (`v<semver>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ReleaseTag(String);

impl ReleaseTag {
    pub(super) fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated Rust target triple (e.g. `x86_64-unknown-linux-gnu`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TargetTriple(String);

impl TargetTriple {
    pub(super) fn parse(raw: &str) -> ReleaseResult<Self> {
        let trimmed = raw.trim();
        validate_target_triple(trimmed, "KAT0_RELEASE_TARGET")
            .map_err(|err| format!("Invalid target triple: {err}"))?;
        Ok(Self(trimmed.to_owned()))
    }

    pub(super) fn as_str(&self) -> &str {
        &self.0
    }

    pub(super) fn is_windows(&self) -> bool {
        self.0.contains("windows")
    }

    pub(super) fn binary_filename(&self) -> &'static str {
        if self.is_windows() {
            "kat0-pipeline.exe"
        } else {
            "kat0-pipeline"
        }
    }

    pub(super) fn default_archive_format(&self) -> ReleaseArchiveFormat {
        if self.is_windows() {
            ReleaseArchiveFormat::Zip
        } else {
            ReleaseArchiveFormat::TarGz
        }
    }
}

#[derive(Deserialize)]
struct WorkspaceManifest {
    workspace: WorkspaceSection,
}

#[derive(Deserialize)]
struct WorkspaceSection {
    package: WorkspacePackageSection,
}

#[derive(Deserialize)]
struct WorkspacePackageSection {
    version: String,
}

/// Reads and validates `[workspace.package].version` from `<root>/Cargo.toml`.
pub(super) fn read_workspace_version(paths: &ReleasePaths) -> ReleaseResult<ReleaseVersion> {
    let manifest_path = paths.cargo_toml_path();
    let content = fs::read_to_string(&manifest_path)
        .map_err(|err| format!("Failed to read {}: {err}", manifest_path.display()))?;
    let parsed: WorkspaceManifest = toml::from_str(&content)
        .map_err(|err| format!("Failed to parse {}: {err}", manifest_path.display()))?;
    ReleaseVersion::parse(&parsed.workspace.package.version)
}

/// Writes `bytes` to `path` via a temporary file in the destination directory, calling `sync_all()`
/// and `persist_noclobber` so pre-existing files are never overwritten silently.
pub(super) fn write_atomic_noclobber(path: &Path, bytes: &[u8]) -> ReleaseResult {
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .ok_or_else(|| {
            format!(
                "Destination path has no parent directory: {}",
                path.display()
            )
        })?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("Refusing to write through symlink: {}", path.display()).into());
        }
        return Err(format!(
            "Refusing to overwrite existing release artifact {} (run `xtask release clean` first)",
            path.display()
        )
        .into());
    }
    fs::create_dir_all(parent)?;
    let mut staged = tempfile::Builder::new()
        .prefix(".kat0-rel-")
        .tempfile_in(parent)?;
    staged.write_all(bytes)?;
    staged.as_file().sync_all()?;
    staged.persist_noclobber(path).map_err(|err| {
        format!(
            "Failed to persist {} without clobbering: {}",
            path.display(),
            err.error
        )
    })?;
    Ok(())
}

/// Streams a file into `kat0_pipeline_engine::sha256::Sha256` and returns its lowercase 64-hex digest.
pub(super) fn sha256_file_hex(path: &Path) -> ReleaseResult<String> {
    let mut file =
        File::open(path).map_err(|err| format!("Failed to open {}: {err}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buf)
            .map_err(|err| format!("Failed to read {}: {err}", path.display()))?;
        if read == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..read) {
            hasher.update(chunk);
        }
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    Ok(out)
}

/// Parses a single `<64-hex>  <basename>` checksum line (two spaces).
pub(super) fn parse_checksum_line(line: &str) -> ReleaseResult<(String, String)> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let Some((hex, filename)) = trimmed.split_once("  ") else {
        return Err(format!(
            "Invalid checksum line {trimmed:?}: expected `<64-hex>  <basename>` (two spaces)"
        )
        .into());
    };
    validate_sha256_hex(hex).map_err(|err| format!("Invalid digest in checksum line: {err}"))?;
    if filename.is_empty()
        || filename.contains('/')
        || filename.contains('\\')
        || filename == "."
        || filename == ".."
        || filename.chars().any(char::is_control)
    {
        return Err(format!("Invalid filename {filename:?} in checksum line").into());
    }
    Ok((hex.to_owned(), filename.to_owned()))
}
