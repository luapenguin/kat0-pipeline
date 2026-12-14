// SPDX-License-Identifier: AGPL-3.0-only

//! Validated release domain types, layout path resolver, atomic file writer, and streaming SHA-256.

use std::{
    collections::BTreeMap,
    error::Error,
    fmt::Write as _,
    fs::{self, File},
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
};

use kat0_pipeline_engine::{
    ReleaseArchiveFormat, WorkflowDoc, ci_export::release_layout, sha256::Sha256,
    validate_sha256_hex, validate_target_triple,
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

    pub(super) fn sbom_path(&self) -> PathBuf {
        self.workspace_root.join(release_layout::RELEASE_SBOM_PATH)
    }

    pub(super) fn sha256sums_bundle_path(&self) -> PathBuf {
        self.workspace_root
            .join(release_layout::RELEASE_SHA256SUMS_BUNDLE_PATH)
    }

    pub(super) fn notes_path(&self) -> PathBuf {
        self.workspace_root.join(release_layout::RELEASE_NOTES_PATH)
    }

    pub(super) fn tool_versions_path(&self) -> PathBuf {
        self.workspace_root
            .join(release_layout::RELEASE_TOOL_VERSIONS_PATH)
    }

    pub(super) fn local_runs_dir(&self) -> PathBuf {
        self.workspace_root
            .join(release_layout::RELEASE_LOCAL_RUNS_DIR)
    }

    pub(super) fn lockfile_path(&self) -> PathBuf {
        self.workspace_root.join(".kat0").join("workflows.lock")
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
pub(super) struct WorkspaceManifest {
    pub(super) workspace: WorkspaceSection,
}

#[derive(Deserialize)]
pub(super) struct WorkspaceSection {
    pub(super) package: WorkspacePackageSection,
}

#[derive(Deserialize)]
pub(super) struct WorkspacePackageSection {
    pub(super) version: String,
    #[serde(default)]
    pub(super) license: Option<String>,
    #[serde(default)]
    pub(super) repository: Option<String>,
}

/// Reads and parses the root `<root>/Cargo.toml` workspace manifest.
pub(super) fn read_workspace_manifest(paths: &ReleasePaths) -> ReleaseResult<WorkspaceManifest> {
    let manifest_path = paths.cargo_toml_path();
    verify_regular_nonempty_file(&manifest_path, "Cargo.toml")?;
    let content = fs::read_to_string(&manifest_path)
        .map_err(|err| format!("Failed to read {}: {err}", manifest_path.display()))?;
    toml::from_str(&content)
        .map_err(|err| format!("Failed to parse {}: {err}", manifest_path.display()).into())
}

/// Reads and validates `[workspace.package].version` from `<root>/Cargo.toml`.
pub(super) fn read_workspace_version(paths: &ReleasePaths) -> ReleaseResult<ReleaseVersion> {
    let parsed = read_workspace_manifest(paths)?;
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

/// Validates that `path` exists as a regular, non-symlink, non-empty file.
pub(super) fn verify_regular_nonempty_file(path: &Path, label: &str) -> ReleaseResult {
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

/// Converts a [`Path`] to UTF-8 or returns a clear diagnostic error.
pub(super) fn path_utf8(path: &Path) -> ReleaseResult<&str> {
    path.to_str()
        .ok_or_else(|| format!("Path is not valid UTF-8: {}", path.display()).into())
}

/// Loads `dist/SHA256SUMS.txt`, validates every local file's SHA-256 digest on disk, and returns
/// the full expected remote asset digest map (all listed archives plus `SHA256SUMS.txt` itself).
pub(super) fn load_verified_expected_assets(
    paths: &ReleasePaths,
) -> ReleaseResult<BTreeMap<String, String>> {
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

    // Include optional Cosign Sigstore bundle for SHA256SUMS.txt when staged in dist/.
    let bundle_path = paths.sha256sums_bundle_path();
    match fs::symlink_metadata(&bundle_path) {
        Ok(_) => {
            verify_regular_nonempty_file(
                &bundle_path,
                release_layout::RELEASE_SHA256SUMS_BUNDLE_FILE,
            )?;
            let bundle_raw = fs::read_to_string(&bundle_path)
                .map_err(|err| format!("Failed to read {}: {err}", bundle_path.display()))?;
            let _: serde_json::Value = serde_json::from_str(&bundle_raw).map_err(|err| {
                format!(
                    "Invalid JSON in Cosign Sigstore bundle {}: {err}",
                    bundle_path.display()
                )
            })?;
            let bundle_hex = sha256_file_hex(&bundle_path)?;
            expected.insert(
                release_layout::RELEASE_SHA256SUMS_BUNDLE_FILE.to_owned(),
                bundle_hex,
            );
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!("Failed to inspect {}: {err}", bundle_path.display()).into());
        }
    }
    Ok(expected)
}

/// Reads `[ci.release].publish_crates` from `<workspace_root>/release.toml`.
/// Defaults fail-closed to `true` when `release.toml` or `[ci.release]` is absent.
pub(super) fn resolve_require_crates_published(paths: &ReleasePaths) -> ReleaseResult<bool> {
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
