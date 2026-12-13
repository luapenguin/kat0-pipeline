// SPDX-License-Identifier: AGPL-3.0-only

//! Declarative release pipeline export configuration (`[ci.release]`) for `WorkflowDoc`.

use std::collections::{BTreeMap, BTreeSet};

use kat0_pipeline_protocol::limits::{
    MAX_RELEASE_APT_PACKAGE_BYTES, MAX_RELEASE_CROSS_APT_PACKAGES, MAX_RELEASE_ENV_NAME_BYTES,
    MAX_RELEASE_KAT0_DIGESTS, MAX_RELEASE_TARGETS,
};
use serde::{Deserialize, Serialize};

use super::CiTargetOs;
use super::config::default_true;
use crate::{EngineError, validate_safe_rel_path, validate_sha256_hex};

/// Source strategy for obtaining the `kat0-pipeline` binary inside generated release CI wrappers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseKat0Source {
    /// Download a pinned release archive verified by `[ci.release.kat0_digests]` (or `SHA256SUMS.txt`).
    #[default]
    Release,
    /// Build `kat0-pipeline` directly from the checked-out repository commit (dogfooding).
    Source,
}

impl ReleaseKat0Source {
    /// Canonical lowercase identifier (`release` or `source`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Release => "release",
            Self::Source => "source",
        }
    }

    /// Parses a canonical `kat0_from` strategy string (`release` or `source`).
    pub fn parse(raw: &str) -> Result<Self, EngineError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "release" => Ok(Self::Release),
            "source" => Ok(Self::Source),
            other => Err(EngineError::new(format!(
                "Unknown kat0_from strategy {other:?}. Valid values: release, source"
            ))),
        }
    }
}

/// Verification strategy when downloading `kat0-pipeline` from GitHub Releases
/// (`kat0_from = "release"`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseKat0Verify {
    /// Verify downloaded archives against `[ci.release.kat0_digests]` (or `SHA256SUMS.txt`).
    #[default]
    Sha256,
    /// Verify downloaded archives cryptographically via `gh attestation verify --repo <KAT0_REPO>`.
    Attestation,
    /// Verify both SHA-256 (`kat0_digests`/`SHA256SUMS.txt`) and `gh attestation verify`
    /// (defense-in-depth).
    Both,
}

impl ReleaseKat0Verify {
    /// Canonical lowercase identifier (`sha256`, `attestation`, or `both`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Attestation => "attestation",
            Self::Both => "both",
        }
    }

    /// Parses a canonical `kat0_verify` strategy string (`sha256`, `attestation`, or `both`).
    pub fn parse(raw: &str) -> Result<Self, EngineError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sha256" => Ok(Self::Sha256),
            "attestation" => Ok(Self::Attestation),
            "both" => Ok(Self::Both),
            other => Err(EngineError::new(format!(
                "Unknown kat0_verify strategy {other:?}. Valid values: sha256, attestation, both"
            ))),
        }
    }
}

/// Optional supply-chain traceability settings declared under `[ci.release.supply_chain]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseSupplyChainConfig {
    /// Generate a deterministic CycloneDX 1.5 JSON SBOM (`dist/sbom.cdx.json`) in `gate`
    /// (default: `false`).
    #[serde(default)]
    pub sbom: bool,
    /// Emit GitHub SLSA build provenance attestations (`actions/attest-build-provenance`) in a
    /// dedicated token-isolated `attest` job on release tags (default: `false`).
    #[serde(default)]
    pub attest_provenance: bool,
    /// Sign `dist/SHA256SUMS.txt` with keyless Cosign/Sigstore producing
    /// `dist/SHA256SUMS.txt.sigstore.json` on release tags (default: `false`).
    #[serde(default)]
    pub cosign: bool,
}

impl ReleaseSupplyChainConfig {
    /// Returns `true` when all optional supply-chain features are disabled.
    pub fn is_empty(&self) -> bool {
        !self.sbom && !self.attest_provenance && !self.cosign
    }

    /// Returns `true` when GitHub Actions export should emit the dedicated `attest` job.
    pub fn needs_github_attest_job(&self) -> bool {
        self.attest_provenance || self.cosign
    }
}

/// Authentication mode for publishing workspace crates to crates.io.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseCratesAuth {
    /// Ephemeral OIDC Trusted Publishing token minted inside the `publish-crates` job (`id-token: write`).
    #[default]
    Oidc,
    /// Static `CARGO_REGISTRY_TOKEN` secret scoped to `environment: release` (fallback).
    Token,
}

impl ReleaseCratesAuth {
    /// Canonical lowercase identifier (`oidc` or `token`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oidc => "oidc",
            Self::Token => "token",
        }
    }
}

/// Archive format packaged for a release build target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReleaseArchiveFormat {
    /// Gzipped tar archive (`.tar.gz`, Linux and macOS).
    #[serde(rename = "tar.gz")]
    TarGz,
    /// ZIP archive (`.zip`, Windows via `tar.exe -a`).
    #[serde(rename = "zip")]
    Zip,
}

impl ReleaseArchiveFormat {
    /// Canonical archive file extension without leading dot (`tar.gz` or `zip`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TarGz => "tar.gz",
            Self::Zip => "zip",
        }
    }

    /// Parses a canonical archive format string (`tar.gz` or `zip`).
    pub fn parse(raw: &str) -> Result<Self, EngineError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tar.gz" => Ok(Self::TarGz),
            "zip" => Ok(Self::Zip),
            other => Err(EngineError::new(format!(
                "Unknown release archive format {other:?}. Valid values: tar.gz, zip"
            ))),
        }
    }
}

/// Repository-relative POSIX paths to the reusable release sub-workflows (`[ci.release.workflows]`).
///
/// `verify`, `build`, and `gate` are always required. Provider-specific publication sub-workflows
/// (`publish_draft`/`promote` for GitHub, `publish_gitlab` for GitLab, and `publish_crates` for
/// crates.io) are required only when their corresponding publication channel is enabled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseWorkflowsConfig {
    /// Verification sub-workflow path (default: `"workflows/release-verify.toml"`).
    #[serde(default = "default_verify_workflow")]
    pub verify: String,
    /// Build & package sub-workflow path (default: `"workflows/release-build.toml"`).
    #[serde(default = "default_build_workflow")]
    pub build: String,
    /// Gate & checksum sub-workflow path (default: `"workflows/release-gate.toml"`).
    #[serde(default = "default_gate_workflow")]
    pub gate: String,
    /// GitHub draft publication sub-workflow path (required when `publish_github = true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_draft: Option<String>,
    /// GitHub release promotion sub-workflow path (required when `publish_github = true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promote: Option<String>,
    /// GitLab publication sub-workflow path (required when `publish_gitlab = true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_gitlab: Option<String>,
    /// crates.io publication sub-workflow path (required when `publish_crates = true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_crates: Option<String>,
}

impl Default for ReleaseWorkflowsConfig {
    fn default() -> Self {
        Self {
            verify: default_verify_workflow(),
            build: default_build_workflow(),
            gate: default_gate_workflow(),
            publish_draft: Some(default_publish_draft_workflow()),
            promote: Some(default_promote_workflow()),
            publish_gitlab: Some(default_publish_gitlab_workflow()),
            publish_crates: Some(default_publish_crates_workflow()),
        }
    }
}

impl ReleaseWorkflowsConfig {
    /// Returns all declared sub-workflow `(role, path)` pairs in canonical execution order.
    pub fn declared_entries(&self) -> Vec<(&'static str, &str)> {
        let mut entries = vec![
            ("verify", self.verify.as_str()),
            ("build", self.build.as_str()),
            ("gate", self.gate.as_str()),
        ];
        if let Some(path) = self.publish_draft.as_deref() {
            entries.push(("publish_draft", path));
        }
        if let Some(path) = self.promote.as_deref() {
            entries.push(("promote", path));
        }
        if let Some(path) = self.publish_gitlab.as_deref() {
            entries.push(("publish_gitlab", path));
        }
        if let Some(path) = self.publish_crates.as_deref() {
            entries.push(("publish_crates", path));
        }
        entries
    }

    /// Validates all declared sub-workflow paths and verifies that required publication
    /// sub-workflows are present for every enabled channel.
    pub fn validate_for_channels(
        &self,
        publish_github: bool,
        publish_gitlab: bool,
        publish_crates: bool,
    ) -> Result<(), EngineError> {
        if publish_github {
            if self.publish_draft.is_none() {
                return Err(EngineError::new(
                    "[ci.release.workflows].publish_draft is required when publish_github = true",
                ));
            }
            if self.promote.is_none() {
                return Err(EngineError::new(
                    "[ci.release.workflows].promote is required when publish_github = true",
                ));
            }
        }
        if publish_gitlab && self.publish_gitlab.is_none() {
            return Err(EngineError::new(
                "[ci.release.workflows].publish_gitlab is required when publish_gitlab = true",
            ));
        }
        if publish_crates && self.publish_crates.is_none() {
            return Err(EngineError::new(
                "[ci.release.workflows].publish_crates is required when publish_crates = true",
            ));
        }
        for (role, path) in self.declared_entries() {
            let label = format!("ci.release.workflows.{role}");
            validate_safe_rel_path(path, &label)?;
            if has_disallowed_ci_path_chars(path) {
                return Err(EngineError::new(format!(
                    "Release workflow path {path:?} in [{label}] contains shell or whitespace characters"
                )));
            }
        }
        Ok(())
    }
}

/// Declarative build target entry under `[[ci.release.targets]]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseTargetSpec {
    /// Rust target triple (for example, `"x86_64-unknown-linux-gnu"`).
    pub triple: String,
    /// Runner operating system (`linux`, `macos`, or `windows`).
    pub os: CiTargetOs,
    /// Archive format (`tar.gz` or `zip`).
    pub archive: ReleaseArchiveFormat,
    /// Whether the target binary can be smoke-tested natively on its runner (defaults to `true`).
    #[serde(default = "default_true")]
    pub native_smoke: bool,
    /// Optional Debian/Ubuntu cross-compilation packages installed on Linux runners.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cross_apt: Vec<String>,
}

impl ReleaseTargetSpec {
    /// Validates target triple, OS/archive compatibility, and Debian `cross_apt` package names.
    pub fn validate(&self) -> Result<(), EngineError> {
        validate_target_triple(&self.triple, "ci.release.targets[].triple")?;
        if !self.cross_apt.is_empty() && self.os != CiTargetOs::Linux {
            return Err(EngineError::new(format!(
                "Release target {:?} declares `cross_apt` packages on non-Linux OS {:?}",
                self.triple,
                self.os.as_str()
            )));
        }
        if self.cross_apt.len() > MAX_RELEASE_CROSS_APT_PACKAGES {
            return Err(EngineError::new(format!(
                "Release target {:?} exceeds maximum of {MAX_RELEASE_CROSS_APT_PACKAGES} cross_apt packages",
                self.triple
            )));
        }
        let mut seen_pkg = BTreeSet::new();
        for pkg in &self.cross_apt {
            validate_debian_package_name(pkg)?;
            if !seen_pkg.insert(pkg.as_str()) {
                return Err(EngineError::new(format!(
                    "Duplicate cross_apt package {pkg:?} on release target {:?}",
                    self.triple
                )));
            }
        }
        Ok(())
    }
}

/// Declarative release pipeline export configuration declared under `[ci.release]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseCiConfig {
    /// Protected CI deployment environment name used for publication jobs (default: `"release"`).
    #[serde(default = "default_release_environment")]
    pub provider_environment: String,
    /// Strategy for obtaining the `kat0-pipeline` binary inside CI (`release` or `source`).
    #[serde(default)]
    pub kat0_from: ReleaseKat0Source,
    /// Verification strategy when downloading `kat0-pipeline` in `kat0_from = "release"` mode
    /// (`sha256`, `attestation`, or `both`; default: `sha256`).
    #[serde(default)]
    pub kat0_verify: ReleaseKat0Verify,
    /// Optional supply-chain traceability controls (`sbom`, `attest_provenance`, `cosign`).
    #[serde(default, skip_serializing_if = "ReleaseSupplyChainConfig::is_empty")]
    pub supply_chain: ReleaseSupplyChainConfig,
    /// Whether to emit GitHub release staging and promotion jobs (`publish-draft` + `promote`;
    /// default: `true`).
    #[serde(default = "default_true")]
    pub publish_github: bool,
    /// Whether to emit GitLab release publication job (`release_publish_gitlab`; default: `true`).
    #[serde(default = "default_true")]
    pub publish_gitlab: bool,
    /// Whether to emit crates.io publication (`publish-crates`; default: `true`).
    #[serde(default = "default_true")]
    pub publish_crates: bool,
    /// Authentication strategy for publishing crates to crates.io (`oidc` or `token`).
    #[serde(default)]
    pub crates_auth: ReleaseCratesAuth,
    /// Required git tag prefix gating publication jobs (default: `"v"`).
    #[serde(default = "default_tag_prefix")]
    pub publish_on_tag_prefix: String,
    /// Optional map of target triple -> pinned 64-hex SHA-256 digest of the `kat0-pipeline`
    /// release archive when `kat0_from == ReleaseKat0Source::Release`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub kat0_digests: BTreeMap<String, String>,
    /// Repository-relative POSIX paths to the reusable release sub-workflows.
    #[serde(default)]
    pub workflows: ReleaseWorkflowsConfig,
    /// Build target matrix (`1..=MAX_RELEASE_TARGETS`, unique target triples).
    pub targets: Vec<ReleaseTargetSpec>,
}

impl ReleaseCiConfig {
    /// Validates all release export settings, quotas, target triples, and security constraints.
    pub fn validate(&self) -> Result<(), EngineError> {
        validate_environment_name(&self.provider_environment)?;
        validate_tag_prefix(&self.publish_on_tag_prefix)?;
        self.workflows.validate_for_channels(
            self.publish_github,
            self.publish_gitlab,
            self.publish_crates,
        )?;

        if self.kat0_digests.len() > MAX_RELEASE_KAT0_DIGESTS {
            return Err(EngineError::new(format!(
                "[ci.release.kat0_digests] exceeds maximum of {MAX_RELEASE_KAT0_DIGESTS} entries"
            )));
        }
        for (triple, digest) in &self.kat0_digests {
            validate_target_triple(triple, "ci.release.kat0_digests")?;
            validate_sha256_hex(digest)?;
        }

        if self.targets.is_empty() {
            return Err(EngineError::new(
                "[ci.release].targets must specify at least one release build target",
            ));
        }
        if self.targets.len() > MAX_RELEASE_TARGETS {
            return Err(EngineError::new(format!(
                "[ci.release].targets exceeds maximum of {MAX_RELEASE_TARGETS} entries"
            )));
        }
        let mut seen_triples = BTreeSet::new();
        for target in &self.targets {
            target.validate()?;
            if !seen_triples.insert(target.triple.as_str()) {
                return Err(EngineError::new(format!(
                    "Duplicate release target triple {:?} in [[ci.release.targets]]",
                    target.triple
                )));
            }
        }
        Ok(())
    }
}

fn default_release_environment() -> String {
    "release".to_owned()
}

fn default_tag_prefix() -> String {
    "v".to_owned()
}

fn default_verify_workflow() -> String {
    "workflows/release-verify.toml".to_owned()
}

fn default_build_workflow() -> String {
    "workflows/release-build.toml".to_owned()
}

fn default_gate_workflow() -> String {
    "workflows/release-gate.toml".to_owned()
}

fn default_publish_draft_workflow() -> String {
    "workflows/github/release-publish-draft.toml".to_owned()
}

fn default_publish_crates_workflow() -> String {
    "workflows/release-publish-crates.toml".to_owned()
}

fn default_promote_workflow() -> String {
    "workflows/github/release-promote.toml".to_owned()
}

fn default_publish_gitlab_workflow() -> String {
    "workflows/gitlab/release-publish.toml".to_owned()
}

fn has_disallowed_ci_path_chars(path: &str) -> bool {
    path.bytes().any(|b| {
        matches!(
            b,
            b'\'' | b'"' | b'$' | b'`' | b'\\' | b';' | b'|' | b'&' | b'<' | b'>' | b' ' | b'\t'
        )
    })
}

fn validate_environment_name(name: &str) -> Result<(), EngineError> {
    if name.is_empty()
        || name.len() > MAX_RELEASE_ENV_NAME_BYTES
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || !name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
    {
        return Err(EngineError::new(format!(
            "Invalid [ci.release].provider_environment {name:?}: expected 1..={MAX_RELEASE_ENV_NAME_BYTES} ASCII [A-Za-z0-9._-] starting with alphanumeric"
        )));
    }
    Ok(())
}

fn validate_tag_prefix(prefix: &str) -> Result<(), EngineError> {
    if prefix.is_empty()
        || prefix.len() > 16
        || !prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
    {
        return Err(EngineError::new(format!(
            "Invalid [ci.release].publish_on_tag_prefix {prefix:?}: expected 1..=16 safe ASCII tag prefix characters"
        )));
    }
    Ok(())
}

/// Validates a Rust target triple identifier (e.g. `x86_64-unknown-linux-gnu`).
pub fn validate_target_triple(triple: &str, field: &str) -> Result<(), EngineError> {
    if triple.is_empty()
        || triple.len() > 64
        || !triple.contains('-')
        || !triple
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !triple
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(EngineError::new(format!(
            "Invalid Rust target triple {triple:?} in [{field}]"
        )));
    }
    Ok(())
}

/// Validates a Debian package name per Debian Policy §5.6.1 (`^[a-z0-9][a-z0-9+.-]+$`, 2..=64 bytes).
pub(crate) fn validate_debian_package_name(pkg: &str) -> Result<(), EngineError> {
    let bytes = pkg.as_bytes();
    let valid_first = bytes
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let valid_rest = bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'.' | b'-'));
    if bytes.len() < 2 || bytes.len() > MAX_RELEASE_APT_PACKAGE_BYTES || !valid_first || !valid_rest
    {
        return Err(EngineError::new(format!(
            "Invalid Debian package name {pkg:?} in cross_apt: must match ^[a-z0-9][a-z0-9+.-]+$ (2..={MAX_RELEASE_APT_PACKAGE_BYTES} bytes)"
        )));
    }
    Ok(())
}
