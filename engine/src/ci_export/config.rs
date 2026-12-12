// SPDX-License-Identifier: AGPL-3.0-only

//! Declarative provider-specific CI export configuration (`[ci]`) for `WorkflowDoc`.
//!
//! Currently supports `[ci.github.triggers]` and `[ci.github.concurrency]` to control
//! generated GitHub Actions `on:` events and workflow-level `concurrency:` settings
//! without altering DAG execution or GitLab CI export.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fmt::Write as _,
};

use kat0_pipeline_protocol::limits::{
    MAX_CI_ACTION_PIN_OVERRIDES, MAX_CI_BRANCH_BYTES, MAX_CI_CONCURRENCY_GROUP_BYTES,
    MAX_CI_PR_TYPES, MAX_CI_TAG_BYTES, MAX_CI_TRIGGER_BRANCHES, MAX_CI_TRIGGER_TAGS,
    MAX_RELEASE_APT_PACKAGE_BYTES, MAX_RELEASE_CROSS_APT_PACKAGES, MAX_RELEASE_ENV_NAME_BYTES,
    MAX_RELEASE_KAT0_DIGESTS, MAX_RELEASE_TARGETS,
};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, MapAccess, Visitor, value::MapAccessDeserializer},
};

use super::{CiTargetOs, validate_repo_slug, yaml_double_quoted};
use crate::{EngineError, validate_safe_rel_path, validate_sha256_hex};

/// Default GitHub Actions concurrency group expression used when
/// `[ci.github.concurrency]` omits `group`.
pub const DEFAULT_GITHUB_CONCURRENCY_GROUP: &str = "${{ github.workflow }}-${{ github.ref }}";

/// Canonical GitHub Actions `pull_request` activity types accepted in
/// `[ci.github.triggers.pull_request].types`.
pub const GITHUB_PULL_REQUEST_ACTIVITY_TYPES: &[&str] = &[
    "assigned",
    "unassigned",
    "labeled",
    "unlabeled",
    "opened",
    "edited",
    "closed",
    "reopened",
    "synchronize",
    "converted_to_draft",
    "locked",
    "unlocked",
    "enqueued",
    "dequeued",
    "milestoned",
    "demilestoned",
    "ready_for_review",
    "review_requested",
    "review_request_removed",
    "auto_merge_enabled",
    "auto_merge_disabled",
];

/// Optional provider-specific CI export configuration declared under `[ci]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowCiConfig {
    /// GitHub Actions export settings (`[ci.github]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github: Option<GithubCiConfig>,
    /// Declarative release orchestration export settings (`[ci.release]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<ReleaseCiConfig>,
}

impl WorkflowCiConfig {
    /// Validates all configured CI provider and release sections.
    pub fn validate(&self) -> Result<(), EngineError> {
        if let Some(github) = &self.github {
            github.validate()?;
        }
        if let Some(release) = &self.release {
            release.validate()?;
        }
        Ok(())
    }
}

/// GitHub Actions export configuration declared under `[ci.github]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubCiConfig {
    /// Workflow event triggers (`[ci.github.triggers]`).
    ///
    /// When omitted (`None`), `export-ci --github` preserves the legacy default triggers
    /// (`push` on `[main, development]`, `pull_request`, and `workflow_dispatch`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triggers: Option<GithubTriggersConfig>,
    /// Optional workflow-level concurrency control (`[ci.github.concurrency]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concurrency: Option<GithubConcurrencyConfig>,
    /// Optional audited SHA-1 (40-hex) pin overrides for GitHub Actions (`[ci.github.action_pins]`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub action_pins: BTreeMap<String, String>,
}

impl GithubCiConfig {
    /// Validates trigger, concurrency, and action-pin settings for GitHub Actions export.
    pub fn validate(&self) -> Result<(), EngineError> {
        if let Some(triggers) = &self.triggers {
            triggers.validate()?;
        }
        if let Some(concurrency) = &self.concurrency {
            concurrency.validate()?;
        }
        validate_action_pins(&self.action_pins)?;
        Ok(())
    }
}

/// Declarative GitHub Actions `on:` trigger configuration under `[ci.github.triggers]`.
///
/// When `[ci.github.triggers]` is present, only explicitly enabled events are emitted,
/// avoiding hidden defaults or hardcoded branch names. At least one event must be enabled.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubTriggersConfig {
    /// `push` event trigger (`push = true|false` or `[ci.github.triggers.push]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push: Option<GithubPushTrigger>,
    /// `pull_request` event trigger (`pull_request = true|false` or `[ci.github.triggers.pull_request]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull_request: Option<GithubPullRequestTrigger>,
    /// `workflow_dispatch` manual trigger (`workflow_dispatch = true|false` or
    /// `[ci.github.triggers.workflow_dispatch]`).
    #[serde(default, deserialize_with = "deserialize_workflow_dispatch")]
    pub workflow_dispatch: bool,
}

impl GithubTriggersConfig {
    /// Returns `true` if at least one GitHub Actions event trigger is enabled.
    pub fn has_any_enabled(&self) -> bool {
        self.push.as_ref().is_some_and(|cfg| cfg.enabled)
            || self.pull_request.as_ref().is_some_and(|cfg| cfg.enabled)
            || self.workflow_dispatch
    }

    /// Validates all trigger filters and ensures at least one trigger event is enabled.
    pub fn validate(&self) -> Result<(), EngineError> {
        if let Some(push) = &self.push {
            validate_branch_filters("push", &push.branches)?;
            validate_tag_filters(&push.tags)?;
        }
        if let Some(pr) = &self.pull_request {
            validate_branch_filters("pull_request", &pr.branches)?;
            validate_pull_request_types(&pr.types)?;
        }
        if !self.has_any_enabled() {
            return Err(EngineError::new(
                "GitHub Actions trigger configuration ([ci.github.triggers]) must enable at least one event (push, pull_request, or workflow_dispatch)",
            ));
        }
        Ok(())
    }
}

/// Configuration for the GitHub Actions `push` trigger (`[ci.github.triggers.push]`).
///
/// Deserializes from either a boolean shorthand (`push = false`) or a table
/// (`[ci.github.triggers.push]` with optional `enabled` defaulting to `true`, `branches`, and
/// `tags`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GithubPushTrigger {
    /// Whether the `push` event trigger is enabled (defaults to `true` for table syntax).
    pub enabled: bool,
    /// Optional branch filter patterns; when empty, matches all branches unless `tags` is set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub branches: Vec<String>,
    /// Optional tag filter patterns (for example, `["v*.*.*"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

impl Default for GithubPushTrigger {
    fn default() -> Self {
        Self {
            enabled: true,
            branches: Vec::new(),
            tags: Vec::new(),
        }
    }
}

impl<'de> Deserialize<'de> for GithubPushTrigger {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawPushTrigger {
            #[serde(default = "default_true")]
            enabled: bool,
            #[serde(default)]
            branches: Vec<String>,
            #[serde(default)]
            tags: Vec<String>,
        }

        struct PushTriggerVisitor;

        impl<'de> Visitor<'de> for PushTriggerVisitor {
            type Value = GithubPushTrigger;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a boolean or a [ci.github.triggers.push] table")
            }

            fn visit_bool<E>(self, enabled: bool) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(GithubPushTrigger {
                    enabled,
                    branches: Vec::new(),
                    tags: Vec::new(),
                })
            }

            fn visit_map<M>(self, map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let raw = RawPushTrigger::deserialize(MapAccessDeserializer::new(map))?;
                Ok(GithubPushTrigger {
                    enabled: raw.enabled,
                    branches: raw.branches,
                    tags: raw.tags,
                })
            }
        }

        deserializer.deserialize_any(PushTriggerVisitor)
    }
}

/// Configuration for the GitHub Actions `pull_request` trigger (`[ci.github.triggers.pull_request]`).
///
/// Deserializes from either a boolean shorthand (`pull_request = true`) or a table
/// (`[ci.github.triggers.pull_request]` with optional `enabled` defaulting to `true`,
/// `branches`, and `types`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GithubPullRequestTrigger {
    /// Whether the `pull_request` event trigger is enabled (defaults to `true` for table syntax).
    pub enabled: bool,
    /// Optional target branch filter patterns; when empty, matches all target branches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub branches: Vec<String>,
    /// Optional GitHub Actions `pull_request` activity types (for example,
    /// `["opened", "synchronize", "reopened"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub types: Vec<String>,
}

impl Default for GithubPullRequestTrigger {
    fn default() -> Self {
        Self {
            enabled: true,
            branches: Vec::new(),
            types: Vec::new(),
        }
    }
}

impl<'de> Deserialize<'de> for GithubPullRequestTrigger {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawPullRequestTrigger {
            #[serde(default = "default_true")]
            enabled: bool,
            #[serde(default)]
            branches: Vec<String>,
            #[serde(default)]
            types: Vec<String>,
        }

        struct PullRequestTriggerVisitor;

        impl<'de> Visitor<'de> for PullRequestTriggerVisitor {
            type Value = GithubPullRequestTrigger;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a boolean or a [ci.github.triggers.pull_request] table")
            }

            fn visit_bool<E>(self, enabled: bool) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(GithubPullRequestTrigger {
                    enabled,
                    branches: Vec::new(),
                    types: Vec::new(),
                })
            }

            fn visit_map<M>(self, map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let raw = RawPullRequestTrigger::deserialize(MapAccessDeserializer::new(map))?;
                Ok(GithubPullRequestTrigger {
                    enabled: raw.enabled,
                    branches: raw.branches,
                    types: raw.types,
                })
            }
        }

        deserializer.deserialize_any(PullRequestTriggerVisitor)
    }
}

/// Workflow-level GitHub Actions concurrency control (`[ci.github.concurrency]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubConcurrencyConfig {
    /// Whether workflow-level concurrency is enabled (defaults to `true` when the
    /// `[ci.github.concurrency]` section is declared).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional concurrency group expression. Defaults to
    /// [`DEFAULT_GITHUB_CONCURRENCY_GROUP`] (`"${{ github.workflow }}-${{ github.ref }}"`)
    /// when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Whether in-progress runs in the same concurrency group should be cancelled.
    #[serde(default, alias = "cancel-in-progress")]
    pub cancel_in_progress: bool,
}

impl Default for GithubConcurrencyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            group: None,
            cancel_in_progress: false,
        }
    }
}

impl GithubConcurrencyConfig {
    /// Returns the explicit `group` when provided, or [`DEFAULT_GITHUB_CONCURRENCY_GROUP`].
    pub fn effective_group(&self) -> &str {
        self.group
            .as_deref()
            .unwrap_or(DEFAULT_GITHUB_CONCURRENCY_GROUP)
    }

    /// Validates the concurrency group key (when specified) and enforces length and single-line
    /// bounds.
    pub fn validate(&self) -> Result<(), EngineError> {
        let Some(group) = &self.group else {
            return Ok(());
        };
        if group.trim().is_empty() {
            return Err(EngineError::new(
                "GitHub Actions [ci.github.concurrency].group cannot be empty",
            ));
        }
        if group.len() > MAX_CI_CONCURRENCY_GROUP_BYTES {
            return Err(EngineError::new(format!(
                "GitHub Actions [ci.github.concurrency].group exceeds maximum of {MAX_CI_CONCURRENCY_GROUP_BYTES} bytes"
            )));
        }
        if group.trim().len() != group.len() || group.chars().any(char::is_control) {
            return Err(EngineError::new(
                "GitHub Actions [ci.github.concurrency].group must not contain control characters or leading/trailing whitespace",
            ));
        }
        Ok(())
    }
}

fn default_true() -> bool {
    true
}

fn deserialize_workflow_dispatch<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawWorkflowDispatch {
        #[serde(default = "default_true")]
        enabled: bool,
    }

    struct WorkflowDispatchVisitor;

    impl<'de> Visitor<'de> for WorkflowDispatchVisitor {
        type Value = bool;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a boolean or a [ci.github.triggers.workflow_dispatch] table")
        }

        fn visit_bool<E>(self, enabled: bool) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(enabled)
        }

        fn visit_map<M>(self, map: M) -> Result<Self::Value, M::Error>
        where
            M: MapAccess<'de>,
        {
            let raw = RawWorkflowDispatch::deserialize(MapAccessDeserializer::new(map))?;
            Ok(raw.enabled)
        }
    }

    deserializer.deserialize_any(WorkflowDispatchVisitor)
}

fn validate_branch_filters(event: &str, branches: &[String]) -> Result<(), EngineError> {
    if branches.len() > MAX_CI_TRIGGER_BRANCHES {
        return Err(EngineError::new(format!(
            "GitHub Actions [ci.github.triggers.{event}].branches exceeds maximum of {MAX_CI_TRIGGER_BRANCHES} entries"
        )));
    }
    let mut seen = BTreeSet::new();
    for branch in branches {
        if branch.is_empty()
            || branch.trim().len() != branch.len()
            || branch.chars().any(char::is_control)
        {
            return Err(EngineError::new(format!(
                "Invalid branch filter {branch:?} in [ci.github.triggers.{event}].branches: must be non-empty without control characters or surrounding whitespace"
            )));
        }
        if branch.len() > MAX_CI_BRANCH_BYTES {
            return Err(EngineError::new(format!(
                "Branch filter {branch:?} in [ci.github.triggers.{event}].branches exceeds maximum of {MAX_CI_BRANCH_BYTES} bytes"
            )));
        }
        if !seen.insert(branch.as_str()) {
            return Err(EngineError::new(format!(
                "Duplicate branch filter {branch:?} in [ci.github.triggers.{event}].branches"
            )));
        }
    }
    Ok(())
}

fn validate_pull_request_types(types: &[String]) -> Result<(), EngineError> {
    if types.len() > MAX_CI_PR_TYPES {
        return Err(EngineError::new(format!(
            "GitHub Actions [ci.github.triggers.pull_request].types exceeds maximum of {MAX_CI_PR_TYPES} entries"
        )));
    }
    let mut seen = BTreeSet::new();
    for activity in types {
        if !GITHUB_PULL_REQUEST_ACTIVITY_TYPES.contains(&activity.as_str()) {
            return Err(EngineError::new(format!(
                "Invalid pull_request activity type {activity:?} in [ci.github.triggers.pull_request].types"
            )));
        }
        if !seen.insert(activity.as_str()) {
            return Err(EngineError::new(format!(
                "Duplicate pull_request activity type {activity:?} in [ci.github.triggers.pull_request].types"
            )));
        }
    }
    Ok(())
}

pub(super) fn render_github_triggers(triggers: Option<&GithubTriggersConfig>, yaml: &mut String) {
    let Some(cfg) = triggers else {
        yaml.push_str(
            "\non:\n  push:\n    branches: [main, development]\n  pull_request:\n  workflow_dispatch:\n",
        );
        return;
    };

    yaml.push_str("\non:\n");
    if let Some(push) = cfg.push.as_ref().filter(|trigger| trigger.enabled) {
        yaml.push_str("  push:\n");
        if !push.branches.is_empty() {
            let _ = writeln!(
                yaml,
                "    branches: [{}]",
                format_yaml_flow_list(&push.branches)
            );
        }
        if !push.tags.is_empty() {
            let _ = writeln!(yaml, "    tags: [{}]", format_yaml_flow_list(&push.tags));
        }
    }
    if let Some(pr) = cfg.pull_request.as_ref().filter(|trigger| trigger.enabled) {
        yaml.push_str("  pull_request:\n");
        if !pr.branches.is_empty() {
            let _ = writeln!(
                yaml,
                "    branches: [{}]",
                format_yaml_flow_list(&pr.branches)
            );
        }
        if !pr.types.is_empty() {
            let _ = writeln!(yaml, "    types: [{}]", format_yaml_flow_list(&pr.types));
        }
    }
    if cfg.workflow_dispatch {
        yaml.push_str("  workflow_dispatch:\n");
    }
}

pub(super) fn render_github_concurrency(
    concurrency: Option<&GithubConcurrencyConfig>,
    yaml: &mut String,
) {
    let Some(conc) = concurrency.filter(|cfg| cfg.enabled) else {
        return;
    };
    let safe_group = yaml_double_quoted(conc.effective_group());
    let _ = writeln!(yaml, "\nconcurrency:");
    let _ = writeln!(yaml, "  group: {safe_group}");
    let _ = writeln!(yaml, "  cancel-in-progress: {}", conc.cancel_in_progress);
}

fn format_yaml_flow_list(items: &[String]) -> String {
    items
        .iter()
        .map(|item| yaml_flow_scalar(item))
        .collect::<Vec<_>>()
        .join(", ")
}

fn yaml_flow_scalar(raw: &str) -> String {
    if is_safe_plain_yaml_scalar(raw) {
        raw.to_owned()
    } else {
        yaml_double_quoted(raw)
    }
}

fn is_safe_plain_yaml_scalar(raw: &str) -> bool {
    let Some(&first) = raw.as_bytes().first() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
    {
        return false;
    }
    // Avoid YAML 1.1/1.2 boolean, null, or numeric coercion of unquoted scalars.
    if raw
        .bytes()
        .all(|b| b.is_ascii_digit() || b == b'.' || b == b'_')
    {
        return false;
    }
    !matches!(
        raw.to_ascii_lowercase().as_str(),
        "true" | "false" | "null" | "yes" | "no" | "on" | "off" | "y" | "n"
    )
}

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

fn validate_tag_filters(tags: &[String]) -> Result<(), EngineError> {
    if tags.len() > MAX_CI_TRIGGER_TAGS {
        return Err(EngineError::new(format!(
            "GitHub Actions [ci.github.triggers.push].tags exceeds maximum of {MAX_CI_TRIGGER_TAGS} entries"
        )));
    }
    let mut seen = BTreeSet::new();
    for tag in tags {
        if tag.is_empty() || tag.trim().len() != tag.len() || tag.chars().any(char::is_control) {
            return Err(EngineError::new(format!(
                "Invalid tag filter {tag:?} in [ci.github.triggers.push].tags: must be non-empty without control characters or surrounding whitespace"
            )));
        }
        if tag.len() > MAX_CI_TAG_BYTES {
            return Err(EngineError::new(format!(
                "Tag filter {tag:?} in [ci.github.triggers.push].tags exceeds maximum of {MAX_CI_TAG_BYTES} bytes"
            )));
        }
        if !seen.insert(tag.as_str()) {
            return Err(EngineError::new(format!(
                "Duplicate tag filter {tag:?} in [ci.github.triggers.push].tags"
            )));
        }
    }
    Ok(())
}

fn validate_action_pins(pins: &BTreeMap<String, String>) -> Result<(), EngineError> {
    if pins.len() > MAX_CI_ACTION_PIN_OVERRIDES {
        return Err(EngineError::new(format!(
            "[ci.github.action_pins] exceeds maximum of {MAX_CI_ACTION_PIN_OVERRIDES} entries"
        )));
    }
    for (action, sha) in pins {
        validate_repo_slug(action)?;
        if sha.len() != 40
            || !sha
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(EngineError::new(format!(
                "Invalid SHA-1 pin {sha:?} for action {action:?} in [ci.github.action_pins]: expected 40 lowercase hex characters"
            )));
        }
    }
    Ok(())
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
pub fn validate_debian_package_name(pkg: &str) -> Result<(), EngineError> {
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
