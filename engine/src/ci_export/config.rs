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
};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, MapAccess, Visitor, value::MapAccessDeserializer},
};

pub use super::release_config::{
    ReleaseArchiveFormat, ReleaseCiConfig, ReleaseCratesAuth, ReleaseKat0Source, ReleaseKat0Verify,
    ReleaseSupplyChainConfig, ReleaseTargetSpec, ReleaseWorkflowsConfig,
    validate_debian_package_name, validate_target_triple,
};
use super::{validate_repo_slug, yaml_double_quoted};
use crate::EngineError;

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

pub(super) fn default_true() -> bool {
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
