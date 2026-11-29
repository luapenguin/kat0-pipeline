// SPDX-License-Identifier: AGPL-3.0-only

//! Declarative workflow triggers, constant-time webhook authentication (GitHub HMAC-SHA256,
//! GitLab token, Generic timestamped HMAC-SHA256), linear-time glob routing, and bounded `event.*`
//! payload summarization.

use std::collections::{BTreeMap, BTreeSet};

use kat0_pipeline_protocol::limits::{
    MAX_TRIGGER_FILTERS, MAX_WEBHOOK_BODY_BYTES, MAX_WEBHOOK_DELIVERY_ID_BYTES,
    MAX_WEBHOOK_EVENT_FIELDS, MAX_WEBHOOK_EVENT_VALUE_BYTES, MAX_WORKFLOW_SCHEDULES,
    MAX_WORKFLOW_WEBHOOKS,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    EngineError,
    cron::{CronTriggerSpec, validate_trigger_id},
    secret::{SecretString, validate_secret_name},
    sha256::{ct_eq, hmac_sha256},
};

/// Supported inbound webhook provider dialects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookProvider {
    /// GitHub webhooks (`X-Hub-Signature-256`, `X-GitHub-Event`, `X-GitHub-Delivery`).
    Github,
    /// GitLab webhooks (`X-Gitlab-Token`, `X-Gitlab-Event`, `X-Gitlab-Event-UUID`).
    Gitlab,
    /// Generic signed webhooks (`X-Kat0-Timestamp`, `X-Kat0-Signature-256`, `X-Kat0-Delivery`).
    Generic,
}

impl WebhookProvider {
    /// Canonical lowercase provider identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Gitlab => "gitlab",
            Self::Generic => "generic",
        }
    }
}

/// Declarative inbound webhook routing rule under `triggers.webhooks` in a workflow file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookTriggerSpec {
    /// Optional stable ASCII trigger identifier.
    #[serde(default)]
    pub id: Option<String>,
    /// Webhook provider dialect.
    pub provider: WebhookProvider,
    /// Normalized event types to match (`"push"`, `"pull_request"`, `"tag"`, `"webhook_custom"`).
    /// An empty list matches all normalized event types from [`Self::provider`].
    #[serde(default)]
    pub events: Vec<String>,
    /// Optional branch glob filters (e.g., `"main"`, `"release/*"`).
    #[serde(default)]
    pub branches: Vec<String>,
    /// Optional tag glob filters (e.g., `"v*"`).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Optional changed-path glob filters (e.g., `"src/**"`, `"server/**/*.rs"`).
    #[serde(default)]
    pub paths: Vec<String>,
    /// Optional environment variable / secret name holding the verification secret for this rule.
    #[serde(default)]
    pub secret_env: Option<String>,
}

impl WebhookTriggerSpec {
    /// Validates trigger filters, bounds, and identifier rules.
    pub fn validate(&self) -> Result<(), EngineError> {
        if let Some(id) = &self.id {
            validate_trigger_id(id, "webhook")?;
        }
        validate_filter_list(&self.events, "events")?;
        validate_filter_list(&self.branches, "branches")?;
        validate_filter_list(&self.tags, "tags")?;
        validate_filter_list(&self.paths, "paths")?;
        if let Some(secret_env) = &self.secret_env {
            validate_secret_name(secret_env)?;
        }
        Ok(())
    }
}

fn validate_filter_list(items: &[String], label: &str) -> Result<(), EngineError> {
    if items.len() > MAX_TRIGGER_FILTERS {
        return Err(EngineError::new(format!(
            "Webhook trigger {label} exceeds maximum of {MAX_TRIGGER_FILTERS} entries"
        )));
    }
    for item in items {
        if item.is_empty() || item.len() > MAX_WEBHOOK_EVENT_VALUE_BYTES {
            return Err(EngineError::new(format!(
                "Webhook trigger {label} filter must be 1..={MAX_WEBHOOK_EVENT_VALUE_BYTES} bytes"
            )));
        }
        if item.chars().any(char::is_control) {
            return Err(EngineError::new(format!(
                "Webhook trigger {label} filter cannot contain control characters"
            )));
        }
    }
    Ok(())
}

/// Top-level `triggers` table inside a declarative workflow document.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowTriggers {
    /// Scheduled cron triggers evaluated by `kat0-pipeline-daemon`.
    #[serde(default)]
    pub schedule: Vec<CronTriggerSpec>,
    /// Inbound webhook routing rules evaluated by `kat0-pipeline-daemon`.
    #[serde(default)]
    pub webhooks: Vec<WebhookTriggerSpec>,
}

impl WorkflowTriggers {
    /// Validates all declared cron schedules and webhook rules within protocol limits.
    pub fn validate(&self) -> Result<(), EngineError> {
        if self.schedule.len() > MAX_WORKFLOW_SCHEDULES {
            return Err(EngineError::new(format!(
                "Workflow declares {} schedules (maximum {MAX_WORKFLOW_SCHEDULES})",
                self.schedule.len()
            )));
        }
        if self.webhooks.len() > MAX_WORKFLOW_WEBHOOKS {
            return Err(EngineError::new(format!(
                "Workflow declares {} webhook triggers (maximum {MAX_WORKFLOW_WEBHOOKS})",
                self.webhooks.len()
            )));
        }
        let mut seen_schedule_ids = BTreeSet::new();
        for sched in &self.schedule {
            sched.validate()?;
            if let Some(id) = &sched.id
                && !seen_schedule_ids.insert(id.as_str())
            {
                return Err(EngineError::new(format!(
                    "Duplicate schedule trigger id {id:?}"
                )));
            }
        }
        let mut seen_webhook_ids = BTreeSet::new();
        for hook in &self.webhooks {
            hook.validate()?;
            if let Some(id) = &hook.id
                && !seen_webhook_ids.insert(id.as_str())
            {
                return Err(EngineError::new(format!(
                    "Duplicate webhook trigger id {id:?}"
                )));
            }
        }
        Ok(())
    }
}

/// Normalized, bounded event extracted from a verified inbound webhook request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookEvent {
    /// Source provider dialect.
    pub provider: WebhookProvider,
    /// Normalized event type (`"push"`, `"pull_request"`, `"tag"`, or `"webhook_custom"`).
    pub event_type: String,
    /// Validated delivery identifier used for anti-replay deduplication.
    pub delivery_id: String,
    /// Optional Git branch associated with the event.
    pub branch: Option<String>,
    /// Optional Git tag associated with the event.
    pub tag: Option<String>,
    /// Optional commit SHA associated with the event.
    pub sha: Option<String>,
    /// Optional list of changed repository paths reported by the payload.
    pub changed_paths: Vec<String>,
    /// Bounded, sanitized `event.*` key/value context exposed to workflow expressions.
    pub event_fields: BTreeMap<String, String>,
}

/// Computes a lowercase hex HMAC-SHA256 tag over `message` using `secret`.
pub fn sign_hmac_sha256_hex(secret: &SecretString, message: &[u8]) -> String {
    let mac = hmac_sha256(secret.expose_secret().as_bytes(), message);
    encode_hex_lower(&mac)
}

/// Verifies a GitHub `X-Hub-Signature-256` header (`sha256=<64-hex>`) in constant time.
pub fn verify_github_signature(
    secret: &SecretString,
    body: &[u8],
    signature_header: &str,
) -> Result<(), EngineError> {
    if secret.is_empty() {
        return Err(EngineError::new("GitHub webhook secret is not configured"));
    }
    let Some(hex_sig) = signature_header.trim().strip_prefix("sha256=") else {
        return Err(EngineError::new(
            "Missing or malformed X-Hub-Signature-256 header (expected 'sha256=<hex>')",
        ));
    };
    let provided = decode_sha256_hex(hex_sig)
        .ok_or_else(|| EngineError::new("Invalid hex digest in X-Hub-Signature-256 header"))?;
    let expected = hmac_sha256(secret.expose_secret().as_bytes(), body);
    if ct_eq(&expected, &provided) {
        Ok(())
    } else {
        Err(EngineError::new("GitHub webhook HMAC signature mismatch"))
    }
}

/// Verifies a GitLab `X-Gitlab-Token` header in constant time.
pub fn verify_gitlab_token(secret: &SecretString, token_header: &str) -> Result<(), EngineError> {
    if secret.is_empty() {
        return Err(EngineError::new("GitLab webhook token is not configured"));
    }
    let provided = token_header.trim().as_bytes();
    let expected = secret.expose_secret().as_bytes();
    if ct_eq(expected, provided) {
        Ok(())
    } else {
        Err(EngineError::new("GitLab webhook token mismatch"))
    }
}

/// Verifies a generic timestamped webhook signature (`X-Kat0-Timestamp` + `X-Kat0-Signature-256`)
/// against replay skew (`max_skew_secs`) and HMAC-SHA256 over `"{timestamp}.{body}"` in constant
/// time.
pub fn verify_generic_signature(
    secret: &SecretString,
    timestamp_secs: i64,
    body: &[u8],
    signature_header: &str,
    now_secs: i64,
    max_skew_secs: u64,
) -> Result<(), EngineError> {
    if secret.is_empty() {
        return Err(EngineError::new("Generic webhook secret is not configured"));
    }
    let delta = now_secs.abs_diff(timestamp_secs);
    if delta > max_skew_secs {
        return Err(EngineError::new(format!(
            "Webhook timestamp skew ({delta}s) exceeds maximum allowed window ({max_skew_secs}s)"
        )));
    }
    let Some(hex_sig) = signature_header.trim().strip_prefix("sha256=") else {
        return Err(EngineError::new(
            "Missing or malformed X-Kat0-Signature-256 header (expected 'sha256=<hex>')",
        ));
    };
    let provided = decode_sha256_hex(hex_sig)
        .ok_or_else(|| EngineError::new("Invalid hex digest in X-Kat0-Signature-256 header"))?;

    let prefix = format!("{timestamp_secs}.");
    let mut signed_payload = Vec::with_capacity(prefix.len() + body.len());
    signed_payload.extend_from_slice(prefix.as_bytes());
    signed_payload.extend_from_slice(body);
    let expected = hmac_sha256(secret.expose_secret().as_bytes(), &signed_payload);
    if ct_eq(&expected, &provided) {
        Ok(())
    } else {
        Err(EngineError::new("Generic webhook HMAC signature mismatch"))
    }
}

/// Validates a webhook delivery ID or nonce before using it for anti-replay deduplication.
pub fn validate_delivery_id(delivery_id: &str) -> Result<&str, EngineError> {
    let trimmed = delivery_id.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_WEBHOOK_DELIVERY_ID_BYTES {
        return Err(EngineError::new(format!(
            "Webhook delivery ID must be 1..={MAX_WEBHOOK_DELIVERY_ID_BYTES} bytes"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_graphic() && b != b'\'' && b != b'"')
    {
        return Err(EngineError::new(
            "Webhook delivery ID must contain only safe printable ASCII characters",
        ));
    }
    Ok(trimmed)
}

/// Parses and summarizes a verified webhook JSON payload into a bounded [`WebhookEvent`].
pub fn parse_webhook_event(
    provider: WebhookProvider,
    event_header: Option<&str>,
    delivery_id: &str,
    body: &[u8],
) -> Result<WebhookEvent, EngineError> {
    if body.len() > MAX_WEBHOOK_BODY_BYTES {
        return Err(EngineError::new(format!(
            "Webhook payload exceeds maximum of {MAX_WEBHOOK_BODY_BYTES} bytes"
        )));
    }
    let delivery_id = validate_delivery_id(delivery_id)?.to_owned();
    let json: Value = serde_json::from_slice(body)
        .map_err(|err| EngineError::new(format!("Invalid webhook JSON payload: {err}")))?;
    let Some(root) = json.as_object() else {
        return Err(EngineError::new("Webhook JSON payload must be an object"));
    };

    let mut branch = None;
    let mut tag = None;
    let mut sha = None;
    let mut changed_paths = Vec::new();
    let mut extra_fields: BTreeMap<String, String> = BTreeMap::new();

    let event_type = match provider {
        WebhookProvider::Github => {
            let raw_event = event_header
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("webhook_custom");
            let normalized = match raw_event {
                "push" => {
                    if let Some(git_ref) = json_str(root.get("ref")) {
                        if let Some(b) = git_ref.strip_prefix("refs/heads/") {
                            branch = Some(b.to_owned());
                        } else if let Some(t) = git_ref.strip_prefix("refs/tags/") {
                            tag = Some(t.to_owned());
                        }
                    }
                    sha = json_str(root.get("after")).map(str::to_owned);
                    collect_commit_paths(root.get("commits"), &mut changed_paths);
                    if tag.is_some() && branch.is_none() {
                        "tag"
                    } else {
                        "push"
                    }
                }
                "pull_request" => {
                    if let Some(pr) = root.get("pull_request").and_then(Value::as_object) {
                        branch = pr
                            .get("head")
                            .and_then(Value::as_object)
                            .and_then(|h| json_str(h.get("ref")))
                            .map(str::to_owned);
                        sha = pr
                            .get("head")
                            .and_then(Value::as_object)
                            .and_then(|h| json_str(h.get("sha")))
                            .map(str::to_owned);
                        if let Some(base) = pr
                            .get("base")
                            .and_then(Value::as_object)
                            .and_then(|b| json_str(b.get("ref")))
                        {
                            insert_bounded_field(&mut extra_fields, "base_branch", base);
                        }
                    }
                    if let Some(action) = json_str(root.get("action")) {
                        insert_bounded_field(&mut extra_fields, "action", action);
                    }
                    "pull_request"
                }
                "create" => {
                    if json_str(root.get("ref_type")) == Some("tag") {
                        tag = json_str(root.get("ref")).map(str::to_owned);
                        "tag"
                    } else {
                        branch = json_str(root.get("ref")).map(str::to_owned);
                        "push"
                    }
                }
                _ => "webhook_custom",
            };
            if let Some(repo) = root
                .get("repository")
                .and_then(Value::as_object)
                .and_then(|r| json_str(r.get("full_name")))
            {
                insert_bounded_field(&mut extra_fields, "repository", repo);
            }
            if let Some(sender) = root
                .get("sender")
                .and_then(Value::as_object)
                .and_then(|s| json_str(s.get("login")))
            {
                insert_bounded_field(&mut extra_fields, "actor", sender);
            }
            normalized.to_owned()
        }
        WebhookProvider::Gitlab => {
            let raw_event = event_header
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| json_str(root.get("object_kind")))
                .unwrap_or("webhook_custom");
            let normalized = match raw_event {
                "Push Hook" | "push" => {
                    if let Some(git_ref) = json_str(root.get("ref")) {
                        if let Some(b) = git_ref.strip_prefix("refs/heads/") {
                            branch = Some(b.to_owned());
                        } else if let Some(t) = git_ref.strip_prefix("refs/tags/") {
                            tag = Some(t.to_owned());
                        }
                    }
                    sha = json_str(root.get("after"))
                        .or_else(|| json_str(root.get("checkout_sha")))
                        .map(str::to_owned);
                    collect_commit_paths(root.get("commits"), &mut changed_paths);
                    "push"
                }
                "Tag Push Hook" | "tag_push" => {
                    if let Some(git_ref) = json_str(root.get("ref")) {
                        tag = Some(
                            git_ref
                                .strip_prefix("refs/tags/")
                                .unwrap_or(git_ref)
                                .to_owned(),
                        );
                    }
                    sha = json_str(root.get("checkout_sha"))
                        .or_else(|| json_str(root.get("after")))
                        .map(str::to_owned);
                    "tag"
                }
                "Merge Request Hook" | "merge_request" => {
                    if let Some(attrs) = root.get("object_attributes").and_then(Value::as_object) {
                        branch = json_str(attrs.get("source_branch")).map(str::to_owned);
                        sha = attrs
                            .get("last_commit")
                            .and_then(Value::as_object)
                            .and_then(|c| json_str(c.get("id")))
                            .map(str::to_owned);
                        if let Some(target) = json_str(attrs.get("target_branch")) {
                            insert_bounded_field(&mut extra_fields, "base_branch", target);
                        }
                        if let Some(action) = json_str(attrs.get("action")) {
                            insert_bounded_field(&mut extra_fields, "action", action);
                        }
                    }
                    "pull_request"
                }
                _ => "webhook_custom",
            };
            if let Some(project) = root
                .get("project")
                .and_then(Value::as_object)
                .and_then(|p| json_str(p.get("path_with_namespace")))
            {
                insert_bounded_field(&mut extra_fields, "repository", project);
            }
            if let Some(user) = json_str(root.get("user_username")).or_else(|| {
                root.get("user")
                    .and_then(Value::as_object)
                    .and_then(|u| json_str(u.get("username")))
            }) {
                insert_bounded_field(&mut extra_fields, "actor", user);
            }
            normalized.to_owned()
        }
        WebhookProvider::Generic => {
            let raw_event = event_header
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| json_str(root.get("event")))
                .unwrap_or("webhook_custom");
            let normalized = match raw_event {
                "push" | "pull_request" | "tag" | "webhook_custom" => raw_event,
                _ => "webhook_custom",
            };
            branch = json_str(root.get("branch")).map(str::to_owned);
            tag = json_str(root.get("tag")).map(str::to_owned);
            sha = json_str(root.get("sha")).map(str::to_owned);
            if let Some(paths) = root.get("paths").and_then(Value::as_array) {
                for entry in paths.iter().take(256) {
                    if let Some(p) = entry.as_str() {
                        push_sanitized_path(&mut changed_paths, p);
                    }
                }
            }
            if let Some(fields) = root.get("fields").and_then(Value::as_object) {
                for (key, value) in fields {
                    if let Some(text) = value.as_str() {
                        insert_bounded_field(&mut extra_fields, key, text);
                    }
                }
            }
            normalized.to_owned()
        }
    };

    let mut event_fields = BTreeMap::new();
    insert_bounded_field(&mut event_fields, "type", &event_type);
    insert_bounded_field(&mut event_fields, "provider", provider.as_str());
    insert_bounded_field(&mut event_fields, "delivery_id", &delivery_id);
    if let Some(ref b) = branch {
        insert_bounded_field(&mut event_fields, "branch", b);
    }
    if let Some(ref t) = tag {
        insert_bounded_field(&mut event_fields, "tag", t);
    }
    if let Some(ref s) = sha {
        insert_bounded_field(&mut event_fields, "sha", s);
    }
    for (key, value) in extra_fields {
        insert_bounded_field(&mut event_fields, &key, &value);
    }

    Ok(WebhookEvent {
        provider,
        event_type,
        delivery_id,
        branch,
        tag,
        sha,
        changed_paths,
        event_fields,
    })
}

/// Evaluates whether `event` matches a declarative [`WebhookTriggerSpec`].
pub fn match_webhook_trigger(spec: &WebhookTriggerSpec, event: &WebhookEvent) -> bool {
    if spec.provider != event.provider {
        return false;
    }
    if !spec.events.is_empty() && !spec.events.iter().any(|e| e == &event.event_type) {
        return false;
    }
    if !spec.branches.is_empty() {
        let Some(branch) = event.branch.as_deref() else {
            return false;
        };
        if !spec.branches.iter().any(|pat| glob_matches(pat, branch)) {
            return false;
        }
    }
    if !spec.tags.is_empty() {
        let Some(tag) = event.tag.as_deref() else {
            return false;
        };
        if !spec.tags.iter().any(|pat| glob_matches(pat, tag)) {
            return false;
        }
    }
    if !spec.paths.is_empty() {
        if event.changed_paths.is_empty() {
            return false;
        }
        let any_path = event
            .changed_paths
            .iter()
            .any(|path| spec.paths.iter().any(|pat| glob_matches(pat, path)));
        if !any_path {
            return false;
        }
    }
    true
}

/// Non-backtracking linear-time glob matcher supporting `*` (single path segment), `**` (any
/// characters including `/`), and `?` (single non-`/` character).
pub fn glob_matches(pattern: &str, text: &str) -> bool {
    let pat_tokens = tokenize_glob(pattern);
    let text_chars: Vec<char> = text.chars().collect();
    let m = text_chars.len();
    let mut prev = vec![false; m + 1];
    let mut curr = vec![false; m + 1];
    prev[0] = true;

    for token in pat_tokens {
        curr.fill(false);
        match token {
            GlobToken::DoubleStar => {
                let mut seen_true = false;
                for i in 0..=m {
                    if prev[i] {
                        seen_true = true;
                    }
                    curr[i] = seen_true;
                }
            }
            GlobToken::Star => {
                for i in 0..=m {
                    if prev[i] {
                        curr[i] = true;
                    }
                    if i > 0 && curr[i - 1] && text_chars[i - 1] != '/' {
                        curr[i] = true;
                    }
                }
            }
            GlobToken::Question => {
                for i in 1..=m {
                    if prev[i - 1] && text_chars[i - 1] != '/' {
                        curr[i] = true;
                    }
                }
            }
            GlobToken::Literal(expected) => {
                for i in 1..=m {
                    if prev[i - 1] && text_chars[i - 1] == expected {
                        curr[i] = true;
                    }
                }
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }

    prev[m]
}

#[derive(Clone, Copy)]
enum GlobToken {
    DoubleStar,
    Star,
    Question,
    Literal(char),
}

fn tokenize_glob(pattern: &str) -> Vec<GlobToken> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                if chars.get(i + 1) == Some(&'*') {
                    // Collapse consecutive `*` into a single DoubleStar.
                    while chars.get(i) == Some(&'*') {
                        i += 1;
                    }
                    tokens.push(GlobToken::DoubleStar);
                } else {
                    tokens.push(GlobToken::Star);
                    i += 1;
                }
            }
            '?' => {
                tokens.push(GlobToken::Question);
                i += 1;
            }
            ch => {
                tokens.push(GlobToken::Literal(ch));
                i += 1;
            }
        }
    }
    tokens
}

fn json_str(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn collect_commit_paths(commits: Option<&Value>, out: &mut Vec<String>) {
    let Some(list) = commits.and_then(Value::as_array) else {
        return;
    };
    for commit in list.iter().take(64) {
        let Some(obj) = commit.as_object() else {
            continue;
        };
        for key in ["added", "modified", "removed"] {
            if let Some(files) = obj.get(key).and_then(Value::as_array) {
                for file in files {
                    if let Some(path) = file.as_str() {
                        push_sanitized_path(out, path);
                        if out.len() >= 256 {
                            return;
                        }
                    }
                }
            }
        }
    }
}

fn push_sanitized_path(out: &mut Vec<String>, raw: &str) {
    let cleaned = sanitize_event_value(raw);
    if !cleaned.is_empty() && !out.contains(&cleaned) {
        out.push(cleaned);
    }
}

fn insert_bounded_field(fields: &mut BTreeMap<String, String>, key: &str, value: &str) {
    if fields.len() >= MAX_WEBHOOK_EVENT_FIELDS && !fields.contains_key(key) {
        return;
    }
    if key.is_empty()
        || key.len() > 64
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return;
    }
    let sanitized = sanitize_event_value(value);
    if !sanitized.is_empty() {
        fields.insert(key.to_owned(), sanitized);
    }
}

fn sanitize_event_value(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_control() {
            continue;
        }
        if out.len() + ch.len_utf8() > MAX_WEBHOOK_EVENT_VALUE_BYTES {
            break;
        }
        out.push(ch);
    }
    out.trim().to_owned()
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let (chunks, remainder) = hex.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    for (slot, pair) in out.iter_mut().zip(chunks) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_github_gitlab_and_generic_webhook_signatures() {
        let secret = SecretString::new("super-secret-webhook-key".to_owned());
        let body = br#"{"ref":"refs/heads/main","after":"abc123"}"#;

        let gh_sig = format!("sha256={}", sign_hmac_sha256_hex(&secret, body));
        assert!(verify_github_signature(&secret, body, &gh_sig).is_ok());
        assert!(verify_github_signature(&secret, b"{}", &gh_sig).is_err());
        assert!(verify_github_signature(&secret, body, "sha256=deadbeef").is_err());
        assert!(verify_github_signature(&secret, body, "invalid").is_err());

        assert!(verify_gitlab_token(&secret, "super-secret-webhook-key").is_ok());
        assert!(verify_gitlab_token(&secret, "wrong-token").is_err());

        let ts = 1_700_000_000i64;
        let signed_msg = [format!("{ts}.").as_bytes(), body.as_slice()].concat();
        let gen_sig = format!("sha256={}", sign_hmac_sha256_hex(&secret, &signed_msg));
        assert!(verify_generic_signature(&secret, ts, body, &gen_sig, ts + 30, 300).is_ok());
        // Outside anti-replay timestamp skew window.
        assert!(verify_generic_signature(&secret, ts, body, &gen_sig, ts + 600, 300).is_err());
    }

    #[test]
    fn parses_github_gitlab_generic_events_and_matches_globs() {
        let gh_body = br#"{
            "ref": "refs/heads/release/1.2",
            "after": "abcdef012345",
            "repository": {"full_name": "acme/kat0"},
            "sender": {"login": "octocat"},
            "commits": [{"added": ["src/main.rs"], "modified": ["server/src/lib.rs"]}]
        }"#;
        let ev =
            parse_webhook_event(WebhookProvider::Github, Some("push"), "deliv-1", gh_body).unwrap();
        assert_eq!(ev.event_type, "push");
        assert_eq!(ev.branch.as_deref(), Some("release/1.2"));
        assert_eq!(ev.sha.as_deref(), Some("abcdef012345"));
        assert_eq!(
            ev.event_fields.get("type").map(String::as_str),
            Some("push")
        );
        assert_eq!(
            ev.event_fields.get("branch").map(String::as_str),
            Some("release/1.2")
        );

        let matching = WebhookTriggerSpec {
            id: Some("rel".into()),
            provider: WebhookProvider::Github,
            events: vec!["push".into()],
            branches: vec!["release/*".into()],
            tags: vec![],
            paths: vec!["server/**/*.rs".into()],
            secret_env: Some("GITHUB_WEBHOOK_SECRET".into()),
        };
        assert!(match_webhook_trigger(&matching, &ev));

        let non_matching = WebhookTriggerSpec {
            branches: vec!["main".into()],
            ..matching.clone()
        };
        assert!(!match_webhook_trigger(&non_matching, &ev));

        // Linear-time glob matcher handles adversarial repeated wildcards without hanging.
        assert!(glob_matches("**/*.rs", "a/b/c/main.rs"));
        assert!(!glob_matches("src/*.rs", "src/sub/main.rs"));
        assert!(glob_matches("src/?.rs", "src/a.rs"));
        assert!(!glob_matches("a*a*a*a*a*a*a*b", &"a".repeat(200)));
    }
}
