// SPDX-License-Identifier: AGPL-3.0-only

//! Daemon configuration, workflow loading, and explicit secret binding.

use std::{
    collections::BTreeMap,
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

use kat0_pipeline_engine::{
    CompiledWorkflow, CronSchedule, CronTriggerSpec, SecretString, WebhookProvider,
    WebhookTriggerSpec, WorkflowDoc, WorkflowFormat,
};
use kat0_pipeline_protocol::limits::{MAX_QUEUED_RUNS, MAX_WORKFLOW_BYTES};

use crate::error::DaemonError;

/// Default bind address (`127.0.0.1:8787`, loopback-only unless explicitly overridden).
pub const DEFAULT_BIND_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8787);
/// Default maximum concurrent workflow runs dispatched by the daemon.
pub const DEFAULT_MAX_CONCURRENT_RUNS: usize = 2;
/// Maximum allowed concurrent runs cap.
pub const MAX_CONCURRENT_RUNS_CAP: usize = 32;
/// Default per-source webhook rate limit per 60-second window.
pub const DEFAULT_RATE_LIMIT_PER_MINUTE: u32 = 60;
/// Default anti-replay delivery retention TTL in seconds (1 hour).
pub const DEFAULT_WEBHOOK_REPLAY_TTL_SECS: u64 = 3_600;
/// Default maximum clock skew accepted for timestamped generic webhooks (5 minutes).
pub const DEFAULT_WEBHOOK_MAX_SKEW_SECS: u64 = 300;
/// Default cron scheduler evaluation interval.
pub const DEFAULT_CRON_POLL_SECS: u64 = 10;
/// Default graceful shutdown drain timeout.
pub const DEFAULT_SHUTDOWN_GRACE_SECS: u64 = 15;

/// Validated, pre-compiled cron schedule bound to a registered workflow.
#[derive(Clone, Debug)]
pub struct LoadedSchedule {
    /// Deterministic SQLite persistence key.
    pub schedule_key: String,
    /// Declarative specification from `triggers.schedule`.
    pub spec: CronTriggerSpec,
    /// Pre-parsed cron schedule.
    pub schedule: CronSchedule,
    /// Fixed timezone offset in seconds east of UTC.
    pub tz_offset_secs: i32,
}

/// Validated workflow loaded at daemon startup.
#[derive(Clone, Debug)]
pub struct RegisteredWorkflow {
    /// Stable workflow key derived from canonical/normalized path.
    pub key: String,
    /// Filesystem path to the workflow TOML/JSON document.
    pub path: PathBuf,
    /// Compiled workflow metadata and validated triggers.
    pub compiled: CompiledWorkflow,
    /// Pre-parsed cron schedules declared by this workflow.
    pub schedules: Vec<LoadedSchedule>,
    /// Validated webhook rules declared by this workflow.
    pub webhooks: Vec<WebhookTriggerSpec>,
}

/// Runtime configuration for `kat0-pipeline-daemon`.
#[derive(Clone, Debug)]
pub struct DaemonConfig {
    /// HTTP bind address (defaults to `127.0.0.1:8787`).
    pub bind: SocketAddr,
    /// Workflow TOML/JSON files managed by this daemon.
    pub workflows: Vec<PathBuf>,
    /// SQLite history/state database path (stores cron watermarks, anti-replay, and runs).
    pub history_db: PathBuf,
    /// Path to the `kat0-pipeline` CLI binary invoked for dispatched runs.
    pub cli_bin: PathBuf,
    /// Optional encrypted secrets vault passed to `kat0-pipeline exec --vault`.
    pub vault_path: Option<PathBuf>,
    /// Optional report root directory passed to `kat0-pipeline exec --report-dir`.
    pub report_root: Option<PathBuf>,
    /// Maximum number of runs buffered in the bounded dispatch queue (`1..=MAX_QUEUED_RUNS`).
    pub max_queued_runs: usize,
    /// Maximum number of runs executing concurrently (`1..=MAX_CONCURRENT_RUNS_CAP`).
    pub max_concurrent_runs: usize,
    /// Per-source webhook request quota per 60-second sliding window.
    pub rate_limit_per_minute: u32,
    /// Retention TTL in seconds for webhook delivery anti-replay keys.
    pub webhook_replay_ttl_secs: u64,
    /// Maximum timestamp skew in seconds accepted for generic signed webhooks.
    pub webhook_max_skew_secs: u64,
    /// Polling interval for evaluating due cron schedules.
    pub cron_poll_interval: Duration,
    /// Maximum duration to wait for active runs to drain on graceful shutdown.
    pub shutdown_grace: Duration,
    /// Explicitly configured webhook verification secrets keyed by name (e.g., `secret_env`).
    pub named_secrets: BTreeMap<String, SecretString>,
    /// Optional fallback secret for GitHub webhooks (`KAT0_GITHUB_WEBHOOK_SECRET`).
    pub github_secret: Option<SecretString>,
    /// Optional fallback secret for GitLab webhooks (`KAT0_GITLAB_WEBHOOK_TOKEN`).
    pub gitlab_secret: Option<SecretString>,
    /// Optional fallback secret for Generic webhooks (`KAT0_GENERIC_WEBHOOK_SECRET`).
    pub generic_secret: Option<SecretString>,
}

impl DaemonConfig {
    /// Creates a new configuration with secure defaults (loopback-only bind, bounded queue,
    /// anti-replay enabled, and no pre-configured webhook secrets).
    pub fn new(workflows: Vec<PathBuf>, history_db: PathBuf) -> Self {
        Self {
            bind: DEFAULT_BIND_ADDR,
            workflows,
            history_db,
            cli_bin: PathBuf::from("kat0-pipeline"),
            vault_path: None,
            report_root: None,
            max_queued_runs: MAX_QUEUED_RUNS,
            max_concurrent_runs: DEFAULT_MAX_CONCURRENT_RUNS,
            rate_limit_per_minute: DEFAULT_RATE_LIMIT_PER_MINUTE,
            webhook_replay_ttl_secs: DEFAULT_WEBHOOK_REPLAY_TTL_SECS,
            webhook_max_skew_secs: DEFAULT_WEBHOOK_MAX_SKEW_SECS,
            cron_poll_interval: Duration::from_secs(DEFAULT_CRON_POLL_SECS),
            shutdown_grace: Duration::from_secs(DEFAULT_SHUTDOWN_GRACE_SECS),
            named_secrets: BTreeMap::new(),
            github_secret: None,
            gitlab_secret: None,
            generic_secret: None,
        }
    }

    /// Validates numeric limits and workflow presence before startup.
    pub fn validate(&self) -> Result<(), DaemonError> {
        if self.workflows.is_empty() {
            return Err(DaemonError::BadRequest(
                "At least one --workflow <FILE> must be configured".to_owned(),
            ));
        }
        if self.max_queued_runs == 0 || self.max_queued_runs > MAX_QUEUED_RUNS {
            return Err(DaemonError::BadRequest(format!(
                "max_queued_runs must be within 1..={MAX_QUEUED_RUNS}"
            )));
        }
        if self.max_concurrent_runs == 0 || self.max_concurrent_runs > MAX_CONCURRENT_RUNS_CAP {
            return Err(DaemonError::BadRequest(format!(
                "max_concurrent_runs must be within 1..={MAX_CONCURRENT_RUNS_CAP}"
            )));
        }
        if self.rate_limit_per_minute == 0 {
            return Err(DaemonError::BadRequest(
                "rate_limit_per_minute must be at least 1".to_owned(),
            ));
        }
        if self.webhook_replay_ttl_secs == 0 {
            return Err(DaemonError::BadRequest(
                "webhook_replay_ttl_secs must be at least 1".to_owned(),
            ));
        }
        Ok(())
    }

    /// Loads and compiles every configured workflow file, validating all cron schedules and
    /// webhook routing rules up front (fail-fast).
    pub fn load_workflows(&self) -> Result<Vec<RegisteredWorkflow>, DaemonError> {
        let mut loaded = Vec::with_capacity(self.workflows.len());
        for path in &self.workflows {
            loaded.push(load_single_workflow(path)?);
        }
        Ok(loaded)
    }

    /// Resolves the verification secret for a given [`WebhookProvider`] and optional trigger
    /// `secret_env` override. Looks up `named_secrets` first, then explicit provider defaults,
    /// then the exact `secret_env` variable from the process environment (never arbitrary env).
    pub fn resolve_webhook_secret(
        &self,
        provider: WebhookProvider,
        secret_env: Option<&str>,
    ) -> Option<SecretString> {
        if let Some(name) = secret_env {
            if let Some(secret) = self.named_secrets.get(name) {
                return Some(secret.clone());
            }
            if let Ok(value) = std::env::var(name)
                && !value.is_empty()
            {
                return Some(SecretString::new(value));
            }
        }
        let default_secret = match provider {
            WebhookProvider::Github => self.github_secret.as_ref(),
            WebhookProvider::Gitlab => self.gitlab_secret.as_ref(),
            WebhookProvider::Generic => self.generic_secret.as_ref(),
        };
        if let Some(secret) = default_secret {
            return Some(secret.clone());
        }
        let fallback_env = match provider {
            WebhookProvider::Github => "KAT0_GITHUB_WEBHOOK_SECRET",
            WebhookProvider::Gitlab => "KAT0_GITLAB_WEBHOOK_TOKEN",
            WebhookProvider::Generic => "KAT0_GENERIC_WEBHOOK_SECRET",
        };
        std::env::var(fallback_env)
            .ok()
            .filter(|v| !v.is_empty())
            .map(SecretString::new)
    }
}

fn load_single_workflow(path: &Path) -> Result<RegisteredWorkflow, DaemonError> {
    let meta = fs::metadata(path).map_err(|err| {
        DaemonError::BadRequest(format!(
            "Failed to inspect workflow {}: {err}",
            path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(DaemonError::BadRequest(format!(
            "Workflow path {} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_WORKFLOW_BYTES as u64 {
        return Err(DaemonError::BadRequest(format!(
            "Workflow {} exceeds maximum of {MAX_WORKFLOW_BYTES} bytes",
            path.display()
        )));
    }
    let format = WorkflowDoc::format_from_extension(path.extension().and_then(|e| e.to_str()))
        .map_err(|err| DaemonError::BadRequest(err.to_string()))?;
    let raw = fs::read_to_string(path).map_err(|err| {
        DaemonError::BadRequest(format!("Failed to read workflow {}: {err}", path.display()))
    })?;
    let doc = WorkflowDoc::parse(format, &raw)
        .map_err(|err| DaemonError::BadRequest(format!("{}: {err}", path.display())))?;
    let compiled = doc
        .compile()
        .map_err(|err| DaemonError::BadRequest(format!("{}: {err}", path.display())))?;

    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let key = canonical.display().to_string();

    let mut schedules = Vec::with_capacity(compiled.triggers.schedule.len());
    for (index, spec) in compiled.triggers.schedule.iter().enumerate() {
        let (schedule, tz_offset_secs) = spec
            .validate()
            .map_err(|err| DaemonError::BadRequest(err.to_string()))?;
        schedules.push(LoadedSchedule {
            schedule_key: spec.stable_key(&key, index),
            spec: spec.clone(),
            schedule,
            tz_offset_secs,
        });
    }
    let webhooks = compiled.triggers.webhooks.clone();
    let _ = WorkflowFormat::Toml;

    Ok(RegisteredWorkflow {
        key,
        path: canonical,
        compiled,
        schedules,
        webhooks,
    })
}
