// SPDX-License-Identifier: AGPL-3.0-only

//! Fluent builder for configuring [`Reporter`] with secret redaction, fail-fast policy,
//! and optional explicit IPC endpoint.

use std::{
    env,
    path::{Path, PathBuf},
    sync::Arc,
};

use kat0_pipeline_protocol::model::Definition;

use crate::{
    error::RunResult,
    redact::{Redactor, RedactorFn},
};

use super::{EVENTS_SOCK_ENV, FAIL_FAST_ENV, Reporter};

/// Fluent builder for configuring a [`Reporter`] with secret redaction, fail-fast policy,
/// and optional explicit IPC endpoint.
pub struct ReporterBuilder {
    pub(super) definition: Definition,
    pub(super) workers: u16,
    pub(super) socket_path: Option<PathBuf>,
    pub(super) use_env_socket: bool,
    pub(super) secrets: Vec<String>,
    pub(super) transforms: Vec<RedactorFn>,
    pub(super) fail_fast: Option<bool>,
}

impl std::fmt::Debug for ReporterBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReporterBuilder")
            .field("workers", &self.workers)
            .field("use_env_socket", &self.use_env_socket)
            .field("secrets_count", &self.secrets.len())
            .field("transforms_count", &self.transforms.len())
            .field("fail_fast", &self.fail_fast)
            .finish_non_exhaustive()
    }
}

impl ReporterBuilder {
    /// Overrides the IPC socket path instead of reading [`EVENTS_SOCK_ENV`].
    pub fn socket_path(mut self, path: Option<&Path>) -> Self {
        self.socket_path = path.map(Path::to_path_buf);
        self.use_env_socket = false;
        self
    }

    /// Registers a literal secret string to be masked as `[REDACTED]` before errors or titles
    /// leave the reporter.
    pub fn redact_secret(mut self, secret: impl Into<String>) -> Self {
        let secret = secret.into();
        if !secret.is_empty() {
            self.secrets.push(secret);
        }
        self
    }

    /// Registers a zeroizing [`kat0_pipeline_engine::SecretString`] to be masked as `[REDACTED]`.
    pub fn redact_secret_string(self, secret: &kat0_pipeline_engine::SecretString) -> Self {
        self.redact_secret(secret.expose_secret())
    }

    /// Registers multiple literal secrets to be masked as `[REDACTED]`.
    pub fn redact_secrets<I, S>(mut self, secrets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for secret in secrets {
            self = self.redact_secret(secret);
        }
        self
    }

    /// Registers a custom redaction transformation applied to error messages and dynamic titles.
    pub fn with_redactor(
        mut self,
        redactor: impl Fn(&str) -> String + Send + Sync + 'static,
    ) -> Self {
        self.transforms.push(Arc::new(redactor));
        self
    }

    /// Explicitly sets whether [`Reporter::fail_fast`] is enabled (overrides [`FAIL_FAST_ENV`]).
    pub fn fail_fast(mut self, enabled: bool) -> Self {
        self.fail_fast = Some(enabled);
        self
    }

    /// Starts the configured [`Reporter`].
    pub async fn start(self) -> RunResult<Reporter> {
        let redactor = Redactor::new(self.secrets, self.transforms);
        let mut definition = self.definition;
        sanitize_definition(&mut definition, &redactor);

        let socket_path = if self.use_env_socket {
            env::var_os(EVENTS_SOCK_ENV).map(PathBuf::from)
        } else {
            self.socket_path
        };
        let fail_fast = self.fail_fast.unwrap_or_else(env_fail_fast);
        Reporter::start_configured(
            definition,
            self.workers,
            socket_path.as_deref(),
            redactor,
            fail_fast,
        )
        .await
    }
}

fn env_fail_fast() -> bool {
    env::var(FAIL_FAST_ENV)
        .ok()
        .is_some_and(|value| matches!(value.trim(), "1" | "true" | "TRUE" | "yes" | "YES"))
}

fn sanitize_definition(definition: &mut Definition, redactor: &Redactor) {
    if redactor.is_empty() {
        return;
    }
    definition.title = redactor.sanitize(&definition.title);
    definition.description = redactor.sanitize(&definition.description);
    for column in &mut definition.columns {
        column.title = redactor.sanitize(&column.title);
        for job in &mut column.jobs {
            job.title = redactor.sanitize(&job.title);
            for step in &mut job.steps {
                step.title = redactor.sanitize(&step.title);
            }
            for case in &mut job.cases {
                case.title = redactor.sanitize(&case.title);
                for step in &mut case.steps {
                    step.title = redactor.sanitize(&step.title);
                }
            }
        }
    }
}
