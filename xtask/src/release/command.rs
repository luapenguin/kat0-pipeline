// SPDX-License-Identifier: AGPL-3.0-only

//! Safe subprocess helpers using explicit `argv` vectors (zero shell interpolation) and a small
//! `CommandRunner` abstraction for deterministic mock testing of release publication flows.

use std::{
    ffi::OsStr,
    path::Path,
    process::{Command, Stdio},
};

use super::model::ReleaseResult;

const SENSITIVE_ENV_KEYS: [&str; 5] = [
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "CARGO_REGISTRY_TOKEN",
    "GITLAB_TOKEN",
    "CI_JOB_TOKEN",
];

/// Captured outcome of an external command executed via [`CommandRunner`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CommandOutput {
    pub(super) success: bool,
    pub(super) code: Option<i32>,
    pub(super) stdout: String,
    pub(super) stderr: String,
}

/// Minimal subprocess runner abstraction enabling deterministic unit tests without invoking live
/// `curl`, `gh`, or `cargo publish`.
pub(super) trait CommandRunner {
    fn run_capture(&self, cwd: &Path, program: &str, args: &[&str])
    -> ReleaseResult<CommandOutput>;
}

/// Production [`CommandRunner`] delegating directly to `std::process::Command` with explicit `argv`.
pub(super) struct SystemCommandRunner;

impl CommandRunner for SystemCommandRunner {
    fn run_capture(
        &self,
        cwd: &Path,
        program: &str,
        args: &[&str],
    ) -> ReleaseResult<CommandOutput> {
        let output = Command::new(program)
            .current_dir(cwd)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|err| format!("Failed to invoke {program:?} {args:?}: {err}"))?;
        Ok(CommandOutput {
            success: output.status.success(),
            code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// Scrubs any active release token environment values from error text before displaying or
/// returning diagnostics (defense-in-depth alongside `kat0-pipeline exec` redaction).
pub(super) fn redact_sensitive_env(text: &str) -> String {
    let secrets: Vec<String> = SENSITIVE_ENV_KEYS
        .iter()
        .filter_map(|key| std::env::var(key).ok())
        .filter(|value| !value.is_empty())
        .collect();
    redact_values(text, &secrets)
}

/// Scrubs explicit secret values from `text`, replacing longest values first to prevent partial
/// leakage when one secret is a substring of another.
pub(super) fn redact_values(text: &str, values: &[String]) -> String {
    let mut ordered: Vec<&str> = values
        .iter()
        .map(String::as_str)
        .filter(|value| !value.is_empty())
        .collect();
    ordered.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    let mut out = text.to_owned();
    for secret in ordered {
        out = out.replace(secret, "[REDACTED]");
    }
    out
}

/// Formats a concise, redacted diagnostic for a failed [`CommandOutput`].
pub(super) fn format_command_failure(
    program: &str,
    args: &[&str],
    output: &CommandOutput,
) -> String {
    let detail_raw = if !output.stderr.trim().is_empty() {
        output.stderr.trim()
    } else {
        output.stdout.trim()
    };
    let detail = redact_sensitive_env(detail_raw);
    let status = match output.code {
        Some(code) => format!("exit code {code}"),
        None => "terminated by signal".to_owned(),
    };
    if detail.is_empty() {
        format!("Command {program:?} {} failed ({status})", args.join(" "))
    } else {
        format!(
            "Command {program:?} {} failed ({status}): {detail}",
            args.join(" ")
        )
    }
}

/// Executes `program` with explicit `args` and `envs`, inheriting stdout/stderr and failing on
/// non-zero exit status.
pub(super) fn run_command(
    cwd: &Path,
    program: impl AsRef<OsStr>,
    args: &[&str],
    envs: &[(&str, &str)],
) -> ReleaseResult {
    let mut cmd = Command::new(program.as_ref());
    cmd.current_dir(cwd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    for &(key, value) in envs {
        cmd.env(key, value);
    }
    let status = cmd
        .status()
        .map_err(|err| format!("Failed to invoke {:?} {:?}: {err}", program.as_ref(), args))?;
    if !status.success() {
        return Err(format!(
            "Command {:?} {} failed ({status})",
            program.as_ref(),
            args.join(" ")
        )
        .into());
    }
    Ok(())
}

/// Executes `program` with explicit `args`, capturing UTF-8 stdout while inheriting stderr.
pub(super) fn capture_command(
    cwd: &Path,
    program: impl AsRef<OsStr>,
    args: &[&str],
    envs: &[(&str, &str)],
) -> ReleaseResult<String> {
    let mut cmd = Command::new(program.as_ref());
    cmd.current_dir(cwd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    for &(key, value) in envs {
        cmd.env(key, value);
    }
    let output = cmd
        .output()
        .map_err(|err| format!("Failed to invoke {:?} {:?}: {err}", program.as_ref(), args))?;
    if !output.status.success() {
        return Err(format!(
            "Command {:?} {} failed ({})",
            program.as_ref(),
            args.join(" "),
            output.status
        )
        .into());
    }
    String::from_utf8(output.stdout).map_err(Into::into)
}

/// Best-effort single-line version capture for optional host tools (returns `None` when absent).
pub(super) fn capture_first_line_optional(
    cwd: &Path,
    program: impl AsRef<OsStr>,
    args: &[&str],
) -> Option<String> {
    let output = Command::new(program.as_ref())
        .current_dir(cwd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let line = text.lines().next()?.trim();
    if line.is_empty() {
        None
    } else {
        Some(line.to_owned())
    }
}
