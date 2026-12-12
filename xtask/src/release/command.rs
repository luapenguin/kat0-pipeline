// SPDX-License-Identifier: AGPL-3.0-only

//! Safe subprocess helpers using explicit `argv` vectors (zero shell interpolation).

use std::{
    ffi::OsStr,
    path::Path,
    process::{Command, Stdio},
};

use super::model::ReleaseResult;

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
