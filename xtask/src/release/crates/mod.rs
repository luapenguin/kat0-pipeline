// SPDX-License-Identifier: AGPL-3.0-only

//! Idempotent workspace crates.io publisher with `--locked --no-verify`, sparse index pre-check,
//! OIDC expiry diagnostics, and a bounded per-crate fallback when resuming partial publishes.

pub(super) mod sparse_index;

use std::{path::Path, thread, time::Duration};

use crate::ci::PUBLISHABLE_CRATES;

use self::sparse_index::{CrateIndexStatus, DEFAULT_INDEX_RETRY_DELAYS};
use super::{
    command::{
        CommandOutput, CommandRunner, SystemCommandRunner, format_command_failure,
        redact_sensitive_env,
    },
    model::{ReleasePaths, ReleaseResult, read_workspace_version},
};

/// Maximum sparse-index wait budget per crate in the sequential fallback: 48 * 5s = 240s.
const FALLBACK_POLL_ATTEMPTS: usize = 48;
const FALLBACK_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Entrypoint for `xtask release publish-crates`.
pub(super) fn run(paths: &ReleasePaths) -> ReleaseResult {
    let runner = SystemCommandRunner;
    let poll_delays = vec![FALLBACK_POLL_INTERVAL; FALLBACK_POLL_ATTEMPTS];
    publish_crates_with(paths, &runner, DEFAULT_INDEX_RETRY_DELAYS, &poll_delays)
}

/// Pure, testable argument builder for `cargo publish --workspace`.
///
/// Contract 6: ALWAYS includes `--locked` and `--no-verify` so no `build.rs` or proc-macro is
/// compiled under `CARGO_REGISTRY_TOKEN`.
pub(super) fn build_workspace_publish_args(already_published: &[&str]) -> Vec<String> {
    let mut args = vec![
        "publish".to_owned(),
        "--locked".to_owned(),
        "--no-verify".to_owned(),
        "--workspace".to_owned(),
    ];
    for crate_name in PUBLISHABLE_CRATES {
        if already_published.contains(&crate_name) {
            args.push("--exclude".to_owned());
            args.push(crate_name.to_owned());
        }
    }
    args
}

/// Pure, testable argument builder for single-crate fallback publishing.
///
/// Contract 6: ALWAYS includes `--locked` and `--no-verify`.
pub(super) fn build_single_crate_publish_args(crate_name: &str) -> Vec<String> {
    vec![
        "publish".to_owned(),
        "--locked".to_owned(),
        "--no-verify".to_owned(),
        "-p".to_owned(),
        crate_name.to_owned(),
    ]
}

pub(super) fn publish_crates_with(
    paths: &ReleasePaths,
    runner: &dyn CommandRunner,
    index_retry_delays: &[Duration],
    fallback_poll_delays: &[Duration],
) -> ReleaseResult {
    let version = read_workspace_version(paths)?;
    let cwd = paths.workspace_root();

    let statuses =
        sparse_index::query_workspace_crates(runner, cwd, version.as_str(), index_retry_delays)?;

    let mut already_published: Vec<&str> = Vec::new();
    let mut pending: Vec<&str> = Vec::new();
    for crate_name in PUBLISHABLE_CRATES {
        match statuses.get(crate_name).copied() {
            Some(CrateIndexStatus::Published) => already_published.push(crate_name),
            Some(CrateIndexStatus::Yanked) => {
                // A yanked version can never be republished on crates.io; skip it here so
                // publish-crates remains idempotent and let `promote` block with a clear decision
                // gate.
                already_published.push(crate_name);
            }
            Some(CrateIndexStatus::Missing) | None => pending.push(crate_name),
        }
    }

    if pending.is_empty() {
        println!(
            "All {} workspace crates already exist on crates.io for version {} (no-op).",
            PUBLISHABLE_CRATES.len(),
            version.as_str()
        );
        return Ok(());
    }

    let owned_args = build_workspace_publish_args(&already_published);
    let arg_refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();
    let output = runner.run_capture(cwd, "cargo", &arg_refs)?;
    if output.success {
        println!(
            "Published {} workspace crate(s) to crates.io for version {}.",
            pending.len(),
            version.as_str()
        );
        return Ok(());
    }

    if is_auth_failure(&output) {
        return Err(format_oidc_reauth_error(version.as_str(), &pending, &output).into());
    }

    if !already_published.is_empty() && should_use_sequential_fallback(&output) {
        println!(
            "Workspace publish with --exclude failed on partial resume; falling back to bounded \
             sequential publish for {} pending crate(s)...",
            pending.len()
        );
        return publish_sequential_fallback(
            runner,
            cwd,
            version.as_str(),
            &pending,
            index_retry_delays,
            fallback_poll_delays,
        );
    }

    Err(format_command_failure("cargo", &arg_refs, &output).into())
}

fn publish_sequential_fallback(
    runner: &dyn CommandRunner,
    cwd: &Path,
    version: &str,
    pending: &[&str],
    index_retry_delays: &[Duration],
    fallback_poll_delays: &[Duration],
) -> ReleaseResult {
    for (idx, &crate_name) in pending.iter().enumerate() {
        let owned_args = build_single_crate_publish_args(crate_name);
        let arg_refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();
        let output = runner.run_capture(cwd, "cargo", &arg_refs)?;
        if !output.success {
            if is_auth_failure(&output) {
                let remaining = pending.get(idx..).unwrap_or_default();
                return Err(format_oidc_reauth_error(version, remaining, &output).into());
            }
            return Err(format_command_failure("cargo", &arg_refs, &output).into());
        }

        // Wait until the newly uploaded crate is visible in the sparse index before publishing any
        // downstream crate that depends on it.
        if idx + 1 < pending.len() {
            wait_for_crate_indexed(
                runner,
                cwd,
                crate_name,
                version,
                index_retry_delays,
                fallback_poll_delays,
            )?;
        }
    }

    println!(
        "Published {} pending crate(s) via sequential fallback for version {}.",
        pending.len(),
        version
    );
    Ok(())
}

fn wait_for_crate_indexed(
    runner: &dyn CommandRunner,
    cwd: &Path,
    crate_name: &str,
    version: &str,
    index_retry_delays: &[Duration],
    poll_delays: &[Duration],
) -> ReleaseResult {
    let total_checks = poll_delays.len().saturating_add(1);
    for attempt in 0..total_checks {
        match sparse_index::query_crate_status_with(
            runner,
            cwd,
            crate_name,
            version,
            index_retry_delays,
        )? {
            CrateIndexStatus::Published => return Ok(()),
            CrateIndexStatus::Yanked => {
                return Err(format!(
                    "Crate {crate_name}@{version} unexpectedly became yanked while waiting for index propagation"
                )
                .into());
            }
            CrateIndexStatus::Missing => {}
        }

        if let Some(&delay) = poll_delays.get(attempt)
            && !delay.is_zero()
        {
            thread::sleep(delay);
        }
    }

    Err(format!(
        "Timed out waiting for {crate_name}@{version} to appear in crates.io sparse index \
         (re-run publish-crates once indexed)"
    )
    .into())
}

/// Detects HTTP 401/403 or OIDC token expiration failures returned by `cargo publish`.
pub(super) fn is_auth_failure(output: &CommandOutput) -> bool {
    let combined = format!("{}\n{}", output.stderr, output.stdout).to_ascii_lowercase();
    combined.contains("status 401")
        || combined.contains("status 403")
        || combined.contains("http 401")
        || combined.contains("http 403")
        || combined.contains("401 unauthorized")
        || combined.contains("403 forbidden")
        || combined.contains("unauthorized")
        || combined.contains("forbidden")
        || combined.contains("token expired")
        || combined.contains("invalid token")
        || combined.contains("authentication failed")
}

fn should_use_sequential_fallback(output: &CommandOutput) -> bool {
    let combined = format!("{}\n{}", output.stderr, output.stdout).to_ascii_lowercase();
    combined.contains("exclude")
        || combined.contains("workspace")
        || combined.contains("already exists")
        || combined.contains("failed to select a version")
        || combined.contains("no matching package")
}

fn format_oidc_reauth_error(version: &str, remaining: &[&str], output: &CommandOutput) -> String {
    let detail_raw = if !output.stderr.trim().is_empty() {
        output.stderr.trim()
    } else {
        output.stdout.trim()
    };
    let detail = redact_sensitive_env(detail_raw);
    format!(
        "crates.io authentication/authorization failed (401/403) while publishing version {version} \
         for pending crate(s) [{}]. The short-lived OIDC token may have expired or lacked permission. \
         Use GitHub Actions \"Re-run failed jobs\" to mint a fresh OIDC token and resume automatically \
         from the first pending crate. Details: {detail}",
        remaining.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, fs};

    use super::*;

    type CommandHandler = Box<dyn FnMut(&str, &[&str]) -> ReleaseResult<CommandOutput>>;

    struct MockRunner {
        handler: RefCell<CommandHandler>,
        calls: RefCell<Vec<(String, Vec<String>)>>,
    }

    impl MockRunner {
        fn new<F>(f: F) -> Self
        where
            F: FnMut(&str, &[&str]) -> ReleaseResult<CommandOutput> + 'static,
        {
            Self {
                handler: RefCell::new(Box::new(f)),
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl CommandRunner for MockRunner {
        fn run_capture(
            &self,
            _cwd: &Path,
            program: &str,
            args: &[&str],
        ) -> ReleaseResult<CommandOutput> {
            self.calls.borrow_mut().push((
                program.to_owned(),
                args.iter().map(|arg| (*arg).to_owned()).collect(),
            ));
            (self.handler.borrow_mut())(program, args)
        }
    }

    fn setup_paths(version: &str) -> (tempfile::TempDir, ReleasePaths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = ReleasePaths::new(dir.path().to_path_buf());
        fs::write(
            paths.cargo_toml_path(),
            format!("[workspace.package]\nversion = \"{version}\"\n"),
        )
        .unwrap();
        (dir, paths)
    }

    fn ok_stdout(stdout: impl Into<String>) -> CommandOutput {
        CommandOutput {
            success: true,
            code: Some(0),
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    fn err_stderr(stderr: impl Into<String>) -> CommandOutput {
        CommandOutput {
            success: false,
            code: Some(101),
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }

    /// Contract Test 6: `cargo publish` argument builders ALWAYS include `--locked` and `--no-verify`.
    #[test]
    fn contract_6_publish_args_always_include_locked_and_no_verify() {
        let full = build_workspace_publish_args(&[]);
        assert_eq!(full, ["publish", "--locked", "--no-verify", "--workspace"]);

        let resumed = build_workspace_publish_args(&[
            "kat0-pipeline-engine",
            "kat0-pipeline-protocol",
            "kat0-pipeline-protocol",
        ]);
        assert!(resumed.contains(&"--locked".to_owned()));
        assert!(resumed.contains(&"--no-verify".to_owned()));
        assert_eq!(
            resumed,
            [
                "publish",
                "--locked",
                "--no-verify",
                "--workspace",
                "--exclude",
                "kat0-pipeline-protocol",
                "--exclude",
                "kat0-pipeline-engine",
            ]
        );

        for crate_name in PUBLISHABLE_CRATES {
            let single = build_single_crate_publish_args(crate_name);
            assert!(single.contains(&"--locked".to_owned()));
            assert!(single.contains(&"--no-verify".to_owned()));
            assert_eq!(
                single,
                ["publish", "--locked", "--no-verify", "-p", crate_name]
            );
        }
    }

    #[test]
    fn publish_crates_is_noop_when_all_six_crates_exist() {
        let (_dir, paths) = setup_paths("0.18.0");
        let runner = MockRunner::new(|program, args| {
            assert_eq!(program, "curl");
            let crate_name = args
                .last()
                .copied()
                .unwrap_or_default()
                .rsplit('/')
                .next()
                .unwrap();
            Ok(ok_stdout(format!(
                "{{\"name\":\"{crate_name}\",\"vers\":\"0.18.0\",\"yanked\":false}}\n200"
            )))
        });

        publish_crates_with(&paths, &runner, &[], &[]).unwrap();
        assert!(
            !runner
                .calls
                .borrow()
                .iter()
                .any(|(prog, _)| prog == "cargo")
        );
    }

    #[test]
    fn publish_crates_skips_published_and_yanked_and_publishes_missing_only() {
        let (_dir, paths) = setup_paths("0.18.0");
        let runner = MockRunner::new(|program, args| match program {
            "curl" => {
                let crate_name = args
                    .last()
                    .copied()
                    .unwrap_or_default()
                    .rsplit('/')
                    .next()
                    .unwrap();
                match crate_name {
                    "kat0-pipeline-protocol" => Ok(ok_stdout(
                        "{\"name\":\"kat0-pipeline-protocol\",\"vers\":\"0.18.0\",\"yanked\":false}\n200",
                    )),
                    "kat0-pipeline-engine" => Ok(ok_stdout(
                        "{\"name\":\"kat0-pipeline-engine\",\"vers\":\"0.18.0\",\"yanked\":true}\n200",
                    )),
                    _ => Ok(ok_stdout("Not Found\n404")),
                }
            }
            "cargo" => {
                assert_eq!(
                    args,
                    [
                        "publish",
                        "--locked",
                        "--no-verify",
                        "--workspace",
                        "--exclude",
                        "kat0-pipeline-protocol",
                        "--exclude",
                        "kat0-pipeline-engine",
                    ]
                );
                Ok(ok_stdout("Published"))
            }
            other => Err(format!("unexpected program {other}").into()),
        });

        publish_crates_with(&paths, &runner, &[], &[]).unwrap();
        assert_eq!(
            runner
                .calls
                .borrow()
                .iter()
                .filter(|(prog, _)| prog == "cargo")
                .count(),
            1
        );
    }

    #[test]
    fn publish_crates_falls_back_sequentially_when_workspace_exclude_fails() {
        let (_dir, paths) = setup_paths("0.18.0");
        let mut published_now: Vec<String> = vec![
            "kat0-pipeline-protocol".to_owned(),
            "kat0-pipeline-engine".to_owned(),
            "kat0-pipeline-reporter".to_owned(),
            "kat0-pipeline-store".to_owned(),
        ];

        let runner = MockRunner::new(move |program, args| match program {
            "curl" => {
                let crate_name = args
                    .last()
                    .copied()
                    .unwrap_or_default()
                    .rsplit('/')
                    .next()
                    .unwrap();
                if published_now.iter().any(|c| c == crate_name) {
                    Ok(ok_stdout(format!(
                        "{{\"name\":\"{crate_name}\",\"vers\":\"0.18.0\",\"yanked\":false}}\n200"
                    )))
                } else {
                    Ok(ok_stdout("Not Found\n404"))
                }
            }
            "cargo" if args.contains(&"--workspace") => Ok(err_stderr(
                "error: failed to select a version for excluded workspace crate",
            )),
            "cargo" if args.contains(&"-p") => {
                assert!(args.contains(&"--locked"));
                assert!(args.contains(&"--no-verify"));
                let pkg = args.last().copied().unwrap().to_owned();
                published_now.push(pkg);
                Ok(ok_stdout("Published"))
            }
            other => Err(format!("unexpected call {other} {args:?}").into()),
        });

        publish_crates_with(&paths, &runner, &[], &[Duration::ZERO]).unwrap();
        let cargo_calls: Vec<Vec<String>> = runner
            .calls
            .borrow()
            .iter()
            .filter(|(prog, _)| prog == "cargo")
            .map(|(_, args)| args.clone())
            .collect();
        assert_eq!(cargo_calls.len(), 3);
        assert_eq!(
            cargo_calls[1],
            [
                "publish",
                "--locked",
                "--no-verify",
                "-p",
                "kat0-pipeline-playwright"
            ]
        );
        assert_eq!(
            cargo_calls[2],
            ["publish", "--locked", "--no-verify", "-p", "kat0-pipeline"]
        );
    }

    #[test]
    fn publish_crates_returns_clear_oidc_rerun_message_on_401_403_and_redacts_secrets() {
        let (_dir, paths) = setup_paths("0.18.0");
        let runner = MockRunner::new(|program, _args| match program {
            "curl" => Ok(ok_stdout("Not Found\n404")),
            "cargo" => Ok(err_stderr(
                "error: the remote server responded with an error (status 401 Unauthorized): token expired",
            )),
            other => Err(format!("unexpected program {other}").into()),
        });

        let err = publish_crates_with(&paths, &runner, &[], &[]).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("Re-run failed jobs"),
            "unexpected error: {msg}"
        );
        assert!(msg.contains("OIDC"), "unexpected error: {msg}");
        assert!(
            msg.contains("kat0-pipeline-protocol"),
            "unexpected error: {msg}"
        );

        // Direct redaction check (without mutating global process env in parallel tests).
        let scrubbed = crate::release::command::redact_values(
            "403 Forbidden for token super-secret-oidc-999 and gh-secret-123",
            &[
                "super-secret-oidc-999".to_owned(),
                "gh-secret-123".to_owned(),
            ],
        );
        assert!(!scrubbed.contains("super-secret-oidc-999"));
        assert!(!scrubbed.contains("gh-secret-123"));
        assert!(scrubbed.contains("[REDACTED]"));
    }
}
