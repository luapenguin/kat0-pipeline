// SPDX-License-Identifier: AGPL-3.0-only

//! Platform-isolated graceful shutdown signal handling and child termination without `unsafe`.

use std::{process::Command as StdCommand, time::Duration};

use kat0_pipeline_store::VAULT_KEY_ENV;
use tokio::process::{Child, Command};

/// Default grace period given to an orchestrated child to run its `Cleanup` stage after `SIGINT`/`SIGTERM`.
pub(crate) const DEFAULT_SHUTDOWN_GRACE: Duration = Duration::from_secs(15);
/// Upper bound accepted for `--shutdown-grace-ms`.
pub(crate) const MAX_SHUTDOWN_GRACE_MS: u64 = 120_000;

/// Minimal host environment allowlist forwarded to workspace-pinned external adapters and
/// external sandbox drivers after `.env_clear()` (least-privilege execution).
pub(crate) const EXTERNAL_HOST_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "LANG",
    "TMPDIR",
    "SystemRoot",
    "USERPROFILE",
];

/// Removes sensitive orchestrator-only variables (such as [`VAULT_KEY_ENV`]) from a child
/// [`Command`] environment so native steps, adapters, and external sandbox drivers never inherit
/// the vault master passphrase accidentally.
pub(crate) fn scrub_child_env(command: &mut Command) {
    command.env_remove(VAULT_KEY_ENV);
}

/// Synchronous counterpart of [`scrub_child_env`] for [`std::process::Command`] invocations
/// (such as browser openers, Git metadata queries, or synchronous teardown fallbacks).
pub(crate) fn scrub_std_child_env(command: &mut StdCommand) {
    command.env_remove(VAULT_KEY_ENV);
}

/// Places the child process in its own process group on Unix so a final `SIGKILL` escalation
/// reaps any orphaned grandchild processes (browsers, upstream servers, test fixtures), and
/// scrubs orchestrator-only secrets from the inherited environment.
pub(crate) fn configure_child_command(command: &mut Command) {
    scrub_child_env(command);
    #[cfg(unix)]
    {
        command.process_group(0);
    }
}

/// Configures a workspace-pinned external adapter or external sandbox driver with least-privilege
/// host environment isolation (`.env_clear()` + [`EXTERNAL_HOST_ENV_ALLOWLIST`]) and Unix
/// process-group isolation. Callers append explicitly declared step/job variables afterwards and
/// finish with [`scrub_child_env`] so [`VAULT_KEY_ENV`] can never leak.
pub(crate) fn configure_isolated_external_command(command: &mut Command) {
    command.env_clear();
    for &key in EXTERNAL_HOST_ENV_ALLOWLIST {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    #[cfg(unix)]
    {
        command.process_group(0);
    }
}

/// Waits for the next user or orchestrator termination signal (`SIGINT`, and `SIGTERM` on Unix).
pub(crate) async fn next_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Sends a graceful termination signal (`SIGTERM` on Unix via safe `rustix::process::kill_process`)
/// to the child process so it can execute its `Cleanup` stage and publish a final snapshot.
///
/// Returns `true` when graceful termination was requested (or the child already exited) and the
/// caller should wait up to the configured shutdown grace period.
pub(crate) fn send_graceful_terminate(child: &Child) -> bool {
    #[cfg(unix)]
    {
        use rustix::process::{Pid, Signal, kill_process};

        let Some(raw_pid) = child.id() else {
            return true;
        };
        let Ok(raw_i32) = i32::try_from(raw_pid) else {
            return false;
        };
        let Some(pid) = Pid::from_raw(raw_i32) else {
            return false;
        };
        match kill_process(pid, Signal::TERM) {
            Ok(()) => true,
            Err(err) if err == rustix::io::Errno::SRCH => true,
            Err(_) => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = child;
        false
    }
}

/// Sends `SIGKILL` to the Unix process group identified by `raw_pid` (a no-op on non-Unix or
/// once every member of the group has already exited).
pub(crate) fn kill_process_group_by_id(raw_pid: u32) {
    #[cfg(unix)]
    {
        use rustix::process::{Pid, Signal, kill_process_group};

        if let Ok(raw_i32) = i32::try_from(raw_pid)
            && let Some(pgid) = Pid::from_raw(raw_i32)
        {
            let _ = kill_process_group(pgid, Signal::KILL);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = raw_pid;
    }
}

/// Forcefully terminates the child (and its entire process group on Unix) after the grace period
/// expires or a second cancellation signal arrives.
pub(crate) async fn force_kill_tree(child: &mut Child) {
    if let Some(raw_pid) = child.id() {
        kill_process_group_by_id(raw_pid);
    }
    let _ = child.kill().await;
}
