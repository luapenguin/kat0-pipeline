// SPDX-License-Identifier: AGPL-3.0-only

//! Shared helpers for unit tests of the `kat0-pipeline` binary.

use std::{fs, io, os::unix::fs::PermissionsExt as _, path::Path, process::Command};

/// Installs an executable test script at `path` without ever holding a writable descriptor to it
/// inside the test process.
///
/// Unit tests run on parallel threads that constantly `fork()` children. A writable descriptor open
/// in this process can be inherited by such a child until it reaches `execve` (`O_CLOEXEC` only
/// closes it at exec time), and meanwhile Linux rejects executing the script with `ETXTBSY`
/// ("Text file busy"). Writing the body to a scratch file and copying it with an external `cp`
/// keeps the only writer of the final inode in a separate, already-exited process.
pub(crate) fn install_executable_script(path: &Path, body: &str) -> io::Result<()> {
    let scratch = tempfile::NamedTempFile::new()?;
    fs::write(scratch.path(), body)?;
    let status = Command::new("cp").arg(scratch.path()).arg(path).status()?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "cp failed to install {} ({status})",
            path.display()
        )));
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
}
