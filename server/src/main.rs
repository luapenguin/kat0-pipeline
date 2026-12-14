// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

use std::process::ExitCode;

mod adapters;
mod bundle;
mod cli;
mod confined;
mod exec;
mod fs_read;
mod import;
mod junit;
mod prepare;
mod runner;
mod sandbox;
mod signal;
#[cfg(all(test, unix))]
mod test_support;
mod transport;
mod ui;
mod validate;
mod watch;
mod wire;

pub(crate) type RunResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match cli::dispatch().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}
