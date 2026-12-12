// SPDX-License-Identifier: AGPL-3.0-only

//! Release binary compilation (`cargo build --release --locked --target <triple>`) and native
//! smoke test (`--version` + `sample` producing `index.html`).

use std::{fs, path::Path};

use super::{
    command::run_command,
    model::{ReleasePaths, ReleaseResult, TargetTriple},
    version::detect_host_target,
};

/// Resolves the active build target (`KAT0_RELEASE_TARGET` or host triple).
pub(super) fn resolve_target(paths: &ReleasePaths) -> ReleaseResult<TargetTriple> {
    match std::env::var("KAT0_RELEASE_TARGET") {
        Ok(raw) if !raw.trim().is_empty() => TargetTriple::parse(&raw),
        _ => detect_host_target(paths.workspace_root()),
    }
}

/// Compiles `kat0-pipeline` in release mode for the resolved target and optionally runs the
/// native smoke test.
pub(super) fn run(paths: &ReleasePaths) -> ReleaseResult {
    let target = resolve_target(paths)?;
    let native_smoke = resolve_native_smoke()?;
    let root = paths.workspace_root();

    let mut envs: Vec<(&str, &str)> = Vec::new();
    if target.as_str() == "aarch64-unknown-linux-gnu" {
        if std::env::var_os("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER").is_none() {
            envs.push((
                "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER",
                "aarch64-linux-gnu-gcc",
            ));
        }
        if std::env::var_os("CC_aarch64_unknown_linux_gnu").is_none() {
            envs.push(("CC_aarch64_unknown_linux_gnu", "aarch64-linux-gnu-gcc"));
        }
    }

    run_command(
        root,
        "cargo",
        &[
            "build",
            "--release",
            "--locked",
            "-p",
            "kat0-pipeline",
            "--target",
            target.as_str(),
        ],
        &envs,
    )?;

    let binary = root
        .join("target")
        .join(target.as_str())
        .join("release")
        .join(target.binary_filename());
    if !binary.is_file() {
        return Err(format!("Built release binary missing at {}", binary.display()).into());
    }

    if native_smoke {
        run_native_smoke(&binary)?;
    } else {
        println!(
            "Skipping native smoke test for cross target {}",
            target.as_str()
        );
    }
    Ok(())
}

fn resolve_native_smoke() -> ReleaseResult<bool> {
    match std::env::var("KAT0_RELEASE_NATIVE_SMOKE") {
        Ok(raw) if !raw.trim().is_empty() => match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "true" => Ok(true),
            "0" | "false" => Ok(false),
            other => Err(format!(
                "Invalid KAT0_RELEASE_NATIVE_SMOKE value {other:?} (expected true/false/1/0)"
            )
            .into()),
        },
        _ => Ok(true),
    }
}

fn run_native_smoke(binary: &Path) -> ReleaseResult {
    let out_dir = tempfile::Builder::new()
        .prefix("kat0-release-smoke-")
        .tempdir()?;
    let out_str = out_dir
        .path()
        .to_str()
        .ok_or("Smoke test temp dir path is not valid UTF-8")?;
    let cwd = std::env::temp_dir();

    run_command(&cwd, binary, &["--version"], &[])?;
    run_command(
        &cwd,
        binary,
        &["sample"],
        &[("PIPELINE_REPORT_ROOT", out_str), ("PIPELINE_NO_OPEN", "1")],
    )?;

    if !contains_index_html(out_dir.path())? {
        return Err(format!(
            "Smoke test `sample` did not produce index.html under {}",
            out_dir.path().display()
        )
        .into());
    }
    println!("Native smoke test passed for {}", binary.display());
    Ok(())
}

fn contains_index_html(dir: &Path) -> ReleaseResult<bool> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_file() && entry.file_name() == "index.html" {
            return Ok(true);
        }
        if file_type.is_dir() && contains_index_html(&entry.path())? {
            return Ok(true);
        }
    }
    Ok(false)
}
