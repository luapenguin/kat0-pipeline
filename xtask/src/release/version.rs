// SPDX-License-Identifier: AGPL-3.0-only

//! Workspace version/tag validation and deterministic `reports/tool-versions.json` recording.

use std::collections::BTreeMap;

use serde::Serialize;

use super::{
    command::{capture_command, capture_first_line_optional},
    model::{
        ReleasePaths, ReleaseResult, TargetTriple, read_workspace_version, write_atomic_noclobber,
    },
    notes,
};

/// Returns `true` when invoked from a real git tag push (`GITHUB_REF_TYPE=tag` or `KAT0_RELEASE_TAG`).
pub(super) fn is_tagged_release_context() -> bool {
    std::env::var("GITHUB_REF_TYPE").ok().as_deref() == Some("tag")
        || std::env::var("KAT0_RELEASE_TAG")
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
}

/// Validates workspace version consistency with git tag (when present) and `CHANGELOG.md`.
pub(super) fn validate_version(paths: &ReleasePaths) -> ReleaseResult {
    let version = read_workspace_version(paths)?;
    let expected_tag = version.expected_tag();

    if let Ok(explicit_tag) = std::env::var("KAT0_RELEASE_TAG")
        && !explicit_tag.trim().is_empty()
        && explicit_tag.trim() != expected_tag.as_str()
    {
        return Err(format!(
            "KAT0_RELEASE_TAG {:?} does not match Cargo.toml workspace version {} (expected {})",
            explicit_tag.trim(),
            version.as_str(),
            expected_tag.as_str()
        )
        .into());
    }

    if std::env::var("GITHUB_REF_TYPE").ok().as_deref() == Some("tag") {
        let ref_name = std::env::var("GITHUB_REF_NAME").unwrap_or_default();
        if ref_name != expected_tag.as_str() {
            return Err(format!(
                "Git tag {ref_name:?} does not match Cargo.toml workspace version {} (expected {})",
                version.as_str(),
                expected_tag.as_str()
            )
            .into());
        }
    }

    let changelog = std::fs::read_to_string(paths.changelog_path())
        .map_err(|err| format!("Failed to read {}: {err}", paths.changelog_path().display()))?;
    let allow_unreleased = !is_tagged_release_context();
    let (_, source_heading) =
        notes::extract_changelog_section(&changelog, version.as_str(), allow_unreleased)?;

    println!(
        "Validated release version {} (tag={}, prerelease={}, changelog={source_heading})",
        version.as_str(),
        expected_tag.as_str(),
        version.is_prerelease()
    );
    Ok(())
}

#[derive(Serialize)]
struct ToolVersionsReport {
    schema_version: u32,
    workspace_version: String,
    expected_tag: String,
    host_target: String,
    tools: BTreeMap<String, String>,
}

/// Queries host Rust toolchain & release tool versions and writes `reports/tool-versions.json`
/// atomically (`persist_noclobber`).
pub(super) fn record_tool_versions(paths: &ReleasePaths) -> ReleaseResult {
    let version = read_workspace_version(paths)?;
    let host_target = detect_host_target(paths.workspace_root())?;
    let cwd = paths.workspace_root();

    let mut tools = BTreeMap::new();
    for (name, program, args) in [
        ("rustc", "rustc", &["--version"][..]),
        ("cargo", "cargo", &["--version"][..]),
        ("rustfmt", "cargo", &["fmt", "--version"][..]),
        ("clippy", "cargo", &["clippy", "--version"][..]),
        ("cargo-deny", "cargo", &["deny", "--version"][..]),
        ("git", "git", &["--version"][..]),
        ("tar", "tar", &["--version"][..]),
        ("gh", "gh", &["--version"][..]),
        ("curl", "curl", &["--version"][..]),
    ] {
        if let Some(line) = capture_first_line_optional(cwd, program, args) {
            tools.insert(name.to_owned(), line);
        }
    }

    let report = ToolVersionsReport {
        schema_version: 1,
        workspace_version: version.as_str().to_owned(),
        expected_tag: version.expected_tag().as_str().to_owned(),
        host_target: host_target.as_str().to_owned(),
        tools,
    };
    let mut json = serde_json::to_vec_pretty(&report)?;
    json.push(b'\n');
    let out_path = paths.tool_versions_path();
    write_atomic_noclobber(&out_path, &json)?;
    println!("Recorded toolchain versions to {}", out_path.display());
    Ok(())
}

/// Detects the current host Rust target triple from `rustc -vV`.
pub(super) fn detect_host_target(cwd: &std::path::Path) -> ReleaseResult<TargetTriple> {
    let stdout = capture_command(cwd, "rustc", &["-vV"], &[])?;
    for line in stdout.lines() {
        if let Some(host) = line.strip_prefix("host:") {
            return TargetTriple::parse(host);
        }
    }
    Err("Failed to detect host target triple from `rustc -vV`".into())
}
