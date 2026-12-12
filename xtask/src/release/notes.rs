// SPDX-License-Identifier: AGPL-3.0-only

//! Deterministic extraction of release notes from `CHANGELOG.md` into `release-notes.md`.

use std::fs;

use super::{
    model::{ReleasePaths, ReleaseResult, read_workspace_version, write_atomic_noclobber},
    version::is_tagged_release_context,
};

/// Extracts the release notes section for the current workspace version and writes
/// `target/kat0-release/release-notes.md` atomically (`persist_noclobber`).
pub(super) fn run(paths: &ReleasePaths) -> ReleaseResult {
    let version = read_workspace_version(paths)?;
    let tag = version.expected_tag();
    let changelog = fs::read_to_string(paths.changelog_path())
        .map_err(|err| format!("Failed to read {}: {err}", paths.changelog_path().display()))?;

    let allow_unreleased = !is_tagged_release_context();
    let (body, source_heading) =
        extract_changelog_section(&changelog, version.as_str(), allow_unreleased)?;

    let rendered = format!(
        "{body}\n\n---\n\nLicensed under `AGPL-3.0-only`. Each archive includes the `LICENSE` file and corresponds to git tag `{}`. Verify downloads with `sha256sum -c SHA256SUMS.txt`.\n",
        tag.as_str()
    );
    let out_path = paths.notes_path();
    write_atomic_noclobber(&out_path, rendered.as_bytes())?;
    println!(
        "Wrote release notes from {source_heading} to {}",
        out_path.display()
    );
    Ok(())
}

/// Extracts the markdown body under `## [<version>]` (or `## [Unreleased]` when
/// `allow_unreleased_fallback` is `true` for local / `workflow_dispatch` dry-runs).
pub(super) fn extract_changelog_section(
    changelog: &str,
    version: &str,
    allow_unreleased_fallback: bool,
) -> ReleaseResult<(String, &'static str)> {
    let exact_prefix = format!("## [{version}]");
    if let Some(body) = find_section_body(changelog, &exact_prefix) {
        return Ok((body, "version"));
    }
    if allow_unreleased_fallback && let Some(body) = find_section_body(changelog, "## [Unreleased]")
    {
        return Ok((body, "Unreleased"));
    }
    if allow_unreleased_fallback {
        Err(format!(
            "CHANGELOG.md has neither a non-empty `{exact_prefix}` section nor a non-empty `## [Unreleased]` section"
        )
        .into())
    } else {
        Err(format!(
            "CHANGELOG.md is missing a non-empty `{exact_prefix}` section required for tagged release v{version}"
        )
        .into())
    }
}

fn find_section_body(changelog: &str, heading_prefix: &str) -> Option<String> {
    let mut collecting = false;
    let mut lines = Vec::new();
    for line in changelog.lines() {
        let trimmed = line.trim_end();
        if trimmed.starts_with("## [") {
            if collecting {
                break;
            }
            if trimmed == heading_prefix
                || trimmed
                    .strip_prefix(heading_prefix)
                    .is_some_and(|rest| rest.starts_with(' '))
            {
                collecting = true;
            }
            continue;
        }
        if collecting {
            lines.push(trimmed);
        }
    }
    if !collecting {
        return None;
    }
    let joined = lines.join("\n").trim().to_owned();
    if joined.is_empty() {
        None
    } else {
        Some(joined)
    }
}
