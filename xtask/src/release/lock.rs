// SPDX-License-Identifier: AGPL-3.0-only

//! Deterministic `.kat0/workflows.lock` generator and drift checker (`xtask release lock [--check]`)
//! pinning every reusable release sub-workflow under `workflows/` by SHA-256.

use std::{collections::BTreeMap, fmt::Write as _, fs, io::Write as _, path::Path};

use kat0_pipeline_engine::{
    WORKFLOW_LOCKFILE_SCHEMA_VERSION, WorkflowDoc, WorkflowLockEntry, WorkflowLockfile, sha256,
};

use super::model::{ReleasePaths, ReleaseResult};

/// Generates or verifies `.kat0/workflows.lock` against all release sub-workflows in `workflows/`.
pub(super) fn run(paths: &ReleasePaths, check_only: bool) -> ReleaseResult {
    let expected = build_release_lockfile(paths)?;
    let rendered = render_lockfile_toml(&expected)?;
    let lock_path = paths.lockfile_path();

    if check_only {
        let meta = fs::symlink_metadata(&lock_path).map_err(|err| {
            format!(
                "Lockfile {} is missing or unreadable ({err}). Generate it with: cargo run --locked -p xtask -- release lock",
                lock_path.display()
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(format!("Refusing symlinked lockfile: {}", lock_path.display()).into());
        }
        let actual_raw = fs::read_to_string(&lock_path)
            .map_err(|err| format!("Failed to read {}: {err}", lock_path.display()))?;
        let actual = WorkflowLockfile::parse_toml(&actual_raw)
            .map_err(|err| format!("Invalid {}: {err}", lock_path.display()))?;
        if actual != expected {
            return Err(format!(
                "Lockfile {} is out of sync with release sub-workflows. Update it with: cargo run --locked -p xtask -- release lock",
                lock_path.display()
            )
            .into());
        }
        println!(
            "Verified {} ({} release workflow(s) in sync).",
            lock_path.display(),
            expected.workflows.len()
        );
        return Ok(());
    }

    write_lockfile_atomic(&lock_path, rendered.as_bytes())?;
    println!(
        "Wrote {} ({} pinned release workflow(s)).",
        lock_path.display(),
        expected.workflows.len()
    );
    Ok(())
}

/// Discovers all release sub-workflows (`workflows/release-*.toml`, `workflows/github/*.toml`,
/// `workflows/gitlab/*.toml`), validates each as a `WorkflowDoc`, and computes their SHA-256 map.
pub(super) fn build_release_lockfile(paths: &ReleasePaths) -> ReleaseResult<WorkflowLockfile> {
    let root = paths.workspace_root();
    let workflows_dir = root.join("workflows");
    if !workflows_dir.is_dir() {
        return Err(format!(
            "Release workflows directory missing at {}",
            workflows_dir.display()
        )
        .into());
    }

    let mut entries: BTreeMap<String, WorkflowLockEntry> = BTreeMap::new();
    collect_matching_workflows(&workflows_dir, "workflows", true, &mut entries)?;
    for provider_dir in ["github", "gitlab"] {
        let sub = workflows_dir.join(provider_dir);
        match fs::symlink_metadata(&sub) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(
                    format!("Refusing symlinked workflow directory: {}", sub.display()).into(),
                );
            }
            Ok(meta) if meta.is_dir() => {
                let rel_prefix = format!("workflows/{provider_dir}");
                collect_matching_workflows(&sub, &rel_prefix, false, &mut entries)?;
            }
            Ok(_) => {
                return Err(format!(
                    "Expected directory at {}, found non-directory",
                    sub.display()
                )
                .into());
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!("Failed to inspect {}: {err}", sub.display()).into());
            }
        }
    }

    if entries.is_empty() {
        return Err(format!(
            "No release sub-workflows found under {}",
            workflows_dir.display()
        )
        .into());
    }

    let lockfile = WorkflowLockfile {
        schema_version: WORKFLOW_LOCKFILE_SCHEMA_VERSION,
        workflows: entries,
    };
    lockfile
        .validate()
        .map_err(|err| format!("Generated release lockfile failed validation: {err}"))?;
    Ok(lockfile)
}

fn collect_matching_workflows(
    dir: &Path,
    rel_prefix: &str,
    require_release_prefix: bool,
    out: &mut BTreeMap<String, WorkflowLockEntry>,
) -> ReleaseResult {
    let mut names: Vec<String> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(format!("Refusing symlink inside workflows/: {}", path.display()).into());
        }
        if !meta.is_file() {
            continue;
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| format!("Non-UTF-8 filename in {}", dir.display()))?;
        if !name.ends_with(".toml") {
            continue;
        }
        if require_release_prefix && !name.starts_with("release-") {
            continue;
        }
        names.push(name);
    }
    names.sort();

    for name in names {
        let full = dir.join(&name);
        let content = fs::read_to_string(&full)
            .map_err(|err| format!("Failed to read {}: {err}", full.display()))?;
        WorkflowDoc::parse_toml(&content)
            .map_err(|err| format!("Invalid release sub-workflow {}: {err}", full.display()))?;
        let digest = sha256::hex_prefix(content.as_bytes(), 32);
        let rel_key = format!("{rel_prefix}/{name}");
        out.insert(rel_key, WorkflowLockEntry { sha256: digest });
    }
    Ok(())
}

fn render_lockfile_toml(lockfile: &WorkflowLockfile) -> ReleaseResult<String> {
    let mut out = String::with_capacity(512);
    out.push_str("# Generated by `cargo run --locked -p xtask -- release lock`\n");
    let _ = writeln!(out, "schema_version = {}", lockfile.schema_version);
    for (rel_path, entry) in &lockfile.workflows {
        let _ = writeln!(out, "\n[workflows.\"{rel_path}\"]");
        let _ = writeln!(out, "sha256 = \"{}\"", entry.sha256);
    }
    // Round-trip validation guarantees the emitted TOML always parses identically.
    let parsed = WorkflowLockfile::parse_toml(&out)?;
    if parsed != *lockfile {
        return Err("Rendered workflows.lock failed round-trip parity check".into());
    }
    Ok(out)
}

fn write_lockfile_atomic(path: &Path, bytes: &[u8]) -> ReleaseResult {
    let mut existed = false;
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!("Refusing to write through symlink: {}", path.display()).into());
        }
        Ok(meta) if meta.is_dir() => {
            return Err(format!("Lockfile path is a directory: {}", path.display()).into());
        }
        Ok(_) => existed = true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("Failed to inspect {}: {err}", path.display()).into()),
    }

    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .ok_or_else(|| format!("Lockfile path has no parent directory: {}", path.display()))?;
    fs::create_dir_all(parent)?;

    let mut staged = tempfile::Builder::new()
        .prefix(".kat0-lock-")
        .tempfile_in(parent)?;
    staged.write_all(bytes)?;
    staged.as_file().sync_all()?;

    if existed {
        staged
            .persist(path)
            .map_err(|err| format!("Failed to update {}: {}", path.display(), err.error))?;
    } else {
        staged
            .persist_noclobber(path)
            .map_err(|err| format!("Failed to write {}: {}", path.display(), err.error))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_wf(dir: &Path, rel: &str, title: &str) {
        let full = dir.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(
            &full,
            format!(
                "schema_version = 1\ntitle = \"{title}\"\n[jobs.s]\ntitle = \"Step\"\ntimeout_ms = 60000\nsteps = [{{ id = \"a\", title = \"a\", command = [\"echo\", \"ok\"] }}]\n"
            ),
        )
        .unwrap();
    }

    #[test]
    fn release_lock_writes_verifies_and_detects_drift() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_wf(root, "workflows/release-verify.toml", "Verify");
        write_wf(root, "workflows/github/release-promote.toml", "Promote");
        write_wf(root, "workflows/gitlab/release-publish.toml", "GitLab");
        // Non-release workflow in workflows/ root must be ignored.
        write_wf(root, "workflows/other-ci.toml", "Other");

        let paths = ReleasePaths::new(root.to_path_buf());
        // Missing lockfile fails --check.
        assert!(run(&paths, true).is_err());

        // Generate lockfile and verify --check passes.
        run(&paths, false).unwrap();
        run(&paths, true).unwrap();

        let content = fs::read_to_string(paths.lockfile_path()).unwrap();
        let parsed = WorkflowLockfile::parse_toml(&content).unwrap();
        assert_eq!(parsed.workflows.len(), 3);
        assert!(
            parsed
                .workflows
                .contains_key("workflows/release-verify.toml")
        );
        assert!(
            parsed
                .workflows
                .contains_key("workflows/github/release-promote.toml")
        );
        assert!(
            parsed
                .workflows
                .contains_key("workflows/gitlab/release-publish.toml")
        );
        assert!(!parsed.workflows.contains_key("workflows/other-ci.toml"));

        // Modifying a pinned workflow triggers --check drift failure.
        write_wf(root, "workflows/release-verify.toml", "Verify Modified");
        assert!(run(&paths, true).is_err());

        // Re-running lock updates atomically and restores --check green.
        run(&paths, false).unwrap();
        run(&paths, true).unwrap();
    }
}
