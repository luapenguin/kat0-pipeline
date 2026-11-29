// SPDX-License-Identifier: AGPL-3.0-only

//! Fast architecture fitness functions enforced during `xtask check-policy` and `xtask ci`:
//!
//! 1. Every `.rs` source file across all workspace crates (and `fuzz/`) starts with the required
//!    SPDX license header (`// SPDX-License-Identifier: AGPL-3.0-only`).
//! 2. Crate layering boundaries from `AGENTS.md` hold on `cargo metadata --locked --no-deps`.

use std::{
    collections::BTreeMap,
    error::Error,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use serde::Deserialize;

type TaskResult<T = ()> = Result<T, Box<dyn Error>>;

const SPDX_HEADER: &str = "// SPDX-License-Identifier: AGPL-3.0-only";

const SOURCE_ROOTS: [&str; 13] = [
    "protocol",
    "engine",
    "reporter",
    "store",
    "playwright",
    "client",
    "server",
    "daemon",
    "hub",
    "agent",
    "xtask",
    "e2e",
    "fuzz",
];

#[derive(Debug, Deserialize)]
struct CargoMetadata {
    packages: Vec<MetadataPackage>,
}

#[derive(Debug, Deserialize)]
struct MetadataPackage {
    name: String,
    dependencies: Vec<MetadataDependency>,
}

#[derive(Debug, Deserialize)]
struct MetadataDependency {
    name: String,
    #[serde(default)]
    kind: Option<String>,
}

/// Runs all workspace policy fitness checks (SPDX headers + crate dependency boundaries).
pub fn verify(root: &Path) -> TaskResult {
    let checked_files = verify_spdx_headers(root)?;
    let checked_crates = verify_crate_boundaries(root)?;
    println!(
        "Verified workspace policy ({checked_files} Rust files with SPDX header, {checked_crates} crates within layer boundaries)."
    );
    Ok(())
}

/// Verifies that every `.rs` file under the workspace source roots starts with [`SPDX_HEADER`].
pub fn verify_spdx_headers(root: &Path) -> TaskResult<usize> {
    let mut violations = Vec::new();
    let mut checked = 0usize;

    for dir_name in SOURCE_ROOTS {
        let dir = root.join(dir_name);
        if !dir.exists() {
            continue;
        }
        let mut files = Vec::new();
        collect_rs_files(&dir, &mut files)?;
        files.sort();
        for file in files {
            checked += 1;
            let content = fs::read_to_string(&file).map_err(|err| {
                format!("Failed to read {} for SPDX check: {err}", file.display())
            })?;
            let first_line = content.lines().next().unwrap_or("");
            if first_line != SPDX_HEADER {
                let rel = file.strip_prefix(root).unwrap_or(&file);
                violations.push(format!(
                    "{}: expected `{SPDX_HEADER}` on line 1, got {first_line:?}",
                    rel.display()
                ));
            }
        }
    }

    if !violations.is_empty() {
        return Err(format!(
            "SPDX header check failed ({} file(s)):\n  - {}",
            violations.len(),
            violations.join("\n  - ")
        )
        .into());
    }
    Ok(checked)
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> TaskResult {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if file_type.is_dir() {
            if name_str == "target" || name_str.starts_with('.') {
                continue;
            }
            collect_rs_files(&path, out)?;
        } else if file_type.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// Queries `cargo metadata --locked --no-deps --format-version 1` and enforces crate layer rules.
pub fn verify_crate_boundaries(root: &Path) -> TaskResult<usize> {
    let output = Command::new("cargo")
        .current_dir(root)
        .args(["metadata", "--locked", "--no-deps", "--format-version", "1"])
        .output()
        .map_err(|err| format!("Failed to execute `cargo metadata`: {err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("`cargo metadata` failed: {}", stderr.trim()).into());
    }
    let metadata: CargoMetadata = serde_json::from_slice(&output.stdout)
        .map_err(|err| format!("Failed to parse `cargo metadata` JSON: {err}"))?;
    validate_metadata_boundaries(&metadata)
}

fn validate_metadata_boundaries(metadata: &CargoMetadata) -> TaskResult<usize> {
    let mut normal_deps: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for pkg in &metadata.packages {
        let deps: Vec<&str> = pkg
            .dependencies
            .iter()
            .filter(|dep| dep.kind.is_none())
            .map(|dep| dep.name.as_str())
            .collect();
        normal_deps.insert(pkg.name.as_str(), deps);
    }

    let mut violations = Vec::new();
    let mut check_crate = |pkg_name: &str, allowed_internal: &[&str], forbidden_any: &[&str]| {
        let Some(deps) = normal_deps.get(pkg_name) else {
            violations.push(format!(
                "Expected workspace crate `{pkg_name}` missing from cargo metadata"
            ));
            return;
        };
        for &dep in deps {
            if dep.starts_with("kat0-pipeline") && !allowed_internal.contains(&dep) {
                violations.push(format!(
                        "`{pkg_name}` must not depend on internal crate `{dep}` (allowed: {allowed_internal:?})"
                    ));
            }
            if forbidden_any.contains(&dep) {
                violations.push(format!(
                    "`{pkg_name}` must not depend on `{dep}` (layer boundary violation)"
                ));
            }
        }
    };

    // Layer 0: pure protocol model & codecs (zero I/O, zero async).
    check_crate(
        "kat0-pipeline-protocol",
        &[],
        &["tokio", "axum", "leptos", "playwright-rs", "tempfile"],
    );
    // Layer 1: pure orchestration domain engine (only protocol; zero I/O, zero Tokio).
    check_crate(
        "kat0-pipeline-engine",
        &["kat0-pipeline-protocol"],
        &["tokio", "axum", "leptos", "playwright-rs", "tempfile"],
    );
    // Layer 2: async reporter producer (no HTTP server, WASM UI, or browser driver).
    check_crate(
        "kat0-pipeline-reporter",
        &["kat0-pipeline-protocol", "kat0-pipeline-engine"],
        &["axum", "leptos", "playwright-rs"],
    );
    // Layer 2: local CAS artifact store (sync filesystem; no Tokio, HTTP, WASM, or browser).
    check_crate(
        "kat0-pipeline-store",
        &["kat0-pipeline-protocol", "kat0-pipeline-engine"],
        &["tokio", "axum", "leptos", "playwright-rs"],
    );
    // Layer 3: optional Playwright adapter (isolated from HTTP server and WASM client).
    check_crate(
        "kat0-pipeline-playwright",
        &[
            "kat0-pipeline-protocol",
            "kat0-pipeline-engine",
            "kat0-pipeline-reporter",
        ],
        &["axum", "leptos"],
    );
    // Layer 3: host CLI/HTTP/SSE server (strictly free of leptos, playwright-rs, daemon, hub, agent).
    check_crate(
        "kat0-pipeline",
        &[
            "kat0-pipeline-protocol",
            "kat0-pipeline-engine",
            "kat0-pipeline-store",
        ],
        &[
            "leptos",
            "playwright-rs",
            "kat0-pipeline-playwright",
            "kat0-pipeline-daemon",
            "kat0-pipeline-hub",
            "kat0-pipeline-agent",
        ],
    );
    // Layer 3: opt-in cron & webhook daemon (strictly free of CLI server, hub, agent, leptos, playwright-rs).
    check_crate(
        "kat0-pipeline-daemon",
        &[
            "kat0-pipeline-protocol",
            "kat0-pipeline-engine",
            "kat0-pipeline-store",
        ],
        &[
            "kat0-pipeline",
            "kat0-pipeline-playwright",
            "kat0-pipeline-client",
            "kat0-pipeline-hub",
            "kat0-pipeline-agent",
            "leptos",
            "playwright-rs",
        ],
    );
    // Layer 3: opt-in distributed control plane hub (Layers 0-2 only; no CLI server, daemon, agent, leptos, playwright).
    check_crate(
        "kat0-pipeline-hub",
        &[
            "kat0-pipeline-protocol",
            "kat0-pipeline-engine",
            "kat0-pipeline-store",
        ],
        &[
            "kat0-pipeline",
            "kat0-pipeline-daemon",
            "kat0-pipeline-agent",
            "kat0-pipeline-playwright",
            "kat0-pipeline-client",
            "leptos",
            "playwright-rs",
        ],
    );
    // Layer 3: opt-in outbound-only distributed worker agent (Layers 0-1 only; no axum, store, hub, server, daemon, leptos, playwright).
    check_crate(
        "kat0-pipeline-agent",
        &["kat0-pipeline-protocol", "kat0-pipeline-engine"],
        &[
            "kat0-pipeline",
            "kat0-pipeline-store",
            "kat0-pipeline-daemon",
            "kat0-pipeline-hub",
            "kat0-pipeline-playwright",
            "kat0-pipeline-client",
            "axum",
            "leptos",
            "playwright-rs",
        ],
    );
    // Layer 3: WASM CSR client (depends only on protocol; zero server/async/browser crates).
    check_crate(
        "kat0-pipeline-client",
        &["kat0-pipeline-protocol"],
        &["axum", "tokio", "playwright-rs", "tempfile"],
    );

    if !violations.is_empty() {
        return Err(format!(
            "Crate architecture boundary check failed ({} violation(s)):\n  - {}",
            violations.len(),
            violations.join("\n  - ")
        )
        .into());
    }
    Ok(10)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spdx_check_accepts_valid_files_and_rejects_missing_headers() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("protocol/src");
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("lib.rs"),
            format!("{SPDX_HEADER}\n\npub fn ok() {{}}\n"),
        )
        .unwrap();
        assert_eq!(verify_spdx_headers(dir.path()).unwrap(), 1);

        fs::write(src.join("missing.rs"), "pub fn no_header() {}\n").unwrap();
        let err = verify_spdx_headers(dir.path()).unwrap_err().to_string();
        assert!(err.contains("missing.rs"), "unexpected error: {err}");
    }

    #[test]
    fn boundary_check_enforces_workspace_layer_rules() {
        fn pkg(name: &str, deps: &[&str]) -> MetadataPackage {
            MetadataPackage {
                name: name.to_owned(),
                dependencies: deps
                    .iter()
                    .map(|dep| MetadataDependency {
                        name: (*dep).to_owned(),
                        kind: None,
                    })
                    .collect(),
            }
        }

        let valid = CargoMetadata {
            packages: vec![
                pkg("kat0-pipeline-protocol", &["serde"]),
                pkg("kat0-pipeline-engine", &["kat0-pipeline-protocol", "serde"]),
                pkg(
                    "kat0-pipeline-reporter",
                    &["kat0-pipeline-protocol", "kat0-pipeline-engine", "tokio"],
                ),
                pkg(
                    "kat0-pipeline-store",
                    &["kat0-pipeline-protocol", "kat0-pipeline-engine", "tempfile"],
                ),
                pkg(
                    "kat0-pipeline-playwright",
                    &[
                        "kat0-pipeline-engine",
                        "kat0-pipeline-reporter",
                        "playwright-rs",
                    ],
                ),
                pkg(
                    "kat0-pipeline",
                    &[
                        "kat0-pipeline-protocol",
                        "kat0-pipeline-engine",
                        "kat0-pipeline-store",
                        "axum",
                        "tokio",
                    ],
                ),
                pkg(
                    "kat0-pipeline-daemon",
                    &[
                        "kat0-pipeline-protocol",
                        "kat0-pipeline-engine",
                        "kat0-pipeline-store",
                        "axum",
                        "tokio",
                    ],
                ),
                pkg(
                    "kat0-pipeline-hub",
                    &[
                        "kat0-pipeline-protocol",
                        "kat0-pipeline-engine",
                        "kat0-pipeline-store",
                        "axum",
                        "tokio",
                    ],
                ),
                pkg(
                    "kat0-pipeline-agent",
                    &["kat0-pipeline-protocol", "kat0-pipeline-engine", "tokio"],
                ),
                pkg(
                    "kat0-pipeline-client",
                    &["kat0-pipeline-protocol", "leptos"],
                ),
            ],
        };
        assert_eq!(validate_metadata_boundaries(&valid).unwrap(), 10);

        let mut broken_engine = valid;
        broken_engine.packages[1]
            .dependencies
            .push(MetadataDependency {
                name: "tokio".to_owned(),
                kind: None,
            });
        let err = validate_metadata_boundaries(&broken_engine)
            .unwrap_err()
            .to_string();
        assert!(err.contains("kat0-pipeline-engine"));
        assert!(err.contains("tokio"));
    }
}
