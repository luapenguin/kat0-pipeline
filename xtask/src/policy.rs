// SPDX-License-Identifier: AGPL-3.0-only

//! Fast architecture fitness functions enforced during `xtask check-policy` and `xtask ci`:
//!
//! 1. Every `.rs` source file across all workspace crates (and `fuzz/`) starts with the required
//!    SPDX license header (`// SPDX-License-Identifier: AGPL-3.0-only`).
//! 2. Crate layering boundaries from `AGENTS.md` hold across `normal`, `build`, and `dev`
//!    dependencies for every workspace member reported by `cargo metadata --locked --no-deps`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use serde::Deserialize;

use crate::TaskResult;

const SPDX_HEADER: &str = "// SPDX-License-Identifier: AGPL-3.0-only";

const SOURCE_ROOTS: [&str; 10] = [
    "protocol",
    "engine",
    "reporter",
    "store",
    "playwright",
    "client",
    "server",
    "xtask",
    "e2e",
    "fuzz",
];

#[derive(Clone, Debug, Deserialize)]
struct CargoMetadata {
    packages: Vec<MetadataPackage>,
    #[serde(default)]
    workspace_members: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct MetadataPackage {
    #[serde(default)]
    id: String,
    name: String,
    dependencies: Vec<MetadataDependency>,
}

#[derive(Clone, Debug, Deserialize)]
struct MetadataDependency {
    name: String,
    #[serde(default)]
    kind: Option<String>,
}

#[derive(Clone, Copy, Debug)]
struct CratePolicy<'a> {
    name: &'a str,
    allowed_internal_normal: &'a [&'a str],
    allowed_internal_build: &'a [&'a str],
    allowed_internal_dev: &'a [&'a str],
    forbidden_normal_and_build: &'a [&'a str],
    forbidden_dev: &'a [&'a str],
}

const WORKSPACE_POLICIES: [CratePolicy<'static>; 9] = [
    // Layer 0: pure protocol model & codecs (zero I/O, zero async).
    CratePolicy {
        name: "kat0-pipeline-protocol",
        allowed_internal_normal: &[],
        allowed_internal_build: &[],
        allowed_internal_dev: &[],
        forbidden_normal_and_build: &["tokio", "axum", "leptos", "playwright-rs", "tempfile"],
        forbidden_dev: &["tokio", "axum", "leptos", "playwright-rs", "tempfile"],
    },
    // Layer 1: pure orchestration domain engine (only protocol; zero I/O, zero Tokio).
    CratePolicy {
        name: "kat0-pipeline-engine",
        allowed_internal_normal: &["kat0-pipeline-protocol"],
        allowed_internal_build: &[],
        allowed_internal_dev: &["kat0-pipeline-protocol"],
        forbidden_normal_and_build: &["tokio", "axum", "leptos", "playwright-rs", "tempfile"],
        forbidden_dev: &["tokio", "axum", "leptos", "playwright-rs", "tempfile"],
    },
    // Layer 2: async reporter producer (no HTTP server, WASM UI, or browser driver).
    CratePolicy {
        name: "kat0-pipeline-reporter",
        allowed_internal_normal: &["kat0-pipeline-protocol", "kat0-pipeline-engine"],
        allowed_internal_build: &[],
        allowed_internal_dev: &["kat0-pipeline-protocol", "kat0-pipeline-engine"],
        forbidden_normal_and_build: &["axum", "leptos", "playwright-rs"],
        forbidden_dev: &["axum", "leptos", "playwright-rs"],
    },
    // Layer 2: local CAS/SQLite/vault store (sync filesystem; no Tokio, HTTP, WASM, or browser).
    CratePolicy {
        name: "kat0-pipeline-store",
        allowed_internal_normal: &["kat0-pipeline-protocol", "kat0-pipeline-engine"],
        allowed_internal_build: &[],
        allowed_internal_dev: &["kat0-pipeline-protocol", "kat0-pipeline-engine"],
        forbidden_normal_and_build: &["tokio", "axum", "leptos", "playwright-rs"],
        forbidden_dev: &["tokio", "axum", "leptos", "playwright-rs"],
    },
    // Layer 3: optional Playwright adapter (isolated from HTTP server and WASM client).
    CratePolicy {
        name: "kat0-pipeline-playwright",
        allowed_internal_normal: &[
            "kat0-pipeline-protocol",
            "kat0-pipeline-engine",
            "kat0-pipeline-reporter",
        ],
        allowed_internal_build: &[],
        allowed_internal_dev: &[
            "kat0-pipeline-protocol",
            "kat0-pipeline-engine",
            "kat0-pipeline-reporter",
        ],
        forbidden_normal_and_build: &["axum", "leptos"],
        forbidden_dev: &["axum", "leptos"],
    },
    // Layer 3: host CLI/HTTP/SSE server (strictly free of leptos, playwright-rs, and WASM client;
    // preserves the explicit `server -> reporter` dev-dependency exception for integration tests).
    CratePolicy {
        name: "kat0-pipeline",
        allowed_internal_normal: &[
            "kat0-pipeline-protocol",
            "kat0-pipeline-engine",
            "kat0-pipeline-store",
        ],
        allowed_internal_build: &[],
        allowed_internal_dev: &[
            "kat0-pipeline-protocol",
            "kat0-pipeline-engine",
            "kat0-pipeline-store",
            "kat0-pipeline-reporter",
        ],
        forbidden_normal_and_build: &[
            "leptos",
            "playwright-rs",
            "kat0-pipeline-playwright",
            "kat0-pipeline-client",
        ],
        forbidden_dev: &[
            "leptos",
            "playwright-rs",
            "kat0-pipeline-playwright",
            "kat0-pipeline-client",
        ],
    },
    // Layer 3: WASM CSR client (depends only on protocol; zero server/async/browser crates).
    CratePolicy {
        name: "kat0-pipeline-client",
        allowed_internal_normal: &["kat0-pipeline-protocol"],
        allowed_internal_build: &[],
        allowed_internal_dev: &["kat0-pipeline-protocol"],
        forbidden_normal_and_build: &["axum", "tokio", "playwright-rs", "tempfile"],
        forbidden_dev: &["axum", "tokio", "playwright-rs", "tempfile"],
    },
    // Layer 3: workspace automation CLI (protocol/engine only; zero web/WASM/browser crates).
    CratePolicy {
        name: "xtask",
        allowed_internal_normal: &["kat0-pipeline-protocol", "kat0-pipeline-engine"],
        allowed_internal_build: &[],
        allowed_internal_dev: &["kat0-pipeline-protocol", "kat0-pipeline-engine"],
        forbidden_normal_and_build: &["tokio", "axum", "leptos", "playwright-rs"],
        forbidden_dev: &["tokio", "axum", "leptos", "playwright-rs"],
    },
    // Layer 3 (E2E harness): dev-only Playwright browser test suite (no normal runtime deps,
    // no direct Axum/Leptos coupling).
    CratePolicy {
        name: "kat0-pipeline-e2e",
        allowed_internal_normal: &[],
        allowed_internal_build: &[],
        allowed_internal_dev: &[
            "kat0-pipeline-protocol",
            "kat0-pipeline-engine",
            "kat0-pipeline-reporter",
            "kat0-pipeline-playwright",
        ],
        forbidden_normal_and_build: &["axum", "leptos"],
        forbidden_dev: &["axum", "leptos"],
    },
];

/// Runs all workspace policy fitness checks (SPDX headers + crate dependency boundaries).
pub(crate) fn verify(root: &Path) -> TaskResult {
    let checked_files = verify_spdx_headers(root)?;
    let checked_crates = verify_crate_boundaries(root)?;
    println!(
        "Verified workspace policy ({checked_files} Rust files with SPDX header, {checked_crates} crates within layer boundaries)."
    );
    Ok(())
}

/// Verifies that every `.rs` file under the workspace source roots starts with [`SPDX_HEADER`].
pub(crate) fn verify_spdx_headers(root: &Path) -> TaskResult<usize> {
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
pub(crate) fn verify_crate_boundaries(root: &Path) -> TaskResult<usize> {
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
    let member_ids: BTreeSet<&str> = metadata
        .workspace_members
        .iter()
        .map(String::as_str)
        .collect();
    let workspace_pkgs: BTreeMap<&str, &MetadataPackage> = metadata
        .packages
        .iter()
        .filter(|pkg| member_ids.is_empty() || member_ids.contains(pkg.id.as_str()))
        .map(|pkg| (pkg.name.as_str(), pkg))
        .collect();
    let internal_crates: BTreeSet<&str> = workspace_pkgs.keys().copied().collect();
    let governed_crates: BTreeSet<&str> = WORKSPACE_POLICIES.iter().map(|p| p.name).collect();

    let mut violations = Vec::new();
    for &member_name in &internal_crates {
        if !governed_crates.contains(member_name) {
            violations.push(format!(
                "Workspace crate `{member_name}` is missing a layer policy rule in xtask/src/policy.rs"
            ));
        }
    }

    for policy in &WORKSPACE_POLICIES {
        let Some(pkg) = workspace_pkgs.get(policy.name) else {
            violations.push(format!(
                "Expected workspace crate `{}` missing from cargo metadata",
                policy.name
            ));
            continue;
        };
        for dep in &pkg.dependencies {
            let dep_name = dep.name.as_str();
            let (kind_label, allowed_internal, forbidden_any) = match dep.kind.as_deref() {
                None => (
                    "normal",
                    policy.allowed_internal_normal,
                    policy.forbidden_normal_and_build,
                ),
                Some("build") => (
                    "build",
                    policy.allowed_internal_build,
                    policy.forbidden_normal_and_build,
                ),
                Some("dev") => ("dev", policy.allowed_internal_dev, policy.forbidden_dev),
                Some(other) => {
                    violations.push(format!(
                        "`{}` declares dependency `{dep_name}` with unrecognized kind `{other}`",
                        policy.name
                    ));
                    continue;
                }
            };
            if internal_crates.contains(dep_name) && !allowed_internal.contains(&dep_name) {
                violations.push(format!(
                    "`{}` must not have a `{kind_label}` dependency on internal crate `{dep_name}` (allowed: {allowed_internal:?})",
                    policy.name
                ));
            }
            if forbidden_any.contains(&dep_name) {
                violations.push(format!(
                    "`{}` must not have a `{kind_label}` dependency on `{dep_name}` (layer boundary violation)",
                    policy.name
                ));
            }
        }
    }

    if !violations.is_empty() {
        return Err(format!(
            "Crate architecture boundary check failed ({} violation(s)):\n  - {}",
            violations.len(),
            violations.join("\n  - ")
        )
        .into());
    }
    Ok(WORKSPACE_POLICIES.len())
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
    fn boundary_check_enforces_workspace_layer_rules_across_normal_build_and_dev() {
        fn pkg(name: &str, deps: &[(&str, Option<&str>)]) -> MetadataPackage {
            MetadataPackage {
                id: format!("path+file:///ws/{name}#{name}@0.1.0"),
                name: name.to_owned(),
                dependencies: deps
                    .iter()
                    .map(|&(dep, kind)| MetadataDependency {
                        name: dep.to_owned(),
                        kind: kind.map(str::to_owned),
                    })
                    .collect(),
            }
        }

        let packages = vec![
            pkg("kat0-pipeline-protocol", &[("serde", None)]),
            pkg(
                "kat0-pipeline-engine",
                &[("kat0-pipeline-protocol", None), ("serde", None)],
            ),
            pkg(
                "kat0-pipeline-reporter",
                &[
                    ("kat0-pipeline-protocol", None),
                    ("kat0-pipeline-engine", None),
                    ("tokio", None),
                    ("serde_json", Some("dev")),
                ],
            ),
            pkg(
                "kat0-pipeline-store",
                &[
                    ("kat0-pipeline-protocol", None),
                    ("kat0-pipeline-engine", None),
                    ("tempfile", None),
                ],
            ),
            pkg(
                "kat0-pipeline-playwright",
                &[
                    ("kat0-pipeline-engine", None),
                    ("kat0-pipeline-reporter", None),
                    ("playwright-rs", None),
                ],
            ),
            pkg(
                "kat0-pipeline",
                &[
                    ("kat0-pipeline-protocol", None),
                    ("kat0-pipeline-engine", None),
                    ("kat0-pipeline-store", None),
                    ("kat0-pipeline-reporter", Some("dev")),
                    ("axum", None),
                    ("tokio", None),
                ],
            ),
            pkg(
                "kat0-pipeline-client",
                &[("kat0-pipeline-protocol", None), ("leptos", None)],
            ),
            pkg(
                "xtask",
                &[
                    ("kat0-pipeline-engine", None),
                    ("serde", None),
                    ("toml", None),
                ],
            ),
            pkg(
                "kat0-pipeline-e2e",
                &[
                    ("kat0-pipeline-playwright", Some("dev")),
                    ("tokio", Some("dev")),
                ],
            ),
        ];
        let workspace_members: Vec<String> = packages.iter().map(|p| p.id.clone()).collect();
        let valid = CargoMetadata {
            packages,
            workspace_members,
        };
        assert_eq!(validate_metadata_boundaries(&valid).unwrap(), 9);

        // `build` dependency on a forbidden internal crate must be rejected.
        let mut broken_build = valid.clone();
        broken_build.packages[0]
            .dependencies
            .push(MetadataDependency {
                name: "xtask".to_owned(),
                kind: Some("build".to_owned()),
            });
        let build_err = validate_metadata_boundaries(&broken_build)
            .unwrap_err()
            .to_string();
        assert!(build_err.contains("kat0-pipeline-protocol"), "{build_err}");
        assert!(build_err.contains("`build`"), "{build_err}");
        assert!(build_err.contains("xtask"), "{build_err}");

        // `server -> reporter` is allowed in `dev`, but forbidden in `normal`.
        let mut broken_server_normal = valid.clone();
        broken_server_normal.packages[5]
            .dependencies
            .push(MetadataDependency {
                name: "kat0-pipeline-reporter".to_owned(),
                kind: None,
            });
        let srv_err = validate_metadata_boundaries(&broken_server_normal)
            .unwrap_err()
            .to_string();
        assert!(srv_err.contains("kat0-pipeline"), "{srv_err}");
        assert!(srv_err.contains("`normal`"), "{srv_err}");
        assert!(srv_err.contains("kat0-pipeline-reporter"), "{srv_err}");

        // `e2e` must not pull in `axum` even in `dev`.
        let mut broken_e2e = valid;
        broken_e2e.packages[8]
            .dependencies
            .push(MetadataDependency {
                name: "axum".to_owned(),
                kind: Some("dev".to_owned()),
            });
        let e2e_err = validate_metadata_boundaries(&broken_e2e)
            .unwrap_err()
            .to_string();
        assert!(e2e_err.contains("kat0-pipeline-e2e"), "{e2e_err}");
        assert!(e2e_err.contains("axum"), "{e2e_err}");
    }
}
