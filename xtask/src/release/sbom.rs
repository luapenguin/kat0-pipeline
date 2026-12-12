// SPDX-License-Identifier: AGPL-3.0-only

//! Deterministic CycloneDX 1.5 JSON SBOM generator (`xtask release sbom`).
//!
//! Pure Rust implementation using only `Cargo.toml`, `Cargo.lock`, and verified archives under
//! `target/kat0-release/dist/` (zero external tools, zero network access, byte-reproducible output
//! with no non-deterministic timestamps or random UUIDs).

use std::{collections::BTreeSet, fs};

use kat0_pipeline_engine::{ci_export::release_layout, sha256, validate_sha256_hex};
use serde::{Deserialize, Serialize};

use super::model::{
    ReleasePaths, ReleaseResult, sha256_file_hex, verify_regular_nonempty_file,
    write_atomic_noclobber,
};

const CYCLONEDX_BOM_FORMAT: &str = "CycloneDX";
const CYCLONEDX_SPEC_VERSION: &str = "1.5";

#[derive(Deserialize)]
struct WorkspaceManifest {
    workspace: WorkspaceMetaSection,
}

#[derive(Deserialize)]
struct WorkspaceMetaSection {
    package: WorkspacePackageMeta,
}

#[derive(Deserialize)]
struct WorkspacePackageMeta {
    version: String,
    #[serde(default)]
    license: Option<String>,
    #[serde(default)]
    repository: Option<String>,
}

#[derive(Deserialize)]
struct CargoLockFile {
    #[serde(default)]
    package: Vec<CargoLockPackage>,
}

#[derive(Deserialize)]
struct CargoLockPackage {
    name: String,
    version: String,
    #[serde(default)]
    checksum: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CycloneDxBom {
    bom_format: &'static str,
    spec_version: &'static str,
    version: u32,
    metadata: BomMetadata,
    components: Vec<BomComponent>,
}

#[derive(Serialize)]
struct BomMetadata {
    component: RootBomComponent,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RootBomComponent {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(rename = "bom-ref")]
    bom_ref: String,
    name: &'static str,
    version: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    licenses: Vec<BomLicenseChoice>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    external_references: Vec<BomExternalRef>,
}

#[derive(Serialize)]
struct BomLicenseChoice {
    license: BomLicenseId,
}

#[derive(Serialize)]
struct BomLicenseId {
    id: String,
}

#[derive(Serialize)]
struct BomExternalRef {
    #[serde(rename = "type")]
    kind: &'static str,
    url: String,
}

#[derive(Serialize)]
struct BomComponent {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(rename = "bom-ref")]
    bom_ref: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    purl: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    hashes: Vec<BomHash>,
}

#[derive(Serialize)]
struct BomHash {
    alg: &'static str,
    content: String,
}

/// Generates `target/kat0-release/dist/sbom.cdx.json` and its `.sha256` sidecar atomically.
pub(super) fn run(paths: &ReleasePaths) -> ReleaseResult {
    let cargo_toml_path = paths.cargo_toml_path();
    verify_regular_nonempty_file(&cargo_toml_path, "Cargo.toml")?;
    let manifest_raw = fs::read_to_string(&cargo_toml_path)
        .map_err(|err| format!("Failed to read {}: {err}", cargo_toml_path.display()))?;
    let manifest: WorkspaceManifest = toml::from_str(&manifest_raw)
        .map_err(|err| format!("Failed to parse {}: {err}", cargo_toml_path.display()))?;

    let lock_path = paths.workspace_root().join("Cargo.lock");
    verify_regular_nonempty_file(&lock_path, "Cargo.lock")?;
    let lock_raw = fs::read_to_string(&lock_path)
        .map_err(|err| format!("Failed to read {}: {err}", lock_path.display()))?;
    let lock: CargoLockFile = toml::from_str(&lock_raw)
        .map_err(|err| format!("Failed to parse {}: {err}", lock_path.display()))?;

    let version = manifest.workspace.package.version.trim().to_owned();
    let tag = format!("v{version}");
    let expected_prefix = format!("kat0-pipeline-{tag}-");

    let mut lock_packages: Vec<CargoLockPackage> = lock.package;
    lock_packages.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));

    let mut components = Vec::with_capacity(lock_packages.len() + 8);
    let mut seen_refs = BTreeSet::new();

    for pkg in lock_packages {
        let purl = format!("pkg:cargo/{}@{}", pkg.name, pkg.version);
        if !seen_refs.insert(purl.clone()) {
            continue;
        }
        let mut hashes = Vec::new();
        if let Some(checksum) = pkg.checksum {
            validate_sha256_hex(&checksum).map_err(|err| {
                format!(
                    "Invalid SHA-256 checksum in Cargo.lock for {}@{}: {err}",
                    pkg.name, pkg.version
                )
            })?;
            hashes.push(BomHash {
                alg: "SHA-256",
                content: checksum,
            });
        }
        components.push(BomComponent {
            kind: "library",
            bom_ref: purl.clone(),
            name: pkg.name,
            version: Some(pkg.version),
            purl: Some(purl),
            hashes,
        });
    }

    // Include packaged release archives currently staged under dist/ with exact SHA-256 hashes.
    let dist_dir = paths.dist_dir();
    if dist_dir.is_dir() {
        let mut archive_names = BTreeSet::new();
        for entry in fs::read_dir(&dist_dir)? {
            let entry = entry?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                return Err(format!("Refusing symlink inside dist/: {}", path.display()).into());
            }
            if !meta.is_file() {
                continue;
            }
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| format!("Non-UTF-8 filename in dist/: {}", path.display()))?;
            if name.starts_with(&expected_prefix)
                && (name.ends_with(".tar.gz") || name.ends_with(".zip"))
            {
                archive_names.insert(name);
            }
        }
        for archive_name in archive_names {
            let digest = sha256_file_hex(&dist_dir.join(&archive_name))?;
            components.push(BomComponent {
                kind: "file",
                bom_ref: format!("file:{archive_name}"),
                name: archive_name,
                version: Some(version.clone()),
                purl: None,
                hashes: vec![BomHash {
                    alg: "SHA-256",
                    content: digest,
                }],
            });
        }
    }

    let licenses = manifest
        .workspace
        .package
        .license
        .filter(|val| !val.trim().is_empty())
        .map(|id| {
            vec![BomLicenseChoice {
                license: BomLicenseId { id },
            }]
        })
        .unwrap_or_default();
    let external_references = manifest
        .workspace
        .package
        .repository
        .filter(|val| !val.trim().is_empty())
        .map(|url| vec![BomExternalRef { kind: "vcs", url }])
        .unwrap_or_default();

    let bom = CycloneDxBom {
        bom_format: CYCLONEDX_BOM_FORMAT,
        spec_version: CYCLONEDX_SPEC_VERSION,
        version: 1,
        metadata: BomMetadata {
            component: RootBomComponent {
                kind: "application",
                bom_ref: format!("pkg:cargo/kat0-pipeline@{version}"),
                name: "kat0-pipeline",
                version,
                licenses,
                external_references,
            },
        },
        components,
    };

    let mut rendered = serde_json::to_string_pretty(&bom)
        .map_err(|err| format!("Failed to serialize CycloneDX SBOM: {err}"))?;
    rendered.push('\n');

    let sbom_path = paths.sbom_path();
    write_atomic_noclobber(&sbom_path, rendered.as_bytes())?;

    let sbom_hex = sha256::hex_prefix(rendered.as_bytes(), 32);
    let sidecar_name = release_layout::release_digest_filename(release_layout::RELEASE_SBOM_FILE);
    let sidecar_path = paths.dist_dir().join(sidecar_name);
    let sidecar_line =
        release_layout::format_checksum_line(&sbom_hex, release_layout::RELEASE_SBOM_FILE);
    write_atomic_noclobber(&sidecar_path, sidecar_line.as_bytes())?;

    println!(
        "Generated deterministic CycloneDX 1.5 SBOM ({} components) at {} (sha256: {})",
        bom.components.len(),
        sbom_path.display(),
        sbom_hex
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release::checksums;

    fn seed_workspace(root: &std::path::Path) -> ReleasePaths {
        fs::write(
            root.join("Cargo.toml"),
            r#"
[workspace]
members = []
[workspace.package]
version = "0.21.0"
license = "AGPL-3.0-only"
repository = "https://github.com/luapenguin/kat0-pipeline"
"#,
        )
        .unwrap();
        fs::write(
            root.join("Cargo.lock"),
            r#"
version = 4

[[package]]
name = "zeta"
version = "1.2.3"
checksum = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

[[package]]
name = "alpha"
version = "0.1.0"
checksum = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[[package]]
name = "kat0-pipeline"
version = "0.21.0"
"#,
        )
        .unwrap();
        let paths = ReleasePaths::new(root.to_path_buf());
        fs::create_dir_all(paths.dist_dir()).unwrap();
        let archive_name = "kat0-pipeline-v0.21.0-x86_64-unknown-linux-gnu.tar.gz";
        let archive_bytes = b"archive-content-for-sbom-test";
        fs::write(paths.dist_dir().join(archive_name), archive_bytes).unwrap();
        let archive_hex = sha256::hex_prefix(archive_bytes, 32);
        fs::write(
            paths
                .dist_dir()
                .join(release_layout::release_digest_filename(archive_name)),
            release_layout::format_checksum_line(&archive_hex, archive_name),
        )
        .unwrap();
        paths
    }

    #[test]
    fn generates_deterministic_cyclonedx_sbom_and_integrates_with_checksums() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let paths_a = seed_workspace(dir_a.path());
        let paths_b = seed_workspace(dir_b.path());

        run(&paths_a).unwrap();
        run(&paths_b).unwrap();

        let sbom_a = fs::read_to_string(paths_a.sbom_path()).unwrap();
        let sbom_b = fs::read_to_string(paths_b.sbom_path()).unwrap();
        assert_eq!(sbom_a, sbom_b, "SBOM output must be byte-reproducible");

        let parsed: serde_json::Value = serde_json::from_str(&sbom_a).unwrap();
        assert_eq!(parsed["bomFormat"], "CycloneDX");
        assert_eq!(parsed["specVersion"], "1.5");
        assert_eq!(parsed["metadata"]["component"]["version"], "0.21.0");
        assert_eq!(
            parsed["metadata"]["component"]["licenses"][0]["license"]["id"],
            "AGPL-3.0-only"
        );
        let components = parsed["components"].as_array().unwrap();
        assert_eq!(components.len(), 4);
        assert_eq!(components[0]["name"], "alpha");
        assert_eq!(components[0]["purl"], "pkg:cargo/alpha@0.1.0");
        assert_eq!(components[1]["name"], "kat0-pipeline");
        assert_eq!(components[2]["name"], "zeta");
        assert_eq!(components[3]["type"], "file");
        assert_eq!(
            components[3]["name"],
            "kat0-pipeline-v0.21.0-x86_64-unknown-linux-gnu.tar.gz"
        );

        // `checksums` verifies both the archive and `sbom.cdx.json` via their `.sha256` sidecars
        // and records both in `SHA256SUMS.txt`.
        checksums::verify_and_write_sums(&paths_a, "v0.21.0").unwrap();
        let sums = fs::read_to_string(paths_a.sha256sums_path()).unwrap();
        assert!(sums.contains("kat0-pipeline-v0.21.0-x86_64-unknown-linux-gnu.tar.gz"));
        assert!(sums.contains("sbom.cdx.json"));
    }
}
