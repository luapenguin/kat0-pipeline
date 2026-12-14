// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    fs,
    io::Write as _,
    path::{Path, PathBuf, absolute},
    process::{Command, Stdio},
};

use kat0_pipeline_engine::sha256;
use serde::{Deserialize, Serialize};

use crate::TaskResult;

const BUILD_CMD: &str = "cargo leptos build --release --frontend-only --cargo-locked";
const OUTPUT_NAME: &str = "kat0-pipeline";
const PKG_DIR: &str = "pkg";
const PANEL_JS: &str = "panel.js";
const PANEL_WASM: &str = "panel.wasm";
const PANEL_CSS: &str = "report.css";
const MANIFEST_FILE: &str = "manifest.json";
/// Keep embedded panel assets well below crates.io's 10 MiB compressed package limit.
const MAX_TOTAL_ASSET_BYTES: usize = 5 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssetEntry {
    file: String,
    bytes: usize,
    sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssetManifest {
    schema_version: u32,
    total_bytes: usize,
    assets: Vec<AssetEntry>,
}

struct BuiltAssets {
    js: Vec<u8>,
    wasm: Vec<u8>,
    css: Vec<u8>,
}

impl BuiltAssets {
    fn entries(&self) -> [(&'static str, &[u8]); 3] {
        [
            (PANEL_JS, &self.js),
            (PANEL_WASM, &self.wasm),
            (PANEL_CSS, &self.css),
        ]
    }

    fn total_bytes(&self) -> usize {
        self.js.len() + self.wasm.len() + self.css.len()
    }

    fn manifest(&self) -> AssetManifest {
        let assets = self
            .entries()
            .into_iter()
            .map(|(file, bytes)| AssetEntry {
                file: file.to_owned(),
                bytes: bytes.len(),
                sha256: sha256::hex_prefix(bytes, 32),
            })
            .collect();
        AssetManifest {
            schema_version: 1,
            total_bytes: self.total_bytes(),
            assets,
        }
    }
}

/// Builds the Leptos CSR WASM panel with reproducible rustflags and stages assets into `server/assets/`.
pub(crate) fn build_and_stage() -> TaskResult {
    let root = workspace_root();
    let built = build_frontend(&root)?;
    check_size_budget(built.total_bytes())?;

    let assets_dir = server_assets_dir(&root);
    fs::create_dir_all(&assets_dir)?;
    for (file, bytes) in built.entries() {
        write_atomic(&assets_dir.join(file), bytes)?;
    }

    let manifest = built.manifest();
    let mut manifest_json = serde_json::to_vec_pretty(&manifest)?;
    manifest_json.push(b'\n');
    write_atomic(&assets_dir.join(MANIFEST_FILE), &manifest_json)?;

    println!(
        "Staged panel assets in {} ({} bytes total):",
        assets_dir.display(),
        manifest.total_bytes
    );
    for entry in &manifest.assets {
        let short_sha = entry.sha256.get(..12).unwrap_or(entry.sha256.as_str());
        println!(
            "  {} — {} bytes (sha256:{short_sha})",
            entry.file, entry.bytes
        );
    }
    Ok(())
}

/// Verifies `server/assets/manifest.json` against disk and optionally confirms byte-identical rebuilds.
pub(crate) fn verify(rebuild: bool) -> TaskResult {
    let root = workspace_root();
    let assets_dir = server_assets_dir(&root);
    let manifest_bytes = fs::read(assets_dir.join(MANIFEST_FILE)).map_err(|error| {
        format!(
            "Missing {}: {error}. Run `cargo run -p xtask -- build-panel`.",
            assets_dir.join(MANIFEST_FILE).display()
        )
    })?;
    let manifest: AssetManifest = serde_json::from_slice(&manifest_bytes)?;
    verify_manifest_on_disk(&assets_dir, &manifest)?;

    if rebuild {
        let rebuilt = build_frontend(&root)?;
        let expected = rebuilt.manifest();
        if manifest != expected {
            let mut details = String::new();
            for (staged, actual) in manifest.assets.iter().zip(&expected.assets) {
                if staged != actual {
                    let staged_sha = staged.sha256.get(..12).unwrap_or(staged.sha256.as_str());
                    let actual_sha = actual.sha256.get(..12).unwrap_or(actual.sha256.as_str());
                    details.push_str(&format!(
                        "\n  {}: manifest={} bytes ({staged_sha}), actual={} bytes ({actual_sha})",
                        staged.file, staged.bytes, actual.bytes,
                    ));
                }
            }
            return Err(format!(
                "Assets in server/assets/ do not match the current build of client/. \
                 Run `cargo run -p xtask -- build-panel`.{details}"
            )
            .into());
        }
        println!(
            "Verified reproducible panel assets ({} bytes total).",
            manifest.total_bytes
        );
    } else {
        println!(
            "Verified panel asset manifest ({} bytes total).",
            manifest.total_bytes
        );
    }
    Ok(())
}

fn verify_manifest_on_disk(assets_dir: &Path, manifest: &AssetManifest) -> TaskResult {
    if manifest.schema_version != 1 {
        return Err(format!(
            "Unsupported manifest schema version: {}",
            manifest.schema_version
        )
        .into());
    }
    let expected_files = [PANEL_JS, PANEL_WASM, PANEL_CSS];
    if manifest.assets.len() != expected_files.len() {
        return Err("Manifest must contain exactly panel.js, panel.wasm, and report.css".into());
    }
    let mut total = 0usize;
    for (entry, expected_name) in manifest.assets.iter().zip(expected_files) {
        if entry.file != expected_name {
            return Err(format!(
                "Expected {expected_name:?} in manifest, found {:?}",
                entry.file
            )
            .into());
        }
        let path = assets_dir.join(&entry.file);
        let bytes = fs::read(&path)
            .map_err(|error| format!("Failed to read {}: {error}", path.display()))?;
        if bytes.len() != entry.bytes {
            return Err(format!(
                "Size mismatch for {}: expected {}, got {}",
                entry.file,
                entry.bytes,
                bytes.len()
            )
            .into());
        }
        let actual_hash = sha256::hex_prefix(&bytes, 32);
        if actual_hash != entry.sha256 {
            return Err(format!(
                "SHA-256 mismatch for {}: expected {}, got {actual_hash}",
                entry.file, entry.sha256
            )
            .into());
        }
        total += bytes.len();
    }
    if total != manifest.total_bytes {
        return Err(format!(
            "Manifest total_bytes ({}) does not match actual sum ({total})",
            manifest.total_bytes
        )
        .into());
    }
    check_size_budget(total)?;
    Ok(())
}

fn check_size_budget(total_bytes: usize) -> TaskResult {
    if total_bytes == 0 {
        return Err("Panel assets cannot be empty".into());
    }
    if total_bytes > MAX_TOTAL_ASSET_BYTES {
        return Err(format!(
            "Panel assets ({total_bytes} bytes) exceed maximum budget of {MAX_TOTAL_ASSET_BYTES} bytes"
        )
        .into());
    }
    Ok(())
}

fn build_frontend(root: &Path) -> TaskResult<BuiltAssets> {
    let target = absolute(root.join("target"))?;
    fs::create_dir_all(&target)?;
    // cargo-leptos empties the site root at the start of each frontend build.
    let site = tempfile::Builder::new()
        .prefix("pipeline-site-")
        .tempdir_in(&target)?;
    let site_root = site
        .path()
        .to_str()
        .ok_or("Temporary directory for cargo-leptos must be valid UTF-8")?;

    let mut command = Command::new("cargo");
    command
        .current_dir(root)
        .args([
            "leptos",
            "build",
            "--release",
            "--frontend-only",
            "--cargo-locked",
        ])
        .env("LEPTOS_SITE_ROOT", site_root)
        .env("LEPTOS_SITE_PKG_DIR", PKG_DIR)
        .env("LEPTOS_OUTPUT_NAME", OUTPUT_NAME)
        .env("LEPTOS_HASH_FILES", "false")
        .env("CARGO_PROFILE_RELEASE_CODEGEN_UNITS", "1")
        .env("CARGO_PROFILE_RELEASE_LTO", "true")
        .env("CARGO_PROFILE_RELEASE_OPT_LEVEL", "z")
        .env("CARGO_ENCODED_RUSTFLAGS", reproducible_rustflags(root))
        .env_remove("RUSTFLAGS")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let output = command
        .output()
        .map_err(|error| format!("Failed to execute {BUILD_CMD}: {error}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !stderr.trim().is_empty() {
            eprintln!("{stderr}");
        }
        return Err(format!("{BUILD_CMD} failed ({})", output.status).into());
    }

    let [js, mut wasm, css] = read_pkg(&site.path().join(PKG_DIR))?;
    normalize_wasm_split_marker(&mut wasm);
    Ok(BuiltAssets { js, wasm, css })
}

/// Normalizes the unused `WASM_SPLIT_MARKER_<16-hex>` export suffix emitted by `wasm_split_helpers`
/// (which hashes the host `CARGO_HOME` via Cargo crate metadata) without altering WASM section sizes.
fn normalize_wasm_split_marker(wasm: &mut [u8]) {
    const PREFIX: &[u8] = b"WASM_SPLIT_MARKER_";
    const HASH_LEN: usize = 16;

    let mut offset = 0;
    while let Some(pos) = wasm.get(offset..).and_then(|tail| {
        tail.windows(PREFIX.len())
            .position(|window| window == PREFIX)
    }) {
        let start = offset + pos + PREFIX.len();
        let end = start + HASH_LEN;
        if let Some(hash_slice) = wasm.get_mut(start..end)
            && hash_slice.iter().all(u8::is_ascii_hexdigit)
        {
            hash_slice.fill(b'0');
            offset = end;
        } else {
            offset = start;
        }
    }
}

fn read_pkg(pkg: &Path) -> TaskResult<[Vec<u8>; 3]> {
    let entries = fs::read_dir(pkg)
        .map_err(|error| format!("Failed to read report pkg directory: {error}"))?;
    let (mut js, mut wasm, mut css) = (None, None, None);
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let name = name
            .to_str()
            .ok_or("Non-UTF-8 artifact filename in pkg directory")?;
        if !entry.file_type()?.is_file() || name.starts_with("__wasm_split") {
            return Err(
                "Standalone report does not support snippets, WASM splits, or external resources"
                    .into(),
            );
        }
        let slot = match name.rsplit_once('.').map(|(_, ext)| ext) {
            Some("js") => &mut js,
            Some("wasm") => &mut wasm,
            Some("css") => &mut css,
            Some("ts") if name.ends_with(".d.ts") => continue,
            _ => return Err(format!("Unexpected artifact in pkg directory: {name:?}").into()),
        };
        if slot.replace(entry.path()).is_some() {
            return Err(format!(
                "Expected a single JS, WASM, and CSS file in pkg; duplicate {name:?}"
            )
            .into());
        }
    }
    Ok([
        read_asset(js, "js")?,
        read_asset(wasm, "wasm")?,
        read_asset(css, "css")?,
    ])
}

fn read_asset(path: Option<PathBuf>, ext: &str) -> TaskResult<Vec<u8>> {
    let path =
        path.ok_or_else(|| format!("cargo-leptos did not generate the report .{ext} file"))?;
    fs::read(path).map_err(|error| format!("Failed to read report .{ext} file: {error}").into())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> TaskResult {
    let parent = path
        .parent()
        .ok_or("Destination path requires a parent directory")?;
    let mut staged = tempfile::Builder::new()
        .prefix(".asset-")
        .tempfile_in(parent)?;
    staged.write_all(bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        staged
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))?;
    }
    staged.as_file().sync_all()?;
    staged.persist(path).map_err(|error| error.error)?;
    Ok(())
}

pub(crate) fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// Strips machine-specific workspace, Cargo, and rustup paths from embedded WASM diagnostics
/// so `xtask verify-panel` stays reproducible across developer machines and CI runners.
fn reproducible_rustflags(workspace_root: &Path) -> String {
    let mut flags: Vec<String> = match std::env::var("CARGO_ENCODED_RUSTFLAGS") {
        Ok(existing) if !existing.is_empty() => existing.split('\x1f').map(str::to_owned).collect(),
        _ => std::env::var("RUSTFLAGS")
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_owned)
            .collect(),
    };

    let mut remaps = vec![(workspace_root.to_path_buf(), "/workspace".to_owned())];
    let home = std::env::var_os("HOME").map(PathBuf::from);
    if let Some(cargo_home) = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|dir| dir.join(".cargo")))
    {
        remaps.push((cargo_home, "/cargo".to_owned()));
    }
    if let Some(rustup_home) = std::env::var_os("RUSTUP_HOME")
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|dir| dir.join(".rustup")))
    {
        remaps.push((rustup_home, "/rustup".to_owned()));
    }
    // Normalize local `rust-src` paths back to `/rustc/<commit-hash>/library` so machines with
    // `rust-src` installed produce the exact same WASM bytes as minimal CI runners without it.
    if let (Some(sysroot), Some(commit)) = (rustc_sysroot(), rustc_commit_hash()) {
        remaps.push((
            sysroot.join("lib/rustlib/src/rust/library"),
            format!("/rustc/{commit}/library"),
        ));
    }

    for (from, to) in remaps {
        let canonical = absolute(&from).unwrap_or(from);
        if let Some(text) = canonical.to_str() {
            flags.push(format!("--remap-path-prefix={text}={to}"));
        }
    }
    flags.join("\x1f")
}

fn rustc_sysroot() -> Option<PathBuf> {
    let output = Command::new("rustc")
        .args(["--print", "sysroot"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let path = String::from_utf8(output.stdout).ok()?;
    let trimmed = path.trim();
    (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
}

fn rustc_commit_hash() -> Option<String> {
    let output = Command::new("rustc")
        .arg("-vV")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    stdout
        .lines()
        .find_map(|line| line.strip_prefix("commit-hash:"))
        .map(|hash| hash.trim().to_owned())
        .filter(|hash| !hash.is_empty())
}

fn server_assets_dir(workspace_root: &Path) -> PathBuf {
    workspace_root.join("server/assets")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_unique_assets_without_requiring_typescript_declarations() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path();
        fs::write(pkg.join("panel.js"), b"js").unwrap();
        fs::write(pkg.join("panel.css"), b"css").unwrap();
        assert!(read_pkg(pkg).is_err());
        fs::write(pkg.join("panel.wasm"), b"\0asm").unwrap();
        let expected = [b"js".to_vec(), b"\0asm".to_vec(), b"css".to_vec()];
        assert_eq!(read_pkg(pkg).unwrap(), expected);
        fs::write(pkg.join("panel.d.ts"), b"").unwrap();
        assert_eq!(read_pkg(pkg).unwrap(), expected);

        for name in ["extra.js", "__wasm_split_manifest.json"] {
            let extra = pkg.join(name);
            fs::write(&extra, b"").unwrap();
            assert!(read_pkg(pkg).is_err(), "{name}");
            fs::remove_file(extra).unwrap();
        }
        fs::create_dir(pkg.join("snippets")).unwrap();
        assert!(read_pkg(pkg).is_err());
    }

    #[test]
    fn manifest_verification_detects_corruption_and_size_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let built = BuiltAssets {
            js: b"export function hydrate() {}".to_vec(),
            wasm: b"\0asm\x01\0\0\0".to_vec(),
            css: b"body{margin:0}".to_vec(),
        };
        for (file, bytes) in built.entries() {
            fs::write(dir.path().join(file), bytes).unwrap();
        }
        let manifest = built.manifest();
        verify_manifest_on_disk(dir.path(), &manifest).unwrap();

        fs::write(dir.path().join(PANEL_CSS), b"body{margin:1}").unwrap();
        assert!(verify_manifest_on_disk(dir.path(), &manifest).is_err());
    }

    #[test]
    fn normalizes_unused_wasm_split_marker_hash_in_place() {
        let mut a = b"\0asm_WASM_SPLIT_MARKER_90a727bbbea312e2version".to_vec();
        let mut b = b"\0asm_WASM_SPLIT_MARKER_7d0434b8a6d81eceversion".to_vec();
        normalize_wasm_split_marker(&mut a);
        normalize_wasm_split_marker(&mut b);
        assert_eq!(a, b);
        assert_eq!(a, b"\0asm_WASM_SPLIT_MARKER_0000000000000000version");
    }

    #[test]
    fn asset_manifest_and_entry_reject_unknown_fields() {
        let unknown_manifest_field = r#"{
            "schema_version": 1,
            "total_bytes": 1,
            "assets": [{"file": "panel.js", "bytes": 1, "sha256": "00"}],
            "extra": true
        }"#;
        assert!(serde_json::from_str::<AssetManifest>(unknown_manifest_field).is_err());

        let unknown_entry_field = r#"{
            "schema_version": 1,
            "total_bytes": 1,
            "assets": [{"file": "panel.js", "bytes": 1, "sha256": "00", "unexpected": 1}]
        }"#;
        assert!(serde_json::from_str::<AssetManifest>(unknown_entry_field).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_sets_world_readable_0644_permissions_on_unix() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("panel.wasm");
        write_atomic(&target, b"\0asm").unwrap();
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
    }
}
