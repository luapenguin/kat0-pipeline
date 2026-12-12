// SPDX-License-Identifier: AGPL-3.0-only

//! Canonical artifact and report directory layout shared by `engine::ci_export` and `xtask`
//! for orchestrated release workflows (`target/kat0-release/`).
//!
//! Pure Layer 1 constants and path formatters (zero filesystem I/O).

/// Root directory holding all derived release artifacts and local run reports.
pub const RELEASE_ROOT_DIR: &str = "target/kat0-release";

/// Directory holding packaged archives, per-archive `.sha256` files, and `SHA256SUMS.txt`.
pub const RELEASE_DIST_DIR: &str = "target/kat0-release/dist";

/// Basename of the consolidated checksum manifest generated in the release gate.
pub const RELEASE_SHA256SUMS_FILE: &str = "SHA256SUMS.txt";

/// Repository-relative POSIX path to the consolidated checksum manifest.
pub const RELEASE_SHA256SUMS_PATH: &str = "target/kat0-release/dist/SHA256SUMS.txt";

/// Basename of the deterministic CycloneDX 1.5 JSON SBOM generated in the release gate.
pub const RELEASE_SBOM_FILE: &str = "sbom.cdx.json";

/// Repository-relative POSIX path to the deterministic CycloneDX 1.5 JSON SBOM.
pub const RELEASE_SBOM_PATH: &str = "target/kat0-release/dist/sbom.cdx.json";

/// Basename of the keyless Cosign/Sigstore bundle signing `SHA256SUMS.txt`.
pub const RELEASE_SHA256SUMS_BUNDLE_FILE: &str = "SHA256SUMS.txt.sigstore.json";

/// Repository-relative POSIX path to the keyless Cosign/Sigstore bundle signing `SHA256SUMS.txt`.
pub const RELEASE_SHA256SUMS_BUNDLE_PATH: &str =
    "target/kat0-release/dist/SHA256SUMS.txt.sigstore.json";

/// Repository-relative POSIX path to the extracted release notes markdown file.
pub const RELEASE_NOTES_PATH: &str = "target/kat0-release/release-notes.md";

/// Default `--report-dir` root for local dry-runs (`run-*/` per run; never deleted by `clean`).
pub const RELEASE_LOCAL_RUNS_DIR: &str = "target/kat0-release/local-runs";

/// Parent directory for per-phase CI reports and `tool-versions.json`.
pub const RELEASE_REPORTS_DIR: &str = "target/kat0-release/reports";

/// Repository-relative POSIX path to the recorded toolchain versions JSON artifact.
pub const RELEASE_TOOL_VERSIONS_PATH: &str = "target/kat0-release/reports/tool-versions.json";

/// Dedicated `--output-dir` for the CI `verify` job.
pub const RELEASE_VERIFY_REPORT_DIR: &str = "target/kat0-release/reports/verify";

/// Dedicated `--output-dir` for the CI `gate` execution job.
pub const RELEASE_GATE_EXEC_REPORT_DIR: &str = "target/kat0-release/reports/gate-exec";

/// Dedicated `--output-dir` for the merged Unified Release Report in CI `gate`.
pub const RELEASE_MERGED_REPORT_DIR: &str = "target/kat0-release/reports/merged";

/// Repository-relative POSIX path to the merged JUnit XML report in CI `gate`.
pub const RELEASE_MERGED_JUNIT_PATH: &str = "target/kat0-release/reports/merged/junit.xml";

/// Dedicated `--output-dir` for the CI `publish-draft` job.
pub const RELEASE_PUBLISH_DRAFT_REPORT_DIR: &str = "target/kat0-release/reports/publish-draft";

/// Dedicated `--output-dir` for the CI `publish-crates` job.
pub const RELEASE_PUBLISH_CRATES_REPORT_DIR: &str = "target/kat0-release/reports/publish-crates";

/// Dedicated `--output-dir` for the CI `promote` job.
pub const RELEASE_PROMOTE_REPORT_DIR: &str = "target/kat0-release/reports/promote";

/// Returns the dedicated `--output-dir` for a CI `build` matrix target.
pub fn release_build_report_dir(target_triple: &str) -> String {
    format!("{RELEASE_REPORTS_DIR}/build-{target_triple}")
}

/// Returns the canonical archive basename (`kat0-pipeline-<tag>-<target>.<ext>`).
pub fn release_archive_filename(tag: &str, target_triple: &str, archive_ext: &str) -> String {
    format!("kat0-pipeline-{tag}-{target_triple}.{archive_ext}")
}

/// Returns the per-archive checksum sidecar filename (`<archive_filename>.sha256`).
pub fn release_digest_filename(archive_filename: &str) -> String {
    format!("{archive_filename}.sha256")
}

/// Formats a single checksum entry (`<64-hex>  <basename>\n`) compatible with `sha256sum -c`
/// and `shasum -a 256 -c`.
pub fn format_checksum_line(sha256_hex: &str, filename: &str) -> String {
    format!("{sha256_hex}  {filename}\n")
}
