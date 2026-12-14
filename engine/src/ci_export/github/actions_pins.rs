// SPDX-License-Identifier: AGPL-3.0-only

//! Centralized SHA-1 (40 lowercase hex) pins for GitHub Actions referenced by `export-ci` and
//! `export-release`, with validated override lookup from `[ci.github.action_pins]`.

use std::collections::BTreeMap;

/// Action repository slug for checking out the repository.
pub(crate) const ACTION_CHECKOUT: &str = "actions/checkout";
/// Default full commit SHA-1 for `actions/checkout` (`v5`).
pub(crate) const ACTION_CHECKOUT_SHA: &str = "fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09";
/// Human-readable version tag comment for `ACTION_CHECKOUT_SHA`.
pub(crate) const ACTION_CHECKOUT_VERSION: &str = "v5";

/// Action repository slug for uploading workflow artifacts.
pub(crate) const ACTION_UPLOAD_ARTIFACT: &str = "actions/upload-artifact";
/// Default full commit SHA-1 for `actions/upload-artifact` (`v4`).
pub(crate) const ACTION_UPLOAD_ARTIFACT_SHA: &str = "ea165f8d65b6e75b540449e92b4886f43607fa02";
/// Human-readable version tag comment for `ACTION_UPLOAD_ARTIFACT_SHA`.
pub(crate) const ACTION_UPLOAD_ARTIFACT_VERSION: &str = "v4";

/// Action repository slug for downloading workflow artifacts.
pub(crate) const ACTION_DOWNLOAD_ARTIFACT: &str = "actions/download-artifact";
/// Default full commit SHA-1 for `actions/download-artifact` (`v4`).
pub(crate) const ACTION_DOWNLOAD_ARTIFACT_SHA: &str = "d3f86a106a0bac45b974a628896c90dbdf5c8093";
/// Human-readable version tag comment for `ACTION_DOWNLOAD_ARTIFACT_SHA`.
pub(crate) const ACTION_DOWNLOAD_ARTIFACT_VERSION: &str = "v4";

/// Action repository slug for installing Rust toolchains.
pub(crate) const ACTION_RUST_TOOLCHAIN: &str = "dtolnay/rust-toolchain";
/// Default full commit SHA-1 for `dtolnay/rust-toolchain` (`stable`).
pub(crate) const ACTION_RUST_TOOLCHAIN_SHA: &str = "e3de266d830a87de7ef0d2a8fd0427848d6e58f1";
/// Human-readable version tag comment for `ACTION_RUST_TOOLCHAIN_SHA`.
pub(crate) const ACTION_RUST_TOOLCHAIN_VERSION: &str = "stable";

/// Action repository slug for installing verified Rust CLI tools (such as `cargo-deny`).
pub(crate) const ACTION_INSTALL_ACTION: &str = "taiki-e/install-action";
/// Default full commit SHA-1 for `taiki-e/install-action` (`v2`).
pub(crate) const ACTION_INSTALL_ACTION_SHA: &str = "062d82859d20a0f57c83c675991076a8024f2d02";
/// Human-readable version tag comment for `ACTION_INSTALL_ACTION_SHA`.
pub(crate) const ACTION_INSTALL_ACTION_VERSION: &str = "v2";

/// Action repository slug for crates.io Trusted Publishing (OIDC) token exchange.
pub(crate) const ACTION_CRATES_IO_AUTH: &str = "rust-lang/crates-io-auth-action";
/// Default full commit SHA-1 for `rust-lang/crates-io-auth-action` (`v1.0.6`).
pub(crate) const ACTION_CRATES_IO_AUTH_SHA: &str = "3268eb413133e2960fa4ae0e963ca76380c54cd9";
/// Human-readable version tag comment for `ACTION_CRATES_IO_AUTH_SHA`.
pub(crate) const ACTION_CRATES_IO_AUTH_VERSION: &str = "v1.0.6";

/// Action repository slug for GitHub SLSA build provenance attestations.
pub(crate) const ACTION_ATTEST_BUILD_PROVENANCE: &str = "actions/attest-build-provenance";
/// Default full commit SHA-1 for `actions/attest-build-provenance` (`v3.2.0`).
pub(crate) const ACTION_ATTEST_BUILD_PROVENANCE_SHA: &str =
    "96278af6caaf10aea03fd8d33a09a777ca52d62f";
/// Human-readable version tag comment for `ACTION_ATTEST_BUILD_PROVENANCE_SHA`.
pub(crate) const ACTION_ATTEST_BUILD_PROVENANCE_VERSION: &str = "v3.2.0";

/// Action repository slug for installing Cosign (Sigstore keyless blob signing).
pub(crate) const ACTION_COSIGN_INSTALLER: &str = "sigstore/cosign-installer";
/// Default full commit SHA-1 for `sigstore/cosign-installer` (`v4.1.4`).
pub(crate) const ACTION_COSIGN_INSTALLER_SHA: &str = "881c63bd87e38389154debd8331404ce7ca8a3ab";
/// Human-readable version tag comment for `ACTION_COSIGN_INSTALLER_SHA`.
pub(crate) const ACTION_COSIGN_INSTALLER_VERSION: &str = "v4.1.4";

/// Resolves a GitHub Actions `uses:` reference pinned to a 40-hex commit SHA-1, applying any
/// validated override from `[ci.github.action_pins]`.
pub(crate) fn resolve_action_uses(
    action: &str,
    default_sha: &str,
    default_version: &str,
    overrides: Option<&BTreeMap<String, String>>,
) -> String {
    if let Some(custom_sha) = overrides.and_then(|map| map.get(action)) {
        format!("{action}@{custom_sha} # override")
    } else {
        format!("{action}@{default_sha} # {default_version}")
    }
}
