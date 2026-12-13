// SPDX-License-Identifier: AGPL-3.0-only

//! GitHub Actions release workflow renderer (`export-release --github`).

use std::{collections::BTreeMap, fmt::Write as _};

use crate::WorkflowDoc;

use super::actions_pins;
use crate::ci_export::{
    CiProvider, CiTargetOs, GENERATED_RELEASE_CI_HEADER, ReleaseCiConfig, ReleaseCratesAuth,
    ReleaseExportOptions, ReleaseKat0Source, ReleaseKat0Verify, ReleaseTargetSpec, config,
    release_layout, verify_release_sync_hint, yaml_double_quoted,
};

struct GithubReleasePins {
    checkout: String,
    upload: String,
    download: String,
    toolchain: String,
    install_action: String,
    crates_auth: String,
    attest_provenance: String,
    cosign: String,
}

impl GithubReleasePins {
    fn resolve(pin_overrides: Option<&BTreeMap<String, String>>) -> Self {
        Self {
            checkout: actions_pins::resolve_action_uses(
                actions_pins::ACTION_CHECKOUT,
                actions_pins::ACTION_CHECKOUT_SHA,
                actions_pins::ACTION_CHECKOUT_VERSION,
                pin_overrides,
            ),
            upload: actions_pins::resolve_action_uses(
                actions_pins::ACTION_UPLOAD_ARTIFACT,
                actions_pins::ACTION_UPLOAD_ARTIFACT_SHA,
                actions_pins::ACTION_UPLOAD_ARTIFACT_VERSION,
                pin_overrides,
            ),
            download: actions_pins::resolve_action_uses(
                actions_pins::ACTION_DOWNLOAD_ARTIFACT,
                actions_pins::ACTION_DOWNLOAD_ARTIFACT_SHA,
                actions_pins::ACTION_DOWNLOAD_ARTIFACT_VERSION,
                pin_overrides,
            ),
            toolchain: actions_pins::resolve_action_uses(
                actions_pins::ACTION_RUST_TOOLCHAIN,
                actions_pins::ACTION_RUST_TOOLCHAIN_SHA,
                actions_pins::ACTION_RUST_TOOLCHAIN_VERSION,
                pin_overrides,
            ),
            install_action: actions_pins::resolve_action_uses(
                actions_pins::ACTION_INSTALL_ACTION,
                actions_pins::ACTION_INSTALL_ACTION_SHA,
                actions_pins::ACTION_INSTALL_ACTION_VERSION,
                pin_overrides,
            ),
            crates_auth: actions_pins::resolve_action_uses(
                actions_pins::ACTION_CRATES_IO_AUTH,
                actions_pins::ACTION_CRATES_IO_AUTH_SHA,
                actions_pins::ACTION_CRATES_IO_AUTH_VERSION,
                pin_overrides,
            ),
            attest_provenance: actions_pins::resolve_action_uses(
                actions_pins::ACTION_ATTEST_BUILD_PROVENANCE,
                actions_pins::ACTION_ATTEST_BUILD_PROVENANCE_SHA,
                actions_pins::ACTION_ATTEST_BUILD_PROVENANCE_VERSION,
                pin_overrides,
            ),
            cosign: actions_pins::resolve_action_uses(
                actions_pins::ACTION_COSIGN_INSTALLER,
                actions_pins::ACTION_COSIGN_INSTALLER_SHA,
                actions_pins::ACTION_COSIGN_INSTALLER_VERSION,
                pin_overrides,
            ),
        }
    }
}

pub(crate) fn render_github_release(
    workflow: &WorkflowDoc,
    release: &ReleaseCiConfig,
    options: &ReleaseExportOptions,
    kat0_from: ReleaseKat0Source,
) -> String {
    let mut yaml = String::with_capacity(8192);
    let github_cfg = workflow.ci.as_ref().and_then(|ci| ci.github.as_ref());
    let pins = GithubReleasePins::resolve(github_cfg.map(|cfg| &cfg.action_pins));

    render_release_header(&mut yaml, workflow, release, options, kat0_from);
    render_verify_job(&mut yaml, release, kat0_from, &pins);
    render_build_job(&mut yaml, release, kat0_from, &pins);
    render_gate_job(&mut yaml, release, &pins);

    let tag_guard = format!(
        "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/{}')",
        release.publish_on_tag_prefix
    );
    let safe_env = yaml_double_quoted(&release.provider_environment);
    let has_attest_job = release.supply_chain.needs_github_attest_job();

    if has_attest_job {
        render_attest_job(&mut yaml, release, &pins, &tag_guard, &safe_env);
    }
    render_publish_jobs(
        &mut yaml,
        release,
        &pins,
        &tag_guard,
        &safe_env,
        has_attest_job,
    );

    yaml
}

fn render_release_header(
    yaml: &mut String,
    workflow: &WorkflowDoc,
    release: &ReleaseCiConfig,
    options: &ReleaseExportOptions,
    kat0_from: ReleaseKat0Source,
) {
    let github_cfg = workflow.ci.as_ref().and_then(|ci| ci.github.as_ref());
    let _ = writeln!(yaml, "{GENERATED_RELEASE_CI_HEADER}");
    let _ = writeln!(
        yaml,
        "# Source: {} | Verify sync: {}",
        options.workflow_path,
        verify_release_sync_hint(CiProvider::Github, options)
    );
    let _ = writeln!(yaml, "name: {}", yaml_double_quoted(&workflow.title));

    if let Some(triggers) = github_cfg.and_then(|cfg| cfg.triggers.as_ref()) {
        config::render_github_triggers(Some(triggers), yaml);
    } else {
        let default_tag = format!("{}*.*.*", release.publish_on_tag_prefix);
        let _ = writeln!(
            yaml,
            "\non:\n  push:\n    tags: [{}]\n  workflow_dispatch:",
            yaml_double_quoted(&default_tag)
        );
    }

    yaml.push_str("\npermissions: {}\n");

    if let Some(concurrency) = github_cfg.and_then(|cfg| cfg.concurrency.as_ref()) {
        config::render_github_concurrency(Some(concurrency), yaml);
    } else {
        yaml.push_str(
            "\nconcurrency:\n  group: \"release-${{ github.ref }}\"\n  cancel-in-progress: false\n",
        );
    }

    yaml.push_str("\nenv:\n  CARGO_TERM_COLOR: always\n");
    if kat0_from == ReleaseKat0Source::Release {
        let _ = writeln!(yaml, "  KAT0_VERSION: \"{}\"", options.kat0_version);
        let _ = writeln!(yaml, "  KAT0_REPO: \"{}\"", options.release_repo);
    }
}

fn render_verify_job(
    yaml: &mut String,
    release: &ReleaseCiConfig,
    kat0_from: ReleaseKat0Source,
    pins: &GithubReleasePins,
) {
    let verify_wf = &release.workflows.verify;
    let verify_report_dir = release_layout::RELEASE_VERIFY_REPORT_DIR;
    let notes_path = release_layout::RELEASE_NOTES_PATH;
    let tools_path = release_layout::RELEASE_TOOL_VERSIONS_PATH;
    let root_dir = release_layout::RELEASE_ROOT_DIR;
    let checkout_uses = &pins.checkout;
    let toolchain_uses = &pins.toolchain;
    let install_action_uses = &pins.install_action;
    let upload_uses = &pins.upload;

    let _ = write!(
        yaml,
        "\njobs:\n  verify:\n    name: Verify workspace, audit, notes, and crates dry-run\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n    steps:\n      - uses: {checkout_uses}\n\n      - uses: {toolchain_uses}\n        with:\n          components: rustfmt, clippy\n          targets: wasm32-unknown-unknown\n\n      - name: Install cargo-deny\n        uses: {install_action_uses}\n        with:\n          tool: cargo-deny\n\n"
    );

    render_prepare_linux_orchestrator(
        yaml,
        kat0_from,
        release.kat0_verify,
        release.kat0_digests.get("x86_64-unknown-linux-gnu"),
    );

    let _ = write!(
        yaml,
        "      - name: Run {verify_wf}\n        shell: bash\n        run: >\n          ./{root_dir}/bin/kat0-pipeline exec\n          --workspace-root .\n          --ui terminal\n          --output-dir {verify_report_dir}\n          {verify_wf}\n\n      - name: Upload kat0-pipeline Linux orchestrator binary\n        uses: {upload_uses}\n        with:\n          name: kat0-pipeline-linux-bin\n          path: |\n            {root_dir}/bin/kat0-pipeline\n            {root_dir}/bin/kat0-pipeline.sha256\n          if-no-files-found: error\n\n      - name: Upload verify notes and report artifacts\n        uses: {upload_uses}\n        with:\n          name: release-verify-outputs\n          path: |\n            {notes_path}\n            {tools_path}\n            {verify_report_dir}/\n          if-no-files-found: error\n"
    );
}

fn render_build_job(
    yaml: &mut String,
    release: &ReleaseCiConfig,
    kat0_from: ReleaseKat0Source,
    pins: &GithubReleasePins,
) {
    let has_linux = release
        .targets
        .iter()
        .any(|target| target.os == CiTargetOs::Linux);
    let has_macos = release
        .targets
        .iter()
        .any(|target| target.os == CiTargetOs::Macos);
    let has_windows = release
        .targets
        .iter()
        .any(|target| target.os == CiTargetOs::Windows);
    let has_cross_apt = release
        .targets
        .iter()
        .any(|target| !target.cross_apt.is_empty());

    let checkout_uses = &pins.checkout;
    let toolchain_uses = &pins.toolchain;
    let upload_uses = &pins.upload;
    let dist_dir = release_layout::RELEASE_DIST_DIR;
    let reports_dir = release_layout::RELEASE_REPORTS_DIR;

    yaml.push_str(
        "\n  build:\n    name: Build (${{ matrix.target }})\n    needs: [verify]\n    runs-on: ${{ matrix.os }}\n    permissions:\n      contents: read\n    strategy:\n      fail-fast: false\n      matrix:\n        include:\n",
    );
    for target in &release.targets {
        render_target_matrix_entry(
            yaml,
            target,
            &release.kat0_digests,
            kat0_from,
            release.kat0_verify,
        );
    }

    let _ = write!(
        yaml,
        "    steps:\n      - uses: {checkout_uses}\n\n      - uses: {toolchain_uses}\n        with:\n          targets: ${{{{ matrix.target }}}}\n\n"
    );

    if has_cross_apt {
        yaml.push_str(
            "      - name: Install Linux cross-compilation packages\n        if: matrix.cross_apt != ''\n        shell: bash\n        env:\n          CROSS_APT: ${{ matrix.cross_apt }}\n        run: |\n          set -euo pipefail\n          sudo apt-get update\n          # Package names are validated against Debian Policy §5.6.1 before export.\n          read -r -a packages <<< \"${CROSS_APT}\"\n          sudo apt-get install -y --no-install-recommends \"${packages[@]}\"\n\n",
        );
    }

    render_build_orchestrator_steps(
        yaml,
        release,
        kat0_from,
        pins,
        (has_linux, has_macos, has_windows),
    );
    render_build_exec_steps(
        yaml,
        &release.workflows.build,
        kat0_from,
        (has_linux, has_macos, has_windows),
    );

    let _ = write!(
        yaml,
        "      - name: Upload packaged archive, sidecar digest, and build report\n        uses: {upload_uses}\n        with:\n          name: release-build-${{{{ matrix.target }}}}\n          path: |\n            {dist_dir}/\n            {reports_dir}/build-${{{{ matrix.target }}}}/\n          if-no-files-found: error\n"
    );
}

fn render_build_orchestrator_steps(
    yaml: &mut String,
    release: &ReleaseCiConfig,
    kat0_from: ReleaseKat0Source,
    pins: &GithubReleasePins,
    (has_linux, has_macos, has_windows): (bool, bool, bool),
) {
    let root_dir = release_layout::RELEASE_ROOT_DIR;
    let download_uses = &pins.download;

    if has_linux {
        let linux_if = if has_macos || has_windows {
            "        if: runner.os == 'Linux'\n"
        } else {
            ""
        };
        let _ = write!(
            yaml,
            "      - name: Download kat0-pipeline Linux orchestrator binary\n{linux_if}        uses: {download_uses}\n        with:\n          name: kat0-pipeline-linux-bin\n          path: {root_dir}/bin\n\n      - name: Verify kat0-pipeline Linux orchestrator SHA-256\n{linux_if}        shell: bash\n        run: |\n          set -euo pipefail\n          chmod +x {root_dir}/bin/kat0-pipeline\n          (cd {root_dir}/bin && sha256sum -c kat0-pipeline.sha256)\n\n"
        );
    }

    if !has_macos && !has_windows {
        return;
    }

    match kat0_from {
        ReleaseKat0Source::Source => {
            let non_linux_if = if has_linux {
                "        if: runner.os != 'Linux'\n"
            } else {
                ""
            };
            let _ = write!(
                yaml,
                "      - name: Build host kat0-pipeline orchestrator (non-Linux)\n{non_linux_if}        run: cargo build --locked -p kat0-pipeline --bin kat0-pipeline\n\n"
            );
        }
        ReleaseKat0Source::Release => {
            if has_macos {
                let macos_if = if has_linux || has_windows {
                    "        if: runner.os == 'macOS'\n"
                } else {
                    ""
                };
                render_download_macos_orchestrator(yaml, macos_if, release.kat0_verify);
            }
            if has_windows {
                let win_if = if has_linux || has_macos {
                    "        if: runner.os == 'Windows'\n"
                } else {
                    ""
                };
                render_download_windows_orchestrator(yaml, win_if, release.kat0_verify);
            }
        }
    }
}

fn render_build_exec_steps(
    yaml: &mut String,
    build_wf: &str,
    kat0_from: ReleaseKat0Source,
    (has_linux, has_macos, has_windows): (bool, bool, bool),
) {
    let root_dir = release_layout::RELEASE_ROOT_DIR;
    let reports_dir = release_layout::RELEASE_REPORTS_DIR;

    if has_linux {
        let linux_if = if has_macos || has_windows {
            "        if: runner.os == 'Linux'\n"
        } else {
            ""
        };
        let _ = write!(
            yaml,
            "      - name: Run {build_wf} (Linux)\n{linux_if}        shell: bash\n        env:\n          KAT0_RELEASE_TARGET: ${{{{ matrix.target }}}}\n          KAT0_RELEASE_ARCHIVE: ${{{{ matrix.archive }}}}\n          KAT0_RELEASE_NATIVE_SMOKE: ${{{{ matrix.native_smoke }}}}\n        run: >\n          ./{root_dir}/bin/kat0-pipeline exec\n          --workspace-root .\n          --ui terminal\n          --output-dir \"{reports_dir}/build-${{{{ matrix.target }}}}\"\n          {build_wf}\n\n"
        );
    }

    if has_macos {
        let macos_if = if has_linux || has_windows {
            "        if: runner.os == 'macOS'\n"
        } else {
            ""
        };
        let macos_bin = match kat0_from {
            ReleaseKat0Source::Source => "./target/debug/kat0-pipeline".to_owned(),
            ReleaseKat0Source::Release => format!("./{root_dir}/bin/kat0-pipeline"),
        };
        let _ = write!(
            yaml,
            "      - name: Run {build_wf} (macOS)\n{macos_if}        shell: bash\n        env:\n          KAT0_RELEASE_TARGET: ${{{{ matrix.target }}}}\n          KAT0_RELEASE_ARCHIVE: ${{{{ matrix.archive }}}}\n          KAT0_RELEASE_NATIVE_SMOKE: ${{{{ matrix.native_smoke }}}}\n        run: >\n          {macos_bin} exec\n          --workspace-root .\n          --ui terminal\n          --output-dir \"{reports_dir}/build-${{{{ matrix.target }}}}\"\n          {build_wf}\n\n"
        );
    }

    if has_windows {
        let win_if = if has_linux || has_macos {
            "        if: runner.os == 'Windows'\n"
        } else {
            ""
        };
        let win_bin = match kat0_from {
            ReleaseKat0Source::Source => r"target\debug\kat0-pipeline.exe".to_owned(),
            ReleaseKat0Source::Release => {
                format!("{}\\bin\\kat0-pipeline.exe", root_dir.replace('/', "\\"))
            }
        };
        let _ = write!(
            yaml,
            "      - name: Run {build_wf} (Windows)\n{win_if}        shell: cmd\n        env:\n          KAT0_RELEASE_TARGET: ${{{{ matrix.target }}}}\n          KAT0_RELEASE_ARCHIVE: ${{{{ matrix.archive }}}}\n          KAT0_RELEASE_NATIVE_SMOKE: ${{{{ matrix.native_smoke }}}}\n        run: >\n          {win_bin} exec\n          --workspace-root .\n          --ui terminal\n          --output-dir {reports_dir}/build-${{{{ matrix.target }}}}\n          {build_wf}\n\n"
        );
    }
}

fn render_gate_job(yaml: &mut String, release: &ReleaseCiConfig, pins: &GithubReleasePins) {
    let gate_wf = &release.workflows.gate;
    let checkout_uses = &pins.checkout;
    let toolchain_uses = &pins.toolchain;
    let download_uses = &pins.download;
    let upload_uses = &pins.upload;
    let root_dir = release_layout::RELEASE_ROOT_DIR;
    let dist_dir = release_layout::RELEASE_DIST_DIR;
    let notes_path = release_layout::RELEASE_NOTES_PATH;
    let reports_dir = release_layout::RELEASE_REPORTS_DIR;
    let gate_report_dir = release_layout::RELEASE_GATE_EXEC_REPORT_DIR;
    let merged_report_dir = release_layout::RELEASE_MERGED_REPORT_DIR;

    let _ = write!(
        yaml,
        "\n  gate:\n    name: Verify archive digests, write SHA256SUMS.txt, and merge reports\n    needs: [verify, build]\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n    steps:\n      - uses: {checkout_uses}\n\n      - uses: {toolchain_uses}\n\n      - name: Download kat0-pipeline Linux orchestrator binary\n        uses: {download_uses}\n        with:\n          name: kat0-pipeline-linux-bin\n          path: {root_dir}/bin\n\n      - name: Verify kat0-pipeline Linux orchestrator SHA-256\n        shell: bash\n        run: |\n          set -euo pipefail\n          chmod +x {root_dir}/bin/kat0-pipeline\n          (cd {root_dir}/bin && sha256sum -c kat0-pipeline.sha256)\n\n      - name: Download verify outputs\n        uses: {download_uses}\n        with:\n          name: release-verify-outputs\n          path: {root_dir}\n\n      - name: Download all target build archives and reports\n        uses: {download_uses}\n        with:\n          pattern: release-build-*\n          merge-multiple: true\n          path: {root_dir}\n\n      - name: Run {gate_wf}\n        shell: bash\n        run: >\n          ./{root_dir}/bin/kat0-pipeline exec\n          --workspace-root .\n          --ui terminal\n          --output-dir {gate_report_dir}\n          {gate_wf}\n\n      - name: Merge target build snapshots into unified offline report and JUnit XML\n        shell: bash\n        run: >\n          ./{root_dir}/bin/kat0-pipeline merge\n          --output-dir {merged_report_dir}\n          --junit {merged_report_dir}/junit.xml\n          {reports_dir}/build-*/snapshot.json\n\n      - name: Upload verified release bundle (dist + SHA256SUMS.txt + release-notes.md)\n        uses: {upload_uses}\n        with:\n          name: release-bundle\n          path: |\n            {dist_dir}/\n            {notes_path}\n          if-no-files-found: error\n\n      - name: Upload consolidated kat0-pipeline release reports\n        if: always()\n        uses: {upload_uses}\n        with:\n          name: kat0-report\n          path: {reports_dir}/\n          if-no-files-found: warn\n"
    );
}

fn render_attest_job(
    yaml: &mut String,
    release: &ReleaseCiConfig,
    pins: &GithubReleasePins,
    tag_guard: &str,
    safe_env: &str,
) {
    let download_uses = &pins.download;
    let upload_uses = &pins.upload;
    let attest_provenance_uses = &pins.attest_provenance;
    let cosign_uses = &pins.cosign;
    let root_dir = release_layout::RELEASE_ROOT_DIR;
    let dist_dir = release_layout::RELEASE_DIST_DIR;

    let mut attest_perms = String::from("      contents: read\n      id-token: write\n");
    if release.supply_chain.attest_provenance {
        attest_perms.push_str("      attestations: write\n");
    }
    let _ = write!(
        yaml,
        "\n  attest:\n    name: Attest build provenance and sign release manifest\n    needs: [verify, build, gate]\n    if: {tag_guard}\n    runs-on: ubuntu-latest\n    environment: {safe_env}\n    permissions:\n{attest_perms}    steps:\n      - name: Download verified release bundle\n        uses: {download_uses}\n        with:\n          name: release-bundle\n          path: {root_dir}\n\n      - name: Verify SHA256SUMS.txt before attestation or signing\n        shell: bash\n        run: |\n          set -euo pipefail\n          (cd {dist_dir} && sha256sum -c {})\n",
        release_layout::RELEASE_SHA256SUMS_FILE,
    );

    if release.supply_chain.attest_provenance {
        let sbom_subject = if release.supply_chain.sbom {
            format!("            {}\n", release_layout::RELEASE_SBOM_PATH)
        } else {
            String::new()
        };
        let _ = write!(
            yaml,
            "\n      - name: Attest build provenance for release artifacts\n        uses: {attest_provenance_uses}\n        with:\n          subject-path: |\n            {dist_dir}/*.tar.gz\n            {dist_dir}/*.zip\n            {}\n{sbom_subject}",
            release_layout::RELEASE_SHA256SUMS_PATH,
        );
    }

    if release.supply_chain.cosign {
        let bundle_path = release_layout::RELEASE_SHA256SUMS_BUNDLE_PATH;
        let sums_path = release_layout::RELEASE_SHA256SUMS_PATH;
        let _ = write!(
            yaml,
            "\n      - name: Install Cosign (Sigstore)\n        uses: {cosign_uses}\n\n      - name: Sign SHA256SUMS.txt with keyless Cosign (Sigstore)\n        shell: bash\n        run: >\n          cosign sign-blob --yes\n          --bundle {bundle_path}\n          {sums_path}\n\n      - name: Upload Cosign Sigstore signature bundle\n        uses: {upload_uses}\n        with:\n          name: release-signatures\n          path: {bundle_path}\n          if-no-files-found: error\n"
        );
    }
}

fn render_publish_jobs(
    yaml: &mut String,
    release: &ReleaseCiConfig,
    pins: &GithubReleasePins,
    tag_guard: &str,
    safe_env: &str,
    has_attest_job: bool,
) {
    let checkout_uses = &pins.checkout;
    let toolchain_uses = &pins.toolchain;
    let download_uses = &pins.download;
    let crates_auth_uses = &pins.crates_auth;
    let root_dir = release_layout::RELEASE_ROOT_DIR;
    let dist_dir = release_layout::RELEASE_DIST_DIR;
    let reports_dir = release_layout::RELEASE_REPORTS_DIR;

    let download_signatures_step = if release.supply_chain.cosign {
        format!(
            "      - name: Download Cosign Sigstore signature bundle\n        uses: {download_uses}\n        with:\n          name: release-signatures\n          path: {dist_dir}\n\n"
        )
    } else {
        String::new()
    };

    if release.publish_github
        && let Some(publish_draft_wf) = release.workflows.publish_draft.as_deref()
    {
        let draft_needs = if has_attest_job {
            "[verify, build, gate, attest]"
        } else {
            "[verify, build, gate]"
        };
        let _ = write!(
            yaml,
            "\n  publish-draft:\n    name: Stage verified draft GitHub Release\n    needs: {draft_needs}\n    if: {tag_guard}\n    runs-on: ubuntu-latest\n    environment: {safe_env}\n    permissions:\n      contents: write\n    steps:\n      - uses: {checkout_uses}\n\n      - uses: {toolchain_uses}\n\n      - name: Download kat0-pipeline Linux orchestrator binary\n        uses: {download_uses}\n        with:\n          name: kat0-pipeline-linux-bin\n          path: {root_dir}/bin\n\n      - name: Verify kat0-pipeline Linux orchestrator SHA-256\n        shell: bash\n        run: |\n          set -euo pipefail\n          chmod +x {root_dir}/bin/kat0-pipeline\n          (cd {root_dir}/bin && sha256sum -c kat0-pipeline.sha256)\n\n      - name: Download verified release bundle\n        uses: {download_uses}\n        with:\n          name: release-bundle\n          path: {root_dir}\n\n{download_signatures_step}      - name: Precompile xtask without tokens\n        shell: bash\n        run: cargo build --locked -p xtask\n\n      - name: Run {publish_draft_wf}\n        shell: bash\n        env:\n          GH_TOKEN: ${{{{ github.token }}}}\n        run: >\n          ./{root_dir}/bin/kat0-pipeline exec\n          --workspace-root .\n          --ui terminal\n          --shutdown-grace-ms 60000\n          --output-dir {reports_dir}/publish-draft\n          {publish_draft_wf}\n"
        );
    }

    if release.publish_crates
        && let Some(publish_crates_wf) = release.workflows.publish_crates.as_deref()
    {
        let crates_needs = if release.publish_github {
            "[publish-draft]"
        } else if has_attest_job {
            "[verify, build, gate, attest]"
        } else {
            "[verify, build, gate]"
        };
        let crates_perms = match release.crates_auth {
            ReleaseCratesAuth::Oidc => "      contents: read\n      id-token: write\n",
            ReleaseCratesAuth::Token => "      contents: read\n",
        };
        let _ = write!(
            yaml,
            "\n  publish-crates:\n    name: Publish workspace crates to crates.io\n    needs: {crates_needs}\n    if: {tag_guard}\n    runs-on: ubuntu-latest\n    environment: {safe_env}\n    permissions:\n{crates_perms}    steps:\n      - uses: {checkout_uses}\n\n      - uses: {toolchain_uses}\n\n      - name: Download kat0-pipeline Linux orchestrator binary\n        uses: {download_uses}\n        with:\n          name: kat0-pipeline-linux-bin\n          path: {root_dir}/bin\n\n      - name: Verify kat0-pipeline Linux orchestrator SHA-256\n        shell: bash\n        run: |\n          set -euo pipefail\n          chmod +x {root_dir}/bin/kat0-pipeline\n          (cd {root_dir}/bin && sha256sum -c kat0-pipeline.sha256)\n\n      - name: Precompile xtask without tokens\n        shell: bash\n        run: cargo build --locked -p xtask\n\n"
        );

        let token_expr = match release.crates_auth {
            ReleaseCratesAuth::Oidc => {
                let _ = write!(
                    yaml,
                    "      - name: Authenticate with crates.io (OIDC Trusted Publishing)\n        id: crates-auth\n        uses: {crates_auth_uses}\n\n"
                );
                "${{ steps.crates-auth.outputs.token }}"
            }
            ReleaseCratesAuth::Token => "${{ secrets.CARGO_REGISTRY_TOKEN }}",
        };

        let _ = write!(
            yaml,
            "      - name: Run {publish_crates_wf}\n        shell: bash\n        env:\n          CARGO_REGISTRY_TOKEN: {token_expr}\n        run: >\n          ./{root_dir}/bin/kat0-pipeline exec\n          --workspace-root .\n          --ui terminal\n          --shutdown-grace-ms 60000\n          --output-dir {reports_dir}/publish-crates\n          {publish_crates_wf}\n"
        );
    }

    if release.publish_github
        && let Some(promote_wf) = release.workflows.promote.as_deref()
    {
        let promote_needs = if release.publish_crates {
            "[publish-draft, publish-crates]"
        } else {
            "[publish-draft]"
        };
        let _ = write!(
            yaml,
            "\n  promote:\n    name: Promote verified draft GitHub Release to public\n    needs: {promote_needs}\n    if: {tag_guard}\n    runs-on: ubuntu-latest\n    environment: {safe_env}\n    permissions:\n      contents: write\n    steps:\n      - uses: {checkout_uses}\n\n      - uses: {toolchain_uses}\n\n      - name: Download kat0-pipeline Linux orchestrator binary\n        uses: {download_uses}\n        with:\n          name: kat0-pipeline-linux-bin\n          path: {root_dir}/bin\n\n      - name: Verify kat0-pipeline Linux orchestrator SHA-256\n        shell: bash\n        run: |\n          set -euo pipefail\n          chmod +x {root_dir}/bin/kat0-pipeline\n          (cd {root_dir}/bin && sha256sum -c kat0-pipeline.sha256)\n\n      - name: Download verified release bundle\n        uses: {download_uses}\n        with:\n          name: release-bundle\n          path: {root_dir}\n\n{download_signatures_step}      - name: Precompile xtask without tokens\n        shell: bash\n        run: cargo build --locked -p xtask\n\n      - name: Run {promote_wf}\n        shell: bash\n        env:\n          GH_TOKEN: ${{{{ github.token }}}}\n        run: >\n          ./{root_dir}/bin/kat0-pipeline exec\n          --workspace-root .\n          --ui terminal\n          --shutdown-grace-ms 60000\n          --output-dir {reports_dir}/promote\n          {promote_wf}\n"
        );
    }
}

fn render_prepare_linux_orchestrator(
    yaml: &mut String,
    kat0_from: ReleaseKat0Source,
    kat0_verify: ReleaseKat0Verify,
    pinned_linux_digest: Option<&String>,
) {
    let root_dir = release_layout::RELEASE_ROOT_DIR;
    match kat0_from {
        ReleaseKat0Source::Source => {
            let _ = write!(
                yaml,
                "      - name: Build kat0-pipeline orchestrator and record SHA-256 (source dogfooding)\n        shell: bash\n        run: |\n          set -euo pipefail\n          cargo build --locked -p kat0-pipeline --bin kat0-pipeline\n          mkdir -p {root_dir}/bin\n          cp target/debug/kat0-pipeline {root_dir}/bin/kat0-pipeline\n          (cd {root_dir}/bin && sha256sum kat0-pipeline > kat0-pipeline.sha256)\n          cat {root_dir}/bin/kat0-pipeline.sha256\n\n"
            );
        }
        ReleaseKat0Source::Release => {
            let sha_cmd = match pinned_linux_digest {
                Some(digest) => format!(
                    "          printf '%s  %s\\n' \"{digest}\" \"${{archive}}\" | sha256sum -c -\n"
                ),
                None => "          # Note: without [ci.release.kat0_digests], SHA256SUMS.txt protects download integrity only.\n          curl -fsSL \"${base_url}/SHA256SUMS.txt\" -o SHA256SUMS.txt\n          grep \" ${archive}$\" SHA256SUMS.txt | sha256sum -c -\n".to_owned(),
            };
            let attest_cmd =
                "          gh attestation verify \"${archive}\" --repo \"${KAT0_REPO}\"\n";
            let (step_label, env_block, verify_cmd) = match kat0_verify {
                ReleaseKat0Verify::Sha256 => ("SHA-256 verified", "", sha_cmd),
                ReleaseKat0Verify::Attestation => (
                    "gh attestation verified",
                    "        env:\n          GH_TOKEN: ${{ github.token }}\n",
                    attest_cmd.to_owned(),
                ),
                ReleaseKat0Verify::Both => (
                    "SHA-256 + gh attestation verified",
                    "        env:\n          GH_TOKEN: ${{ github.token }}\n",
                    format!("{sha_cmd}{attest_cmd}"),
                ),
            };
            let _ = write!(
                yaml,
                "      - name: Install kat0-pipeline Linux orchestrator from release ({step_label})\n        shell: bash\n{env_block}        run: |\n          set -euo pipefail\n          archive=\"kat0-pipeline-v${{KAT0_VERSION}}-x86_64-unknown-linux-gnu.tar.gz\"\n          base_url=\"https://github.com/${{KAT0_REPO}}/releases/download/v${{KAT0_VERSION}}\"\n          tmpdir=\"$(mktemp -d)\"\n          trap 'rm -rf \"${{tmpdir}}\"' EXIT\n          cd \"${{tmpdir}}\"\n          curl -fsSL \"${{base_url}}/${{archive}}\" -o \"${{archive}}\"\n{verify_cmd}          tar -xzf \"${{archive}}\" kat0-pipeline\n          mkdir -p \"${{GITHUB_WORKSPACE}}/{root_dir}/bin\"\n          install -m 0755 kat0-pipeline \"${{GITHUB_WORKSPACE}}/{root_dir}/bin/kat0-pipeline\"\n          (cd \"${{GITHUB_WORKSPACE}}/{root_dir}/bin\" && sha256sum kat0-pipeline > kat0-pipeline.sha256)\n\n"
            );
        }
    }
}

fn render_target_matrix_entry(
    yaml: &mut String,
    target: &ReleaseTargetSpec,
    kat0_digests: &BTreeMap<String, String>,
    kat0_from: ReleaseKat0Source,
    kat0_verify: ReleaseKat0Verify,
) {
    let cross_apt = target.cross_apt.join(" ");
    let _ = writeln!(
        yaml,
        "          - target: {}",
        yaml_double_quoted(&target.triple)
    );
    let _ = writeln!(yaml, "            os: {}", target.os.github_runner());
    let _ = writeln!(
        yaml,
        "            archive: {}",
        yaml_double_quoted(target.archive.as_str())
    );
    let _ = writeln!(
        yaml,
        "            native_smoke: {}",
        yaml_double_quoted(if target.native_smoke { "true" } else { "false" })
    );
    let _ = writeln!(
        yaml,
        "            cross_apt: {}",
        yaml_double_quoted(&cross_apt)
    );
    if kat0_from == ReleaseKat0Source::Release && kat0_verify != ReleaseKat0Verify::Attestation {
        let host_digest = kat0_digests
            .get(&target.triple)
            .map(String::as_str)
            .unwrap_or("");
        let _ = writeln!(
            yaml,
            "            kat0_digest: {}",
            yaml_double_quoted(host_digest)
        );
    }
}

fn render_download_macos_orchestrator(
    yaml: &mut String,
    if_line: &str,
    kat0_verify: ReleaseKat0Verify,
) {
    let root_dir = release_layout::RELEASE_ROOT_DIR;
    let sha_block = "          if [[ -n \"${KAT0_PINNED_DIGEST}\" ]]; then\n            printf '%s  %s\\n' \"${KAT0_PINNED_DIGEST}\" \"${archive}\" | shasum -a 256 -c -\n          else\n            curl -fsSL \"${base_url}/SHA256SUMS.txt\" -o SHA256SUMS.txt\n            grep \" ${archive}$\" SHA256SUMS.txt | shasum -a 256 -c -\n          fi\n";
    let attest_cmd = "          gh attestation verify \"${archive}\" --repo \"${KAT0_REPO}\"\n";
    let (step_label, env_block, verify_block) = match kat0_verify {
        ReleaseKat0Verify::Sha256 => (
            "SHA-256 verified",
            "        env:\n          KAT0_PINNED_DIGEST: ${{ matrix.kat0_digest }}\n",
            sha_block.to_owned(),
        ),
        ReleaseKat0Verify::Attestation => (
            "gh attestation verified",
            "        env:\n          GH_TOKEN: ${{ github.token }}\n",
            attest_cmd.to_owned(),
        ),
        ReleaseKat0Verify::Both => (
            "SHA-256 + gh attestation verified",
            "        env:\n          KAT0_PINNED_DIGEST: ${{ matrix.kat0_digest }}\n          GH_TOKEN: ${{ github.token }}\n",
            format!("{sha_block}{attest_cmd}"),
        ),
    };
    let _ = write!(
        yaml,
        "      - name: Install kat0-pipeline macOS orchestrator from release ({step_label})\n{if_line}        shell: bash\n{env_block}        run: |\n          set -euo pipefail\n          case \"$(uname -m)\" in\n            arm64|aarch64) host_target=\"aarch64-apple-darwin\" ;;\n            x86_64) host_target=\"x86_64-apple-darwin\" ;;\n            *) echo \"Unsupported macOS arch: $(uname -m)\" >&2; exit 1 ;;\n          esac\n          archive=\"kat0-pipeline-v${{KAT0_VERSION}}-${{host_target}}.tar.gz\"\n          base_url=\"https://github.com/${{KAT0_REPO}}/releases/download/v${{KAT0_VERSION}}\"\n          tmpdir=\"$(mktemp -d)\"\n          trap 'rm -rf \"${{tmpdir}}\"' EXIT\n          cd \"${{tmpdir}}\"\n          curl -fsSL \"${{base_url}}/${{archive}}\" -o \"${{archive}}\"\n{verify_block}          tar -xzf \"${{archive}}\" kat0-pipeline\n          mkdir -p \"${{GITHUB_WORKSPACE}}/{root_dir}/bin\"\n          install -m 0755 kat0-pipeline \"${{GITHUB_WORKSPACE}}/{root_dir}/bin/kat0-pipeline\"\n\n"
    );
}

fn render_download_windows_orchestrator(
    yaml: &mut String,
    if_line: &str,
    kat0_verify: ReleaseKat0Verify,
) {
    let root_dir = release_layout::RELEASE_ROOT_DIR;
    let sha_block = "          if [[ -n \"${KAT0_PINNED_DIGEST}\" ]]; then\n            printf '%s  %s\\n' \"${KAT0_PINNED_DIGEST}\" \"${archive}\" | sha256sum -c -\n          else\n            curl -fsSL \"${base_url}/SHA256SUMS.txt\" -o SHA256SUMS.txt\n            grep \" ${archive}$\" SHA256SUMS.txt | sha256sum -c -\n          fi\n";
    let attest_cmd = "          gh attestation verify \"${archive}\" --repo \"${KAT0_REPO}\"\n";
    let (step_label, env_block, verify_block) = match kat0_verify {
        ReleaseKat0Verify::Sha256 => (
            "SHA-256 verified",
            "        env:\n          KAT0_PINNED_DIGEST: ${{ matrix.kat0_digest }}\n",
            sha_block.to_owned(),
        ),
        ReleaseKat0Verify::Attestation => (
            "gh attestation verified",
            "        env:\n          GH_TOKEN: ${{ github.token }}\n",
            attest_cmd.to_owned(),
        ),
        ReleaseKat0Verify::Both => (
            "SHA-256 + gh attestation verified",
            "        env:\n          KAT0_PINNED_DIGEST: ${{ matrix.kat0_digest }}\n          GH_TOKEN: ${{ github.token }}\n",
            format!("{sha_block}{attest_cmd}"),
        ),
    };
    let _ = write!(
        yaml,
        "      - name: Install kat0-pipeline Windows orchestrator from release ({step_label})\n{if_line}        shell: bash\n{env_block}        run: |\n          set -euo pipefail\n          archive=\"kat0-pipeline-v${{KAT0_VERSION}}-x86_64-pc-windows-msvc.zip\"\n          base_url=\"https://github.com/${{KAT0_REPO}}/releases/download/v${{KAT0_VERSION}}\"\n          tmpdir=\"$(mktemp -d)\"\n          trap 'rm -rf \"${{tmpdir}}\"' EXIT\n          cd \"${{tmpdir}}\"\n          curl -fsSL \"${{base_url}}/${{archive}}\" -o \"${{archive}}\"\n{verify_block}          tar -xf \"${{archive}}\" kat0-pipeline.exe\n          mkdir -p \"${{GITHUB_WORKSPACE}}/{root_dir}/bin\"\n          cp kat0-pipeline.exe \"${{GITHUB_WORKSPACE}}/{root_dir}/bin/kat0-pipeline.exe\"\n\n"
    );
}
