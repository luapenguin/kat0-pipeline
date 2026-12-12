// SPDX-License-Identifier: AGPL-3.0-only

//! GitLab CI release pipeline renderer (`export-release --gitlab`).
//!
//! Independently composes `publish_gitlab` and `publish_crates` channels so projects can automate
//! GitLab Releases only, crates.io only, both together, or pre-release verification only.

use std::fmt::Write as _;

use crate::WorkflowDoc;

use crate::ci_export::{
    CiProvider, CiTargetOs, GENERATED_RELEASE_CI_HEADER, ReleaseCiConfig, ReleaseExportOptions,
    ReleaseKat0Source, ReleaseKat0Verify, release_layout, sanitize_comment,
    verify_release_sync_hint, yaml_double_quoted,
};

pub(crate) fn render_gitlab_release(
    workflow: &WorkflowDoc,
    release: &ReleaseCiConfig,
    options: &ReleaseExportOptions,
    kat0_from: ReleaseKat0Source,
) -> String {
    let mut yaml = String::with_capacity(4096);
    let root_dir = release_layout::RELEASE_ROOT_DIR;
    let dist_dir = release_layout::RELEASE_DIST_DIR;
    let notes_path = release_layout::RELEASE_NOTES_PATH;
    let tools_path = release_layout::RELEASE_TOOL_VERSIONS_PATH;
    let reports_dir = release_layout::RELEASE_REPORTS_DIR;
    let verify_report_dir = release_layout::RELEASE_VERIFY_REPORT_DIR;
    let gate_report_dir = release_layout::RELEASE_GATE_EXEC_REPORT_DIR;
    let merged_report_dir = release_layout::RELEASE_MERGED_REPORT_DIR;
    let tag_regex = escape_gitlab_regex(&release.publish_on_tag_prefix);

    let _ = writeln!(yaml, "{GENERATED_RELEASE_CI_HEADER}");
    let _ = writeln!(
        yaml,
        "# Source: {} | Pipeline: {} | Verify sync: {}",
        options.workflow_path,
        sanitize_comment(&workflow.title),
        verify_release_sync_hint(CiProvider::Gitlab, options)
    );

    yaml.push_str("\nstages:\n  - verify\n  - build\n  - gate\n");
    if release.supply_chain.cosign {
        yaml.push_str("  - attest\n");
    }
    if release.publish_gitlab || release.publish_crates {
        yaml.push_str("  - publish\n");
    }

    yaml.push_str("\nvariables:\n  CARGO_TERM_COLOR: \"always\"\n");
    if kat0_from == ReleaseKat0Source::Release {
        let _ = writeln!(yaml, "  KAT0_VERSION: \"{}\"", options.kat0_version);
        let _ = writeln!(yaml, "  KAT0_REPO: \"{}\"", options.release_repo);
    }

    let verify_wf = &release.workflows.verify;
    let build_orchestrator_cmd = match kat0_from {
        ReleaseKat0Source::Source => format!(
            "    - cargo build --locked -p kat0-pipeline --bin kat0-pipeline\n    - mkdir -p {root_dir}/bin\n    - cp target/debug/kat0-pipeline {root_dir}/bin/kat0-pipeline\n    - (cd {root_dir}/bin && sha256sum kat0-pipeline > kat0-pipeline.sha256)\n"
        ),
        ReleaseKat0Source::Release => {
            let sha_lines = match release.kat0_digests.get("x86_64-unknown-linux-gnu") {
                Some(digest) => format!(
                    "    - printf '%s  %s\\n' \"{digest}\" \"/tmp/${{archive}}\" | sha256sum -c -\n"
                ),
                None => "    - curl -fsSL \"${base_url}/SHA256SUMS.txt\" -o /tmp/SHA256SUMS.txt\n    - (cd /tmp && grep \" ${archive}$\" SHA256SUMS.txt | sha256sum -c -)\n".to_owned(),
            };
            let attest_line =
                "    - gh attestation verify \"/tmp/${archive}\" --repo \"${KAT0_REPO}\"\n";
            let verify_lines = match release.kat0_verify {
                ReleaseKat0Verify::Sha256 => sha_lines,
                ReleaseKat0Verify::Attestation => attest_line.to_owned(),
                ReleaseKat0Verify::Both => format!("{sha_lines}{attest_line}"),
            };
            format!(
                "    - archive=\"kat0-pipeline-v${{KAT0_VERSION}}-x86_64-unknown-linux-gnu.tar.gz\"\n    - base_url=\"https://github.com/${{KAT0_REPO}}/releases/download/v${{KAT0_VERSION}}\"\n    - curl -fsSL \"${{base_url}}/${{archive}}\" -o \"/tmp/${{archive}}\"\n{verify_lines}    - mkdir -p {root_dir}/bin\n    - tar -xzf \"/tmp/${{archive}}\" -C {root_dir}/bin kat0-pipeline\n    - (cd {root_dir}/bin && sha256sum kat0-pipeline > kat0-pipeline.sha256)\n"
            )
        }
    };

    let _ = write!(
        yaml,
        "\nrelease_verify:\n  stage: verify\n  script:\n{build_orchestrator_cmd}    - ./{root_dir}/bin/kat0-pipeline exec --workspace-root . --ui terminal --output-dir {verify_report_dir} {verify_wf}\n  artifacts:\n    paths:\n      - {root_dir}/bin/kat0-pipeline\n      - {root_dir}/bin/kat0-pipeline.sha256\n      - {notes_path}\n      - {tools_path}\n      - {verify_report_dir}/\n"
    );

    let build_wf = &release.workflows.build;
    let mut build_job_names = Vec::with_capacity(release.targets.len());
    for target in &release.targets {
        let job_name = format!("release_build_{}", target.triple.replace('-', "_"));
        build_job_names.push(job_name.clone());
        let tags_block = match target.os {
            CiTargetOs::Linux => "",
            CiTargetOs::Macos => "  tags:\n    - macos\n",
            CiTargetOs::Windows => "  tags:\n    - windows\n",
        };
        let prepare_cmd = match target.os {
            CiTargetOs::Linux => format!(
                "    - chmod +x {root_dir}/bin/kat0-pipeline\n    - (cd {root_dir}/bin && sha256sum -c kat0-pipeline.sha256)\n"
            ),
            CiTargetOs::Macos | CiTargetOs::Windows => {
                "    - cargo build --locked -p kat0-pipeline --bin kat0-pipeline\n".to_owned()
            }
        };
        let exec_bin = match target.os {
            CiTargetOs::Linux => format!("./{root_dir}/bin/kat0-pipeline"),
            CiTargetOs::Macos => "./target/debug/kat0-pipeline".to_owned(),
            CiTargetOs::Windows => r"target\debug\kat0-pipeline.exe".to_owned(),
        };
        let cross_cmd = if target.cross_apt.is_empty() {
            String::new()
        } else {
            format!(
                "    - apt-get update && apt-get install -y --no-install-recommends {}\n",
                target.cross_apt.join(" ")
            )
        };
        let _ = write!(
            yaml,
            "\n{job_name}:\n  stage: build\n{tags_block}  needs:\n    - job: release_verify\n      artifacts: true\n  variables:\n    KAT0_RELEASE_TARGET: {}\n    KAT0_RELEASE_ARCHIVE: {}\n    KAT0_RELEASE_NATIVE_SMOKE: {}\n  script:\n{cross_cmd}{prepare_cmd}    - {exec_bin} exec --workspace-root . --ui terminal --output-dir {reports_dir}/build-{} {build_wf}\n  artifacts:\n    paths:\n      - {dist_dir}/\n      - {reports_dir}/build-{}/\n",
            yaml_double_quoted(&target.triple),
            yaml_double_quoted(target.archive.as_str()),
            yaml_double_quoted(if target.native_smoke { "true" } else { "false" }),
            target.triple,
            target.triple,
        );
    }

    let gate_wf = &release.workflows.gate;
    let mut gate_needs = String::from("    - job: release_verify\n      artifacts: true\n");
    for build_job in &build_job_names {
        let _ = writeln!(gate_needs, "    - job: {build_job}\n      artifacts: true");
    }
    let _ = write!(
        yaml,
        "\nrelease_gate:\n  stage: gate\n  needs:\n{gate_needs}  script:\n    - chmod +x {root_dir}/bin/kat0-pipeline\n    - (cd {root_dir}/bin && sha256sum -c kat0-pipeline.sha256)\n    - ./{root_dir}/bin/kat0-pipeline exec --workspace-root . --ui terminal --output-dir {gate_report_dir} {gate_wf}\n    - ./{root_dir}/bin/kat0-pipeline merge --output-dir {merged_report_dir} --junit {merged_report_dir}/junit.xml {reports_dir}/build-*/snapshot.json\n  artifacts:\n    when: always\n    paths:\n      - {dist_dir}/\n      - {notes_path}\n      - {reports_dir}/\n    reports:\n      junit: {merged_report_dir}/junit.xml\n"
    );

    if release.supply_chain.cosign {
        let bundle_path = release_layout::RELEASE_SHA256SUMS_BUNDLE_PATH;
        let sums_path = release_layout::RELEASE_SHA256SUMS_PATH;
        let _ = write!(
            yaml,
            "\nrelease_sign_cosign:\n  stage: attest\n  environment:\n    name: {}\n  id_tokens:\n    SIGSTORE_ID_TOKEN:\n      aud: sigstore\n  rules:\n    - if: '$CI_COMMIT_TAG =~ /^{tag_regex}/'\n  needs:\n    - job: release_gate\n      artifacts: true\n  script:\n    - (cd {dist_dir} && sha256sum -c {})\n    - cosign sign-blob --yes --identity-token \"$SIGSTORE_ID_TOKEN\" --bundle {bundle_path} {sums_path}\n  artifacts:\n    paths:\n      - {bundle_path}\n",
            yaml_double_quoted(&release.provider_environment),
            release_layout::RELEASE_SHA256SUMS_FILE,
        );
    }

    if release.publish_crates
        && let Some(publish_crates_wf) = release.workflows.publish_crates.as_deref()
    {
        let _ = write!(
            yaml,
            "\nrelease_publish_crates:\n  stage: publish\n  environment:\n    name: {}\n  rules:\n    - if: '$CI_COMMIT_TAG =~ /^{tag_regex}/'\n  needs:\n    - job: release_verify\n      artifacts: true\n    - job: release_gate\n      artifacts: true\n  script:\n    - chmod +x {root_dir}/bin/kat0-pipeline\n    - (cd {root_dir}/bin && sha256sum -c kat0-pipeline.sha256)\n    - cargo build --locked -p xtask\n    - ./{root_dir}/bin/kat0-pipeline exec --workspace-root . --ui terminal --shutdown-grace-ms 60000 --output-dir {reports_dir}/publish-crates {publish_crates_wf}\n",
            yaml_double_quoted(&release.provider_environment),
        );
    }

    if release.publish_gitlab
        && let Some(publish_gitlab_wf) = release.workflows.publish_gitlab.as_deref()
    {
        let mut publish_needs = String::from(
            "    - job: release_verify\n      artifacts: true\n    - job: release_gate\n      artifacts: true\n",
        );
        if release.supply_chain.cosign {
            publish_needs.push_str("    - job: release_sign_cosign\n      artifacts: true\n");
        }
        if release.publish_crates {
            publish_needs.push_str("    - job: release_publish_crates\n      artifacts: false\n");
        }
        let _ = write!(
            yaml,
            "\nrelease_publish_gitlab:\n  stage: publish\n  environment:\n    name: {}\n  rules:\n    - if: '$CI_COMMIT_TAG =~ /^{tag_regex}/'\n  needs:\n{publish_needs}  script:\n    - chmod +x {root_dir}/bin/kat0-pipeline\n    - (cd {root_dir}/bin && sha256sum -c kat0-pipeline.sha256)\n    - cargo build --locked -p xtask\n    - ./{root_dir}/bin/kat0-pipeline exec --workspace-root . --ui terminal --shutdown-grace-ms 60000 --output-dir {reports_dir}/publish-gitlab {publish_gitlab_wf}\n",
            yaml_double_quoted(&release.provider_environment),
        );
    }

    yaml
}

fn escape_gitlab_regex(prefix: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + 4);
    for ch in prefix.chars() {
        if matches!(
            ch,
            '.' | '+'
                | '*'
                | '?'
                | '^'
                | '$'
                | '('
                | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | '|'
                | '\\'
                | '/'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}
