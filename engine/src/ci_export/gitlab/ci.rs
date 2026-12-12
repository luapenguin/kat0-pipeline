// SPDX-License-Identifier: AGPL-3.0-only

//! GitLab CI thin pipeline wrapper renderer (`export-ci --gitlab`).

use std::fmt::Write as _;

use crate::WorkflowDoc;

use crate::ci_export::{
    CiExportOptions, CiProvider, CiTargetOs, GENERATED_CI_HEADER, sanitize_comment,
    verify_sync_hint,
};

pub(crate) fn render_gitlab_ci(
    workflow: &WorkflowDoc,
    options: &CiExportOptions,
    strict_digests: bool,
) -> String {
    let mut yaml = String::with_capacity(3072);
    let version = &options.kat0_version;
    let repo = &options.release_repo;
    let wf_path = &options.workflow_path;
    let strategy = options.shard_strategy.as_str();
    let multi_os = options.target_os.len() > 1;
    let pinned_sha = options.binary_sha256.is_some();

    let _ = writeln!(yaml, "{GENERATED_CI_HEADER}");
    let _ = writeln!(
        yaml,
        "# Source: {wf_path} | Pipeline: {} | Verify sync: {}",
        sanitize_comment(&workflow.title),
        verify_sync_hint(CiProvider::Gitlab, options)
    );
    if options.shards == 1 {
        yaml.push_str("\nstages:\n  - verify\n");
    } else {
        yaml.push_str("\nstages:\n  - verify\n  - merge\n");
    }
    yaml.push_str("\nvariables:\n  KAT0_VERSION: \"");
    yaml.push_str(version);
    yaml.push_str("\"\n  KAT0_REPO: \"");
    yaml.push_str(repo);
    yaml.push_str("\"\n  KAT0_WORKFLOW: \"");
    yaml.push_str(wf_path);
    yaml.push_str("\"\n");
    if let Some(sha) = &options.binary_sha256 {
        let _ = writeln!(yaml, "  KAT0_SHA256: \"{sha}\"");
    }

    for &os in &options.target_os {
        let tpl = gitlab_install_template_name(os, multi_os);
        match os {
            CiTargetOs::Linux => {
                yaml.push_str(&gitlab_unix_install_template(&tpl, false, pinned_sha));
            }
            CiTargetOs::Macos => {
                yaml.push_str(&gitlab_unix_install_template(&tpl, true, pinned_sha));
            }
            CiTargetOs::Windows => {
                yaml.push_str(&gitlab_windows_install_template(&tpl, pinned_sha));
            }
        }
    }

    let digest_arg = if strict_digests {
        " --strict-digests"
    } else {
        ""
    };

    for &os in &options.target_os {
        let tpl = gitlab_install_template_name(os, multi_os);
        let suffix = if multi_os {
            format!("_{}", os.as_str())
        } else {
            String::new()
        };
        let tags_block = match os {
            CiTargetOs::Linux => "",
            CiTargetOs::Macos => "  tags:\n    - macos\n",
            CiTargetOs::Windows => "  tags:\n    - windows\n",
        };
        let wf_var = match os {
            CiTargetOs::Linux | CiTargetOs::Macos => "\"${KAT0_WORKFLOW}\"",
            CiTargetOs::Windows => "$env:KAT0_WORKFLOW",
        };
        let check_line = if options.check_portable {
            format!("    - kat0-pipeline check --strict-portable {wf_var}\n")
        } else {
            String::new()
        };

        if options.shards == 1 {
            let _ = write!(
                yaml,
                "\nkat0_pipeline{suffix}:\n  stage: verify\n{tags_block}  extends: {tpl}\n  script:\n{check_line}    - kat0-pipeline exec --ui terminal{digest_arg} --output-dir kat0-report --junit kat0-report/junit.xml {wf_var}\n  artifacts:\n    when: always\n    paths:\n      - kat0-report/index.html\n      - kat0-report/snapshot.json\n      - kat0-report/junit.xml\n    reports:\n      junit: kat0-report/junit.xml\n"
            );
        } else {
            let shard_spec = match os {
                CiTargetOs::Linux | CiTargetOs::Macos => "\"${CI_NODE_INDEX}/${CI_NODE_TOTAL}\"",
                CiTargetOs::Windows => "\"$($env:CI_NODE_INDEX)/$($env:CI_NODE_TOTAL)\"",
            };
            let shard_out = match os {
                CiTargetOs::Linux | CiTargetOs::Macos => "\"kat0-shards/shard-${CI_NODE_INDEX}\"",
                CiTargetOs::Windows => "\"kat0-shards/shard-$($env:CI_NODE_INDEX)\"",
            };
            let merge_inputs = match os {
                CiTargetOs::Linux | CiTargetOs::Macos => "kat0-shards/shard-*/snapshot.json",
                CiTargetOs::Windows => {
                    "(Get-ChildItem kat0-shards/shard-*/snapshot.json | ForEach-Object { $_.FullName })"
                }
            };
            let _ = write!(
                yaml,
                "\nkat0_shard{suffix}:\n  stage: verify\n{tags_block}  extends: {tpl}\n  parallel: {}\n  script:\n{check_line}    - kat0-pipeline exec --ui terminal --no-html{digest_arg} --shard {shard_spec} --shard-strategy \"{strategy}\" --output-dir {shard_out} {wf_var}\n  artifacts:\n    when: always\n    paths:\n      - kat0-shards/shard-*/snapshot.json\n\nkat0_merge{suffix}:\n  stage: merge\n{tags_block}  extends: {tpl}\n  needs:\n    - job: kat0_shard{suffix}\n      artifacts: true\n  when: always\n  script:\n    - kat0-pipeline merge --output-dir kat0-report --junit kat0-report/junit.xml {merge_inputs}\n  artifacts:\n    when: always\n    paths:\n      - kat0-report/index.html\n      - kat0-report/snapshot.json\n      - kat0-report/junit.xml\n    reports:\n      junit: kat0-report/junit.xml\n",
                options.shards
            );
        }
    }

    yaml
}

fn gitlab_install_template_name(os: CiTargetOs, multi_os: bool) -> String {
    if !multi_os && os == CiTargetOs::Linux {
        ".kat0_install".to_owned()
    } else {
        format!(".kat0_install_{}", os.as_str())
    }
}

fn gitlab_unix_install_template(name: &str, is_macos: bool, pinned_sha: bool) -> String {
    let arch_case = if is_macos {
        "    - case \"$(uname -m)\" in arm64|aarch64) target=\"aarch64-apple-darwin\" ;; x86_64) target=\"x86_64-apple-darwin\" ;; *) echo \"Unsupported macOS arch: $(uname -m)\" >&2; exit 1 ;; esac"
    } else {
        "    - case \"$(uname -m)\" in x86_64) target=\"x86_64-unknown-linux-gnu\" ;; aarch64|arm64) target=\"aarch64-unknown-linux-gnu\" ;; *) echo \"Unsupported Linux arch: $(uname -m)\" >&2; exit 1 ;; esac"
    };
    let checksum_tool = if is_macos {
        "shasum -a 256 -c -"
    } else {
        "sha256sum -c -"
    };
    let verify_cmd = if pinned_sha {
        format!("    - printf '%s  %s\\n' \"${{KAT0_SHA256}}\" \"${{archive}}\" | {checksum_tool}")
    } else {
        format!(
            "    - curl -fsSL \"${{base_url}}/SHA256SUMS.txt\" -o SHA256SUMS.txt\n    - grep \" ${{archive}}$\" SHA256SUMS.txt | {checksum_tool}"
        )
    };
    format!(
        "\n{name}:\n  before_script:\n    - set -euo pipefail\n{arch_case}\n    - archive=\"kat0-pipeline-v${{KAT0_VERSION}}-${{target}}.tar.gz\"\n    - base_url=\"https://github.com/${{KAT0_REPO}}/releases/download/v${{KAT0_VERSION}}\"\n    - tmpdir=\"$(mktemp -d)\"\n    - curl -fsSL \"${{base_url}}/${{archive}}\" -o \"${{tmpdir}}/${{archive}}\"\n    - cd \"${{tmpdir}}\"\n{verify_cmd}\n    - tar -xzf \"${{archive}}\" kat0-pipeline\n    - install -m 0755 kat0-pipeline /usr/local/bin/kat0-pipeline\n    - cd \"${{CI_PROJECT_DIR}}\"\n    - rm -rf \"${{tmpdir}}\"\n"
    )
}

fn gitlab_windows_install_template(name: &str, pinned_sha: bool) -> String {
    let expected_lines = if pinned_sha {
        "    - $expected = $env:KAT0_SHA256.Trim().ToLowerInvariant()"
    } else {
        "    - Invoke-WebRequest -Uri \"$baseUrl/SHA256SUMS.txt\" -OutFile (Join-Path $tmpDir \"SHA256SUMS.txt\")\n    - $match = Select-String -Path (Join-Path $tmpDir \"SHA256SUMS.txt\") -Pattern ([regex]::Escape($archive) + '$') | Select-Object -First 1\n    - if (-not $match) { throw \"Archive $archive not found in SHA256SUMS.txt\" }\n    - $expected = ($match.Line.Trim() -split '\\s+')[0].ToLowerInvariant()"
    };
    format!(
        "\n{name}:\n  before_script:\n    - $ErrorActionPreference = \"Stop\"\n    - $target = \"x86_64-pc-windows-msvc\"\n    - $archive = \"kat0-pipeline-v$($env:KAT0_VERSION)-$target.zip\"\n    - $baseUrl = \"https://github.com/$($env:KAT0_REPO)/releases/download/v$($env:KAT0_VERSION)\"\n    - $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) (\"kat0-\" + [System.Guid]::NewGuid().ToString(\"N\"))\n    - New-Item -ItemType Directory -Path $tmpDir | Out-Null\n    - $archivePath = Join-Path $tmpDir $archive\n    - Invoke-WebRequest -Uri \"$baseUrl/$archive\" -OutFile $archivePath\n{expected_lines}\n    - $actual = (Get-FileHash -Path $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()\n    - if ($actual -ne $expected) {{ throw \"SHA-256 mismatch for $archive\" }}\n    - Expand-Archive -Path $archivePath -DestinationPath $tmpDir -Force\n    - $env:Path = \"$tmpDir;$env:Path\"\n"
    )
}
