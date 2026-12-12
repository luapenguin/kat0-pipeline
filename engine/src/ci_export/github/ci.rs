// SPDX-License-Identifier: AGPL-3.0-only

//! GitHub Actions thin CI wrapper renderer (`export-ci --github`).

use std::fmt::Write as _;

use crate::WorkflowDoc;

use super::actions_pins;
use crate::ci_export::{
    CiExportOptions, CiProvider, CiTargetOs, GENERATED_CI_HEADER, config, verify_sync_hint,
    yaml_double_quoted,
};

pub(crate) fn render_github_actions(
    workflow: &WorkflowDoc,
    options: &CiExportOptions,
    strict_digests: bool,
) -> String {
    let mut yaml = String::with_capacity(3072);
    let safe_title = yaml_double_quoted(&workflow.title);
    let version = &options.kat0_version;
    let repo = &options.release_repo;
    let wf_path = &options.workflow_path;
    let strategy = options.shard_strategy.as_str();
    let multi_os = options.target_os.len() > 1;
    let has_unix = options
        .target_os
        .iter()
        .any(|os| matches!(os, CiTargetOs::Linux | CiTargetOs::Macos));
    let has_windows = options.target_os.contains(&CiTargetOs::Windows);
    let pinned_sha = options.binary_sha256.is_some();

    let github_cfg = workflow.ci.as_ref().and_then(|ci| ci.github.as_ref());
    let pin_overrides = github_cfg.map(|cfg| &cfg.action_pins);
    let checkout_uses = actions_pins::resolve_action_uses(
        actions_pins::ACTION_CHECKOUT,
        actions_pins::ACTION_CHECKOUT_SHA,
        actions_pins::ACTION_CHECKOUT_VERSION,
        pin_overrides,
    );
    let upload_uses = actions_pins::resolve_action_uses(
        actions_pins::ACTION_UPLOAD_ARTIFACT,
        actions_pins::ACTION_UPLOAD_ARTIFACT_SHA,
        actions_pins::ACTION_UPLOAD_ARTIFACT_VERSION,
        pin_overrides,
    );
    let download_uses = actions_pins::resolve_action_uses(
        actions_pins::ACTION_DOWNLOAD_ARTIFACT,
        actions_pins::ACTION_DOWNLOAD_ARTIFACT_SHA,
        actions_pins::ACTION_DOWNLOAD_ARTIFACT_VERSION,
        pin_overrides,
    );

    let _ = writeln!(yaml, "{GENERATED_CI_HEADER}");
    let _ = writeln!(
        yaml,
        "# Source: {wf_path} | Verify sync: {}",
        verify_sync_hint(CiProvider::Github, options)
    );
    let _ = writeln!(yaml, "name: {safe_title}");
    config::render_github_triggers(github_cfg.and_then(|cfg| cfg.triggers.as_ref()), &mut yaml);
    config::render_github_concurrency(
        github_cfg.and_then(|cfg| cfg.concurrency.as_ref()),
        &mut yaml,
    );
    yaml.push_str("\npermissions:\n  contents: read\n\nenv:\n  KAT0_VERSION: \"");
    yaml.push_str(version);
    yaml.push_str("\"\n  KAT0_REPO: \"");
    yaml.push_str(repo);
    yaml.push_str("\"\n  KAT0_WORKFLOW: \"");
    yaml.push_str(wf_path);
    yaml.push_str("\"\n");
    if let Some(sha) = &options.binary_sha256 {
        let _ = writeln!(yaml, "  KAT0_SHA256: \"{sha}\"");
    }

    let install_steps = github_install_steps(&options.target_os, pinned_sha);
    let check_steps = if options.check_portable {
        github_check_portable_steps(has_unix, has_windows)
    } else {
        String::new()
    };

    if options.shards == 1 {
        let exec_steps = github_exec_steps_single(has_unix, has_windows, strict_digests);
        yaml.push_str("\njobs:\n  pipeline:\n");
        if multi_os {
            let runners = options
                .target_os
                .iter()
                .map(|os| os.github_runner())
                .collect::<Vec<_>>()
                .join(", ");
            yaml.push_str("    name: Run kat0-pipeline (${{ matrix.os }})\n");
            yaml.push_str("    runs-on: ${{ matrix.os }}\n");
            yaml.push_str("    strategy:\n      fail-fast: false\n      matrix:\n        os: [");
            yaml.push_str(&runners);
            yaml.push_str("]\n");
        } else {
            let runner = options
                .target_os
                .first()
                .copied()
                .unwrap_or(CiTargetOs::Linux)
                .github_runner();
            yaml.push_str("    name: Run kat0-pipeline\n");
            let _ = writeln!(yaml, "    runs-on: {runner}");
        }
        let _ = write!(yaml, "    steps:\n      - uses: {checkout_uses}\n\n");
        yaml.push_str(&install_steps);
        yaml.push_str(&check_steps);
        yaml.push_str(&exec_steps);
        let artifact_name = if multi_os {
            "kat0-pipeline-report-${{ matrix.os }}"
        } else {
            "kat0-pipeline-report"
        };
        let _ = write!(
            yaml,
            "\n      - name: Upload offline HTML report and JUnit XML\n        if: always()\n        uses: {upload_uses}\n        with:\n          name: {artifact_name}\n          path: |\n            kat0-report/index.html\n            kat0-report/snapshot.json\n            kat0-report/junit.xml\n          if-no-files-found: warn\n"
        );
    } else {
        let shard_list = (1..=options.shards)
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let exec_steps = github_exec_steps_sharded(
            has_unix,
            has_windows,
            options.shards,
            strategy,
            strict_digests,
        );
        yaml.push_str("\njobs:\n  shard:\n");
        if multi_os {
            let runners = options
                .target_os
                .iter()
                .map(|os| os.github_runner())
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(
                yaml,
                "    name: Shard ${{{{ matrix.os }}}} ${{{{ matrix.shard }}}}/{}",
                options.shards
            );
            yaml.push_str("    runs-on: ${{ matrix.os }}\n    strategy:\n      fail-fast: false\n      matrix:\n        os: [");
            yaml.push_str(&runners);
            yaml.push_str("]\n        shard: [");
            yaml.push_str(&shard_list);
            yaml.push_str("]\n");
        } else {
            let runner = options
                .target_os
                .first()
                .copied()
                .unwrap_or(CiTargetOs::Linux)
                .github_runner();
            let _ = writeln!(
                yaml,
                "    name: Shard ${{{{ matrix.shard }}}}/{}",
                options.shards
            );
            let _ = writeln!(yaml, "    runs-on: {runner}");
            yaml.push_str("    strategy:\n      fail-fast: false\n      matrix:\n        shard: [");
            yaml.push_str(&shard_list);
            yaml.push_str("]\n");
        }
        let _ = write!(yaml, "    steps:\n      - uses: {checkout_uses}\n\n");
        yaml.push_str(&install_steps);
        yaml.push_str(&check_steps);
        yaml.push_str(&exec_steps);
        let (shard_artifact, download_pattern, merged_artifact) = if multi_os {
            (
                "kat0-shard-${{ matrix.os }}-${{ matrix.shard }}",
                "kat0-shard-${{ matrix.os }}-*",
                "kat0-pipeline-report-${{ matrix.os }}",
            )
        } else {
            (
                "kat0-shard-${{ matrix.shard }}",
                "kat0-shard-*",
                "kat0-pipeline-report",
            )
        };
        let _ = write!(
            yaml,
            "\n      - name: Upload shard snapshot\n        if: always()\n        uses: {upload_uses}\n        with:\n          name: {shard_artifact}\n          path: kat0-shard-${{{{ matrix.shard }}}}/snapshot.json\n          if-no-files-found: error\n\n  merge:\n"
        );
        if multi_os {
            let runners = options
                .target_os
                .iter()
                .map(|os| os.github_runner())
                .collect::<Vec<_>>()
                .join(", ");
            yaml.push_str("    name: Merge shards and publish report (${{ matrix.os }})\n    needs: [shard]\n    if: always()\n    runs-on: ubuntu-latest\n    strategy:\n      fail-fast: false\n      matrix:\n        os: [");
            yaml.push_str(&runners);
            yaml.push_str("]\n");
        } else {
            yaml.push_str("    name: Merge shards and publish report\n    needs: [shard]\n    if: always()\n    runs-on: ubuntu-latest\n");
        }
        let merge_pinned_sha = pinned_sha && options.target_os == [CiTargetOs::Linux];
        let merge_install = github_linux_install_step(merge_pinned_sha, false);
        let _ = write!(
            yaml,
            "    steps:\n      - uses: {download_uses}\n        with:\n          pattern: {download_pattern}\n          path: kat0-shards\n\n{merge_install}\n      - name: Merge shard snapshots\n        shell: bash\n        run: |\n          set -euo pipefail\n          kat0-pipeline merge \\\n            --output-dir kat0-report \\\n            --junit kat0-report/junit.xml \\\n            kat0-shards/kat0-shard-*/snapshot.json\n\n      - name: Upload merged HTML report and JUnit XML\n        if: always()\n        uses: {upload_uses}\n        with:\n          name: {merged_artifact}\n          path: |\n            kat0-report/index.html\n            kat0-report/snapshot.json\n            kat0-report/junit.xml\n          if-no-files-found: warn\n"
        );
    }

    yaml
}

fn github_install_steps(target_os: &[CiTargetOs], pinned_sha: bool) -> String {
    let conditional = target_os.len() > 1;
    let mut out = String::new();
    for (idx, &os) in target_os.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        match os {
            CiTargetOs::Linux => out.push_str(&github_linux_install_step(pinned_sha, conditional)),
            CiTargetOs::Macos => out.push_str(&github_macos_install_step(pinned_sha, conditional)),
            CiTargetOs::Windows => {
                out.push_str(&github_windows_install_step(pinned_sha, conditional))
            }
        }
    }
    out
}

fn github_linux_install_step(pinned_sha: bool, conditional: bool) -> String {
    let if_line = if conditional {
        "        if: runner.os == 'Linux'\n"
    } else {
        ""
    };
    let verify_line = if pinned_sha {
        "          printf '%s  %s\\n' \"${KAT0_SHA256}\" \"${archive}\" | sha256sum -c -"
    } else {
        "          curl -fsSL \"${base_url}/SHA256SUMS.txt\" -o SHA256SUMS.txt\n          grep \" ${archive}$\" SHA256SUMS.txt | sha256sum -c -"
    };
    format!(
        "      - name: Install kat0-pipeline on Linux (SHA-256 verified)\n{if_line}        shell: bash\n        run: |\n          set -euo pipefail\n          case \"$(uname -m)\" in\n            x86_64) target=\"x86_64-unknown-linux-gnu\" ;;\n            aarch64|arm64) target=\"aarch64-unknown-linux-gnu\" ;;\n            *) echo \"Unsupported Linux architecture: $(uname -m)\" >&2; exit 1 ;;\n          esac\n          archive=\"kat0-pipeline-v${{KAT0_VERSION}}-${{target}}.tar.gz\"\n          base_url=\"https://github.com/${{KAT0_REPO}}/releases/download/v${{KAT0_VERSION}}\"\n          tmpdir=\"$(mktemp -d)\"\n          trap 'rm -rf \"${{tmpdir}}\"' EXIT\n          cd \"${{tmpdir}}\"\n          curl -fsSL \"${{base_url}}/${{archive}}\" -o \"${{archive}}\"\n{verify_line}\n          tar -xzf \"${{archive}}\" kat0-pipeline\n          install -m 0755 kat0-pipeline \"${{RUNNER_TEMP}}/kat0-pipeline\"\n          echo \"${{RUNNER_TEMP}}\" >> \"${{GITHUB_PATH}}\"\n"
    )
}

fn github_macos_install_step(pinned_sha: bool, conditional: bool) -> String {
    let if_line = if conditional {
        "        if: runner.os == 'macOS'\n"
    } else {
        ""
    };
    let verify_line = if pinned_sha {
        "          printf '%s  %s\\n' \"${KAT0_SHA256}\" \"${archive}\" | shasum -a 256 -c -"
    } else {
        "          curl -fsSL \"${base_url}/SHA256SUMS.txt\" -o SHA256SUMS.txt\n          grep \" ${archive}$\" SHA256SUMS.txt | shasum -a 256 -c -"
    };
    format!(
        "      - name: Install kat0-pipeline on macOS (SHA-256 verified)\n{if_line}        shell: bash\n        run: |\n          set -euo pipefail\n          case \"$(uname -m)\" in\n            arm64|aarch64) target=\"aarch64-apple-darwin\" ;;\n            x86_64) target=\"x86_64-apple-darwin\" ;;\n            *) echo \"Unsupported macOS architecture: $(uname -m)\" >&2; exit 1 ;;\n          esac\n          archive=\"kat0-pipeline-v${{KAT0_VERSION}}-${{target}}.tar.gz\"\n          base_url=\"https://github.com/${{KAT0_REPO}}/releases/download/v${{KAT0_VERSION}}\"\n          tmpdir=\"$(mktemp -d)\"\n          trap 'rm -rf \"${{tmpdir}}\"' EXIT\n          cd \"${{tmpdir}}\"\n          curl -fsSL \"${{base_url}}/${{archive}}\" -o \"${{archive}}\"\n{verify_line}\n          tar -xzf \"${{archive}}\" kat0-pipeline\n          install -m 0755 kat0-pipeline \"${{RUNNER_TEMP}}/kat0-pipeline\"\n          echo \"${{RUNNER_TEMP}}\" >> \"${{GITHUB_PATH}}\"\n"
    )
}

fn github_windows_install_step(pinned_sha: bool, conditional: bool) -> String {
    let if_line = if conditional {
        "        if: runner.os == 'Windows'\n"
    } else {
        ""
    };
    let expected_lines = if pinned_sha {
        "            $expected = $env:KAT0_SHA256.Trim().ToLowerInvariant()"
    } else {
        "            $sumsPath = Join-Path $tmpDir \"SHA256SUMS.txt\"\n            Invoke-WebRequest -Uri \"$baseUrl/SHA256SUMS.txt\" -OutFile $sumsPath\n            $match = Select-String -Path $sumsPath -Pattern ([regex]::Escape($archive) + '$') | Select-Object -First 1\n            if (-not $match) { throw \"Archive $archive not found in SHA256SUMS.txt\" }\n            $expected = ($match.Line.Trim() -split '\\s+')[0].ToLowerInvariant()"
    };
    format!(
        "      - name: Install kat0-pipeline on Windows (SHA-256 verified)\n{if_line}        shell: pwsh\n        run: |\n          $ErrorActionPreference = \"Stop\"\n          $target = \"x86_64-pc-windows-msvc\"\n          $archive = \"kat0-pipeline-v$($env:KAT0_VERSION)-$target.zip\"\n          $baseUrl = \"https://github.com/$($env:KAT0_REPO)/releases/download/v$($env:KAT0_VERSION)\"\n          $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) (\"kat0-\" + [System.Guid]::NewGuid().ToString(\"N\"))\n          New-Item -ItemType Directory -Path $tmpDir | Out-Null\n          try {{\n            $archivePath = Join-Path $tmpDir $archive\n            Invoke-WebRequest -Uri \"$baseUrl/$archive\" -OutFile $archivePath\n{expected_lines}\n            $actual = (Get-FileHash -Path $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()\n            if ($actual -ne $expected) {{ throw \"SHA-256 mismatch for $archive (expected $expected, got $actual)\" }}\n            Expand-Archive -Path $archivePath -DestinationPath $tmpDir -Force\n            $binDir = Join-Path $env:RUNNER_TEMP \"kat0-bin\"\n            New-Item -ItemType Directory -Path $binDir -Force | Out-Null\n            Copy-Item (Join-Path $tmpDir \"kat0-pipeline.exe\") (Join-Path $binDir \"kat0-pipeline.exe\") -Force\n            Add-Content -Path $env:GITHUB_PATH -Value $binDir\n          }} finally {{\n            Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue\n          }}\n"
    )
}

fn github_check_portable_steps(has_unix: bool, has_windows: bool) -> String {
    let mut out = String::new();
    let both = has_unix && has_windows;
    if has_unix {
        let if_line = if both {
            "        if: runner.os != 'Windows'\n"
        } else {
            ""
        };
        let _ = write!(
            out,
            "\n      - name: Verify workflow portability\n{if_line}        shell: bash\n        run: |\n          set -euo pipefail\n          kat0-pipeline check --strict-portable \"${{KAT0_WORKFLOW}}\"\n"
        );
    }
    if has_windows {
        let if_line = if both {
            "        if: runner.os == 'Windows'\n"
        } else {
            ""
        };
        let _ = write!(
            out,
            "\n      - name: Verify workflow portability (Windows)\n{if_line}        shell: pwsh\n        run: |\n          $ErrorActionPreference = \"Stop\"\n          kat0-pipeline check --strict-portable $env:KAT0_WORKFLOW\n          if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}\n"
        );
    }
    out
}

fn github_exec_steps_single(has_unix: bool, has_windows: bool, strict_digests: bool) -> String {
    let mut out = String::new();
    let both = has_unix && has_windows;
    let unix_digest_flag = if strict_digests {
        "            --strict-digests \\\n"
    } else {
        ""
    };
    let ps_digest_flag = if strict_digests {
        "            --strict-digests `\n"
    } else {
        ""
    };
    if has_unix {
        let if_line = if both {
            "        if: runner.os != 'Windows'\n"
        } else {
            ""
        };
        let _ = write!(
            out,
            "\n      - name: Execute workflow\n{if_line}        shell: bash\n        run: |\n          set -euo pipefail\n          kat0-pipeline exec \\\n            --ui terminal \\\n{unix_digest_flag}            --output-dir kat0-report \\\n            --junit kat0-report/junit.xml \\\n            \"${{KAT0_WORKFLOW}}\"\n"
        );
    }
    if has_windows {
        let if_line = if both {
            "        if: runner.os == 'Windows'\n"
        } else {
            ""
        };
        let _ = write!(
            out,
            "\n      - name: Execute workflow (Windows)\n{if_line}        shell: pwsh\n        run: |\n          $ErrorActionPreference = \"Stop\"\n          kat0-pipeline exec `\n            --ui terminal `\n{ps_digest_flag}            --output-dir kat0-report `\n            --junit kat0-report/junit.xml `\n            $env:KAT0_WORKFLOW\n          if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}\n"
        );
    }
    out
}

fn github_exec_steps_sharded(
    has_unix: bool,
    has_windows: bool,
    shards: u16,
    strategy: &str,
    strict_digests: bool,
) -> String {
    let mut out = String::new();
    let both = has_unix && has_windows;
    let unix_digest_flag = if strict_digests {
        "            --strict-digests \\\n"
    } else {
        ""
    };
    let ps_digest_flag = if strict_digests {
        "            --strict-digests `\n"
    } else {
        ""
    };
    if has_unix {
        let if_line = if both {
            "        if: runner.os != 'Windows'\n"
        } else {
            ""
        };
        let _ = write!(
            out,
            "\n      - name: Execute workflow shard\n{if_line}        shell: bash\n        run: |\n          set -euo pipefail\n          kat0-pipeline exec \\\n            --ui terminal \\\n            --no-html \\\n{unix_digest_flag}            --shard \"${{{{ matrix.shard }}}}/{shards}\" \\\n            --shard-strategy \"{strategy}\" \\\n            --output-dir \"kat0-shard-${{{{ matrix.shard }}}}\" \\\n            \"${{KAT0_WORKFLOW}}\"\n"
        );
    }
    if has_windows {
        let if_line = if both {
            "        if: runner.os == 'Windows'\n"
        } else {
            ""
        };
        let _ = write!(
            out,
            "\n      - name: Execute workflow shard (Windows)\n{if_line}        shell: pwsh\n        run: |\n          $ErrorActionPreference = \"Stop\"\n          kat0-pipeline exec `\n            --ui terminal `\n            --no-html `\n{ps_digest_flag}            --shard \"${{{{ matrix.shard }}}}/{shards}\" `\n            --shard-strategy \"{strategy}\" `\n            --output-dir \"kat0-shard-${{{{ matrix.shard }}}}\" `\n            $env:KAT0_WORKFLOW\n          if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}\n"
        );
    }
    out
}
