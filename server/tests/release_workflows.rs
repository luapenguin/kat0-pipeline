// SPDX-License-Identifier: AGPL-3.0-only

//! Contract tests for release workflows and `--workspace-root` execution parity.

use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use kat0_pipeline_engine::{
    CiProvider, EngineError, GENERATED_RELEASE_CI_HEADER, ReleaseExportOptions, StepCommand,
    WorkflowDoc, WorkflowSource, export_release_yaml, resolve_workflow,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn kat0_bin() -> &'static str {
    env!("CARGO_BIN_EXE_kat0-pipeline")
}

fn path_utf8(path: &Path) -> TestResult<&str> {
    path.to_str()
        .ok_or_else(|| format!("Path is not valid UTF-8: {}", path.display()).into())
}

fn write_probe_script(path: &Path) -> TestResult {
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt as _;

        fs::write(
            path,
            "#!/bin/sh\nset -eu\nprintf '%s\\n%s\\n' \"$0\" \"$(pwd)\" > \"$1\"\nprintf 'ok=yes\\n' >> \"$KAT0_PIPELINE_OUTPUT\"\n",
        )?;
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms)?;
    }
    #[cfg(windows)]
    {
        fs::write(
            path,
            "@echo off\r\necho %~f0>\"%~1\"\r\necho %CD%>>\"%~1\"\r\necho ok=yes>>\"%KAT0_PIPELINE_OUTPUT%\"\r\n",
        )?;
    }
    Ok(())
}

fn read_probe_lines(file: &Path) -> TestResult<(PathBuf, PathBuf)> {
    let raw = fs::read_to_string(file)?;
    let lines: Vec<&str> = raw.lines().map(str::trim).collect();
    if lines.len() != 2 {
        return Err(format!("expected 2 lines in {file:?}, got {raw:?}").into());
    }
    Ok((PathBuf::from(lines[0]), PathBuf::from(lines[1])))
}

/// Contract Test 7 (PR 1A):
/// A sub-workflow under `workflows/` executed standalone with `--workspace-root .` and the same
/// sub-workflow expanded via `uses` from the repository root must observe the exact same absolute
/// working directory, resolve relative executable paths with separators to absolute paths, honor
/// `working_dir`, and resolve `.kat0/workflows.lock` from the workspace root in both `exec` and
/// `check`.
#[test]
fn contract_7_workspace_root_parity_between_uses_and_standalone_exec() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let workflows_dir = root.join("workflows");
    let scripts_dir = root.join("scripts");
    let sub_scripts_dir = root.join("sub").join("scripts");
    fs::create_dir_all(&workflows_dir)?;
    fs::create_dir_all(&scripts_dir)?;
    fs::create_dir_all(&sub_scripts_dir)?;

    #[cfg(not(windows))]
    let (root_script_rel, sub_script_rel) = ("scripts/probe.sh", "./scripts/probe.sh");
    #[cfg(windows)]
    let (root_script_rel, sub_script_rel) = (r"scripts\probe.cmd", r"scripts\probe.cmd");

    write_probe_script(&root.join(root_script_rel))?;
    write_probe_script(&root.join("sub").join("scripts").join(if cfg!(windows) {
        "probe.cmd"
    } else {
        "probe.sh"
    }))?;

    let root_capture_file = root.join("capture-root.txt");
    let sub_capture_file = root.join("capture-sub.txt");
    let root_capture_arg = path_utf8(&root_capture_file)?;
    let sub_capture_arg = path_utf8(&sub_capture_file)?;

    let sub_workflow_body = format!(
        r#"
schema_version = 1
title = "Reusable Sub Workflow"

[jobs.probe_root]
title = "Probe root cwd and relative program"
steps = [
  {{ id = "probe", title = "Run relative root probe", command = [{root_script_rel:?}, {root_capture_arg:?}] }},
]

[jobs.probe_sub]
title = "Probe working_dir and relative program"
working_dir = "sub"
steps = [
  {{ id = "probe-sub", title = "Run relative sub probe", command = [{sub_script_rel:?}, {sub_capture_arg:?}] }},
]

[jobs.verify_outputs]
title = "Confirm both probes succeeded"
needs = ["probe_root", "probe_sub"]
if = "needs.probe_root.outputs.ok == 'yes' && needs.probe_sub.outputs.ok == 'yes'"
steps = [
  {{ id = "done", title = "Emit confirmation", run = "echo parity-ok" }},
]
"#
    );
    fs::write(workflows_dir.join("sub.toml"), &sub_workflow_body)?;

    // Root workflow composing `workflows/sub.toml` via `uses` (local mode).
    fs::write(
        root.join("release.toml"),
        r#"
schema_version = 1
title = "Local Release Root"

[jobs.verify]
title = "Verify via uses"
uses = "./workflows/sub.toml"
"#,
    )?;

    // Pin `workflows/sub.toml` in `.kat0/workflows.lock` at repo root to confirm both modes
    // resolve the same lockfile when `--workspace-root .` is passed.
    let kat0_dir = root.join(".kat0");
    fs::create_dir_all(&kat0_dir)?;
    let sub_sha = kat0_pipeline_engine::sha256::hex_prefix(sub_workflow_body.as_bytes(), 32);
    fs::write(
        kat0_dir.join("workflows.lock"),
        format!(
            "schema_version = 1\n\n[workflows.\"workflows/sub.toml\"]\nsha256 = \"{sub_sha}\"\n"
        ),
    )?;

    // 1. Local mode (`uses` from repo root).
    let local_out = root.join("out-local");
    let local_run = Command::new(kat0_bin())
        .current_dir(root)
        .args([
            "exec",
            "--no-html",
            "--output-dir",
            path_utf8(&local_out)?,
            "release.toml",
        ])
        .output()?;
    assert!(
        local_run.status.success(),
        "local exec failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&local_run.stdout),
        String::from_utf8_lossy(&local_run.stderr)
    );
    let (local_root_argv0, local_root_cwd) = read_probe_lines(&root_capture_file)?;
    let (local_sub_argv0, local_sub_cwd) = read_probe_lines(&sub_capture_file)?;

    // 2. CI standalone mode (`--workspace-root . workflows/sub.toml`).
    fs::remove_file(&root_capture_file)?;
    fs::remove_file(&sub_capture_file)?;
    let ci_out = root.join("out-ci");
    let ci_run = Command::new(kat0_bin())
        .current_dir(root)
        .args([
            "exec",
            "--workspace-root",
            ".",
            "--no-html",
            "--output-dir",
            path_utf8(&ci_out)?,
            "workflows/sub.toml",
        ])
        .output()?;
    assert!(
        ci_run.status.success(),
        "CI standalone exec failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci_run.stdout),
        String::from_utf8_lossy(&ci_run.stderr)
    );
    let (ci_root_argv0, ci_root_cwd) = read_probe_lines(&root_capture_file)?;
    let (ci_sub_argv0, ci_sub_cwd) = read_probe_lines(&sub_capture_file)?;

    let expected_root = fs::canonicalize(root)?;
    let expected_sub = fs::canonicalize(root.join("sub"))?;

    // Parity of working directory between `uses` and `--workspace-root .`.
    assert_eq!(fs::canonicalize(&local_root_cwd)?, expected_root);
    assert_eq!(fs::canonicalize(&ci_root_cwd)?, expected_root);
    assert_eq!(fs::canonicalize(&local_sub_cwd)?, expected_sub);
    assert_eq!(fs::canonicalize(&ci_sub_cwd)?, expected_sub);

    // Resolved relative executables are always absolute paths.
    assert!(
        local_root_argv0.is_absolute(),
        "local root argv0 not absolute: {local_root_argv0:?}"
    );
    assert!(
        ci_root_argv0.is_absolute(),
        "CI root argv0 not absolute: {ci_root_argv0:?}"
    );
    assert!(
        local_sub_argv0.is_absolute(),
        "local sub argv0 not absolute: {local_sub_argv0:?}"
    );
    assert!(
        ci_sub_argv0.is_absolute(),
        "CI sub argv0 not absolute: {ci_sub_argv0:?}"
    );

    // 3. `kat0-pipeline check --workspace-root . workflows/sub.toml` succeeds.
    let check_ok = Command::new(kat0_bin())
        .current_dir(root)
        .args(["check", "--workspace-root", ".", "workflows/sub.toml"])
        .output()?;
    assert!(
        check_ok.status.success(),
        "check --workspace-root failed: {}",
        String::from_utf8_lossy(&check_ok.stderr)
    );

    // 4. Negative check: workflow outside `--workspace-root` is rejected by both `exec` and `check`.
    let bad_check = Command::new(kat0_bin())
        .current_dir(root)
        .args(["check", "--workspace-root", "workflows", "release.toml"])
        .output()?;
    assert!(
        !bad_check.status.success(),
        "check must reject workflow outside --workspace-root"
    );

    let bad_out = root.join("out-bad");
    let bad_exec = Command::new(kat0_bin())
        .current_dir(root)
        .args([
            "exec",
            "--workspace-root",
            "workflows",
            "--no-html",
            "--output-dir",
            path_utf8(&bad_out)?,
            "release.toml",
        ])
        .output()?;
    assert!(
        !bad_exec.status.success(),
        "exec must reject workflow outside --workspace-root"
    );
    Ok(())
}

struct RepoWorkflowSource {
    root: PathBuf,
}

impl WorkflowSource for RepoWorkflowSource {
    fn load(&self, canonical_rel_path: &str) -> Result<String, EngineError> {
        let full = self.root.join(canonical_rel_path);
        fs::read_to_string(&full).map_err(|err| {
            EngineError::new(format!(
                "Failed to load reusable workflow {canonical_rel_path:?} ({}): {err}",
                full.display()
            ))
        })
    }
}

fn repo_root() -> TestResult<PathBuf> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "CARGO_MANIFEST_DIR has no parent workspace root".into())
}

/// Contract Tests 1–5 (PR 1B + Stage 2):
/// 1. `release.toml` and all 6 `workflows/release-*.toml` parse and validate cleanly against
///    `WorkflowDoc` and `[ci.release]`.
/// 2. Expanding `uses` on `release.toml` compiles a valid `DagPlan` preserving `verify -> build -> gate`.
/// 3. Zero expanded jobs in `release.toml` declare any `secrets` (structural local-publish guard).
/// 4. Every job in all 6 sub-workflows declares an explicit `timeout_ms` (`publish-crates <= 1_200_000`).
/// 5. The 3 publication sub-workflows NEVER invoke `cargo` (only precompiled `target/debug/xtask`)
///    and declare their exact expected secrets (`GH_TOKEN` / `CARGO_REGISTRY_TOKEN`).
#[test]
fn contract_1_to_5_release_toml_and_all_six_subworkflows() -> TestResult {
    let root = repo_root()?;
    let release_toml_path = root.join("release.toml");
    let release_raw = fs::read_to_string(&release_toml_path)?;
    let release_doc = WorkflowDoc::parse_toml(&release_raw)?;

    let ci = release_doc
        .ci
        .as_ref()
        .ok_or("release.toml must declare [ci]")?;
    ci.validate()?;
    let release_cfg = ci
        .release
        .as_ref()
        .ok_or("release.toml must declare [ci.release]")?;
    assert_eq!(release_cfg.targets.len(), 5);

    let publish_draft_path = release_cfg
        .workflows
        .publish_draft
        .as_deref()
        .ok_or("release.toml must declare [ci.release.workflows].publish_draft")?;
    let publish_crates_path = release_cfg
        .workflows
        .publish_crates
        .as_deref()
        .ok_or("release.toml must declare [ci.release.workflows].publish_crates")?;
    let promote_path = release_cfg
        .workflows
        .promote
        .as_deref()
        .ok_or("release.toml must declare [ci.release.workflows].promote")?;

    let all_sub_workflows = [
        release_cfg.workflows.verify.as_str(),
        release_cfg.workflows.build.as_str(),
        release_cfg.workflows.gate.as_str(),
        publish_draft_path,
        publish_crates_path,
        promote_path,
    ];

    // Contract 1 & 4: all 6 sub-workflows parse, compile standalone, and set `timeout_ms` on every job.
    for rel_path in all_sub_workflows {
        let raw = fs::read_to_string(root.join(rel_path))?;
        let sub_doc = WorkflowDoc::parse_toml(&raw)?;
        assert!(
            !sub_doc.jobs.is_empty(),
            "Sub-workflow {rel_path} must define at least one job"
        );
        for (job_id, job) in &sub_doc.jobs {
            let timeout_ms = job.timeout_ms.ok_or_else(|| {
                format!("Sub-workflow {rel_path} job {job_id:?} must declare explicit timeout_ms")
            })?;
            if rel_path == publish_crates_path {
                assert!(
                    timeout_ms <= 1_200_000,
                    "publish-crates job {job_id:?} timeout_ms ({timeout_ms}) must stay <= 1_200_000ms (OIDC lifetime guard)"
                );
            }
        }
        sub_doc.compile()?;

        // Verify `kat0-pipeline check --workspace-root . <sub-workflow>` succeeds for all 6.
        let check = Command::new(kat0_bin())
            .current_dir(&root)
            .args(["check", "--workspace-root", ".", rel_path])
            .output()?;
        assert!(
            check.status.success(),
            "`kat0-pipeline check --workspace-root . {rel_path}` failed:\n{}",
            String::from_utf8_lossy(&check.stderr)
        );
    }

    // Contract 5: the 3 publication sub-workflows NEVER invoke `cargo`, invoke ONLY precompiled
    // `target/debug/xtask`, and declare the required secrets.
    let publish_expectations = [
        (publish_draft_path, "publish-draft", "GH_TOKEN"),
        (
            publish_crates_path,
            "publish-crates",
            "CARGO_REGISTRY_TOKEN",
        ),
        (promote_path, "promote", "GH_TOKEN"),
    ];
    for (rel_path, expected_action, expected_secret) in publish_expectations {
        let raw = fs::read_to_string(root.join(rel_path))?;
        let compiled = WorkflowDoc::parse_toml(&raw)?.compile()?;
        for (job_id, job) in &compiled.jobs {
            assert_eq!(
                job.allowed_secrets,
                BTreeSet::from([expected_secret.to_owned()]),
                "Publish sub-workflow {rel_path} job {job_id:?} must declare secret {expected_secret:?}"
            );
            assert!(
                !job.steps.is_empty(),
                "Publish sub-workflow {rel_path} job {job_id:?} must define steps"
            );
            for step in &job.steps {
                match &step.command {
                    StepCommand::Argv { program, args } => {
                        assert_ne!(
                            program, "cargo",
                            "Publish sub-workflow {rel_path} step {:?} must never invoke cargo",
                            step.id
                        );
                        assert_eq!(
                            program, "target/debug/xtask",
                            "Publish sub-workflow {rel_path} step {:?} must invoke precompiled target/debug/xtask",
                            step.id
                        );
                        assert_eq!(
                            args,
                            &["release", expected_action],
                            "Unexpected xtask args in {rel_path}"
                        );
                    }
                    other => {
                        return Err(format!(
                            "Publish sub-workflow {rel_path} step {:?} must use Argv (no shell/adapter): {other:?}",
                            step.id
                        )
                        .into());
                    }
                }
            }
        }
    }

    // Contract 2 & 3: resolve `uses` on `release.toml`, verify topological order `verify -> build -> gate`,
    // and assert zero secrets in any expanded local job.
    let source = RepoWorkflowSource { root: root.clone() };
    let resolved = resolve_workflow(&release_doc, "release.toml", &source, None)?;
    let compiled = resolved.compile()?;

    for (job_id, job) in &compiled.jobs {
        assert!(
            job.allowed_secrets.is_empty(),
            "Local release.toml expanded job {job_id:?} must not declare secrets (found {:?})",
            job.allowed_secrets
        );
    }

    let order: BTreeMap<&str, usize> = compiled
        .plan
        .topological_order()
        .iter()
        .enumerate()
        .map(|(idx, id)| (id.as_str(), idx))
        .collect();
    let verify_max = order
        .iter()
        .filter(|(id, _)| id.starts_with("verify"))
        .map(|(_, &idx)| idx)
        .max()
        .ok_or("missing expanded verify jobs")?;
    let build_min = order
        .iter()
        .filter(|(id, _)| id.starts_with("build"))
        .map(|(_, &idx)| idx)
        .min()
        .ok_or("missing expanded build jobs")?;
    let build_max = order
        .iter()
        .filter(|(id, _)| id.starts_with("build"))
        .map(|(_, &idx)| idx)
        .max()
        .ok_or("missing expanded build jobs")?;
    let gate_min = order
        .iter()
        .filter(|(id, _)| id.starts_with("gate"))
        .map(|(_, &idx)| idx)
        .min()
        .ok_or("missing expanded gate jobs")?;

    assert!(
        verify_max < build_min,
        "Expected all verify jobs before build jobs: {order:?}"
    );
    assert!(
        build_max < gate_min,
        "Expected all build jobs before gate jobs: {order:?}"
    );

    // Also verify `kat0-pipeline check release.toml` passes end-to-end.
    let root_check = Command::new(kat0_bin())
        .current_dir(&root)
        .args(["check", "release.toml"])
        .output()?;
    assert!(
        root_check.status.success(),
        "`kat0-pipeline check release.toml` failed:\n{}",
        String::from_utf8_lossy(&root_check.stderr)
    );
    Ok(())
}

/// Security & Privacy Contract (Stage 2):
/// Neither `GH_TOKEN` nor `CARGO_REGISTRY_TOKEN` may ever leak into NDJSON (`--json`), stderr,
/// `snapshot.json`, `index.html`, or JUnit XML even when a failing publish step prints both values
/// to stdout and stderr.
#[test]
fn publish_secrets_never_leak_in_ndjson_snapshot_junit_html_or_stderr() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let out_dir = root.join("out");
    let junit_path = root.join("junit.xml");

    let gh_secret = "ghs_Stage2SecretToken_Alpha9988776655";
    let crates_secret = "cio_Stage2OidcToken_Beta4433221100";

    #[cfg(not(windows))]
    let leak_script = {
        use std::os::unix::fs::PermissionsExt as _;

        let path = root.join("leak.sh");
        fs::write(
            &path,
            "#!/bin/sh\nprintf 'stdout gh=%s crates=%s\\n' \"$GH_TOKEN\" \"$CARGO_REGISTRY_TOKEN\"\nprintf 'stderr gh=%s crates=%s\\n' \"$GH_TOKEN\" \"$CARGO_REGISTRY_TOKEN\" >&2\nexit 1\n",
        )?;
        let mut perms = fs::metadata(&path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms)?;
        "./leak.sh"
    };
    #[cfg(windows)]
    let leak_script = {
        let path = root.join("leak.cmd");
        fs::write(
            &path,
            "@echo off\r\necho stdout gh=%GH_TOKEN% crates=%CARGO_REGISTRY_TOKEN%\r\necho stderr gh=%GH_TOKEN% crates=%CARGO_REGISTRY_TOKEN% 1>&2\r\nexit /b 1\r\n",
        )?;
        r".\leak.cmd"
    };

    let workflow_path = root.join("secret-leak-check.toml");
    fs::write(
        &workflow_path,
        format!(
            r#"
schema_version = 1
title = "Publish Secret Redaction Check"

[jobs.publish]
title = "Simulate failing publish step emitting secrets"
stage = "Publish"
timeout_ms = 60000
secrets = ["GH_TOKEN", "CARGO_REGISTRY_TOKEN"]
steps = [
  {{ id = "emit", title = "Emit tokens and fail", command = [{leak_script:?}] }},
]
"#
        ),
    )?;

    let run = Command::new(kat0_bin())
        .current_dir(root)
        .env("GH_TOKEN", gh_secret)
        .env("CARGO_REGISTRY_TOKEN", crates_secret)
        .args([
            "exec",
            "--json",
            "--no-open",
            "--output-dir",
            path_utf8(&out_dir)?,
            "--junit",
            path_utf8(&junit_path)?,
            "secret-leak-check.toml",
        ])
        .output()?;

    assert!(
        !run.status.success(),
        "Expected failing publish step to return non-zero exit code"
    );

    let ndjson = String::from_utf8_lossy(&run.stdout);
    let stderr = String::from_utf8_lossy(&run.stderr);
    let snapshot = fs::read_to_string(out_dir.join("snapshot.json"))?;
    let html = fs::read_to_string(out_dir.join("index.html"))?;
    let junit = fs::read_to_string(&junit_path)?;

    for (channel, content) in [
        ("NDJSON stdout", ndjson.as_ref()),
        ("stderr", stderr.as_ref()),
        ("snapshot.json", snapshot.as_str()),
        ("index.html", html.as_str()),
        ("junit.xml", junit.as_str()),
    ] {
        assert!(
            !content.contains(gh_secret),
            "GH_TOKEN leaked into {channel}!"
        );
        assert!(
            !content.contains(crates_secret),
            "CARGO_REGISTRY_TOKEN leaked into {channel}!"
        );
    }

    // Confirm scrubbed output actually ran and produced redacted diagnostics.
    assert!(
        stderr.contains("[REDACTED]") || snapshot.contains("[REDACTED]"),
        "Expected scrubbed diagnostics containing [REDACTED]; stderr={stderr:?}"
    );
    Ok(())
}

/// Stage 4 Security, Sync & Topology Contract for `.github/workflows/release.yml`:
/// - `.github/workflows/release.yml` is generated by and in exact sync with `export-release --github --check`.
/// - Every `uses:` action must be pinned to a full 40-hex lowercase commit SHA (no mutable tags).
/// - Global `permissions: {}` with zero `rust-cache` and zero PowerShell (`pwsh` / `Compress-Archive`).
/// - All enabled `workflows/release-*.toml` sub-workflows are invoked with `--workspace-root .`,
///   precompile `xtask` (`cargo build --locked -p xtask`) without tokens, run under
///   `environment: "release"`, and are guarded against `workflow_dispatch`.
/// - Both-channels export (`publish_github = true`, `publish_crates = true`) is also verified to
///   emit `publish-crates` with `rust-lang/crates-io-auth-action@<sha>` and `id-token: write`.
#[test]
fn github_release_yml_matches_export_release_and_enforces_security_guards() -> TestResult {
    let root = repo_root()?;

    // 1. Live CLI drift check: `kat0-pipeline export-release --github --check` must pass.
    let sync = Command::new(kat0_bin())
        .current_dir(&root)
        .args(["export-release", "--github", "--check"])
        .output()?;
    assert!(
        sync.status.success(),
        "`kat0-pipeline export-release --github --check` failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&sync.stdout),
        String::from_utf8_lossy(&sync.stderr)
    );

    let release_doc = WorkflowDoc::parse_toml(&fs::read_to_string(root.join("release.toml"))?)?;
    let release_cfg = release_doc
        .ci
        .as_ref()
        .and_then(|ci| ci.release.as_ref())
        .ok_or("release.toml must declare [ci.release]")?;

    let yaml = fs::read_to_string(root.join(".github/workflows/release.yml"))?;
    assert!(
        yaml.starts_with(GENERATED_RELEASE_CI_HEADER),
        "release.yml must begin with GENERATED_RELEASE_CI_HEADER"
    );
    assert!(
        yaml.contains("\npermissions: {}\n"),
        "release.yml must declare empty top-level permissions: {{}}"
    );
    assert!(
        !yaml.contains("rust-cache"),
        "release.yml must not share or use rust-cache"
    );
    assert!(
        !yaml.contains("Compress-Archive") && !yaml.contains("shell: pwsh"),
        "release.yml must not use PowerShell or Compress-Archive"
    );

    let mut uses_count = 0usize;
    for line in yaml.lines() {
        let trimmed = line.trim();
        let rest = if let Some(val) = trimmed.strip_prefix("- uses:") {
            Some(val.trim())
        } else {
            trimmed.strip_prefix("uses:").map(str::trim)
        };
        if let Some(action_ref) = rest {
            uses_count += 1;
            let without_comment = action_ref.split('#').next().unwrap_or_default().trim();
            let Some((_, sha)) = without_comment.split_once('@') else {
                return Err(
                    format!("Malformed uses reference in release.yml: {action_ref}").into(),
                );
            };
            assert!(
                sha.len() == 40
                    && sha
                        .bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')),
                "Action {action_ref:?} in release.yml must be pinned to a 40-hex lowercase SHA-1"
            );
        }
    }
    assert!(
        uses_count >= 12,
        "Expected SHA-pinned GitHub Actions across release jobs, found {uses_count}"
    );

    let mut expected_publish_jobs = 0usize;
    assert!(yaml.contains("workflows/release-verify.toml"));
    assert!(yaml.contains("workflows/release-build.toml"));
    assert!(yaml.contains("workflows/release-gate.toml"));
    if release_cfg.publish_github {
        assert!(yaml.contains("workflows/github/release-publish-draft.toml"));
        assert!(yaml.contains("workflows/github/release-promote.toml"));
        expected_publish_jobs += 2;
    }
    if release_cfg.publish_crates {
        assert!(yaml.contains("workflows/release-publish-crates.toml"));
        assert!(yaml.contains("rust-lang/crates-io-auth-action@"));
        expected_publish_jobs += 1;
    } else {
        assert!(!yaml.contains("\n  publish-crates:\n"));
        assert!(!yaml.contains("id-token: write"));
    }

    assert!(yaml.contains("--workspace-root ."));
    assert!(yaml.contains("target/kat0-release/reports/build-*/snapshot.json"));
    assert_eq!(
        yaml.matches("cargo build --locked -p xtask").count(),
        expected_publish_jobs,
        "Every active publication job must precompile xtask without tokens"
    );
    assert_eq!(
        yaml.matches("environment: \"release\"").count(),
        expected_publish_jobs,
        "Every active publication job must target environment: release"
    );
    assert_eq!(
        yaml.matches("if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')")
            .count(),
        expected_publish_jobs,
        "Every active publication job must be guarded against workflow_dispatch"
    );

    // 2. Also verify full dual-channel (GitHub + crates.io OIDC) rendering from the real release.toml.
    let mut both_doc = release_doc;
    if let Some(rel) = both_doc.ci.as_mut().and_then(|ci| ci.release.as_mut()) {
        rel.publish_github = true;
        rel.publish_crates = true;
    }
    let opts = ReleaseExportOptions::new("release.toml", env!("CARGO_PKG_VERSION"));
    let dual_yaml = export_release_yaml(&both_doc, CiProvider::Github, &opts)?;
    assert!(dual_yaml.contains("\n  publish-draft:\n"));
    assert!(dual_yaml.contains("\n  publish-crates:\n"));
    assert!(dual_yaml.contains("\n  promote:\n"));
    assert!(dual_yaml.contains("rust-lang/crates-io-auth-action@"));
    assert!(dual_yaml.contains("id-token: write"));
    assert_eq!(
        dual_yaml.matches("cargo build --locked -p xtask").count(),
        3
    );
    Ok(())
}
