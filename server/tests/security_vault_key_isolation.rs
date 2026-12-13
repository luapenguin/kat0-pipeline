// SPDX-License-Identifier: AGPL-3.0-only

use std::{fs, process::Command};

use kat0_pipeline_engine::SecretString;
use kat0_pipeline_protocol::{model::Status, v2};
use kat0_pipeline_store::{EncryptedVaultProvider, VAULT_KEY_ENV};

fn kat0_bin() -> &'static str {
    env!("CARGO_BIN_EXE_kat0-pipeline")
}

#[test]
fn exec_with_env_vault_key_scrubs_child_env_eval_context_and_redacts_output() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let vault_path = root.join("secrets.vault");
    let master_key = "kat0-master-vault-key-super-secret-9911";
    let stored_secret = "kat0-vault-api-token-super-secret-7733";

    // Create a real encrypted vault using the low-iteration constructor for fast tests.
    let mut vault = EncryptedVaultProvider::open_with_iterations(
        &vault_path,
        SecretString::new(master_key),
        10_000,
    )
    .unwrap();
    vault
        .set_secret("API_TOKEN", SecretString::new(stored_secret))
        .unwrap();

    #[cfg(not(windows))]
    let check_unset_cmd =
        format!("if [ -n \"${{{VAULT_KEY_ENV}:-}}\" ]; then echo LEAKED_TO_CHILD >&2; exit 1; fi");
    #[cfg(windows)]
    let check_unset_cmd =
        format!("if defined {VAULT_KEY_ENV} (echo LEAKED_TO_CHILD 1>&2 & exit /b 1)");

    #[cfg(not(windows))]
    let echo_secrets_cmd = format!(
        "echo \"stdout-leak: {master_key} $API_TOKEN\"; echo \"stderr-leak: {master_key} $API_TOKEN\" >&2; exit 1"
    );
    #[cfg(windows)]
    let echo_secrets_cmd = format!(
        "echo stdout-leak: {master_key} %API_TOKEN% & echo stderr-leak: {master_key} %API_TOKEN% 1>&2 & exit /b 1"
    );

    let wf_path = root.join("kat0-pipeline.toml");
    fs::write(
        &wf_path,
        format!(
            r#"
schema_version = 1
title = "Vault Master Key Isolation"

[jobs.no_secrets]
title = "Job without secrets must not see vault master key in env or expressions"
if = "env.{VAULT_KEY_ENV} == ''"
steps = [
  {{ id = "check_env", title = "Verify vault key unset", run = {check_unset_cmd:?} }},
]

[jobs.echo_master_attempt]
title = "Job attempting to echo master key and vault secret"
needs = ["no_secrets"]
secrets = ["API_TOKEN"]
steps = [
  {{ id = "leak", title = "Attempt leak", run = {echo_secrets_cmd:?} }},
]
"#
        ),
    )
    .unwrap();

    let report_dir = root.join("report");
    let output = Command::new(kat0_bin())
        .current_dir(root)
        .env(VAULT_KEY_ENV, master_key)
        .args([
            "exec",
            "--ui",
            "terminal",
            "--no-html",
            "--vault",
            vault_path.to_str().unwrap(),
            "--output-dir",
            report_dir.to_str().unwrap(),
            wf_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    // Workflow fails because `echo_master_attempt` intentionally exits 1.
    assert!(
        !output.status.success(),
        "expected workflow failure from echo_master_attempt"
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let snap_raw = fs::read_to_string(report_dir.join("snapshot.json")).unwrap();
    let snap = v2::decode(snap_raw.as_bytes()).unwrap();

    // `no_secrets` only passes if BOTH `EvalContext.env` and the child env scrubbed VAULT_KEY_ENV.
    assert_eq!(
        snap.job_status("no_secrets"),
        Some(Status::Passed),
        "no_secrets should have passed (stdout={stdout}, stderr={stderr})"
    );
    assert_eq!(snap.job_status("echo_master_attempt"), Some(Status::Failed));

    // Neither the vault master key nor the vault secret may appear in any output or artifact.
    assert!(
        !stdout.contains(master_key),
        "vault master key leaked to stdout: {stdout}"
    );
    assert!(
        !stderr.contains(master_key),
        "vault master key leaked to stderr: {stderr}"
    );
    assert!(
        !snap_raw.contains(master_key),
        "vault master key leaked to snapshot.json: {snap_raw}"
    );
    assert!(
        !stdout.contains(stored_secret),
        "vault secret leaked to stdout: {stdout}"
    );
    assert!(
        !stderr.contains(stored_secret),
        "vault secret leaked to stderr: {stderr}"
    );
    assert!(
        !snap_raw.contains(stored_secret),
        "vault secret leaked to snapshot.json: {snap_raw}"
    );
}

#[cfg(unix)]
#[test]
fn run_command_scrubs_vault_key_from_child_environment() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let marker = root.join("env_check.txt");
    let report_dir = root.join("report");

    let script = format!(
        "if [ -n \"${{{VAULT_KEY_ENV}:-}}\" ]; then echo PRESENT > '{}'; else echo UNSET > '{}'; fi",
        marker.display(),
        marker.display()
    );

    let _ = Command::new(kat0_bin())
        .current_dir(root)
        .env(VAULT_KEY_ENV, "must-not-reach-run-child-5566")
        .args([
            "run",
            "--ui",
            "terminal",
            "--no-html",
            "--output-dir",
            report_dir.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            &script,
        ])
        .output()
        .unwrap();

    let observed = fs::read_to_string(&marker).expect("child command should have written marker");
    assert_eq!(
        observed.trim(),
        "UNSET",
        "KAT0_PIPELINE_VAULT_KEY must be scrubbed from `kat0-pipeline run` child env"
    );
}
