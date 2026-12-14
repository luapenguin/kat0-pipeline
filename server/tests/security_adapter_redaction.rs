// SPDX-License-Identifier: AGPL-3.0-only

use std::{fs, process::Command};

use kat0_pipeline_engine::SecretString;
use kat0_pipeline_protocol::{model::Status, v2};
use kat0_pipeline_store::{EncryptedVaultProvider, VAULT_KEY_ENV};

fn kat0_bin() -> &'static str {
    env!("CARGO_BIN_EXE_kat0-pipeline")
}

#[test]
fn builtin_exec_and_ndjson_adapters_redact_secrets_preserve_json_stdout_and_capture_diagnostics() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let vault_path = root.join("secrets.vault");
    let master_key = "kat0-adapter-master-key-secret-4411";
    let stored_secret = "kat0-adapter-api-token-secret-8822";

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
    let exec_adapter_script = format!(
        "echo \"exec-adapter-out: {master_key} $API_TOKEN\"; echo \"exec-adapter-err: {master_key} $API_TOKEN\" >&2; exit 1"
    );
    #[cfg(windows)]
    let exec_adapter_script = format!(
        "echo exec-adapter-out: {master_key} %API_TOKEN% & echo exec-adapter-err: {master_key} %API_TOKEN% 1>&2 & exit /b 1"
    );

    #[cfg(not(windows))]
    let ndjson_adapter_script = format!(
        "echo \"ndjson-adapter-out: {master_key} $API_TOKEN\"; echo \"ndjson-adapter-err: {master_key} $API_TOKEN\" >&2; exit 1"
    );
    #[cfg(windows)]
    let ndjson_adapter_script = format!(
        "echo ndjson-adapter-out: {master_key} %API_TOKEN% & echo ndjson-adapter-err: {master_key} %API_TOKEN% 1>&2 & exit /b 1"
    );

    let wf_path = root.join("kat0-pipeline.toml");
    fs::write(
        &wf_path,
        format!(
            r#"
schema_version = 1
title = "Adapter Secret Redaction and JSON Purity"

[jobs.builtin_exec]
title = "Built-in exec adapter leak attempt"
secrets = ["API_TOKEN"]
steps = [
  {{ id = "s1", title = "Exec leak", adapter = "exec", with = {{ run = {exec_adapter_script:?} }} }},
]

[jobs.builtin_ndjson]
title = "Built-in ndjson adapter leak attempt"
secrets = ["API_TOKEN"]
steps = [
  {{ id = "s1", title = "NDJSON leak", adapter = "ndjson", with = {{ run = {ndjson_adapter_script:?} }} }},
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
            "--json",
            "--vault",
            vault_path.to_str().unwrap(),
            "--output-dir",
            report_dir.to_str().unwrap(),
            wf_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert!(
        !output.status.success(),
        "workflow with intentionally failing adapter steps should exit non-zero"
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let snap_raw = fs::read_to_string(report_dir.join("snapshot.json")).unwrap();
    let snap = v2::decode(snap_raw.as_bytes()).unwrap();

    assert_eq!(snap.job_status("builtin_exec"), Some(Status::Failed));
    assert_eq!(snap.job_status("builtin_ndjson"), Some(Status::Failed));

    // `--json` stdout must remain a single valid JSON object (child stdout routed to stderr).
    let trimmed_stdout = stdout.trim();
    assert_eq!(
        trimmed_stdout.lines().count(),
        1,
        "expected exactly one JSON line on stdout under --json, got:\n{stdout}"
    );
    let parsed_json: serde_json::Value = serde_json::from_str(trimmed_stdout)
        .unwrap_or_else(|err| panic!("--json stdout corrupted ({err}):\n{stdout}"));
    assert_eq!(parsed_json["status"], "failed");

    // Neither secret may appear anywhere across stdout, stderr, or snapshot.json.
    for (surface, text) in [
        ("stdout", stdout.as_ref()),
        ("stderr", stderr.as_ref()),
        ("snapshot.json", snap_raw.as_str()),
    ] {
        assert!(
            !text.contains(master_key),
            "vault master key leaked to {surface}: {text}"
        );
        assert!(
            !text.contains(stored_secret),
            "vault secret leaked to {surface}: {text}"
        );
    }

    // Both adapter steps must have emitted redacted lines to stderr.
    assert!(
        stderr.contains("exec-adapter-out: [REDACTED] [REDACTED]")
            || stderr.contains("exec-adapter-out: [REDACTED]"),
        "expected redacted exec adapter output on stderr, got:\n{stderr}"
    );
    assert!(
        stderr.contains("ndjson-adapter-out: [REDACTED] [REDACTED]")
            || stderr.contains("ndjson-adapter-out: [REDACTED]"),
        "expected redacted ndjson adapter output on stderr, got:\n{stderr}"
    );
}

#[cfg(unix)]
#[test]
fn external_adapter_redacts_stderr_and_preserves_json_stdout() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let tools = root.join("tools");
    fs::create_dir_all(&tools).unwrap();

    let vault_path = root.join("secrets.vault");
    let master_key = "kat0-ext-master-key-secret-7744";
    let stored_secret = "kat0-ext-api-token-secret-6655";

    let mut vault = EncryptedVaultProvider::open_with_iterations(
        &vault_path,
        SecretString::new(master_key),
        10_000,
    )
    .unwrap();
    vault
        .set_secret("API_TOKEN", SecretString::new(stored_secret))
        .unwrap();

    let adapter_bin = tools.join("leaker.sh");
    let script = format!(
        "#!/bin/sh\n\
         IFS= read -r _req\n\
         printf 'ext-stderr: {master_key} %s\\n' \"$API_TOKEN\" >&2\n\
         printf '{{\"schema_version\":1,\"status\":\"failed\",\"failure_kind\":\"assertion\",\"message\":\"msg: %s\"}}\\n' \"$API_TOKEN\"\n\
         exit 1\n"
    );
    fs::write(&adapter_bin, &script).unwrap();
    fs::set_permissions(&adapter_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let sha = kat0_pipeline_engine::sha256::hex_prefix(script.as_bytes(), 32);

    let wf_path = root.join("kat0-pipeline.toml");
    fs::write(
        &wf_path,
        format!(
            r#"
schema_version = 1
title = "External Adapter Stderr Redaction"

[adapters.leaker]
path = "tools/leaker.sh"
sha256 = "{sha}"

[jobs.ext_job]
title = "External adapter leak attempt"
secrets = ["API_TOKEN"]
steps = [
  {{ id = "s1", title = "External leak", adapter = "leaker" }},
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
            "--json",
            "--vault",
            vault_path.to_str().unwrap(),
            "--output-dir",
            report_dir.to_str().unwrap(),
            wf_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert!(!output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let snap_raw = fs::read_to_string(report_dir.join("snapshot.json")).unwrap();
    let snap = v2::decode(snap_raw.as_bytes()).unwrap();

    assert_eq!(snap.job_status("ext_job"), Some(Status::Failed));

    // `--json` stdout must be a single valid JSON object.
    let trimmed_stdout = stdout.trim();
    assert_eq!(
        trimmed_stdout.lines().count(),
        1,
        "expected single JSON line on stdout, got:\n{stdout}"
    );
    let parsed_json: serde_json::Value = serde_json::from_str(trimmed_stdout)
        .unwrap_or_else(|err| panic!("--json stdout corrupted ({err}):\n{stdout}"));
    assert_eq!(parsed_json["status"], "failed");

    for (surface, text) in [
        ("stdout", stdout.as_ref()),
        ("stderr", stderr.as_ref()),
        ("snapshot.json", snap_raw.as_str()),
    ] {
        assert!(
            !text.contains(master_key),
            "vault master key leaked to {surface}: {text}"
        );
        assert!(
            !text.contains(stored_secret),
            "vault secret leaked to {surface}: {text}"
        );
    }

    assert!(
        stderr.contains("ext-stderr: [REDACTED] [REDACTED]"),
        "expected redacted external adapter stderr, got:\n{stderr}"
    );
}
