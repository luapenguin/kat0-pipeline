// SPDX-License-Identifier: AGPL-3.0-only

use super::*;

#[test]
fn resolves_reusable_workflow_with_typed_inputs_explicit_secrets_and_lockfile() {
    let callee_toml = r#"
schema_version = 1
title = "Reusable Build"
secrets = ["DEPLOY_TOKEN"]

[inputs.target]
type = "enum"
values = ["debug", "release"]
default = "debug"

[inputs.retries]
type = "int"
required = true

[jobs.compile]
title = "Compile ${{ inputs.target }}"
is_test = false
steps = [
  { id = "build", title = "Build (${{ inputs.target }})", run = "echo ${{ inputs.target }}-${{ inputs.retries }}" },
]

[jobs.verify]
title = "Verify ${{ inputs.target }}"
needs = ["compile"]
steps = [
  { id = "check", title = "Verify", run = "echo ok" },
]
"#;

    let root_toml = r#"
schema_version = 1
title = "Root Pipeline"

[jobs.build_rel]
title = "Build Release"
uses = "./workflows/build.toml"
secrets = ["DEPLOY_TOKEN"]
with = { target = "release", retries = "2" }

[jobs.publish]
title = "Publish"
needs = ["build_rel"]
steps = [
  { id = "pub", title = "Publish", run = "echo published" },
]
"#;

    let mut source = MemoryWorkflowSource::default();
    source.insert("workflows/build.toml", callee_toml);

    let digest = sha256::hex_prefix(callee_toml.as_bytes(), 32);
    let mut lockfile = WorkflowLockfile::new();
    lockfile.workflows.insert(
        "workflows/build.toml".into(),
        WorkflowLockEntry { sha256: digest },
    );

    let root = WorkflowDoc::parse_toml(root_toml).unwrap();
    let resolved = resolve_workflow(&root, "kat0-pipeline.toml", &source, Some(&lockfile)).unwrap();
    let compiled = resolved.compile().unwrap();

    assert_eq!(
        compiled.plan.topological_order(),
        &["build_rel__compile", "build_rel__verify", "publish"]
    );
    assert_eq!(
        compiled.plan.job("publish").unwrap().needs,
        vec!["build_rel__verify"]
    );
    assert_eq!(
        compiled.jobs["build_rel__compile"].steps[0].command,
        crate::StepCommand::Shell("echo release-2".into())
    );

    // Tampered lockfile SHA-256 must fail closed.
    let mut bad_lock = lockfile.clone();
    bad_lock
        .workflows
        .get_mut("workflows/build.toml")
        .unwrap()
        .sha256 = "0".repeat(64);
    assert!(resolve_workflow(&root, "kat0-pipeline.toml", &source, Some(&bad_lock)).is_err());

    // Missing explicit secret passing must be rejected (no implicit inheritance).
    let no_secret_root =
        WorkflowDoc::parse_toml(&root_toml.replace(r#"secrets = ["DEPLOY_TOKEN"]"#, "")).unwrap();
    assert!(
        resolve_workflow(
            &no_secret_root,
            "kat0-pipeline.toml",
            &source,
            Some(&lockfile)
        )
        .is_err()
    );
}

#[test]
fn rejects_traversal_cycles_and_excessive_include_depth() {
    assert!(normalize_workflow_ref("", "../outside.toml").is_err());
    assert!(normalize_workflow_ref("workflows", "../../outside.toml").is_err());
    assert!(normalize_workflow_ref("", "/etc/passwd").is_err());
    assert!(normalize_workflow_ref("", "https://evil.example/wf.toml").is_err());
    assert_eq!(
        normalize_workflow_ref("workflows/sub", "../shared.toml").unwrap(),
        "workflows/shared.toml"
    );

    // Direct cycle: a.toml -> b.toml -> a.toml.
    let a_toml = r#"
schema_version = 1
title = "A"
[jobs.call_b]
title = "Call B"
uses = "./b.toml"
"#;
    let b_toml = r#"
schema_version = 1
title = "B"
[jobs.call_a]
title = "Call A"
uses = "./a.toml"
"#;
    let mut source = MemoryWorkflowSource::default();
    source.insert("a.toml", a_toml);
    source.insert("b.toml", b_toml);
    let root_a = WorkflowDoc::parse_toml(a_toml).unwrap();
    let err = resolve_workflow(&root_a, "a.toml", &source, None).unwrap_err();
    assert!(err.to_string().contains("cycle"));

    // Depth > MAX_WORKFLOW_INCLUDE_DEPTH must fail.
    let mut deep_src = MemoryWorkflowSource::default();
    for i in 0..=MAX_WORKFLOW_INCLUDE_DEPTH + 1 {
        let next = i + 1;
        let body = if i <= MAX_WORKFLOW_INCLUDE_DEPTH {
            format!(
                "schema_version = 1\ntitle = \"L{i}\"\n[jobs.j]\ntitle = \"J\"\nuses = \"./l{next}.toml\"\n"
            )
        } else {
            "schema_version = 1\ntitle = \"Leaf\"\n[jobs.j]\ntitle = \"J\"\nsteps = [{ id = \"s\", title = \"S\", run = \"echo hi\" }]\n".to_owned()
        };
        deep_src.insert(format!("l{i}.toml"), body);
    }
    let deep_root = WorkflowDoc::parse_toml(&deep_src.load("l0.toml").unwrap()).unwrap();
    assert!(resolve_workflow(&deep_root, "l0.toml", &deep_src, None).is_err());
}

#[test]
fn resolves_dynamic_reusable_child_workflow_with_sha256_lockfile_and_enforces_depth_1() {
    let root_toml = r#"
schema_version = 1
title = "Dynamic Reusable Root"

[jobs.plan]
title = "Plan"
stage = "Plan"
steps = [{ id = "p", title = "Plan", run = "echo plan" }]

[jobs.child_dyn]
title = "Child ${{ matrix.pkg }}"
stage = "Dynamic"
needs = ["plan"]
uses = "./workflows/pkg_check.toml"
[jobs.child_dyn.matrix]
from_output = "needs.plan.outputs.pkgs"
[jobs.child_dyn.with]
mode = "strict"
"#;

    let child_toml = r#"
schema_version = 1
title = "Package Check"

[inputs.mode]
type = "string"
required = true

[jobs.lint]
title = "Lint ${{ matrix.pkg }} (${{ inputs.mode }})"
stage = "Check"
steps = [{ id = "l", title = "Lint", run = "echo lint-${{ matrix.pkg }}-${{ inputs.mode }}" }]
"#;

    let mut source = MemoryWorkflowSource::default();
    source.insert("workflows/pkg_check.toml", child_toml);
    let digest = sha256::hex_prefix(child_toml.as_bytes(), 32);
    let mut lockfile = WorkflowLockfile::new();
    lockfile.workflows.insert(
        "workflows/pkg_check.toml".into(),
        WorkflowLockEntry { sha256: digest },
    );

    let root = WorkflowDoc::parse_toml(root_toml).unwrap();
    let resolved = resolve_workflow(&root, "kat0-pipeline.toml", &source, Some(&lockfile)).unwrap();
    let compiled = resolved.compile().unwrap();
    assert_eq!(compiled.jobs.len(), 1);
    let tpl = compiled.dynamic_templates.get("child_dyn__lint").unwrap();
    assert_eq!(tpl.source_job_id, "plan");
    assert_eq!(tpl.output_key, "pkgs");

    let batch = tpl
        .expand_payload(r#"[{"pkg":"core"},{"pkg":"cli"}]"#)
        .unwrap();
    assert_eq!(batch.compiled_jobs.len(), 2);
    assert!(
        batch.compiled_jobs.values().any(
            |j| j.steps[0].command == crate::StepCommand::Shell("echo lint-core-strict".into())
        )
    );

    // Tampered child workflow SHA-256 in lockfile must fail closed.
    let mut bad_lock = lockfile.clone();
    bad_lock
        .workflows
        .get_mut("workflows/pkg_check.toml")
        .unwrap()
        .sha256 = "f".repeat(64);
    assert!(resolve_workflow(&root, "kat0-pipeline.toml", &source, Some(&bad_lock)).is_err());

    // Nested matrix inside dynamic child workflow must be rejected (depth > 1).
    let nested_matrix_child = r#"
schema_version = 1
title = "Nested Matrix"
[inputs.mode]
type = "string"
required = true
[jobs.lint]
title = "Lint"
[jobs.lint.matrix]
os = ["linux"]
steps = [{ id = "l", title = "L", run = "echo x" }]
"#;
    let mut bad_source = MemoryWorkflowSource::default();
    bad_source.insert("workflows/pkg_check.toml", nested_matrix_child);
    let mut nested_lock = WorkflowLockfile::new();
    nested_lock.workflows.insert(
        "workflows/pkg_check.toml".into(),
        WorkflowLockEntry {
            sha256: sha256::hex_prefix(nested_matrix_child.as_bytes(), 32),
        },
    );
    assert!(
        resolve_workflow(&root, "kat0-pipeline.toml", &bad_source, Some(&nested_lock)).is_err()
    );
}
