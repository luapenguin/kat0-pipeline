// SPDX-License-Identifier: AGPL-3.0-only

use kat0_pipeline_protocol::limits::MAX_WORKFLOW_BYTES;

use super::*;

const SAMPLE_TOML: &str = r#"
schema_version = 1
title = "CI Pipeline"
description = "Build, test, and cleanup"
workers = 2
fail_fast = true
retry_budget = 4

[vars]
mode = "ci"

[jobs.build]
title = "Build"
stage = "Build"
is_test = false
steps = [
  { id = "compile", title = "Compile workspace", command = ["cargo", "check", "--locked"] },
]

[jobs.test]
title = "Unit tests"
stage = "Verify"
needs = ["build"]
if = "success() && vars.mode == 'ci'"
retries = { max = 2, backoff_ms = 250, exponential = true, max_backoff_ms = 1000, retry_on = ["timeout"] }
steps = [
  { id = "unit", title = "Run tests", run = "cargo test --locked", timeout_ms = 30000 },
]

[jobs.cleanup]
title = "Cleanup"
stage = "Cleanup"
is_test = false
needs = ["test"]
if = "always()"
steps = [
  { id = "clean", title = "Clean temp files", run = "echo clean" },
]
"#;

#[test]
fn parses_and_compiles_valid_toml_and_json_workflows() {
    let doc = WorkflowDoc::parse_toml(SAMPLE_TOML).unwrap();
    let compiled = doc.compile().unwrap();
    assert_eq!(compiled.workers, 2);
    assert!(compiled.fail_fast);
    assert_eq!(compiled.plan.definition().columns.len(), 3);
    assert_eq!(
        compiled.plan.topological_order(),
        &["build", "test", "cleanup"]
    );

    let json_str = serde_json::to_string(&doc).unwrap();
    let from_json = WorkflowDoc::parse_json(&json_str).unwrap();
    assert_eq!(from_json.compile().unwrap(), compiled);
}

#[test]
fn rejects_unknown_fields_bad_schema_traversal_and_ambiguous_commands() {
    assert!(WorkflowDoc::parse_toml("schema_version = 1\ntitle = 'A'\nextra = 1\n").is_err());

    let bad_version = SAMPLE_TOML.replace("schema_version = 1", "schema_version = 2");
    assert!(
        WorkflowDoc::parse_toml(&bad_version)
            .unwrap()
            .compile()
            .is_err()
    );

    let traversal = r#"
schema_version = 1
title = "Unsafe"
[jobs.a]
title = "A"
working_dir = "../etc"
steps = [{ id = "s1", title = "S1", run = "echo hi" }]
"#;
    assert!(
        WorkflowDoc::parse_toml(traversal)
            .unwrap()
            .compile()
            .is_err()
    );

    let both_cmds = r#"
schema_version = 1
title = "Ambiguous"
[jobs.a]
title = "A"
steps = [{ id = "s1", title = "S1", run = "echo hi", command = ["echo", "hi"] }]
"#;
    assert!(
        WorkflowDoc::parse_toml(both_cmds)
            .unwrap()
            .compile()
            .is_err()
    );

    assert!(WorkflowDoc::parse_toml(&" ".repeat(MAX_WORKFLOW_BYTES + 1)).is_err());
    assert_eq!(
        WorkflowDoc::format_from_extension(Some("toml")).unwrap(),
        WorkflowFormat::Toml
    );
    assert_eq!(
        WorkflowDoc::format_from_extension(Some("JSON")).unwrap(),
        WorkflowFormat::Json
    );
    assert!(WorkflowDoc::format_from_extension(Some("yaml")).is_err());
}

#[test]
fn expands_matrix_jobs_interpolates_commands_and_rewrites_downstream_needs() {
    let toml_input = r#"
schema_version = 1
title = "Matrix CI"
description = "Cross-target tests"
workers = 4

[jobs.build]
title = "Build"
stage = "Build"
is_test = false
steps = [{ id = "b", title = "Build", run = "echo build" }]

[jobs.test]
title = "Test ${{ matrix.os }} / ${{ matrix.rust }}"
stage = "Verify"
needs = ["build"]
if = "success() && matrix.os != 'skipme'"
steps = [
  { id = "run", title = "Run on ${{ matrix.os }}", run = "echo ${{ matrix.os }}-${{ matrix.rust }}", env = { TARGET = "${{ matrix.os }}" } },
]

[jobs.test.matrix]
max_parallel = 2
fail_fast = true

[jobs.test.matrix.axes]
os = ["linux", "macos"]
rust = ["1.88", "stable"]

[[jobs.test.matrix.exclude]]
os = "macos"
rust = "1.88"

[jobs.summary]
title = "Summary"
stage = "Finalize"
is_test = false
needs = ["test"]
if = "always()"
steps = [{ id = "done", title = "Done", run = "echo done" }]
"#;
    let doc = WorkflowDoc::parse_toml(toml_input).unwrap();
    let compiled = doc.compile().unwrap();
    // 1 build + 3 matrix test jobs + 1 summary = 5 jobs.
    assert_eq!(compiled.plan.topological_order().len(), 5);
    let summary_spec = compiled.plan.job("summary").unwrap();
    assert_eq!(
        summary_spec.needs,
        vec![
            "test__linux_1-88",
            "test__linux_stable",
            "test__macos_stable"
        ]
    );
    let linux_step = &compiled.jobs.get("test__linux_1-88").unwrap().steps[0];
    assert_eq!(
        linux_step.command,
        StepCommand::Shell("echo linux-1.88".into())
    );
    assert_eq!(
        linux_step.env.get("TARGET").map(String::as_str),
        Some("linux")
    );
    let linux_dag = compiled.plan.job("test__linux_1-88").unwrap();
    assert_eq!(linux_dag.matrix_group.as_deref(), Some("test"));
    assert_eq!(linux_dag.matrix_max_parallel, Some(2));
    assert_eq!(linux_dag.matrix_fail_fast, Some(true));
}

#[test]
fn compiles_builtin_and_external_adapters_and_validates_artifacts() {
    let toml_input = r#"
schema_version = 1
title = "Adapters and Artifacts"
description = "Test adapters and CAS handoff"

[adapters.custom]
path = "tools/kat0-adapter-custom"
sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
capabilities = ["exec_process"]

[jobs.build]
title = "Build"
stage = "Build"
is_test = false
steps = [
  { id = "probe", title = "Health", adapter = "http", with = { url = "http://127.0.0.1:8080/health" } },
  { id = "ext", title = "Custom", adapter = "custom", with = { mode = "fast" } },
]
[jobs.build.artifacts]
upload = [{ name = "dist-bundle", path = "dist/app.tar.gz", retention_days = 7 }]

[jobs.verify]
title = "Verify"
stage = "Verify"
needs = ["build"]
steps = [{ id = "v", title = "Check", run = "echo ok" }]
[jobs.verify.artifacts]
download = [{ from_job = "build", name = "dist-bundle", into = "in/app.tar.gz" }]
"#;
    let doc = WorkflowDoc::parse_toml(toml_input).unwrap();
    let compiled = doc.compile().unwrap();
    let build_job = compiled.jobs.get("build").unwrap();
    match &build_job.steps[0].command {
        StepCommand::Adapter { name, inputs } => {
            assert_eq!(name, "http");
            assert_eq!(inputs.get("method").map(String::as_str), Some("GET"));
            assert_eq!(inputs.get("expect_status").map(String::as_str), Some("200"));
        }
        other => panic!("expected http adapter command, got {other:?}"),
    }
    assert_eq!(build_job.artifacts.upload.len(), 1);
    assert_eq!(
        compiled
            .jobs
            .get("verify")
            .unwrap()
            .artifacts
            .download
            .len(),
        1
    );

    // External adapter shadowing a built-in name must be rejected.
    let shadow_toml = r#"
schema_version = 1
title = "Shadow"
description = "Bad"
[adapters.http]
path = "tools/fake-http"
sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
[jobs.a]
title = "A"
stage = "S"
steps = [{ id = "s", title = "S", run = "echo a" }]
"#;
    assert!(
        WorkflowDoc::parse_toml(shadow_toml)
            .unwrap()
            .compile()
            .is_err()
    );

    // Artifact download from a job not in `needs` must be rejected.
    let bad_download = r#"
schema_version = 1
title = "Bad Download"
description = "Missing needs"
[jobs.build]
title = "Build"
stage = "Build"
steps = [{ id = "b", title = "B", run = "echo b" }]
[jobs.verify]
title = "Verify"
stage = "Verify"
steps = [{ id = "v", title = "V", run = "echo v" }]
[jobs.verify.artifacts]
download = [{ from_job = "build", name = "bundle", into = "in/bundle" }]
"#;
    assert!(
        WorkflowDoc::parse_toml(bad_download)
            .unwrap()
            .compile()
            .is_err()
    );
}

#[test]
fn compiles_and_expands_dynamic_matrix_from_output_and_rejects_hostile_payloads() {
    use crate::{DagScheduler, JobOutcome, ScheduleAction, SchedulerOptions};
    use kat0_pipeline_protocol::model::{JobOrigin, Status};
    use kat0_pipeline_protocol::v3::{Event, RunState, SCHEMA_VERSION, TerminalStatus};

    let toml_input = r#"
schema_version = 1
title = "Hybrid Monorepo"
description = "Static plan -> dynamic test fan-out"

[jobs.plan]
title = "Detect Changed Crates"
stage = "Plan"
is_test = false
steps = [{ id = "scan", title = "Scan workspace", run = "echo scan" }]

[jobs.test_pkg]
title = "Test ${{ matrix.pkg }}"
stage = "Dynamic Test"
needs = ["plan"]
steps = [{ id = "run", title = "Cargo test ${{ matrix.pkg }}", run = "cargo test -p ${{ matrix.pkg }}" }]
[jobs.test_pkg.matrix]
from_output = "needs.plan.outputs.matrix"
max_parallel = 2
"#;
    let doc = WorkflowDoc::parse_toml(toml_input).unwrap();
    let compiled = doc.compile().unwrap();
    assert_eq!(compiled.jobs.len(), 1);
    assert!(compiled.jobs.contains_key("plan"));
    assert_eq!(compiled.dynamic_templates.len(), 1);

    let mut scheduler = DagScheduler::new(
        compiled.plan.clone(),
        SchedulerOptions {
            max_workers: 4,
            ..SchedulerOptions::default()
        },
    );
    let mut state = RunState::start(Event::RunStarted {
        schema_version: SCHEMA_VERSION,
        definition: compiled.plan.definition().clone(),
        workers: Some(4),
    })
    .unwrap();

    let actions = scheduler.poll();
    assert_eq!(
        actions,
        vec![ScheduleAction::Start {
            job_id: "plan".into(),
            attempt: 1,
        }]
    );
    let mut outputs = BTreeMap::new();
    let raw_payload = r#"{"include":[{"pkg":"protocol"},{"pkg":"engine"}]}"#;
    outputs.insert("matrix".into(), raw_payload.into());
    scheduler
        .record_outcome(
            "plan",
            JobOutcome {
                status: Status::Passed,
                failure_kind: None,
                outputs,
            },
        )
        .unwrap();
    state
        .apply(Event::JobStarted {
            at_ms: 1,
            job_id: "plan".into(),
            attempt: Some(1),
        })
        .unwrap();
    state
        .apply(Event::JobFinished {
            at_ms: 5,
            job_id: "plan".into(),
            status: TerminalStatus::Passed,
            kind: None,
            reason: None,
        })
        .unwrap();

    let tpl = compiled.dynamic_templates.get("test_pkg").unwrap();
    let outcome = scheduler
        .expand_from_output("plan", tpl, raw_payload)
        .unwrap();
    assert_eq!(outcome.compiled_jobs.len(), 2);
    let expected_sha = crate::sha256::hex_prefix(raw_payload.as_bytes(), 32);
    assert_eq!(outcome.payload_sha256, expected_sha);

    // Apply GraphExpanded into RunState and verify monotonic append + JobOrigin metadata.
    state.apply(outcome.event.clone()).unwrap();
    let snap = state.snapshot();
    assert_eq!(snap.definition().columns.len(), 2);
    assert_eq!(snap.definition().jobs().count(), 3);
    for job in &snap.definition().columns[1].jobs {
        assert_eq!(
            job.origin,
            JobOrigin::Dynamic {
                parent_job_id: "plan".into(),
                payload_sha256: expected_sha.clone(),
            }
        );
    }

    // Scheduler immediately dispatches the dynamically added jobs.
    let dyn_actions = scheduler.poll();
    assert_eq!(dyn_actions.len(), 2);
    for act in &dyn_actions {
        if let ScheduleAction::Start { job_id, .. } = act {
            assert!(outcome.compiled_jobs.contains_key(job_id));
            scheduler
                .record_outcome(
                    job_id,
                    JobOutcome {
                        status: Status::Passed,
                        failure_kind: None,
                        outputs: BTreeMap::new(),
                    },
                )
                .unwrap();
        } else {
            panic!("expected Start, got {act:?}");
        }
    }
    assert!(scheduler.is_complete());

    // Negative: unknown/injected command field in generator JSON must be rejected.
    let injected = r#"{"include":[{"pkg":"a"}],"run":"rm -rf /"}"#;
    assert!(scheduler.expand_from_output("plan", tpl, injected).is_err());

    // Negative: non-string row value (e.g. nested object/array) must be rejected.
    let bad_val = r#"[{"pkg":["evil"]}]"#;
    assert!(scheduler.expand_from_output("plan", tpl, bad_val).is_err());

    // Negative: static job depending on dynamic template must fail compilation.
    let bad_dep = format!(
        "{toml_input}\n[jobs.after]\ntitle = \"After\"\nstage = \"Deploy\"\nneeds = [\"test_pkg\"]\nsteps = [{{ id = \"s\", title = \"S\", run = \"echo x\" }}]\n"
    );
    assert!(
        WorkflowDoc::parse_toml(&bad_dep)
            .unwrap()
            .compile()
            .is_err()
    );

    // Negative: dynamic depth > 1 (dynamic template referencing another dynamic template).
    let depth_gt_1 = format!(
        "{toml_input}\n[jobs.second_dyn]\ntitle = \"Second\"\nstage = \"D2\"\nneeds = [\"test_pkg\"]\nsteps = [{{ id = \"s\", title = \"S\", run = \"echo x\" }}]\n[jobs.second_dyn.matrix]\nfrom_output = \"needs.test_pkg.outputs.more\"\n"
    );
    assert!(
        WorkflowDoc::parse_toml(&depth_gt_1)
            .unwrap()
            .compile()
            .is_err()
    );

    // Negative: exceeding MAX_DYNAMIC_EXPANSIONS_PER_RUN is rejected.
    let mut sched2 = DagScheduler::new(compiled.plan.clone(), SchedulerOptions::default());
    let _ = sched2.poll();
    sched2
        .record_outcome(
            "plan",
            JobOutcome {
                status: Status::Passed,
                failure_kind: None,
                outputs: BTreeMap::new(),
            },
        )
        .unwrap();
    for i in 0..kat0_pipeline_protocol::limits::MAX_DYNAMIC_EXPANSIONS_PER_RUN {
        let p = format!(r#"[{{"pkg":"p{i}"}}]"#);
        assert!(sched2.expand_from_output("plan", tpl, &p).is_ok());
    }
    let overflow = r#"[{"pkg":"overflow"}]"#;
    assert!(sched2.expand_from_output("plan", tpl, overflow).is_err());
}

#[test]
fn check_portability_flags_native_os_shell_constructs_and_allows_sandboxed_or_argv_steps() {
    let toml_input = r#"
schema_version = 1
title = "Portability Audit"

[jobs.portable]
title = "Portable"
stage = "Build"
steps = [
  { id = "s1", title = "Direct argv", command = ["cargo", "test", "--locked"] },
  { id = "s2", title = "Portable output", command = ["kat0-pipeline", "output", "set", "target", "staging"] },
]

[jobs.non_portable]
title = "Non-portable"
stage = "Build"
steps = [
  { id = "out", title = "Shell output", run = 'echo target=staging >> "$KAT0_PIPELINE_OUTPUT"' },
  { id = "posix", title = "POSIX if", run = "if [ -f a ]; then touch b; fi" },
  { id = "win", title = "Windows if", run = "if exist a (type nul > b)" },
  { id = "sh_bin", title = "Shell binary", command = ["sh", "-c", "echo hi"] },
]

[jobs.hermetic]
title = "Sandboxed Linux"
stage = "Verify"
[jobs.hermetic.sandbox]
backend = "podman"
image = "docker.io/library/alpine:3.21"
steps = [
  { id = "ok", title = "POSIX inside container", run = 'printf "a=1\n" >> "$KAT0_PIPELINE_OUTPUT"' },
]
"#;
    // Move `steps` before `[jobs.hermetic.sandbox]` for valid TOML table nesting.
    let fixed_toml = toml_input.replace(
        "[jobs.hermetic.sandbox]\nbackend = \"podman\"\nimage = \"docker.io/library/alpine:3.21\"\nsteps = [\n  { id = \"ok\", title = \"POSIX inside container\", run = 'printf \"a=1\\n\" >> \"$KAT0_PIPELINE_OUTPUT\"' },\n]",
        "steps = [\n  { id = \"ok\", title = \"POSIX inside container\", run = 'printf \"a=1\\n\" >> \"$KAT0_PIPELINE_OUTPUT\"' },\n]\n[jobs.hermetic.sandbox]\nbackend = \"podman\"\nimage = \"docker.io/library/alpine:3.21\"",
    );
    let compiled = WorkflowDoc::parse_toml(&fixed_toml)
        .unwrap()
        .compile()
        .unwrap();
    let issues = compiled.check_portability();
    assert_eq!(issues.len(), 4);
    assert!(issues.iter().all(|i| i.job_id == "non_portable"));
    assert!(
        issues
            .iter()
            .any(|i| i.step_id == "out" && i.code == "output_shell_redirection")
    );
    assert!(
        issues
            .iter()
            .any(|i| i.step_id == "posix" && i.code == "posix_shell_construct")
    );
    assert!(
        issues
            .iter()
            .any(|i| i.step_id == "win" && i.code == "windows_shell_construct")
    );
    assert!(
        issues
            .iter()
            .any(|i| i.step_id == "sh_bin" && i.code == "shell_binary_invocation")
    );

    // validate_output_entry rejects injection newlines/NUL and invalid keys.
    assert!(validate_output_entry("matrix", r#"{"include":[{"pkg":"a"}]}"#).is_ok());
    assert!(validate_output_entry("", "v").is_err());
    assert!(validate_output_entry("bad key", "v").is_err());
    assert!(validate_output_entry("k", "line1\nforged=1").is_err());
    assert!(validate_output_entry("k", "line1\r\nforged=1").is_err());
    assert!(validate_output_entry("k", "nul\0byte").is_err());
}
