// SPDX-License-Identifier: AGPL-3.0-only

use kat0_pipeline_protocol::limits::{
    MAX_CI_ACTION_PIN_OVERRIDES, MAX_CI_BRANCH_BYTES, MAX_CI_CONCURRENCY_GROUP_BYTES,
    MAX_CI_PR_TYPES, MAX_CI_TAG_BYTES, MAX_CI_TRIGGER_BRANCHES, MAX_CI_TRIGGER_TAGS,
    MAX_RELEASE_CROSS_APT_PACKAGES, MAX_RELEASE_TARGETS,
};

use super::*;

fn minimal_workflow_toml(extra_sections: &str) -> String {
    format!(
        r#"
schema_version = 1
title = "Demo Pipeline"

{extra_sections}

[jobs.verify]
title = "Verify"
steps = [{{ id = "s1", title = "Step", command = ["echo", "ok"] }}]
"#
    )
}

#[test]
fn all_init_templates_parse_and_compile_cleanly() {
    for template in InitTemplate::ALL {
        let rendered = render_init_template(template);
        let doc = WorkflowDoc::parse_toml(&rendered)
            .unwrap_or_else(|err| panic!("template {} failed parse: {err}", template.as_str()));
        let compiled = doc
            .compile()
            .unwrap_or_else(|err| panic!("template {} failed compile: {err}", template.as_str()));
        assert!(!compiled.jobs.is_empty());
        assert_eq!(InitTemplate::parse(template.as_str()).unwrap(), template);
    }
    assert!(InitTemplate::parse("nonexistent").is_err());
}

#[test]
fn exports_deterministic_github_and_gitlab_wrappers_single_and_sharded() {
    let doc = WorkflowDoc::parse_toml(&render_init_template(InitTemplate::Rust)).unwrap();

    let single = CiExportOptions::new("kat0-pipeline.toml", "0.9.0");
    let gh_a = export_ci_yaml(&doc, CiProvider::Github, &single).unwrap();
    let gh_b = export_ci_yaml(&doc, CiProvider::Github, &single).unwrap();
    assert_eq!(gh_a, gh_b);
    assert!(gh_a.starts_with(GENERATED_CI_HEADER));
    assert!(gh_a.contains("SHA256SUMS.txt"));
    assert!(gh_a.contains("kat0-report/index.html"));
    assert!(gh_a.contains("kat0-report/junit.xml"));

    let mut sharded = CiExportOptions::new("kat0-pipeline.toml", "0.9.0");
    sharded.shards = 3;
    sharded.shard_strategy = ShardStrategy::DurationWeighted;
    sharded.binary_sha256 = Some("a".repeat(64));

    let gh_sharded = export_ci_yaml(&doc, CiProvider::Github, &sharded).unwrap();
    assert!(gh_sharded.contains("shard: [1, 2, 3]"));
    assert!(gh_sharded.contains("--shard-strategy \"duration\""));
    assert!(gh_sharded.contains("kat0-pipeline merge"));
    assert!(gh_sharded.contains(&"a".repeat(64)));

    let gl_sharded = export_ci_yaml(&doc, CiProvider::Gitlab, &sharded).unwrap();
    assert!(gl_sharded.starts_with(GENERATED_CI_HEADER));
    assert!(gl_sharded.contains("parallel: 3"));
    assert!(gl_sharded.contains("kat0_merge:"));
    assert!(gl_sharded.contains("junit: kat0-report/junit.xml"));
}

#[test]
fn rejects_hostile_paths_versions_digests_and_shards() {
    let doc = WorkflowDoc::parse_toml(&render_init_template(InitTemplate::Rust)).unwrap();

    let mut bad_path = CiExportOptions::new("../evil.toml", "0.9.0");
    assert!(export_ci_yaml(&doc, CiProvider::Github, &bad_path).is_err());

    bad_path.workflow_path = "a.toml; rm -rf /".into();
    assert!(export_ci_yaml(&doc, CiProvider::Github, &bad_path).is_err());

    let mut bad_shards = CiExportOptions::new("kat0-pipeline.toml", "0.9.0");
    bad_shards.shards = 0;
    assert!(export_ci_yaml(&doc, CiProvider::Github, &bad_shards).is_err());
    bad_shards.shards = MAX_SHARDS + 1;
    assert!(export_ci_yaml(&doc, CiProvider::Github, &bad_shards).is_err());

    let mut bad_ver = CiExportOptions::new("kat0-pipeline.toml", "0.9.0\nEvil");
    assert!(export_ci_yaml(&doc, CiProvider::Gitlab, &bad_ver).is_err());
    bad_ver.kat0_version = "0.9.0".into();
    bad_ver.binary_sha256 = Some("not-hex".into());
    assert!(export_ci_yaml(&doc, CiProvider::Gitlab, &bad_ver).is_err());

    let mut empty_os = CiExportOptions::new("kat0-pipeline.toml", "0.16.0");
    empty_os.target_os.clear();
    assert!(export_ci_yaml(&doc, CiProvider::Github, &empty_os).is_err());

    let mut dup_os = CiExportOptions::new("kat0-pipeline.toml", "0.16.0");
    dup_os.target_os = vec![CiTargetOs::Linux, CiTargetOs::Linux];
    assert!(export_ci_yaml(&doc, CiProvider::Github, &dup_os).is_err());

    let mut multi_sha = CiExportOptions::new("kat0-pipeline.toml", "0.16.0");
    multi_sha.target_os = vec![CiTargetOs::Linux, CiTargetOs::Windows];
    multi_sha.binary_sha256 = Some("a".repeat(64));
    let err = export_ci_yaml(&doc, CiProvider::Github, &multi_sha).unwrap_err();
    assert!(err.to_string().contains("SHA256SUMS.txt"));
}

#[test]
fn exports_multi_os_github_and_gitlab_wrappers_with_native_sha256_and_portability_check() {
    for os in CiTargetOs::ALL {
        assert_eq!(CiTargetOs::parse(os.as_str()).unwrap(), os);
    }
    assert_eq!(CiTargetOs::parse("darwin").unwrap(), CiTargetOs::Macos);
    assert!(CiTargetOs::parse("freebsd").is_err());

    let doc = WorkflowDoc::parse_toml(&render_init_template(InitTemplate::Rust)).unwrap();

    let mut opts = CiExportOptions::new("kat0-pipeline.toml", "0.16.0");
    opts.target_os = vec![CiTargetOs::Linux, CiTargetOs::Windows, CiTargetOs::Macos];
    opts.check_portable = true;

    let gh = export_ci_yaml(&doc, CiProvider::Github, &opts).unwrap();
    assert!(gh.contains("os: [ubuntu-latest, windows-latest, macos-latest]"));
    assert!(gh.contains("runs-on: ${{ matrix.os }}"));
    assert!(gh.contains("if: runner.os == 'Linux'"));
    assert!(gh.contains("if: runner.os == 'macOS'"));
    assert!(gh.contains("if: runner.os == 'Windows'"));
    assert!(gh.contains("sha256sum -c -"));
    assert!(gh.contains("shasum -a 256 -c -"));
    assert!(gh.contains("Get-FileHash -Path $archivePath -Algorithm SHA256"));
    assert!(gh.contains("x86_64-pc-windows-msvc"));
    assert!(gh.contains("aarch64-apple-darwin"));
    assert!(gh.contains("kat0-pipeline check --strict-portable \"${KAT0_WORKFLOW}\""));
    assert!(gh.contains("kat0-pipeline check --strict-portable $env:KAT0_WORKFLOW"));
    assert!(gh.contains("name: kat0-pipeline-report-${{ matrix.os }}"));

    // Sharded multi-OS GitHub wrapper isolates shard artifacts per OS.
    opts.shards = 2;
    let gh_sharded = export_ci_yaml(&doc, CiProvider::Github, &opts).unwrap();
    assert!(gh_sharded.contains("name: kat0-shard-${{ matrix.os }}-${{ matrix.shard }}"));
    assert!(gh_sharded.contains("pattern: kat0-shard-${{ matrix.os }}-*"));

    // Multi-OS GitLab wrapper generates per-OS templates and jobs.
    let gl = export_ci_yaml(&doc, CiProvider::Gitlab, &opts).unwrap();
    assert!(gl.contains(".kat0_install_linux:"));
    assert!(gl.contains(".kat0_install_macos:"));
    assert!(gl.contains(".kat0_install_windows:"));
    assert!(gl.contains("kat0_shard_linux:"));
    assert!(gl.contains("kat0_shard_macos:"));
    assert!(gl.contains("kat0_shard_windows:"));
    assert!(gl.contains("kat0_merge_windows:"));
    assert!(gl.contains("Get-FileHash -Path $archivePath -Algorithm SHA256"));
    assert!(gl.contains("shasum -a 256 -c -"));

    // Single-OS Windows with pinned SHA-256 is accepted.
    let mut win_only = CiExportOptions::new("kat0-pipeline.toml", "0.16.0");
    win_only.target_os = vec![CiTargetOs::Windows];
    win_only.binary_sha256 = Some("b".repeat(64));
    let gh_win = export_ci_yaml(&doc, CiProvider::Github, &win_only).unwrap();
    assert!(gh_win.contains("runs-on: windows-latest"));
    assert!(gh_win.contains("$env:KAT0_SHA256"));
    assert!(!gh_win.contains("if: runner.os =="));
}

#[test]
fn auto_propagates_strict_digests_for_pinned_sandbox_and_service_workflows() {
    let digest = format!("sha256:{}", "c".repeat(64));
    let sandbox_toml = format!(
        r#"
schema_version = 1
title = "Pinned Sandbox"

[sandbox]
backend = "podman"
image = "docker.io/library/alpine:3.21"
image_digest = "{digest}"

[jobs.verify]
title = "Verify"
steps = [{{ id = "s1", title = "Step", command = ["echo", "ok"] }}]
"#
    );
    let sandbox_doc = WorkflowDoc::parse_toml(&sandbox_toml).unwrap();
    assert!(workflow_has_pinned_digests(&sandbox_doc));

    let opts = CiExportOptions::new("kat0-pipeline.toml", "0.16.0");
    let gh = export_ci_yaml(&sandbox_doc, CiProvider::Github, &opts).unwrap();
    assert!(gh.contains("--strict-digests"));
    let gl = export_ci_yaml(&sandbox_doc, CiProvider::Gitlab, &opts).unwrap();
    assert!(gl.contains("--strict-digests"));

    // Pinned service container digest also triggers --strict-digests automatically.
    let svc_toml = format!(
        r#"
schema_version = 1
title = "Pinned Service"

[jobs.db_test]
title = "DB Test"
steps = [{{ id = "s1", title = "Step", command = ["echo", "ok"] }}]

[jobs.db_test.services.redis]
image = "docker.io/library/redis:7-alpine"
image_digest = "{digest}"
ports = [6379]
"#
    );
    let svc_doc = WorkflowDoc::parse_toml(&svc_toml).unwrap();
    assert!(workflow_has_pinned_digests(&svc_doc));
    let gh_svc = export_ci_yaml(&svc_doc, CiProvider::Github, &opts).unwrap();
    assert!(gh_svc.contains("--strict-digests"));

    // Unpinned workflow does not emit --strict-digests unless explicitly requested.
    let plain_doc = WorkflowDoc::parse_toml(&render_init_template(InitTemplate::Rust)).unwrap();
    assert!(!workflow_has_pinned_digests(&plain_doc));
    let gh_plain = export_ci_yaml(&plain_doc, CiProvider::Github, &opts).unwrap();
    assert!(!gh_plain.contains("--strict-digests"));

    let mut forced = opts;
    forced.strict_digests = true;
    let gh_forced = export_ci_yaml(&plain_doc, CiProvider::Github, &forced).unwrap();
    assert!(gh_forced.contains("--strict-digests"));
}

#[test]
fn preserves_exact_legacy_github_header_when_ci_section_omitted_or_empty() {
    let opts = CiExportOptions::new("kat0-pipeline.toml", "0.17.1");
    let expected_header = "\
name: \"Demo Pipeline\"

on:
  push:
    branches: [main, development]
  pull_request:
  workflow_dispatch:

permissions:
  contents: read
";

    let base_doc = WorkflowDoc::parse_toml(&minimal_workflow_toml("")).unwrap();
    let base_yaml = export_ci_yaml(&base_doc, CiProvider::Github, &opts).unwrap();
    assert!(base_yaml.contains(expected_header), "yaml:\n{base_yaml}");
    assert!(!base_yaml.contains("\nconcurrency:\n"));

    // Empty `[ci.github]` also preserves legacy triggers and omits concurrency.
    let empty_gh_doc = WorkflowDoc::parse_toml(&minimal_workflow_toml("[ci.github]")).unwrap();
    let empty_gh_yaml = export_ci_yaml(&empty_gh_doc, CiProvider::Github, &opts).unwrap();
    assert_eq!(base_yaml, empty_gh_yaml);
}

#[test]
fn renders_custom_github_triggers_individually_and_with_branches_and_pr_types() {
    let opts = CiExportOptions::new("kat0-pipeline.toml", "0.17.1");

    // 1. PR-gated + manual dispatch with push disabled, custom branches/types, and concurrency.
    let pr_only_toml = minimal_workflow_toml(
        r#"
[ci.github.triggers]
push = false
workflow_dispatch = true

[ci.github.triggers.pull_request]
branches = ["trunk", "release/*"]
types = ["opened", "synchronize", "reopened", "ready_for_review"]

[ci.github.concurrency]
group = "${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}"
cancel_in_progress = true
"#,
    );
    let doc = WorkflowDoc::parse_toml(&pr_only_toml).unwrap();
    let yaml_a = export_ci_yaml(&doc, CiProvider::Github, &opts).unwrap();
    let yaml_b = export_ci_yaml(&doc, CiProvider::Github, &opts).unwrap();
    assert_eq!(yaml_a, yaml_b, "YAML export must be deterministic");

    let expected_block = "\
name: \"Demo Pipeline\"

on:
  pull_request:
    branches: [trunk, \"release/*\"]
    types: [opened, synchronize, reopened, ready_for_review]
  workflow_dispatch:

concurrency:
  group: \"${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}\"
  cancel-in-progress: true

permissions:
  contents: read
";
    assert!(yaml_a.contains(expected_block), "yaml:\n{yaml_a}");
    assert!(!yaml_a.contains("  push:\n"));

    // 2. Push-only without branch filter matches all branches (no hardcoded branch names).
    let push_all = WorkflowDoc::parse_toml(&minimal_workflow_toml(
        r#"
[ci.github.triggers]
push = true
"#,
    ))
    .unwrap();
    let yaml_push_all = export_ci_yaml(&push_all, CiProvider::Github, &opts).unwrap();
    assert!(
        yaml_push_all.contains("\non:\n  push:\n\npermissions:\n"),
        "yaml:\n{yaml_push_all}"
    );

    // 3. Push with custom branches (including special YAML tokens safely quoted).
    let push_custom = WorkflowDoc::parse_toml(&minimal_workflow_toml(
        r#"
[ci.github.triggers.push]
enabled = true
branches = ["stable", "v[0-9]*", "!docs/**", "true", "1.0"]
"#,
    ))
    .unwrap();
    let yaml_push_custom = export_ci_yaml(&push_custom, CiProvider::Github, &opts).unwrap();
    assert!(
        yaml_push_custom.contains(
            "\non:\n  push:\n    branches: [stable, \"v[0-9]*\", \"!docs/**\", \"true\", \"1.0\"]\n\npermissions:\n"
        ),
        "yaml:\n{yaml_push_custom}"
    );

    // 4. workflow_dispatch only (table syntax) + disabled push table retaining branches.
    let dispatch_only = WorkflowDoc::parse_toml(&minimal_workflow_toml(
        r#"
[ci.github.triggers.push]
enabled = false
branches = ["main"]

[ci.github.triggers.pull_request]
enabled = false
branches = ["main"]
types = ["opened"]

[ci.github.triggers.workflow_dispatch]
enabled = true
"#,
    ))
    .unwrap();
    let yaml_dispatch = export_ci_yaml(&dispatch_only, CiProvider::Github, &opts).unwrap();
    assert!(
        yaml_dispatch.contains("\non:\n  workflow_dispatch:\n\npermissions:\n"),
        "yaml:\n{yaml_dispatch}"
    );

    // 5. Concurrency alone with default group (omitting `group`) and explicit `enabled = true`.
    let conc_default_group = WorkflowDoc::parse_toml(&minimal_workflow_toml(
        r#"
[ci.github.concurrency]
enabled = true
cancel_in_progress = true
"#,
    ))
    .unwrap();
    let yaml_conc_default = export_ci_yaml(&conc_default_group, CiProvider::Github, &opts).unwrap();
    assert!(
        yaml_conc_default.contains(
            "\non:\n  push:\n    branches: [main, development]\n  pull_request:\n  workflow_dispatch:\n\nconcurrency:\n  group: \"${{ github.workflow }}-${{ github.ref }}\"\n  cancel-in-progress: true\n\npermissions:\n"
        ),
        "yaml:\n{yaml_conc_default}"
    );

    // 6. Concurrency with `enabled = false` omits the `concurrency:` block completely.
    let conc_disabled = WorkflowDoc::parse_toml(&minimal_workflow_toml(
        r#"
[ci.github.concurrency]
enabled = false
group = "ci-${{ github.ref }}"
cancel_in_progress = true
"#,
    ))
    .unwrap();
    let yaml_conc_disabled = export_ci_yaml(&conc_disabled, CiProvider::Github, &opts).unwrap();
    assert!(!yaml_conc_disabled.contains("\nconcurrency:\n"));

    // 7. Inline-table trigger syntax + kebab-case `cancel-in-progress` alias.
    let inline_tbl = WorkflowDoc::parse_toml(&minimal_workflow_toml(
        r#"
[ci.github.triggers]
push = false
pull_request = { branches = ["main"], types = ["opened", "synchronize", "reopened"] }
workflow_dispatch = true

[ci.github.concurrency]
cancel-in-progress = false
"#,
    ))
    .unwrap();
    let yaml_inline = export_ci_yaml(&inline_tbl, CiProvider::Github, &opts).unwrap();
    assert!(
        yaml_inline.contains(
            "\non:\n  pull_request:\n    branches: [main]\n    types: [opened, synchronize, reopened]\n  workflow_dispatch:\n\nconcurrency:\n  group: \"${{ github.workflow }}-${{ github.ref }}\"\n  cancel-in-progress: false\n\npermissions:\n"
        ),
        "yaml:\n{yaml_inline}"
    );
}

#[test]
fn supports_json_workflow_round_trip_for_ci_github_config() {
    let toml_src = minimal_workflow_toml(
        r#"
[ci.github.triggers]
workflow_dispatch = true

[ci.github.triggers.push]
branches = ["prod"]

[ci.github.triggers.pull_request]
branches = ["prod"]
types = ["opened", "synchronize"]

[ci.github.concurrency]
group = "${{ github.workflow }}-${{ github.ref }}"
cancel_in_progress = true
"#,
    );
    let doc = WorkflowDoc::parse_toml(&toml_src).unwrap();
    let json = serde_json::to_string(&doc).unwrap();
    let parsed_json = WorkflowDoc::parse_json(&json).unwrap();
    assert_eq!(doc, parsed_json);

    let opts = CiExportOptions::new("kat0-pipeline.json", "0.17.1");
    assert_eq!(
        export_ci_yaml(&doc, CiProvider::Github, &opts).unwrap(),
        export_ci_yaml(&parsed_json, CiProvider::Github, &opts).unwrap()
    );
}

#[test]
fn rejects_invalid_github_triggers_and_concurrency_configurations() {
    let opts = CiExportOptions::new("kat0-pipeline.toml", "0.17.1");

    let invalid_cases = [
        // Empty triggers table -> zero events enabled.
        "[ci.github.triggers]",
        // Explicitly all disabled.
        r#"
[ci.github.triggers]
push = false
pull_request = false
workflow_dispatch = false
"#,
        // Push disabled alone leaves zero triggers enabled.
        r#"
[ci.github.triggers]
push = false
"#,
        // Empty branch name.
        r#"
[ci.github.triggers.push]
branches = [""]
"#,
        // Surrounding whitespace in branch name.
        r#"
[ci.github.triggers.push]
branches = [" main "]
"#,
        // Control character / newline injection in branch name.
        r#"
[ci.github.triggers.push]
branches = ["main\n  evil: true"]
"#,
        // Duplicate branch filter.
        r#"
[ci.github.triggers.push]
branches = ["main", "main"]
"#,
        // Invalid pull_request activity type.
        r#"
[ci.github.triggers.pull_request]
types = ["opened", "not_a_real_event"]
"#,
        // Duplicate pull_request activity type.
        r#"
[ci.github.triggers.pull_request]
types = ["opened", "opened"]
"#,
        // Invalid branch inside disabled trigger is still rejected.
        r#"
[ci.github.triggers]
workflow_dispatch = true

[ci.github.triggers.push]
enabled = false
branches = ["bad\nbranch"]
"#,
        // Empty concurrency group.
        r#"
[ci.github.concurrency]
group = "   "
cancel_in_progress = true
"#,
        // Newline injection in concurrency group.
        r#"
[ci.github.concurrency]
group = "ci\npermissions: write-all"
"#,
        // Leading/trailing whitespace in concurrency group.
        r#"
[ci.github.concurrency]
group = " ci-group "
"#,
        // Invalid group is still rejected even when concurrency is disabled.
        r#"
[ci.github.concurrency]
enabled = false
group = "bad\ngroup"
"#,
    ];

    for (idx, snippet) in invalid_cases.iter().enumerate() {
        let doc = WorkflowDoc::parse_toml(&minimal_workflow_toml(snippet))
            .unwrap_or_else(|err| panic!("case {idx} should parse before validation: {err}"));
        assert!(
            export_ci_yaml(&doc, CiProvider::Github, &opts).is_err(),
            "case {idx} should fail export_ci_yaml:\n{snippet}"
        );
        assert!(
            doc.compile().is_err(),
            "case {idx} should fail WorkflowDoc::compile:\n{snippet}"
        );
    }

    // Unknown fields are rejected at deserialization time (`deny_unknown_fields`).
    let unknown_field_cases = [
        "[ci]\nunknown = true",
        "[ci.github]\nunknown = true",
        "[ci.github.triggers]\nschedule = true",
        "[ci.github.triggers.push]\npaths = [\"src/**\"]",
        "[ci.github.triggers.pull_request]\nunknown = 1",
        "[ci.github.triggers.workflow_dispatch]\ninputs = \"bad\"",
        "[ci.github.concurrency]\ngroup = \"g\"\nextra = true",
    ];
    for snippet in unknown_field_cases {
        assert!(
            WorkflowDoc::parse_toml(&minimal_workflow_toml(snippet)).is_err(),
            "unknown field snippet should fail parse:\n{snippet}"
        );
    }

    // Structural quota boundaries from protocol::limits.
    let too_many_branches: Vec<String> = (0..=MAX_CI_TRIGGER_BRANCHES)
        .map(|i| format!("\"b{i}\""))
        .collect();
    let over_branch_count = WorkflowDoc::parse_toml(&minimal_workflow_toml(&format!(
        "[ci.github.triggers.push]\nbranches = [{}]",
        too_many_branches.join(", ")
    )))
    .unwrap();
    assert!(export_ci_yaml(&over_branch_count, CiProvider::Github, &opts).is_err());

    let long_branch = "a".repeat(MAX_CI_BRANCH_BYTES + 1);
    let over_branch_len = WorkflowDoc::parse_toml(&minimal_workflow_toml(&format!(
        "[ci.github.triggers.push]\nbranches = [\"{long_branch}\"]"
    )))
    .unwrap();
    assert!(export_ci_yaml(&over_branch_len, CiProvider::Github, &opts).is_err());

    let too_many_types: Vec<&str> =
        std::iter::repeat_n("\"opened\"", MAX_CI_PR_TYPES + 1).collect();
    let over_types = WorkflowDoc::parse_toml(&minimal_workflow_toml(&format!(
        "[ci.github.triggers.pull_request]\ntypes = [{}]",
        too_many_types.join(", ")
    )))
    .unwrap();
    assert!(export_ci_yaml(&over_types, CiProvider::Github, &opts).is_err());

    let long_group = "g".repeat(MAX_CI_CONCURRENCY_GROUP_BYTES + 1);
    let over_group_len = WorkflowDoc::parse_toml(&minimal_workflow_toml(&format!(
        "[ci.github.concurrency]\ngroup = \"{long_group}\""
    )))
    .unwrap();
    assert!(export_ci_yaml(&over_group_len, CiProvider::Github, &opts).is_err());
}

#[test]
fn custom_github_ci_config_does_not_affect_gitlab_export_or_compiled_dag() {
    let base_doc = WorkflowDoc::parse_toml(&minimal_workflow_toml("")).unwrap();
    let custom_doc = WorkflowDoc::parse_toml(&minimal_workflow_toml(
        r#"
[ci.github.triggers]
push = false
workflow_dispatch = true

[ci.github.triggers.pull_request]
branches = ["main"]
types = ["opened", "synchronize", "reopened"]

[ci.github.concurrency]
group = "${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}"
cancel_in_progress = true
"#,
    ))
    .unwrap();

    let opts = CiExportOptions::new("kat0-pipeline.toml", "0.17.1");
    let gl_base = export_ci_yaml(&base_doc, CiProvider::Gitlab, &opts).unwrap();
    let gl_custom = export_ci_yaml(&custom_doc, CiProvider::Gitlab, &opts).unwrap();
    assert_eq!(
        gl_base, gl_custom,
        "GitLab CI export must remain unaffected"
    );

    let compiled_base = base_doc.compile().unwrap();
    let compiled_custom = custom_doc.compile().unwrap();
    assert_eq!(
        compiled_base.plan.definition(),
        compiled_custom.plan.definition()
    );
    assert_eq!(compiled_base.jobs, compiled_custom.jobs);
    assert_eq!(compiled_base.workers, compiled_custom.workers);
    assert_eq!(compiled_base.fail_fast, compiled_custom.fail_fast);
}

#[test]
fn export_ci_renders_github_push_tags_and_validates_tag_quotas() {
    let opts = CiExportOptions::new("kat0-pipeline.toml", "0.17.2");
    let doc = WorkflowDoc::parse_toml(&minimal_workflow_toml(
        r#"
[ci.github.triggers]
push = { tags = ["v*.*.*", "release-1"] }
workflow_dispatch = true
"#,
    ))
    .unwrap();
    let yaml = export_ci_yaml(&doc, CiProvider::Github, &opts).unwrap();
    assert!(
        yaml.contains("  push:\n    tags: [\"v*.*.*\", release-1]\n"),
        "unexpected yaml:\n{yaml}"
    );
    assert!(yaml.contains("  workflow_dispatch:\n"));

    // Duplicate tag filter rejected.
    let dup = WorkflowDoc::parse_toml(&minimal_workflow_toml(
        r#"
[ci.github.triggers]
push = { tags = ["v*.*.*", "v*.*.*"] }
"#,
    ))
    .unwrap();
    assert!(export_ci_yaml(&dup, CiProvider::Github, &opts).is_err());

    // Over MAX_CI_TRIGGER_TAGS rejected.
    let too_many: Vec<String> = (0..=MAX_CI_TRIGGER_TAGS)
        .map(|i| format!("\"v{i}.0.0\""))
        .collect();
    let over_tags = WorkflowDoc::parse_toml(&minimal_workflow_toml(&format!(
        "[ci.github.triggers]\npush = {{ tags = [{}] }}",
        too_many.join(", ")
    )))
    .unwrap();
    assert!(export_ci_yaml(&over_tags, CiProvider::Github, &opts).is_err());

    // Over MAX_CI_TAG_BYTES rejected.
    let long_tag = "v".to_owned() + &"1".repeat(MAX_CI_TAG_BYTES);
    let over_len = WorkflowDoc::parse_toml(&minimal_workflow_toml(&format!(
        "[ci.github.triggers]\npush = {{ tags = [\"{long_tag}\"] }}"
    )))
    .unwrap();
    assert!(export_ci_yaml(&over_len, CiProvider::Github, &opts).is_err());
}

#[test]
fn validates_ci_release_schema_action_pins_debian_cross_apt_and_layout() {
    let sha1_pin = "a".repeat(40);
    let sha256_digest = "b".repeat(64);
    let valid_toml = minimal_workflow_toml(&format!(
        r#"
[ci.github.triggers]
push = {{ tags = ["v*.*.*"] }}
workflow_dispatch = true

[ci.github.action_pins]
"actions/checkout" = "{sha1_pin}"

[ci.release]
provider_environment = "release"
kat0_from = "source"
crates_auth = "oidc"
publish_on_tag_prefix = "v"

[ci.release.kat0_digests]
x86_64-unknown-linux-gnu = "{sha256_digest}"

[[ci.release.targets]]
triple = "x86_64-unknown-linux-gnu"
os = "linux"
archive = "tar.gz"
native_smoke = true

[[ci.release.targets]]
triple = "aarch64-unknown-linux-gnu"
os = "linux"
archive = "tar.gz"
native_smoke = false
cross_apt = ["gcc-aarch64-linux-gnu", "libc6-dev-arm64-cross"]

[[ci.release.targets]]
triple = "x86_64-pc-windows-msvc"
os = "windows"
archive = "zip"
native_smoke = true
"#
    ));
    let doc = WorkflowDoc::parse_toml(&valid_toml).unwrap();
    let compiled = doc.compile().unwrap();
    assert!(!compiled.jobs.is_empty());

    let release = doc.ci.as_ref().unwrap().release.as_ref().unwrap();
    assert_eq!(release.kat0_from, ReleaseKat0Source::Source);
    assert_eq!(release.crates_auth, ReleaseCratesAuth::Oidc);
    assert_eq!(release.targets.len(), 3);
    assert_eq!(release.workflows.verify, "workflows/release-verify.toml");
    assert_eq!(
        release.workflows.promote.as_deref(),
        Some("workflows/github/release-promote.toml")
    );
    assert_eq!(
        release.workflows.publish_gitlab.as_deref(),
        Some("workflows/gitlab/release-publish.toml")
    );

    // Unknown field under [ci.release] rejected (`deny_unknown_fields`).
    assert!(
        WorkflowDoc::parse_toml(&minimal_workflow_toml(
            r#"
[ci.release]
bogus = true
[[ci.release.targets]]
triple = "x86_64-unknown-linux-gnu"
os = "linux"
archive = "tar.gz"
"#
        ))
        .is_err()
    );

    // Hostile Debian package name in cross_apt rejected.
    let hostile_apt = WorkflowDoc::parse_toml(&minimal_workflow_toml(
        r#"
[ci.release]
[[ci.release.targets]]
triple = "aarch64-unknown-linux-gnu"
os = "linux"
archive = "tar.gz"
cross_apt = ["gcc; rm -rf /"]
"#,
    ))
    .unwrap();
    assert!(hostile_apt.compile().is_err());
    assert!(validate_debian_package_name("a").is_err());
    assert!(validate_debian_package_name("UpperCase").is_err());
    assert!(validate_debian_package_name("-leading-dash").is_err());
    assert!(validate_debian_package_name("g++").is_ok());

    // cross_apt on non-Linux rejected.
    let mac_apt = WorkflowDoc::parse_toml(&minimal_workflow_toml(
        r#"
[ci.release]
[[ci.release.targets]]
triple = "aarch64-apple-darwin"
os = "macos"
archive = "tar.gz"
cross_apt = ["gcc-aarch64-linux-gnu"]
"#,
    ))
    .unwrap();
    assert!(mac_apt.compile().is_err());

    // Over MAX_RELEASE_CROSS_APT_PACKAGES rejected.
    let many_pkgs: Vec<String> = (0..=MAX_RELEASE_CROSS_APT_PACKAGES)
        .map(|i| format!("\"pkg-{i}\""))
        .collect();
    let over_apt = WorkflowDoc::parse_toml(&minimal_workflow_toml(&format!(
        r#"
[ci.release]
[[ci.release.targets]]
triple = "aarch64-unknown-linux-gnu"
os = "linux"
archive = "tar.gz"
cross_apt = [{}]
"#,
        many_pkgs.join(", ")
    )))
    .unwrap();
    assert!(over_apt.compile().is_err());

    // Empty targets and duplicate targets rejected.
    let empty_targets =
        WorkflowDoc::parse_toml(&minimal_workflow_toml("[ci.release]\ntargets = []\n")).unwrap();
    assert!(empty_targets.compile().is_err());

    let dup_targets = WorkflowDoc::parse_toml(&minimal_workflow_toml(
        r#"
[ci.release]
[[ci.release.targets]]
triple = "x86_64-unknown-linux-gnu"
os = "linux"
archive = "tar.gz"
[[ci.release.targets]]
triple = "x86_64-unknown-linux-gnu"
os = "linux"
archive = "tar.gz"
"#,
    ))
    .unwrap();
    assert!(dup_targets.compile().is_err());

    // Over MAX_RELEASE_TARGETS rejected.
    let mut many_targets = String::from("[ci.release]\n");
    for i in 0..=MAX_RELEASE_TARGETS {
        many_targets.push_str(&format!(
            "[[ci.release.targets]]\ntriple = \"arch{i}-unknown-linux-gnu\"\nos = \"linux\"\narchive = \"tar.gz\"\n"
        ));
    }
    let over_targets = WorkflowDoc::parse_toml(&minimal_workflow_toml(&many_targets)).unwrap();
    assert!(over_targets.compile().is_err());

    // Invalid action_pins SHA-1 (wrong length / uppercase / over quota) rejected.
    let bad_pin = WorkflowDoc::parse_toml(&minimal_workflow_toml(
        "[ci.github.action_pins]\n\"actions/checkout\" = \"v5\"\n",
    ))
    .unwrap();
    assert!(bad_pin.compile().is_err());

    let mut over_pins = String::from("[ci.github.action_pins]\n");
    for i in 0..=MAX_CI_ACTION_PIN_OVERRIDES {
        over_pins.push_str(&format!("\"org/action-{i}\" = \"{sha1_pin}\"\n"));
    }
    let over_pins_doc = WorkflowDoc::parse_toml(&minimal_workflow_toml(&over_pins)).unwrap();
    assert!(over_pins_doc.compile().is_err());

    // Workflow traversal in [ci.release.workflows] rejected.
    let bad_wf = WorkflowDoc::parse_toml(&minimal_workflow_toml(
        r#"
[ci.release]
[ci.release.workflows]
verify = "../escape.toml"
[[ci.release.targets]]
triple = "x86_64-unknown-linux-gnu"
os = "linux"
archive = "tar.gz"
"#,
    ))
    .unwrap();
    assert!(bad_wf.compile().is_err());

    // Layout path formatters.
    assert_eq!(
        release_layout::release_build_report_dir("x86_64-unknown-linux-gnu"),
        "target/kat0-release/reports/build-x86_64-unknown-linux-gnu"
    );
    let archive =
        release_layout::release_archive_filename("v0.17.2", "x86_64-pc-windows-msvc", "zip");
    assert_eq!(archive, "kat0-pipeline-v0.17.2-x86_64-pc-windows-msvc.zip");
    assert_eq!(
        release_layout::release_digest_filename(&archive),
        "kat0-pipeline-v0.17.2-x86_64-pc-windows-msvc.zip.sha256"
    );
    assert_eq!(
        release_layout::format_checksum_line(&sha256_digest, &archive),
        format!("{sha256_digest}  {archive}\n")
    );
}

#[test]
fn export_release_yaml_covers_composable_channels_determinism_token_confinement_and_overrides() {
    let base_targets = r#"
[[ci.release.targets]]
triple = "x86_64-unknown-linux-gnu"
os = "linux"
archive = "tar.gz"
native_smoke = true

[[ci.release.targets]]
triple = "aarch64-unknown-linux-gnu"
os = "linux"
archive = "tar.gz"
native_smoke = false
cross_apt = ["gcc-aarch64-linux-gnu", "libc6-dev-arm64-cross"]

[[ci.release.targets]]
triple = "x86_64-pc-windows-msvc"
os = "windows"
archive = "zip"
native_smoke = true
"#;

    let custom_checkout_sha = "1".repeat(40);
    // 1. Both channels enabled (GitHub + crates.io OIDC) + action_pins override.
    let both_toml = minimal_workflow_toml(&format!(
        r#"
[ci.github.triggers]
push = {{ tags = ["v*.*.*"] }}
workflow_dispatch = true

[ci.github.action_pins]
"actions/checkout" = "{custom_checkout_sha}"

[ci.release]
provider_environment = "release"
kat0_from = "source"
publish_github = true
publish_gitlab = true
publish_crates = true
crates_auth = "oidc"
publish_on_tag_prefix = "v"

[ci.release.workflows]
verify = "workflows/release-verify.toml"
build = "workflows/release-build.toml"
gate = "workflows/release-gate.toml"
publish_draft = "workflows/github/release-publish-draft.toml"
promote = "workflows/github/release-promote.toml"
publish_gitlab = "workflows/gitlab/release-publish.toml"
publish_crates = "workflows/release-publish-crates.toml"
{base_targets}
"#
    ));
    let both_doc = WorkflowDoc::parse_toml(&both_toml).unwrap();
    let opts = ReleaseExportOptions::new("release.toml", "0.21.0");
    let gh_a = export_release_yaml(&both_doc, CiProvider::Github, &opts).unwrap();
    let gh_b = export_release_yaml(&both_doc, CiProvider::Github, &opts).unwrap();
    assert_eq!(
        gh_a, gh_b,
        "GitHub release export must be byte-deterministic"
    );

    assert!(gh_a.starts_with(GENERATED_RELEASE_CI_HEADER));
    assert!(gh_a.contains("\npermissions: {}\n"));
    assert!(gh_a.contains(&format!(
        "actions/checkout@{custom_checkout_sha} # override"
    )));
    assert!(gh_a.contains(actions_pins::ACTION_CRATES_IO_AUTH_SHA));
    assert!(gh_a.contains(actions_pins::ACTION_INSTALL_ACTION_SHA));
    assert!(gh_a.contains("id-token: write"));
    assert!(gh_a.contains("needs: [publish-draft, publish-crates]"));
    assert!(gh_a.contains("target/kat0-release/reports/build-*/snapshot.json"));
    assert!(gh_a.contains("--workspace-root ."));
    assert_eq!(gh_a.matches("cargo build --locked -p xtask").count(), 3);
    assert_eq!(
        gh_a.matches("if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')")
            .count(),
        3
    );
    assert!(!gh_a.contains("rust-cache"));
    assert!(!gh_a.contains("shell: pwsh"));
    assert!(!gh_a.contains("Compress-Archive"));

    // Confirm tokens never appear in job-level env or before `cargo build --locked -p xtask`.
    for (job_header, token_key) in [
        ("\n  publish-draft:\n", "GH_TOKEN:"),
        ("\n  publish-crates:\n", "CARGO_REGISTRY_TOKEN:"),
        ("\n  promote:\n", "GH_TOKEN:"),
    ] {
        let start = gh_a.find(job_header).expect("missing publish job");
        let slice = &gh_a[start..];
        let build_idx = slice
            .find("cargo build --locked -p xtask")
            .expect("missing precompile step");
        let token_idx = slice.find(token_key).expect("missing token env");
        assert!(
            build_idx < token_idx,
            "xtask precompile must occur before {token_key} in {job_header}"
        );
    }

    // 2. GitHub-only mode (`publish_github = true, publish_gitlab = false, publish_crates = false`).
    let gh_only_toml = minimal_workflow_toml(&format!(
        r#"
[ci.release]
publish_github = true
publish_gitlab = false
publish_crates = false
kat0_from = "source"

[ci.release.workflows]
verify = "workflows/release-verify.toml"
build = "workflows/release-build.toml"
gate = "workflows/release-gate.toml"
publish_draft = "workflows/github/release-publish-draft.toml"
promote = "workflows/github/release-promote.toml"
{base_targets}
"#
    ));
    let gh_only_doc = WorkflowDoc::parse_toml(&gh_only_toml).unwrap();
    let gh_only = export_release_yaml(&gh_only_doc, CiProvider::Github, &opts).unwrap();
    assert!(gh_only.contains("\n  publish-draft:\n"));
    assert!(gh_only.contains("\n  promote:\n"));
    assert!(gh_only.contains("needs: [publish-draft]\n"));
    assert!(!gh_only.contains("\n  publish-crates:\n"));
    assert!(!gh_only.contains("id-token: write"));
    assert!(!gh_only.contains("crates-io-auth-action"));
    assert_eq!(gh_only.matches("cargo build --locked -p xtask").count(), 2);

    // 3. crates.io-only mode with static token (`publish_github = false, publish_gitlab = false, publish_crates = true`).
    let crates_only_toml = minimal_workflow_toml(&format!(
        r#"
[ci.release]
publish_github = false
publish_gitlab = false
publish_crates = true
crates_auth = "token"
kat0_from = "release"

[ci.release.kat0_digests]
x86_64-unknown-linux-gnu = "{}"

[ci.release.workflows]
verify = "workflows/release-verify.toml"
build = "workflows/release-build.toml"
gate = "workflows/release-gate.toml"
publish_crates = "workflows/release-publish-crates.toml"
{base_targets}
"#,
        "a".repeat(64)
    ));
    let crates_only_doc = WorkflowDoc::parse_toml(&crates_only_toml).unwrap();
    let crates_only = export_release_yaml(&crates_only_doc, CiProvider::Github, &opts).unwrap();
    assert!(!crates_only.contains("\n  publish-draft:\n"));
    assert!(!crates_only.contains("\n  promote:\n"));
    assert!(crates_only.contains("\n  publish-crates:\n"));
    assert!(crates_only.contains("needs: [verify, build, gate]\n"));
    assert!(!crates_only.contains("id-token: write"));
    assert!(!crates_only.contains("crates-io-auth-action"));
    assert!(crates_only.contains("CARGO_REGISTRY_TOKEN: ${{ secrets.CARGO_REGISTRY_TOKEN }}"));
    assert!(crates_only.contains(&"a".repeat(64)));
    assert_eq!(
        crates_only.matches("cargo build --locked -p xtask").count(),
        1
    );

    // 4. Pre-release only (`publish_github = false, publish_gitlab = false, publish_crates = false`).
    let pre_only_toml = minimal_workflow_toml(&format!(
        r#"
[ci.release]
publish_github = false
publish_gitlab = false
publish_crates = false

[ci.release.workflows]
verify = "workflows/release-verify.toml"
build = "workflows/release-build.toml"
gate = "workflows/release-gate.toml"
{base_targets}
"#
    ));
    let pre_only_doc = WorkflowDoc::parse_toml(&pre_only_toml).unwrap();
    let pre_only = export_release_yaml(&pre_only_doc, CiProvider::Github, &opts).unwrap();
    assert!(!pre_only.contains("\n  publish-draft:\n"));
    assert!(!pre_only.contains("\n  publish-crates:\n"));
    assert!(!pre_only.contains("\n  promote:\n"));

    // 5. Missing required sub-workflow when channel is enabled is rejected (crates and GitLab).
    let missing_crates_wf = WorkflowDoc::parse_toml(&minimal_workflow_toml(&format!(
        r#"
[ci.release]
publish_github = false
publish_gitlab = false
publish_crates = true
[ci.release.workflows]
verify = "workflows/release-verify.toml"
build = "workflows/release-build.toml"
gate = "workflows/release-gate.toml"
{base_targets}
"#
    )))
    .unwrap();
    assert!(export_release_yaml(&missing_crates_wf, CiProvider::Github, &opts).is_err());

    let missing_gitlab_wf = WorkflowDoc::parse_toml(&minimal_workflow_toml(&format!(
        r#"
[ci.release]
publish_github = false
publish_gitlab = true
publish_crates = false
[ci.release.workflows]
verify = "workflows/release-verify.toml"
build = "workflows/release-build.toml"
gate = "workflows/release-gate.toml"
{base_targets}
"#
    )))
    .unwrap();
    assert!(export_release_yaml(&missing_gitlab_wf, CiProvider::Gitlab, &opts).is_err());

    // 6. GitLab release export independently supports: both, GitLab-only, crates-only, and none.
    let gl_a = export_release_yaml(&both_doc, CiProvider::Gitlab, &opts).unwrap();
    let gl_b = export_release_yaml(&both_doc, CiProvider::Gitlab, &opts).unwrap();
    assert_eq!(gl_a, gl_b);
    assert!(gl_a.starts_with(GENERATED_RELEASE_CI_HEADER));
    assert!(gl_a.contains("release_publish_crates:"));
    assert!(gl_a.contains("release_publish_gitlab:"));
    assert!(gl_a.contains("workflows/gitlab/release-publish.toml"));

    let gl_only_toml = minimal_workflow_toml(&format!(
        r#"
[ci.release]
publish_github = false
publish_gitlab = true
publish_crates = false

[ci.release.workflows]
verify = "workflows/release-verify.toml"
build = "workflows/release-build.toml"
gate = "workflows/release-gate.toml"
publish_gitlab = "workflows/gitlab/release-publish.toml"
{base_targets}
"#
    ));
    let gl_only_doc = WorkflowDoc::parse_toml(&gl_only_toml).unwrap();
    let gl_only = export_release_yaml(&gl_only_doc, CiProvider::Gitlab, &opts).unwrap();
    assert!(!gl_only.contains("release_publish_crates:"));
    assert!(gl_only.contains("release_publish_gitlab:"));

    let gl_crates_only = export_release_yaml(&crates_only_doc, CiProvider::Gitlab, &opts).unwrap();
    assert!(gl_crates_only.contains("release_publish_crates:"));
    assert!(!gl_crates_only.contains("release_publish_gitlab:"));

    let gl_none = export_release_yaml(&pre_only_doc, CiProvider::Gitlab, &opts).unwrap();
    assert!(!gl_none.contains("  - publish\n"));
    assert!(!gl_none.contains("release_publish_crates:"));
    assert!(!gl_none.contains("release_publish_gitlab:"));

    // 7. YAML injection in workflow title is safely double-quoted.
    let mut injected = both_doc.clone();
    injected.title = "Release\"\npermissions:\n  contents: write".to_owned();
    let escaped_gh = export_release_yaml(&injected, CiProvider::Github, &opts).unwrap();
    assert!(escaped_gh.contains("name: \"Release\\\" permissions:   contents: write\""));
    assert!(escaped_gh.contains("\npermissions: {}\n"));
}

#[test]
fn export_release_yaml_covers_supply_chain_attestation_cosign_sbom_and_gh_verify() {
    let custom_attest_sha = "1111111111111111111111111111111111111111";
    let custom_cosign_sha = "2222222222222222222222222222222222222222";
    let toml_src = minimal_workflow_toml(&format!(
        r#"
[ci.github.action_pins]
"actions/attest-build-provenance" = "{custom_attest_sha}"
"sigstore/cosign-installer" = "{custom_cosign_sha}"

[ci.release]
provider_environment = "release"
kat0_from = "release"
kat0_verify = "both"
publish_github = true
publish_gitlab = true
publish_crates = false

[ci.release.supply_chain]
sbom = true
attest_provenance = true
cosign = true

[ci.release.kat0_digests]
x86_64-unknown-linux-gnu = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[ci.release.workflows]
verify = "workflows/release-verify.toml"
build = "workflows/release-build.toml"
gate = "workflows/release-gate.toml"
publish_draft = "workflows/github/release-publish-draft.toml"
promote = "workflows/github/release-promote.toml"
publish_gitlab = "workflows/gitlab/release-publish.toml"

[[ci.release.targets]]
triple = "x86_64-unknown-linux-gnu"
os = "linux"
archive = "tar.gz"
native_smoke = true

[[ci.release.targets]]
triple = "aarch64-apple-darwin"
os = "macos"
archive = "tar.gz"
native_smoke = true

[[ci.release.targets]]
triple = "x86_64-pc-windows-msvc"
os = "windows"
archive = "zip"
native_smoke = true
"#
    ));

    let doc = WorkflowDoc::parse_toml(&toml_src).unwrap();
    let opts = ReleaseExportOptions::new("release.toml", "0.21.0");
    let gh_a = export_release_yaml(&doc, CiProvider::Github, &opts).unwrap();
    let gh_b = export_release_yaml(&doc, CiProvider::Github, &opts).unwrap();
    assert_eq!(gh_a, gh_b);

    // 1. Both SHA-256 and `gh attestation verify` are rendered for Linux/macOS/Windows.
    assert!(gh_a.contains("SHA-256 + gh attestation verified"));
    assert_eq!(
        gh_a.matches("gh attestation verify \"${archive}\" --repo \"${KAT0_REPO}\"")
            .count(),
        3
    );

    // 2. Dedicated `attest` job runs with least-privilege permissions, zero `cargo`,
    //    custom SHA pins, SBOM subject-path, and Cosign signing.
    let attest_start = gh_a.find("\n  attest:\n").expect("missing attest job");
    let draft_start = gh_a
        .find("\n  publish-draft:\n")
        .expect("missing publish-draft job");
    let attest_block = &gh_a[attest_start..draft_start];
    assert!(attest_block.contains("needs: [verify, build, gate]"));
    assert!(attest_block.contains("contents: read"));
    assert!(attest_block.contains("id-token: write"));
    assert!(attest_block.contains("attestations: write"));
    assert!(!attest_block.contains("contents: write"));
    assert!(!attest_block.contains("cargo "));
    assert!(attest_block.contains(&format!(
        "actions/attest-build-provenance@{custom_attest_sha} # override"
    )));
    assert!(attest_block.contains(&format!(
        "sigstore/cosign-installer@{custom_cosign_sha} # override"
    )));
    assert!(attest_block.contains("target/kat0-release/dist/sbom.cdx.json"));
    assert!(attest_block.contains("target/kat0-release/dist/SHA256SUMS.txt.sigstore.json"));
    assert!(attest_block.contains("name: release-signatures"));

    // 3. Downstream publish-draft and promote depend on `attest` and download `release-signatures`.
    assert!(gh_a.contains("needs: [verify, build, gate, attest]"));
    assert_eq!(gh_a.matches("name: release-signatures").count(), 3);

    // 4. `kat0_verify = "attestation"` omits `kat0_digest` matrix entries and uses attestation only.
    let mut attest_only = doc.clone();
    let rel = attest_only
        .ci
        .as_mut()
        .and_then(|ci| ci.release.as_mut())
        .expect("release config");
    rel.kat0_verify = ReleaseKat0Verify::Attestation;
    let gh_attest_only = export_release_yaml(&attest_only, CiProvider::Github, &opts).unwrap();
    assert!(gh_attest_only.contains("(gh attestation verified)"));
    assert!(!gh_attest_only.contains("kat0_digest:"));

    // 5. GitLab export emits `attest` stage with `release_sign_cosign` and `gh attestation verify`.
    let gl = export_release_yaml(&doc, CiProvider::Gitlab, &opts).unwrap();
    assert!(gl.contains("  - attest\n"));
    assert!(gl.contains("release_sign_cosign:"));
    assert!(gl.contains("SIGSTORE_ID_TOKEN:"));
    assert!(gl.contains("cosign sign-blob --yes --identity-token"));
    assert!(gl.contains("gh attestation verify \"/tmp/${archive}\" --repo \"${KAT0_REPO}\""));
    assert!(gl.contains("job: release_sign_cosign"));

    // 6. ReleaseKat0Verify::parse round-trips and rejects invalid values.
    assert_eq!(
        ReleaseKat0Verify::parse("sha256").unwrap(),
        ReleaseKat0Verify::Sha256
    );
    assert_eq!(
        ReleaseKat0Verify::parse("attestation").unwrap(),
        ReleaseKat0Verify::Attestation
    );
    assert_eq!(
        ReleaseKat0Verify::parse("both").unwrap(),
        ReleaseKat0Verify::Both
    );
    assert!(ReleaseKat0Verify::parse("none").is_err());
}
