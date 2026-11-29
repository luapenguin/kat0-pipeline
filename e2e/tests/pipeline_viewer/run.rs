// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use kat0_pipeline_playwright::playwright_rs::{Browser, Page, expect};
use tokio::fs;

use super::{
    Renderer, ReportLocation, TestResult, check_heading, check_metrics, check_panel, check_run,
};

const TITLE: &str = "Orchestrated SSE run";
const DESCRIPTION: &str = "Live NDJSON v3 events streamed over a private Unix socket.";
const ACCESS_JOB: &str = "#panel-pipeline-job-access";

const PRODUCER_SCRIPT: &str = r#"
import json, os, socket, sys, time

gate_path = sys.argv[1]
sock_path = os.environ["KAT0_PIPELINE_EVENTS_SOCK"]

def send(sock, payload):
    sock.sendall((json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8"))

with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
    s.connect(sock_path)
    send(s, {
        "type": "run_started",
        "schema_version": 3,
        "workers": 1,
        "definition": {
            "title": "Orchestrated SSE run",
            "description": "Live NDJSON v3 events streamed over a private Unix socket.",
            "columns": [
                {
                    "title": "Prepare",
                    "jobs": [
                        {
                            "id": "prepare",
                            "title": "Test env",
                            "is_test": False,
                            "dependencies": [],
                            "steps": [{"id": "boot", "title": "Start isolated fixture"}]
                        }
                    ]
                },
                {
                    "title": "Regression",
                    "jobs": [
                        {
                            "id": "access",
                            "title": "Access",
                            "is_test": True,
                            "dependencies": ["prepare"],
                            "steps": [],
                            "cases": [
                                {"id": "login-flow", "title": "Login flow", "steps": []}
                            ]
                        }
                    ]
                }
            ]
        }
    })
    send(s, {"type": "job_started", "job_id": "prepare", "at_ms": 0})
    send(s, {"type": "step_started", "job_id": "prepare", "step_id": "boot", "at_ms": 0})
    send(s, {"type": "step_finished", "job_id": "prepare", "step_id": "boot", "status": "passed", "at_ms": 40})
    send(s, {"type": "job_finished", "job_id": "prepare", "status": "passed", "at_ms": 40})
    send(s, {"type": "job_started", "job_id": "access", "at_ms": 40})
    send(s, {"type": "case_started", "job_id": "access", "case_id": "login-flow", "at_ms": 40})
    send(s, {
        "type": "step_started",
        "job_id": "access",
        "case_id": "login-flow",
        "step_id": "submit-credentials",
        "title": "Submit credentials",
        "at_ms": 50
    })

    deadline = time.monotonic() + 30.0
    while not os.path.exists(gate_path) and time.monotonic() < deadline:
        time.sleep(0.05)

    send(s, {
        "type": "attachment_added",
        "job_id": "access",
        "case_id": "login-flow",
        "step_id": "submit-credentials",
        "label": "Login screenshot",
        "mime_type": "image/png",
        "path": "evidence/login.png",
        "at_ms": 180
    })
    send(s, {
        "type": "step_finished",
        "job_id": "access",
        "case_id": "login-flow",
        "step_id": "submit-credentials",
        "status": "passed",
        "at_ms": 180
    })
    send(s, {"type": "case_finished", "job_id": "access", "case_id": "login-flow", "status": "passed", "at_ms": 190})
    send(s, {"type": "job_finished", "job_id": "access", "status": "passed", "at_ms": 200})
    send(s, {"type": "run_finished", "status": "passed", "elapsed_ms": 200})
"#;

pub(super) async fn check(browser: &Browser, renderer: &Renderer) -> TestResult {
    let gate = renderer.root().join("continue.flag");
    let gate_arg = gate
        .to_str()
        .ok_or("Temporary test path is not valid UTF-8")?;

    let report = renderer
        .with_orchestrated_run(
            "python3",
            &["-u", "-c", PRODUCER_SCRIPT, gate_arg],
            async |origin| {
                check_panel(browser, ReportLocation::Live(origin), async |page| {
                    check_live_sse(page, &gate).await
                })
                .await
            },
        )
        .await?;

    check_panel(browser, ReportLocation::Saved(&report), check_saved_report).await?;

    // Verify top-level summary in snapshot.json and JUnit XML export against the built CLI.
    let snapshot_path = report
        .parent()
        .ok_or("Saved report missing parent directory")?
        .join("snapshot.json");
    let snapshot_text = fs::read_to_string(&snapshot_path).await?;
    if !snapshot_text.contains(r#""cases_total":1"#)
        || !snapshot_text.contains(r#""cases_passed":1"#)
    {
        return Err("snapshot.json is missing expected summary counts".into());
    }
    let junit_path = renderer.root().join("exported-junit.xml");
    renderer.export_junit(&snapshot_path, &junit_path).await?;
    let junit_xml = fs::read_to_string(&junit_path).await?;
    if !junit_xml.contains(r#"<testcase classname="access" name="Login flow""#) {
        return Err("Exported JUnit XML did not contain expected testcase".into());
    }

    check_declarative_exec_workflow(browser, renderer).await?;
    check_matrix_shard_merge_and_rerun(browser, renderer).await
}

async fn check_matrix_shard_merge_and_rerun(browser: &Browser, renderer: &Renderer) -> TestResult {
    let workflow_path = renderer.root().join("matrix-e2e.toml");
    let fail_flag = renderer.root().join("matrix-beta-fail.flag");
    fs::write(&fail_flag, b"fail").await?;
    let flag_str = fail_flag
        .to_str()
        .ok_or("Flag path is not valid UTF-8")?
        .replace('\\', "/");

    let workflow = format!(
        r#"
schema_version = 1
title = "Matrix Shard Merge E2E"
description = "Verifies collapsible matrix groups, sharding, merge, and rerun-failed"
workers = 2

[jobs.prepare]
title = "Prepare"
stage = "Prepare"
is_test = false
steps = [{{ id = "init", title = "Init", run = "echo ready" }}]

[jobs.suite]
title = "Suite ${{{{ matrix.env }}}}"
stage = "Verify"
needs = ["prepare"]
steps = [
  {{ id = "run", title = "Run ${{{{ matrix.env }}}}", run = "if [ \"${{{{ matrix.env }}}}\" = \"beta\" ] && [ -f '{flag_str}' ]; then exit 1; else exit 0; fi" }},
]

[jobs.suite.matrix]
max_parallel = 2

[jobs.suite.matrix.axes]
env = ["alpha", "beta", "gamma"]
"#
    );
    fs::write(&workflow_path, workflow).await?;

    let shard1_dir = renderer.root().join("matrix-shard-1");
    let shard2_dir = renderer.root().join("matrix-shard-2");
    // Round-robin over [suite__alpha, suite__beta, suite__gamma]:
    // shard 1/2 owns alpha & gamma (passes); shard 2/2 owns beta (fails).
    let _ = renderer
        .exec_workflow_args(
            &workflow_path,
            &shard1_dir,
            &["--shard", "1/2", "--shard-strategy", "round-robin"],
            false,
        )
        .await?;
    let _ = renderer
        .exec_workflow_args(
            &workflow_path,
            &shard2_dir,
            &["--shard", "2/2", "--shard-strategy", "round-robin"],
            true,
        )
        .await?;

    let merged_dir = renderer.root().join("matrix-merged");
    let merged_junit = renderer.root().join("matrix-merged.xml");
    let snap1 = shard1_dir.join("snapshot.json");
    let snap2 = shard2_dir.join("snapshot.json");
    let merged_html = renderer
        .merge_snapshots(&[&snap1, &snap2], &merged_dir, &merged_junit, true)
        .await?;

    // Verify merged report in Firefox: collapsible matrix group + matrix axis tags.
    check_panel(browser, ReportLocation::Saved(&merged_html), async |page| {
        check_heading(
            page,
            "Matrix Shard Merge E2E",
            "Verifies collapsible matrix groups, sharding, merge, and rerun-failed",
        )
        .await?;
        expect(page.locator("#status:visible"))
            .to_have_text("Failed")
            .await?;

        let group = page.locator(r#".matrix-group[data-matrix-group="suite"]"#);
        expect(group.locator(".matrix-group-summary:visible"))
            .to_contain_text("3 matrix · 1 failed")
            .await?;
        expect(page.locator("#panel-pipeline-job-suite__beta"))
            .to_be_visible()
            .await?;

        // Collapse and expand the matrix group via its accessible header button.
        let toggle = group.locator(".matrix-group-header");
        toggle.click(None).await?;
        expect(toggle.clone())
            .to_have_attribute("aria-expanded", "false")
            .await?;
        expect(page.locator("#panel-pipeline-job-suite__beta"))
            .to_be_hidden()
            .await?;

        toggle.click(None).await?;
        expect(toggle)
            .to_have_attribute("aria-expanded", "true")
            .await?;
        expect(page.locator("#panel-pipeline-job-suite__beta"))
            .to_be_visible()
            .await?;

        // Open details for suite__beta and verify matrix axis tag pill renders.
        page.locator("#panel-pipeline-job-suite__beta")
            .click(None)
            .await?;
        expect(page.locator("#timeline .matrix-tag:visible"))
            .to_have_text("env=beta")
            .await?;
        Ok(())
    })
    .await?;

    // Fix beta and run --rerun-failed against the merged snapshot.
    fs::remove_file(&fail_flag).await?;
    let merged_snap = merged_dir.join("snapshot.json");
    let merged_snap_str = merged_snap
        .to_str()
        .ok_or("Merged snapshot path is not valid UTF-8")?;
    let rerun_dir = renderer.root().join("matrix-rerun");
    let rerun_html = renderer
        .exec_workflow_args(
            &workflow_path,
            &rerun_dir,
            &["--rerun-failed", merged_snap_str],
            false,
        )
        .await?;

    check_panel(browser, ReportLocation::Saved(&rerun_html), async |page| {
        expect(page.locator("#status:visible"))
            .to_have_text("Passed")
            .await?;
        expect(page.locator("#panel-pipeline-job-suite__alpha .skip-reason:visible"))
            .to_have_text("filtered")
            .await?;
        expect(page.locator("#panel-pipeline-job-suite__gamma .skip-reason:visible"))
            .to_have_text("filtered")
            .await?;
        Ok(())
    })
    .await
}

async fn check_declarative_exec_workflow(browser: &Browser, renderer: &Renderer) -> TestResult {
    let workflow_path = renderer.root().join("dag-workflow.toml");
    let marker = renderer.root().join("e2e-flaky.marker");
    let output_dir = renderer.root().join("exec-report");
    let junit_path = renderer.root().join("exec-junit.xml");
    let marker_str = marker
        .to_str()
        .ok_or("Marker path is not valid UTF-8")?
        .replace('\\', "/");

    let workflow = format!(
        r#"
schema_version = 1
title = "Declarative DAG E2E"
description = "Verifies DAG dependencies, conditions, retries, and flaky UI badges"
workers = 2

[jobs.build]
title = "Build"
stage = "Build"
is_test = false
steps = [
  {{ id = "emit", title = "Emit target output", run = "echo target=staging >> \"$KAT0_PIPELINE_OUTPUT\"" }},
]

[jobs.flaky]
title = "Flaky job"
stage = "Verify"
needs = ["build"]
if = "needs.build.outputs.target == 'staging'"
retries = {{ max = 2, backoff_ms = 10 }}
steps = [
  {{ id = "check", title = "Pass on retry", run = "if [ -f '{marker_str}' ]; then exit 0; else touch '{marker_str}'; exit 1; fi" }},
]

[jobs.prod]
title = "Prod deploy"
stage = "Verify"
needs = ["build"]
if = "needs.build.outputs.target == 'prod'"
steps = [
  {{ id = "deploy", title = "Skipped in staging", run = "exit 1" }},
]
"#
    );
    fs::write(&workflow_path, workflow).await?;

    let html = renderer
        .exec_workflow(&workflow_path, &output_dir, &junit_path)
        .await?;

    let junit_xml = fs::read_to_string(&junit_path).await?;
    if !junit_xml.contains("<flakyFailure")
        || !junit_xml.contains(r#"<skipped message="condition false"/>"#)
    {
        return Err("exec JUnit XML is missing flakyFailure or skipped reason".into());
    }

    check_panel(browser, ReportLocation::Saved(&html), async |page| {
        check_heading(
            page,
            "Declarative DAG E2E",
            "Verifies DAG dependencies, conditions, retries, and flaky UI badges",
        )
        .await?;
        expect(page.locator("#status:visible"))
            .to_have_text("Passed")
            .await?;
        expect(page.locator("#flaky-summary:visible"))
            .to_have_text("1 flaky")
            .await?;
        expect(page.locator("#panel-pipeline-job-prod .skip-reason:visible"))
            .to_have_text("condition false")
            .await?;

        page.locator("#panel-pipeline-job-flaky")
            .click(None)
            .await?;
        expect(page.locator("#timeline .badge.flaky:visible"))
            .to_have_text("Flaky (attempt 2)")
            .await?;
        expect(page.locator("#timeline .attempt-entry:visible"))
            .to_contain_text("Attempt 1 failed")
            .await?;
        Ok(())
    })
    .await
}

async fn check_live_sse(page: &Page, gate: &Path) -> TestResult {
    let sse_requests = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&sse_requests);
    page.on_request(move |request| {
        if request.url().ends_with("/events") {
            observed.fetch_add(1, Ordering::Relaxed);
        }
        async { Ok(()) }
    })
    .await?;

    check_heading(page, TITLE, DESCRIPTION).await?;
    expect(page.locator("#status:visible"))
        .to_have_text("Running")
        .await?;
    expect(page.locator("#active-step:visible"))
        .to_have_text("Now running: Login flow › Submit credentials")
        .await?;

    // Open job details while running to confirm live rendering of dynamic case steps.
    page.locator(ACCESS_JOB).click(None).await?;
    expect(page.locator("#timeline .detail-title:visible"))
        .to_have_text("Access")
        .await?;
    expect(page.locator("#timeline .case-title:visible"))
        .to_have_text("Login flow")
        .await?;
    expect(page.locator("#timeline .cases .steps .step-title:visible"))
        .to_have_text("Submit credentials")
        .await?;

    // Release the producer so it emits terminal events over the Unix socket -> SSE.
    fs::write(gate, b"go").await?;

    check_run(page, "Passed", "200 ms").await?;
    expect(page.locator("#active-step")).to_be_hidden().await?;
    check_metrics(
        page.locator("#timeline .cases .steps .metrics"),
        "Passed",
        "130 ms",
    )
    .await?;
    expect(page.locator("#tab-tests .count"))
        .to_have_text("1")
        .await?;

    // Wait briefly after terminal state to ensure EventSource stays closed without reconnecting.
    let after_terminal = sse_requests.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(600)).await;
    if sse_requests.load(Ordering::Relaxed) != after_terminal {
        return Err("EventSource attempted to reconnect to /events after terminal state".into());
    }
    Ok(())
}

async fn check_saved_report(page: &Page) -> TestResult {
    check_heading(page, TITLE, DESCRIPTION).await?;
    check_run(page, "Passed", "200 ms").await?;
    expect(page.locator("#active-step")).to_be_hidden().await?;
    page.locator(ACCESS_JOB).click(None).await?;
    expect(page.locator("#timeline .case-title:visible"))
        .to_have_text("Login flow")
        .await?;
    expect(page.locator("#timeline .cases .steps .step-title:visible"))
        .to_have_text("Submit credentials")
        .await?;
    expect(page.locator("#timeline .attachment-label:visible"))
        .to_have_text("Login screenshot")
        .await?;
    expect(page.locator("#timeline .attachment-path:visible"))
        .to_have_text("evidence/login.png")
        .await?;
    check_metrics(
        page.locator("#timeline .cases .steps .metrics"),
        "Passed",
        "130 ms",
    )
    .await?;
    Ok(())
}
