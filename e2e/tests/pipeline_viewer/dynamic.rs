// SPDX-License-Identifier: AGPL-3.0-only

use std::path::Path;

use kat0_pipeline_playwright::playwright_rs::{Browser, Page, expect};
use serde_json::{Value, json};

use super::{Renderer, ReportLocation, TestResult, check_heading, check_panel, check_run};

const TITLE: &str = "Hybrid dynamic DAG";
const DESCRIPTION: &str = "Static planner expands governed dynamic matrix jobs live.";
const PAYLOAD_SHA: &str = "81c44ff45c52b2a47f8697f9768e324bf571bc1f7378440e741f62f26269c0a1";
const PAYLOAD_SHA_SHORT: &str = "81c44ff45c52";

pub(super) async fn check(browser: &Browser, renderer: &Renderer) -> TestResult {
    let path = renderer.root().join("dynamic.json");
    let mut document = initial_static_plan();
    replace_snapshot(&path, &document)?;
    renderer
        .with_live(&path, async |origin| {
            check_panel(browser, ReportLocation::Live(origin), async |page| {
                check_live_expansion(page, &path, &mut document).await
            })
            .await
        })
        .await?;

    let report = renderer.import_passed(&path).await?;
    check_panel(browser, ReportLocation::Saved(&report), check_offline).await
}

fn initial_static_plan() -> Value {
    json!({
        "schema_version": 2,
        "summary": {
            "cases_total": 0,
            "cases_passed": 0,
            "cases_failed": 0,
            "cases_skipped": 0,
            "cases_cancelled": 0,
            "cases_flaky": 0,
            "retries_total": 0,
            "jobs_skipped": 0,
            "duration_ms": 100
        },
        "snapshot": {
            "definition": {
                "title": TITLE,
                "description": DESCRIPTION,
                "columns": [
                    {
                        "title": "Plan",
                        "jobs": [
                            {
                                "id": "plan",
                                "title": "Detect Targets",
                                "is_test": false,
                                "dependencies": [],
                                "steps": [
                                    { "id": "scan", "title": "Scan workspace" }
                                ]
                            }
                        ]
                    }
                ]
            },
            "status": "running",
            "elapsed_ms": 100,
            "jobs": {
                "plan": {
                    "row": { "status": "running", "started_ms": 0 },
                    "steps": {
                        "scan": { "status": "running", "started_ms": 0 }
                    }
                }
            }
        }
    })
}

fn expand_and_run_dynamic(document: &mut Value) {
    *document = json!({
        "schema_version": 2,
        "summary": {
            "cases_total": 2,
            "cases_passed": 0,
            "cases_failed": 0,
            "cases_skipped": 0,
            "cases_cancelled": 0,
            "cases_flaky": 0,
            "retries_total": 0,
            "jobs_skipped": 0,
            "duration_ms": 250
        },
        "snapshot": {
            "definition": {
                "title": TITLE,
                "description": DESCRIPTION,
                "columns": [
                    {
                        "title": "Plan",
                        "jobs": [
                            {
                                "id": "plan",
                                "title": "Detect Targets",
                                "is_test": false,
                                "dependencies": [],
                                "steps": [
                                    { "id": "scan", "title": "Scan workspace" }
                                ]
                            }
                        ]
                    },
                    {
                        "title": "Dynamic Test",
                        "jobs": [
                            {
                                "id": "test_pkg__alpha",
                                "title": "Test alpha",
                                "is_test": true,
                                "dependencies": ["plan"],
                                "steps": [
                                    { "id": "run", "title": "Cargo test alpha" }
                                ],
                                "matrix_group": "test_pkg",
                                "matrix_values": { "pkg": "alpha" },
                                "origin": {
                                    "kind": "dynamic",
                                    "parent_job_id": "plan",
                                    "payload_sha256": PAYLOAD_SHA
                                }
                            },
                            {
                                "id": "test_pkg__beta",
                                "title": "Test beta",
                                "is_test": true,
                                "dependencies": ["plan"],
                                "steps": [
                                    { "id": "run", "title": "Cargo test beta" }
                                ],
                                "matrix_group": "test_pkg",
                                "matrix_values": { "pkg": "beta" },
                                "origin": {
                                    "kind": "dynamic",
                                    "parent_job_id": "plan",
                                    "payload_sha256": PAYLOAD_SHA
                                }
                            }
                        ]
                    }
                ]
            },
            "status": "running",
            "elapsed_ms": 250,
            "jobs": {
                "plan": {
                    "row": { "status": "passed", "started_ms": 0, "duration_ms": 150 },
                    "steps": {
                        "scan": { "status": "passed", "started_ms": 0, "duration_ms": 150 }
                    }
                },
                "test_pkg__alpha": {
                    "row": { "status": "running", "started_ms": 160 },
                    "steps": {
                        "run": { "status": "running", "started_ms": 160 }
                    }
                },
                "test_pkg__beta": {
                    "row": { "status": "pending" },
                    "steps": {
                        "run": { "status": "pending" }
                    }
                }
            }
        }
    });
}

fn finish_dynamic(document: &mut Value) {
    if let Some(summary) = document.get_mut("summary").and_then(Value::as_object_mut) {
        summary.insert("cases_passed".into(), json!(2));
        summary.insert("duration_ms".into(), json!(500));
    }
    if let Some(snap) = document.get_mut("snapshot").and_then(Value::as_object_mut) {
        snap.insert("status".into(), json!("passed"));
        snap.insert("elapsed_ms".into(), json!(500));
        if let Some(jobs) = snap.get_mut("jobs").and_then(Value::as_object_mut) {
            jobs.insert(
                "test_pkg__alpha".into(),
                json!({
                    "row": { "status": "passed", "started_ms": 160, "duration_ms": 140 },
                    "steps": {
                        "run": { "status": "passed", "started_ms": 160, "duration_ms": 140 }
                    }
                }),
            );
            jobs.insert(
                "test_pkg__beta".into(),
                json!({
                    "row": { "status": "passed", "started_ms": 300, "duration_ms": 200 },
                    "steps": {
                        "run": { "status": "passed", "started_ms": 300, "duration_ms": 200 }
                    }
                }),
            );
        }
    }
}

fn replace_snapshot(path: &Path, document: &Value) -> TestResult {
    let mut staged =
        tempfile::NamedTempFile::new_in(path.parent().ok_or("Snapshot path missing parent dir")?)?;
    serde_json::to_writer(staged.as_file_mut(), document)?;
    staged.persist(path).map_err(|error| error.error)?;
    Ok(())
}

async fn check_live_expansion(page: &Page, path: &Path, document: &mut Value) -> TestResult {
    check_heading(page, TITLE, DESCRIPTION).await?;
    check_run(page, "Running", "100 ms").await?;
    expect(page.locator("#panel-pipeline .stage-column:visible"))
        .to_have_count(1)
        .await?;
    expect(page.locator("#panel-pipeline .job:visible"))
        .to_have_count(1)
        .await?;
    expect(page.locator("#tab-jobs .count"))
        .to_have_text("0")
        .await?;

    // Stream monotonic GraphExpanded snapshot live over SSE -> graph must redraw without reload.
    expand_and_run_dynamic(document);
    replace_snapshot(path, document)?;

    check_run(page, "Running", "250 ms").await?;
    check_expanded_graph_and_traceability(page).await?;

    // Complete both dynamic jobs and confirm live terminal transition.
    finish_dynamic(document);
    replace_snapshot(path, document)?;
    check_run(page, "Passed", "500 ms").await?;
    Ok(())
}

async fn check_offline(page: &Page) -> TestResult {
    check_heading(page, TITLE, DESCRIPTION).await?;
    check_run(page, "Passed", "500 ms").await?;
    check_expanded_graph_and_traceability(page).await
}

async fn check_expanded_graph_and_traceability(page: &Page) -> TestResult {
    expect(page.locator("#panel-pipeline .stage-column:visible"))
        .to_have_count(2)
        .await?;
    expect(page.locator("#panel-pipeline-column-0:visible"))
        .to_have_text("Plan")
        .await?;
    expect(page.locator("#panel-pipeline-column-1:visible"))
        .to_have_text("Dynamic Test")
        .await?;
    expect(page.locator("#panel-pipeline .job:visible"))
        .to_have_count(3)
        .await?;
    expect(page.locator(".connections path[data-connection][d]"))
        .to_have_count(2)
        .await?;
    expect(page.locator("#tab-jobs .count"))
        .to_have_text("2")
        .await?;
    expect(page.locator("#panel-pipeline-job-test_pkg__alpha .badge.dynamic"))
        .to_have_text("Dynamic")
        .await?;

    // Clicking the dynamically added job opens #timeline with parent_job_id + payload_sha256.
    page.locator("#panel-pipeline-job-test_pkg__alpha")
        .click(None)
        .await?;
    let origin = page.locator("#timeline .dynamic-origin:visible");
    expect(origin.clone())
        .to_have_attribute("data-origin-parent", "plan")
        .await?;
    expect(origin.clone())
        .to_have_attribute("data-origin-sha256", PAYLOAD_SHA)
        .await?;
    expect(origin.clone()).to_contain_text("plan").await?;
    expect(origin).to_contain_text(PAYLOAD_SHA_SHORT).await?;
    Ok(())
}
