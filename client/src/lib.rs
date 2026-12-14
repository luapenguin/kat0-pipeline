// SPDX-License-Identifier: AGPL-3.0-only

//! Client-side WebAssembly (Leptos CSR) pipeline report and live SSE viewer.
//!
//! Hydrates the `#panel` container from the embedded `<script id="run-data" type="application/json">`
//! snapshot and, when `data-live="true"` is present, subscribes to `/events` (with `/snapshot`
//! fallback) to render live pipeline state transitions without external network access.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![deny(clippy::indexing_slicing)]

use kat0_pipeline_protocol::model::{
    AttemptRecord, Definition, FailureKind, Job, JobOrigin, Snapshot, Status,
};
use leptos::{either::Either, mount::mount_to, prelude::*};
use wasm_bindgen::{JsCast, JsValue, prelude::wasm_bindgen};

mod components;
mod graph;
mod stream;

use components::{
    JobButton, Metrics, Tab, TabBar, button_id, duration_text, focus, render_diagnostics,
    status_class, status_label,
};
use graph::pipeline;

/// Hydrates the pipeline report panel into the `#panel` DOM element from the embedded
/// `#run-data` JSON snapshot.
///
/// When `#panel` has `data-live="true"`, the mounted view opens a same-origin SSE stream to
/// `/events` (falling back to `/snapshot`) to apply live run updates; otherwise it renders in
/// strictly offline mode.
///
/// # Errors
///
/// Returns a [`JsValue`] error string when `#panel` or `#run-data` is missing from the DOM,
/// `#panel` is not an `HtmlElement`, the snapshot JSON fails to deserialize, or the pipeline
/// definition fails protocol validation.
#[wasm_bindgen(js_name = hydrate)]
pub fn mount_report() -> Result<(), JsValue> {
    let document = document();
    let root = document
        .get_element_by_id("panel")
        .ok_or_else(|| JsValue::from_str("Missing report mount point"))?
        .dyn_into::<web_sys::HtmlElement>()?;
    let live = root.get_attribute("data-live").as_deref() == Some("true");
    let json = document
        .get_element_by_id("run-data")
        .and_then(|element| element.text_content())
        .ok_or_else(|| JsValue::from_str("Missing run snapshot"))?;
    let initial: Snapshot =
        serde_json::from_str(&json).map_err(|error| JsValue::from_str(&error.to_string()))?;
    initial
        .definition()
        .validate()
        .map_err(|error| JsValue::from_str(&error.to_string()))?;
    document.set_title(&initial.definition().title);
    mount_to(root, move || view! { <Report initial live/> }).forget();
    if let Some(loading) = document.get_element_by_id("panel-loading") {
        loading.remove();
    }
    Ok(())
}

#[component]
fn Report(initial: Snapshot, live: bool) -> impl IntoView {
    let title = initial.definition().title.clone();
    let description = initial.definition().description.clone();
    let (snapshot, write_snapshot) = {
        let snapshot = RwSignal::new(initial);
        (snapshot.read_only(), snapshot)
    };
    let disconnected = RwSignal::new(false);
    let _live_stream = live
        .then(|| stream::connect(write_snapshot, disconnected))
        .flatten()
        .map(StoredValue::new_local);
    let active = RwSignal::new(Tab::Pipeline);
    let selected = RwSignal::<Option<String>>::new(None);
    let close_details = move || {
        if let Some(job_id) = selected.get_untracked() {
            selected.set(None);
            focus(&button_id(active.get_untracked(), &job_id));
        }
    };
    let run_status = Memo::new(move |_| snapshot.with(|run| run.status));
    let flaky_count = Memo::new(move |_| snapshot.with(|run| run.summary().cases_flaky));
    let active_work = Memo::new(move |_| snapshot.with(Snapshot::active_label));
    // Monotonic topology key (`Copy`, zero allocations): changes only when `GraphExpanded`
    // appends columns or jobs so plain ticks and status updates never rebuild the DAG DOM.
    let topology_key = Memo::new(move |_| {
        snapshot.with(|run| {
            let def = run.definition();
            (def.columns.len(), def.jobs().count())
        })
    });
    let job_count = Memo::new(move |_| snapshot.with(|run| test_jobs(run.definition()).count()));
    let test_count = Memo::new(move |_| snapshot.with(|run| run.definition().test_case_count()));
    let failed = Memo::new(move |_| {
        snapshot.with(|run| {
            test_jobs(run.definition())
                .filter(|job| run.job_status(&job.id) == Some(Status::Failed))
                .count()
        })
    });
    let diagnostics_count = Memo::new(move |_| snapshot.with(|run| run.diagnostics().len()));

    view! {
        <main id="panel-ready" class="snapshot-view" on:keydown=move |event: web_sys::KeyboardEvent| {
            if event.key() == "Escape" {
                close_details();
            }
        }>
            <header class="snapshot-heading">
                <h1>{title}</h1>
                <p id="pipeline-flow">{description}</p>
                <p id="active-step" class="active-step" role="status" hidden=move || active_work.with(Option::is_none)>
                    {move || active_work.get().map(|label| format!("Now running: {label}"))}
                </p>
            </header>
            <div class="toolbar">
                <TabBar active selected failed job_count test_count/>
                <div class="run-summary">
                    <span id="status" class=move || status_class(run_status.get()) role="status">
                        {move || status_label(run_status.get())}
                    </span>
                    <span id="flaky-summary" class="badge flaky" role="status" hidden=move || flaky_count.get() == 0>
                        {move || format!("{} flaky", flaky_count.get())}
                    </span>
                    <span>"Total: "<span id="elapsed" class="duration">
                        {move || snapshot.with(|run| duration_text(Some(run.elapsed_ms)))}
                    </span></span>
                    <span role="status" hidden=move || !disconnected.get()>"Live updates unavailable"</span>
                </div>
            </div>
            <section id=Tab::Pipeline.panel_id() role="tabpanel" aria-labelledby=Tab::Pipeline.id()
                aria-describedby="pipeline-flow" hidden=move || active.get() != Tab::Pipeline>
                <For each=move || [topology_key.get()] key=|key| *key let:_key>
                    {snapshot.with_untracked(|run| pipeline(run.definition(), snapshot, selected))}
                </For>
            </section>
            <section class="list-panel" id=Tab::Jobs.panel_id() role="tabpanel" aria-labelledby=Tab::Jobs.id()
                hidden=move || active.get() != Tab::Jobs>
                <JobList topology_key snapshot selected tab=Tab::Jobs/>
            </section>
            <section class="list-panel" id=Tab::Failed.panel_id() role="tabpanel" aria-labelledby=Tab::Failed.id() tabindex="0"
                hidden=move || active.get() != Tab::Failed>
                <JobList topology_key snapshot selected tab=Tab::Failed/>
                <p class="empty-jobs" hidden=move || failed.get() != 0>"No failed jobs."</p>
                {move || {
                    let count = diagnostics_count.get();
                    (count > 0).then(|| {
                        let hints = snapshot.with_untracked(|run| run.diagnostics().to_vec());
                        view! {
                            <div class="failed-diagnostics">
                                <h3>"Actionable diagnostics"</h3>
                                {render_diagnostics(hints)}
                            </div>
                        }
                    })
                }}
            </section>
            <section class="list-panel" id=Tab::Tests.panel_id() role="tabpanel" aria-labelledby=Tab::Tests.id() tabindex="0"
                hidden=move || active.get() != Tab::Tests>
                <Show when=move || active.get() == Tab::Tests>
                    {move || {
                        let _ = topology_key.get();
                        snapshot.with_untracked(|run| {
                            test_jobs(run.definition())
                                .map(|job| {
                                    view! {
                                        <section class="progress" aria-label=job.title.clone()>
                                            {job_details(snapshot, job.id.clone(), HeadingLevel::H2)}
                                        </section>
                                    }
                                })
                                .collect_view()
                        })
                    }}
                </Show>
            </section>
            <section class="timeline" id="timeline" aria-labelledby="timeline-title" hidden=move || selected.with(Option::is_none)>
                <div class="progress">
                    <div class="progress-header">
                        <h2 id="timeline-title">"Job details"</h2>
                        <button class="close-timeline" type="button" on:click=move |_| close_details()>"Close"</button>
                    </div>
                    {move || selected.get().map(|id| job_details(snapshot, id, HeadingLevel::H3))}
                </div>
            </section>
        </main>
    }
}

fn test_jobs(definition: &Definition) -> impl Iterator<Item = &Job> {
    definition.jobs().filter(|job| job.is_test)
}

#[component]
fn JobList(
    topology_key: Memo<(usize, usize)>,
    snapshot: ReadSignal<Snapshot>,
    selected: RwSignal<Option<String>>,
    tab: Tab,
) -> impl IntoView {
    view! {
        <ul class="job-list" role="list">
            {move || {
                let _ = topology_key.get();
                snapshot.with_untracked(|run| {
                    test_jobs(run.definition())
                        .map(|job| {
                            let job_id = StoredValue::new(job.id.clone());
                            view! {
                                <li hidden=move || tab == Tab::Failed && snapshot.with(|run| {
                                    job_id.with_value(|id| run.job_status(id) != Some(Status::Failed))
                                })>
                                    <JobButton snapshot selected tab job_id title=job.title.clone() origin=job.origin.clone()/>
                                </li>
                            }
                        })
                        .collect_view()
                })
            }}
        </ul>
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HeadingLevel {
    H2,
    H3,
}

fn job_details(
    snapshot: ReadSignal<Snapshot>,
    job_id: String,
    heading: HeadingLevel,
) -> impl IntoView {
    let location = snapshot.with_untracked(|run| find_job_location(run.definition(), &job_id));
    let job_id = StoredValue::new(job_id);
    // Track only lightweight structural counts (Copy, zero allocations) so ticks and status
    // transitions never clone the Job definition or rebuild the DOM.
    let structure = Memo::new(move |_| {
        snapshot.with(|run| {
            job_id.with_value(|id| {
                lookup_job(run.definition(), location, id).map(|job| {
                    let case_steps: usize = job.cases.iter().map(|case| case.steps.len()).sum();
                    let attachments = run
                        .attachments()
                        .iter()
                        .filter(|record| record.job_id == *id)
                        .count();
                    let attempts = run.jobs().get(id).map_or(0, |state| {
                        state.row.retry_count()
                            + state.steps.values().map(|r| r.retry_count()).sum::<usize>()
                            + state
                                .cases
                                .values()
                                .map(|c| {
                                    c.row.retry_count()
                                        + c.steps.values().map(|r| r.retry_count()).sum::<usize>()
                                })
                                .sum::<usize>()
                    });
                    let diagnostics = run.diagnostics_for(id).count();
                    (
                        job.steps.len(),
                        job.cases.len(),
                        case_steps,
                        attachments,
                        attempts,
                        diagnostics,
                    )
                })
            })
        })
    });
    move || {
        let _ = structure.get();
        let (job, job_attachments, job_attempts, job_diagnostics) =
            snapshot.with_untracked(|run| {
                job_id.with_value(|id| {
                    let job = lookup_job(run.definition(), location, id).cloned()?;
                    let attachments: Vec<_> = run
                        .attachments()
                        .iter()
                        .filter(|record| record.job_id == *id)
                        .cloned()
                        .collect();
                    let attempts = run
                        .row(id, None)
                        .map(|row| row.attempts.clone())
                        .unwrap_or_default();
                    let diagnostics: Vec<_> = run.diagnostics_for(id).cloned().collect();
                    Some((job, attachments, attempts, diagnostics))
                })
            })?;
        let has_steps = !job.steps.is_empty();
        let has_cases = !job.cases.is_empty();
        let has_entries = has_steps || has_cases;
        let direct_attachments: Vec<_> = job_attachments
            .iter()
            .filter(|record| record.case_id.is_none() && record.step_id.is_none())
            .map(|record| record.attachment.clone())
            .collect();
        let title_heading = match heading {
            HeadingLevel::H2 => Either::Left(view! { <h2 class="detail-title">{job.title}</h2> }),
            HeadingLevel::H3 => Either::Right(view! { <h3 class="detail-title">{job.title}</h3> }),
        };
        Some(view! {
            <div class="row">
                {title_heading}
                <span class="metrics"><Metrics snapshot job_id/></span>
            </div>
            {render_job_origin(job.origin)}
            {render_matrix_values(job.matrix_values)}
            {render_diagnostics(job_diagnostics)}
            {render_attempts(job_attempts)}
            {render_attachments(direct_attachments)}
            <ol class="steps" role="list" hidden=!has_steps>
                {job.steps.into_iter().map(|step| {
                    let step_attachments: Vec<_> = job_attachments
                        .iter()
                        .filter(|record| {
                            record.case_id.is_none()
                                && record.step_id.as_deref() == Some(step.id.as_str())
                        })
                        .map(|record| record.attachment.clone())
                        .collect();
                    let step_attempts = snapshot.with_untracked(|run| {
                        job_id.with_value(|id| {
                            run.row(id, Some(&step.id))
                                .map(|row| row.attempts.clone())
                                .unwrap_or_default()
                        })
                    });
                    view! {
                        <li>
                            <div class="row">
                                <span class="step-title">{step.title}</span>
                                <span class="metrics"><Metrics snapshot job_id step=step.id/></span>
                            </div>
                            {render_attempts(step_attempts)}
                            {render_attachments(step_attachments)}
                        </li>
                    }
                }).collect_view()}
            </ol>
            <ol class="cases" role="list" hidden=!has_cases>
                {job.cases.into_iter().map(|case| {
                    let case_id = case.id;
                    let has_case_steps = !case.steps.is_empty();
                    let case_attachments: Vec<_> = job_attachments
                        .iter()
                        .filter(|record| {
                            record.case_id.as_deref() == Some(case_id.as_str())
                                && record.step_id.is_none()
                        })
                        .map(|record| record.attachment.clone())
                        .collect();
                    let case_attempts = snapshot.with_untracked(|run| {
                        job_id.with_value(|id| {
                            run.case_row(id, &case_id, None)
                                .map(|row| row.attempts.clone())
                                .unwrap_or_default()
                        })
                    });
                    view! {
                        <li class="case">
                            <div class="row">
                                <span class="case-title">{case.title}</span>
                                <span class="metrics"><Metrics snapshot job_id case=case_id.clone()/></span>
                            </div>
                            {render_attempts(case_attempts)}
                            {render_attachments(case_attachments)}
                            <ol class="steps" role="list" hidden=!has_case_steps>
                                {case.steps.into_iter().map(|step| {
                                    let step_attachments: Vec<_> = job_attachments
                                        .iter()
                                        .filter(|record| {
                                            record.case_id.as_deref() == Some(case_id.as_str())
                                                && record.step_id.as_deref()
                                                    == Some(step.id.as_str())
                                        })
                                        .map(|record| record.attachment.clone())
                                        .collect();
                                    let step_attempts = snapshot.with_untracked(|run| {
                                        job_id.with_value(|id| {
                                            run.case_row(id, &case_id, Some(&step.id))
                                                .map(|row| row.attempts.clone())
                                                .unwrap_or_default()
                                        })
                                    });
                                    view! {
                                        <li>
                                            <div class="row">
                                                <span class="step-title">{step.title}</span>
                                                <span class="metrics"><Metrics snapshot job_id case=case_id.clone() step=step.id/></span>
                                            </div>
                                            {render_attempts(step_attempts)}
                                            {render_attachments(step_attachments)}
                                        </li>
                                    }
                                }).collect_view()}
                            </ol>
                        </li>
                    }
                }).collect_view()}
            </ol>
            <p class="empty-steps" hidden=has_entries>"No steps recorded."</p>
        })
    }
}

fn render_job_origin(origin: JobOrigin) -> impl IntoView {
    match origin {
        JobOrigin::Dynamic {
            parent_job_id,
            payload_sha256,
        } => {
            let short_sha = payload_sha256
                .get(..12)
                .unwrap_or(payload_sha256.as_str())
                .to_owned();
            let parent_attr = parent_job_id.clone();
            let sha_attr = payload_sha256.clone();
            Some(view! {
                <div class="dynamic-origin" data-origin-parent=parent_attr data-origin-sha256=sha_attr>
                    <span class="badge dynamic">"Dynamic"</span>
                    <span class="origin-meta">
                        "from "<code>{parent_job_id}</code>
                        " · sha256:"<code title=payload_sha256>{short_sha}</code>
                    </span>
                </div>
            })
        }
        _ => None,
    }
}

fn render_matrix_values(values: std::collections::BTreeMap<String, String>) -> impl IntoView {
    (!values.is_empty()).then(move || {
        view! {
            <ul class="matrix-tags" role="list" aria-label="Matrix values">
                {values.into_iter().map(|(key, value)| view! {
                    <li class="badge matrix-tag">{format!("{key}={value}")}</li>
                }).collect_view()}
            </ul>
        }
    })
}

fn render_attempts(attempts: Vec<AttemptRecord>) -> impl IntoView {
    (!attempts.is_empty()).then(move || {
        view! {
            <ul class="attempts" role="list" aria-label="Prior failed attempts">
                {attempts.into_iter().map(|item| {
                    let kind = match item.kind {
                        Some(FailureKind::Startup) => "startup",
                        Some(FailureKind::Assertion) => "assertion",
                        Some(FailureKind::Timeout) => "timeout",
                        Some(FailureKind::Execution) | Some(_) => "execution",
                        None => "failed",
                    };
                    let label = format!(
                        "Attempt {} failed ({kind}) in {}",
                        item.attempt,
                        duration_text(Some(item.duration_ms))
                    );
                    view! { <li class="attempt-entry">{label}</li> }
                }).collect_view()}
            </ul>
        }
    })
}

fn render_attachments(
    attachments: Vec<kat0_pipeline_protocol::model::Attachment>,
) -> impl IntoView {
    (!attachments.is_empty()).then(move || {
        view! {
            <ul class="attachments" role="list">
                {attachments.into_iter().map(|item| view! {
                    <li class="attachment">
                        <span class="attachment-label">{item.label}</span>
                        <code class="attachment-path">{item.path}</code>
                        <span class="attachment-mime">{item.mime_type}</span>
                    </li>
                }).collect_view()}
            </ul>
        }
    })
}

fn find_job_location(definition: &Definition, job_id: &str) -> Option<(usize, usize)> {
    definition
        .columns
        .iter()
        .enumerate()
        .find_map(|(col_idx, column)| {
            column
                .jobs
                .iter()
                .position(|job| job.id == job_id)
                .map(|job_idx| (col_idx, job_idx))
        })
}

fn lookup_job<'a>(
    definition: &'a Definition,
    location: Option<(usize, usize)>,
    job_id: &str,
) -> Option<&'a Job> {
    if let Some((col_idx, job_idx)) = location
        && let Some(job) = definition
            .columns
            .get(col_idx)
            .and_then(|column| column.jobs.get(job_idx))
        && job.id == job_id
    {
        return Some(job);
    }
    definition.jobs().find(|job| job.id == job_id)
}
