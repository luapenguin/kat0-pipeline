// SPDX-License-Identifier: AGPL-3.0-only

use kat0_pipeline_protocol::model::{DiagnosticHint, FailureOrigin};
use leptos::prelude::*;

fn origin_slug(origin: FailureOrigin) -> &'static str {
    match origin {
        FailureOrigin::NewRegression => "new-regression",
        FailureOrigin::KnownFlaky => "known-flaky",
        FailureOrigin::PersistentFailure => "persistent-failure",
        FailureOrigin::EnvironmentIssue => "environment-issue",
        _ => "environment-issue",
    }
}

pub(crate) fn render_diagnostics(diagnostics: Vec<DiagnosticHint>) -> impl IntoView {
    (!diagnostics.is_empty()).then(move || {
        view! {
            <section class="diagnostics" aria-label="Actionable diagnostics">
                <ul class="diagnostic-list" role="list">
                    {diagnostics.into_iter().map(|hint| {
                        let slug = origin_slug(hint.origin);
                        let badge_class = format!("badge diagnostic-origin {slug}");
                        let origin_label = hint.origin.label();
                        let has_fixes = !hint.suggested_fixes.is_empty();
                        let code_attr = hint.code.clone();
                        let location = hint.source_file.map(|file| match hint.source_line {
                            Some(line) => format!("{file}:{line}"),
                            None => file,
                        });
                        let commit = hint.last_passed_git_sha.map(|full| {
                            let short: String = full.chars().take(8).collect();
                            (short, full)
                        });
                        let has_meta = location.is_some() || commit.is_some();
                        view! {
                            <li class="diagnostic-card" data-diagnostic-code=code_attr data-diagnostic-origin=slug>
                                <div class="diagnostic-header">
                                    <span class=badge_class>{origin_label}</span>
                                    <code class="diagnostic-code">{hint.code}</code>
                                </div>
                                {has_meta.then(|| view! {
                                    <div class="diagnostic-meta">
                                        {location.map(|loc| view! {
                                            <span class="diagnostic-chip diagnostic-location">
                                                <span class="diagnostic-chip-label">"Location"</span>
                                                <code>{loc}</code>
                                            </span>
                                        })}
                                        {commit.map(|(short, full)| view! {
                                            <span class="diagnostic-chip diagnostic-commit" title=full>
                                                <span class="diagnostic-chip-label">"Last green"</span>
                                                <code>{short}</code>
                                            </span>
                                        })}
                                    </div>
                                })}
                                <p class="diagnostic-summary">{hint.summary}</p>
                                <p class="diagnostic-cause">
                                    <strong>"Probable cause: "</strong>
                                    {hint.probable_cause}
                                </p>
                                {has_fixes.then(|| view! {
                                    <div class="diagnostic-fixes-block">
                                        <span class="diagnostic-label">"Suggested fixes"</span>
                                        <ol class="diagnostic-fixes">
                                            {hint.suggested_fixes.into_iter().map(|fix| view! {
                                                <li>{fix}</li>
                                            }).collect_view()}
                                        </ol>
                                    </div>
                                })}
                                {hint.rerun_command.map(|cmd| view! {
                                    <div class="diagnostic-rerun">
                                        <span class="diagnostic-label">"Rerun"</span>
                                        <code>{cmd}</code>
                                    </div>
                                })}
                            </li>
                        }
                    }).collect_view()}
                </ul>
            </section>
        }
    })
}
