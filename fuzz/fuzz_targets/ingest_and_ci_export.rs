// SPDX-License-Identifier: AGPL-3.0-only

#![no_main]
#![forbid(unsafe_code)]

use kat0_pipeline_engine::{
    CiExportOptions, CiProvider, CiTargetOs, IngestFormat, IngestOptions, ReleaseExportOptions,
    ReleaseKat0Verify, WorkflowDoc, compute_impact_selection, export_ci_yaml, export_release_yaml,
    glob_matches, ingest_report, workflow_has_pinned_digests,
};
use kat0_pipeline_protocol::v3::RunState;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let opts = IngestOptions::default();
    for format in [
        IngestFormat::NextestJson,
        IngestFormat::JunitXml,
        IngestFormat::PytestJson,
        IngestFormat::VitestJson,
    ] {
        if let Ok(events) = ingest_report(format, data, &opts) {
            let mut iter = events.into_iter();
            if let Some(first) = iter.next()
                && let Ok(mut state) = RunState::start(first)
            {
                for event in iter {
                    let _ = state.apply(event);
                }
            }
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = CiTargetOs::parse(text);
        let _ = ReleaseKat0Verify::parse(text);
        if let Some((pat, candidate)) = text.split_once('\n') {
            let _ = glob_matches(pat, candidate);
        }
        if let Ok(doc) = WorkflowDoc::parse_toml(text)
            .or_else(|_| WorkflowDoc::parse_json(text))
        {
            let _ = workflow_has_pinned_digests(&doc);
            if let Some(ci) = &doc.ci {
                let _ = ci.validate();
            }
            let export_opts = CiExportOptions::new("kat0-pipeline.toml", "0.16.0");
            if let Ok(gh_a) = export_ci_yaml(&doc, CiProvider::Github, &export_opts)
                && let Ok(gh_b) = export_ci_yaml(&doc, CiProvider::Github, &export_opts)
            {
                assert_eq!(gh_a, gh_b);
            }
            let _ = export_ci_yaml(&doc, CiProvider::Gitlab, &export_opts);

            let mut multi_opts = CiExportOptions::new("kat0-pipeline.toml", "0.16.0");
            multi_opts.target_os = vec![CiTargetOs::Linux, CiTargetOs::Macos, CiTargetOs::Windows];
            multi_opts.check_portable = true;
            multi_opts.strict_digests = true;
            if let Ok(gh_a) = export_ci_yaml(&doc, CiProvider::Github, &multi_opts)
                && let Ok(gh_b) = export_ci_yaml(&doc, CiProvider::Github, &multi_opts)
            {
                assert_eq!(gh_a, gh_b);
            }
            let _ = export_ci_yaml(&doc, CiProvider::Gitlab, &multi_opts);

            let rel_opts = ReleaseExportOptions::new("release.toml", "0.21.0");
            if let Ok(rel_gh_a) = export_release_yaml(&doc, CiProvider::Github, &rel_opts)
                && let Ok(rel_gh_b) = export_release_yaml(&doc, CiProvider::Github, &rel_opts)
            {
                assert_eq!(rel_gh_a, rel_gh_b);
            }
            if let Ok(rel_gl_a) = export_release_yaml(&doc, CiProvider::Gitlab, &rel_opts)
                && let Ok(rel_gl_b) = export_release_yaml(&doc, CiProvider::Gitlab, &rel_opts)
            {
                assert_eq!(rel_gl_a, rel_gl_b);
            }

            if let Ok(compiled) = doc.compile() {
                let changed: Vec<String> = text
                    .lines()
                    .take(32)
                    .map(str::to_owned)
                    .collect();
                if let Ok(selection) = compute_impact_selection(&compiled, &changed) {
                    // Invariant: every selected job must have all upstream `needs` also selected.
                    for job_id in &selection.selected_jobs {
                        if let Some(spec) = compiled.plan.job(job_id) {
                            for dep in &spec.needs {
                                assert!(selection.selected_jobs.contains(dep));
                            }
                        }
                    }
                }
            }
        }
    }
});
