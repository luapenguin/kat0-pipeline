// SPDX-License-Identifier: AGPL-3.0-only

//! Pure path-based impact analysis (`--changed-since`) over a [`CompiledWorkflow`].
//!
//! Filters jobs using declarative `paths` and `paths_ignore` globs while preserving every
//! transitive `needs` ancestor so the resulting selection is always a valid, acyclic DAG subset.

use std::collections::{BTreeSet, VecDeque};

use kat0_pipeline_protocol::limits::{MAX_CHANGED_PATHS, MAX_EVENT_VALUE_BYTES, MAX_PATH_FILTERS};

use crate::{EngineError, workflow::CompiledWorkflow};

/// Result of evaluating changed repository paths against a [`CompiledWorkflow`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImpactSelection {
    /// Concrete jobs directly matched by at least one changed repository path.
    pub directly_impacted: BTreeSet<String>,
    /// Full set of jobs that must execute (`directly_impacted` plus all transitive `needs`).
    pub selected_jobs: BTreeSet<String>,
    /// Jobs skipped because neither they nor any downstream dependent were impacted.
    pub skipped_jobs: BTreeSet<String>,
}

/// Validates a list of job-level `paths` or `paths_ignore` glob filters.
pub(crate) fn validate_job_path_filters(
    job_id: &str,
    field: &str,
    patterns: &[String],
) -> Result<(), EngineError> {
    if patterns.len() > MAX_PATH_FILTERS {
        return Err(EngineError::new(format!(
            "Job {job_id:?} `{field}` exceeds maximum of {MAX_PATH_FILTERS} entries"
        )));
    }
    for pattern in patterns {
        validate_relative_posix_pattern(job_id, field, pattern)?;
    }
    Ok(())
}

fn validate_relative_posix_pattern(
    job_id: &str,
    field: &str,
    pattern: &str,
) -> Result<(), EngineError> {
    if pattern.is_empty() || pattern.len() > MAX_EVENT_VALUE_BYTES {
        return Err(EngineError::new(format!(
            "Job {job_id:?} `{field}` pattern must be 1..={MAX_EVENT_VALUE_BYTES} bytes"
        )));
    }
    if pattern.chars().any(char::is_control) {
        return Err(EngineError::new(format!(
            "Job {job_id:?} `{field}` pattern cannot contain control characters"
        )));
    }
    if pattern.starts_with('/') || pattern.contains('\\') || pattern.contains(':') {
        return Err(EngineError::new(format!(
            "Job {job_id:?} `{field}` pattern {pattern:?} must be a relative POSIX glob"
        )));
    }
    if pattern.split('/').any(|segment| segment == "..") {
        return Err(EngineError::new(format!(
            "Job {job_id:?} `{field}` pattern {pattern:?} cannot traverse parent directories (`..`)"
        )));
    }
    Ok(())
}

/// Validates and normalizes a list of changed repository-relative POSIX paths (`<= MAX_CHANGED_PATHS`).
pub(crate) fn validate_changed_paths(changed_paths: &[String]) -> Result<Vec<String>, EngineError> {
    if changed_paths.len() > MAX_CHANGED_PATHS {
        return Err(EngineError::new(format!(
            "Changed path list has {} entries (maximum {MAX_CHANGED_PATHS})",
            changed_paths.len()
        )));
    }
    let mut normalized = Vec::with_capacity(changed_paths.len());
    for raw in changed_paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cleaned = trimmed.strip_prefix("./").unwrap_or(trimmed);
        if cleaned.is_empty() || cleaned.len() > MAX_EVENT_VALUE_BYTES {
            return Err(EngineError::new(format!(
                "Changed path {raw:?} must be 1..={MAX_EVENT_VALUE_BYTES} bytes"
            )));
        }
        if cleaned.chars().any(char::is_control) {
            return Err(EngineError::new(format!(
                "Changed path {raw:?} cannot contain control characters"
            )));
        }
        if cleaned.starts_with('/') || cleaned.contains('\\') || cleaned.contains(':') {
            return Err(EngineError::new(format!(
                "Changed path {raw:?} must be a relative POSIX path"
            )));
        }
        if cleaned.split('/').any(|segment| segment == "..") {
            return Err(EngineError::new(format!(
                "Changed path {raw:?} cannot traverse parent directories (`..`)"
            )));
        }
        normalized.push(cleaned.to_owned());
    }
    Ok(normalized)
}

/// Computes the impacted job subset for `changed_paths`, automatically pulling in every
/// transitive `needs` ancestor so the selected jobs form a self-contained acyclic DAG.
pub fn compute_impact_selection(
    workflow: &CompiledWorkflow,
    changed_paths: &[String],
) -> Result<ImpactSelection, EngineError> {
    let paths = validate_changed_paths(changed_paths)?;
    let mut directly_impacted = BTreeSet::new();

    if !paths.is_empty() {
        for (job_id, job) in &workflow.jobs {
            if job_matches_paths(&job.paths, &job.paths_ignore, &paths) {
                directly_impacted.insert(job_id.clone());
            }
        }
    }

    let selected_jobs = expand_transitive_needs(workflow, &directly_impacted);
    let skipped_jobs = workflow
        .plan
        .topological_order()
        .iter()
        .filter(|job_id| !selected_jobs.contains(job_id.as_str()))
        .cloned()
        .collect();

    Ok(ImpactSelection {
        directly_impacted,
        selected_jobs,
        skipped_jobs,
    })
}

/// Expands a set of target job IDs to include every transitive upstream `needs` dependency
/// declared in `workflow.plan`.
pub fn expand_transitive_needs(
    workflow: &CompiledWorkflow,
    seed_jobs: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut selected = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    for job_id in seed_jobs {
        if workflow.plan.job(job_id).is_some() && selected.insert(job_id.clone()) {
            queue.push_back(job_id.clone());
        }
    }
    while let Some(current) = queue.pop_front() {
        if let Some(spec) = workflow.plan.job(&current) {
            for dep in &spec.needs {
                if selected.insert(dep.clone()) {
                    queue.push_back(dep.clone());
                }
            }
        }
    }
    selected
}

fn job_matches_paths(include: &[String], ignore: &[String], changed_paths: &[String]) -> bool {
    changed_paths.iter().any(|path| {
        let ignored = ignore.iter().any(|pattern| glob_matches(pattern, path));
        if ignored {
            return false;
        }
        include.is_empty() || include.iter().any(|pattern| glob_matches(pattern, path))
    })
}

/// Non-backtracking linear-time glob matcher supporting `*` (single path segment), `**` (any
/// characters including `/`), and `?` (single non-`/` character).
pub fn glob_matches(pattern: &str, text: &str) -> bool {
    let pat_tokens = tokenize_glob(pattern);
    let text_chars: Vec<char> = text.chars().collect();
    let m = text_chars.len();
    let mut prev = vec![false; m + 1];
    let mut curr = vec![false; m + 1];
    if let Some(first) = prev.first_mut() {
        *first = true;
    }

    for token in pat_tokens {
        curr.fill(false);
        match token {
            GlobToken::DoubleStar => {
                let mut seen_true = false;
                for (&p, c) in prev.iter().zip(curr.iter_mut()) {
                    if p {
                        seen_true = true;
                    }
                    *c = seen_true;
                }
            }
            GlobToken::Star => {
                if let (Some(&p0), Some(c0)) = (prev.first(), curr.first_mut()) {
                    *c0 = p0;
                }
                let mut prev_curr = curr.first().copied().unwrap_or(false);
                for (i, &ch) in text_chars.iter().enumerate() {
                    let from_prev = prev.get(i + 1).copied().unwrap_or(false);
                    let next_val = from_prev || (prev_curr && ch != '/');
                    if let Some(slot) = curr.get_mut(i + 1) {
                        *slot = next_val;
                    }
                    prev_curr = next_val;
                }
            }
            GlobToken::Question => {
                for (i, &ch) in text_chars.iter().enumerate() {
                    if prev.get(i).copied().unwrap_or(false)
                        && ch != '/'
                        && let Some(slot) = curr.get_mut(i + 1)
                    {
                        *slot = true;
                    }
                }
            }
            GlobToken::Literal(expected) => {
                for (i, &ch) in text_chars.iter().enumerate() {
                    if prev.get(i).copied().unwrap_or(false)
                        && ch == expected
                        && let Some(slot) = curr.get_mut(i + 1)
                    {
                        *slot = true;
                    }
                }
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }

    prev.last().copied().unwrap_or(false)
}

#[derive(Clone, Copy)]
enum GlobToken {
    DoubleStar,
    Star,
    Question,
    Literal(char),
}

fn tokenize_glob(pattern: &str) -> Vec<GlobToken> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::with_capacity(chars.len());
    let mut i = 0;
    while let Some(&ch) = chars.get(i) {
        match ch {
            '*' => {
                if chars.get(i + 1) == Some(&'*') {
                    // Collapse consecutive `*` into a single DoubleStar.
                    while chars.get(i) == Some(&'*') {
                        i += 1;
                    }
                    tokens.push(GlobToken::DoubleStar);
                } else {
                    tokens.push(GlobToken::Star);
                    i += 1;
                }
            }
            '?' => {
                tokens.push(GlobToken::Question);
                i += 1;
            }
            ch => {
                tokens.push(GlobToken::Literal(ch));
                i += 1;
            }
        }
    }
    tokens
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WorkflowDoc;

    fn sample_monorepo_workflow() -> CompiledWorkflow {
        let toml = r#"
schema_version = 1
title = "Monorepo CI"
description = "Impact filtering test"

[jobs.setup]
title = "Setup toolchain"
paths = ["Cargo.toml", "Cargo.lock"]
steps = [{ id = "prep", title = "Prep", run = "echo prep" }]

[jobs.core]
title = "Core library"
needs = ["setup"]
paths = ["crates/core/**"]
steps = [{ id = "test", title = "Test core", run = "echo core" }]

[jobs.web]
title = "Web frontend"
needs = ["core"]
paths = ["crates/web/**"]
paths_ignore = ["crates/web/README.md"]
steps = [{ id = "test", title = "Test web", run = "echo web" }]

[jobs.docs]
title = "Docs check"
paths = ["docs/**"]
steps = [{ id = "lint", title = "Lint docs", run = "echo docs" }]
"#;
        WorkflowDoc::parse_toml(toml).unwrap().compile().unwrap()
    }

    #[test]
    fn preserves_transitive_needs_and_excludes_unrelated_jobs() {
        let workflow = sample_monorepo_workflow();
        let selection =
            compute_impact_selection(&workflow, &["crates/web/src/app.rs".to_owned()]).unwrap();

        assert_eq!(
            selection.directly_impacted,
            BTreeSet::from(["web".to_owned()])
        );
        assert_eq!(
            selection.selected_jobs,
            BTreeSet::from(["setup".to_owned(), "core".to_owned(), "web".to_owned()])
        );
        assert_eq!(selection.skipped_jobs, BTreeSet::from(["docs".to_owned()]));
    }

    #[test]
    fn honors_paths_ignore_and_empty_change_sets() {
        let workflow = sample_monorepo_workflow();
        let ignored =
            compute_impact_selection(&workflow, &["crates/web/README.md".to_owned()]).unwrap();
        assert!(ignored.directly_impacted.is_empty());
        assert!(ignored.selected_jobs.is_empty());
        assert_eq!(ignored.skipped_jobs.len(), 4);

        let empty = compute_impact_selection(&workflow, &[]).unwrap();
        assert!(empty.selected_jobs.is_empty());
        assert_eq!(empty.skipped_jobs.len(), 4);
    }

    #[test]
    fn rejects_traversal_absolute_paths_and_excess_changed_paths() {
        let workflow = sample_monorepo_workflow();
        assert!(compute_impact_selection(&workflow, &["../secret.txt".to_owned()]).is_err());
        assert!(compute_impact_selection(&workflow, &["/etc/passwd".to_owned()]).is_err());
        assert!(compute_impact_selection(&workflow, &["a\\b.rs".to_owned()]).is_err());
        assert!(compute_impact_selection(&workflow, &["C:/file.rs".to_owned()]).is_err());

        let too_many: Vec<String> = (0..=MAX_CHANGED_PATHS)
            .map(|i| format!("src/file_{i}.rs"))
            .collect();
        assert!(compute_impact_selection(&workflow, &too_many).is_err());
    }

    #[test]
    fn linear_glob_matcher_handles_wildcards_and_adversarial_patterns() {
        assert!(glob_matches("**/*.rs", "a/b/c/main.rs"));
        assert!(!glob_matches("src/*.rs", "src/sub/main.rs"));
        assert!(glob_matches("src/?.rs", "src/a.rs"));
        assert!(!glob_matches("src/?.rs", "src//.rs"));
        assert!(!glob_matches("a*a*a*a*a*a*a*b", &"a".repeat(200)));
    }
}
