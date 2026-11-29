// SPDX-License-Identifier: AGPL-3.0-only

//! Failed-task rerun planning (`compute_rerun_plan`) preserving the minimal transitive closure
//! of upstream `needs` dependencies while marking unaffected jobs/cases as `Skipped(Filtered)`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use kat0_pipeline_protocol::{
    limits::MAX_SNAPSHOT_BYTES,
    model::{Definition, Snapshot, Status},
};
use serde::{Deserialize, Serialize};

use crate::{EngineError, dag::DagPlan};

/// Schema version for serialized [`RerunSelection`] files passed via `KAT0_PIPELINE_SELECTION_FILE`.
pub const RERUN_SELECTION_SCHEMA_VERSION: u32 = 1;

/// Serialized rerun plan identifying which jobs and cases must execute vs be skipped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RerunSelection {
    /// Format version; must equal [`RERUN_SELECTION_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Jobs that must run (failed/cancelled targets plus transitive `needs` prerequisites).
    pub selected_jobs: BTreeSet<String>,
    /// Per-job case allowlist when only specific cases inside a job need rerunning.
    /// Jobs present in [`Self::selected_jobs`] without an entry here run all of their cases/steps.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub selected_cases: BTreeMap<String, BTreeSet<String>>,
    /// Jobs explicitly excluded from this rerun (marked `Skipped(Filtered)`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub skipped_jobs: BTreeSet<String>,
}

impl RerunSelection {
    /// Returns `true` when `job_id` is selected to execute.
    pub fn should_run_job(&self, job_id: &str) -> bool {
        self.selected_jobs.contains(job_id)
    }

    /// Returns `true` when `(job_id, case_id)` should execute under this selection.
    pub fn should_run_case(&self, job_id: &str, case_id: &str) -> bool {
        if !self.selected_jobs.contains(job_id) {
            return false;
        }
        match self.selected_cases.get(job_id) {
            Some(cases) => cases.contains(case_id),
            None => true,
        }
    }

    /// Returns `true` when there are no failed/cancelled targets to rerun.
    pub fn is_empty(&self) -> bool {
        self.selected_jobs.is_empty()
    }

    /// Encodes this selection as bounded JSON for `KAT0_PIPELINE_SELECTION_FILE`.
    pub fn encode_json(&self) -> Result<Vec<u8>, EngineError> {
        let bytes = serde_json::to_vec(self).map_err(|error| {
            EngineError::new(format!("Failed to encode rerun selection: {error}"))
        })?;
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(EngineError::new(format!(
                "Rerun selection exceeds maximum of {} KiB",
                MAX_SNAPSHOT_BYTES / 1024
            )));
        }
        Ok(bytes)
    }

    /// Decodes and validates a bounded JSON rerun selection file.
    pub fn decode_json(bytes: &[u8]) -> Result<Self, EngineError> {
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(EngineError::new(format!(
                "Rerun selection exceeds maximum of {} KiB",
                MAX_SNAPSHOT_BYTES / 1024
            )));
        }
        let selection: Self = serde_json::from_slice(bytes)
            .map_err(|error| EngineError::new(format!("Invalid rerun selection JSON: {error}")))?;
        if selection.schema_version != RERUN_SELECTION_SCHEMA_VERSION {
            return Err(EngineError::new(format!(
                "Unsupported rerun selection schema_version {}; expected {RERUN_SELECTION_SCHEMA_VERSION}",
                selection.schema_version
            )));
        }
        Ok(selection)
    }
}

/// Computes the minimal rerun plan from a `previous` [`Snapshot`] and current `definition`.
///
/// Selects every job/case that previously ended in [`Status::Failed`] or [`Status::Cancelled`]
/// (or is newly introduced in `definition`), plus the minimal transitive closure of upstream
/// `dependencies` (`needs`) required to execute them. All unaffected jobs are listed in
/// [`RerunSelection::skipped_jobs`].
pub fn compute_rerun_plan(
    previous: &Snapshot,
    definition: &Definition,
) -> Result<RerunSelection, EngineError> {
    definition.validate()?;

    let mut deps_by_job: BTreeMap<&str, &[String]> = BTreeMap::new();
    let mut all_job_ids: BTreeSet<String> = BTreeSet::new();
    for job in definition.jobs() {
        deps_by_job.insert(job.id.as_str(), job.dependencies.as_slice());
        all_job_ids.insert(job.id.clone());
    }

    let mut selected_jobs: BTreeSet<String> = BTreeSet::new();
    let mut selected_cases: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for job in definition.jobs() {
        let prev_job = previous.jobs().get(&job.id);
        if !job.cases.is_empty() {
            let mut failed_cases = BTreeSet::new();
            for case in &job.cases {
                let case_status = prev_job
                    .and_then(|state| state.cases.get(&case.id))
                    .map(|state| state.row.status);
                if matches!(case_status, Some(Status::Failed | Status::Cancelled) | None) {
                    failed_cases.insert(case.id.clone());
                }
            }
            if !failed_cases.is_empty() {
                selected_jobs.insert(job.id.clone());
                selected_cases.insert(job.id.clone(), failed_cases);
            } else if matches!(
                prev_job.map(|state| state.row.status),
                Some(Status::Failed | Status::Cancelled) | None
            ) {
                // Job failed outside individual cases (e.g. setup/direct step inside the job).
                selected_jobs.insert(job.id.clone());
            }
        } else if matches!(
            prev_job.map(|state| state.row.status),
            Some(Status::Failed | Status::Cancelled) | None
        ) {
            selected_jobs.insert(job.id.clone());
        }
    }

    // Expand minimal transitive closure of `needs` dependencies for all selected targets.
    let mut queue: VecDeque<String> = selected_jobs.iter().cloned().collect();
    while let Some(job_id) = queue.pop_front() {
        if let Some(deps) = deps_by_job.get(job_id.as_str()) {
            for dep in *deps {
                if selected_jobs.insert(dep.clone()) {
                    queue.push_back(dep.clone());
                }
            }
        }
    }

    let skipped_jobs: BTreeSet<String> = all_job_ids.difference(&selected_jobs).cloned().collect();

    Ok(RerunSelection {
        schema_version: RERUN_SELECTION_SCHEMA_VERSION,
        selected_jobs,
        selected_cases,
        skipped_jobs,
    })
}

/// Computes a rerun plan for a compiled [`DagPlan`], additionally keeping `always()` cleanup jobs
/// selected when at least one job is being rerun without pulling in unaffected passed siblings.
pub fn compute_rerun_plan_for_dag(
    previous: &Snapshot,
    plan: &DagPlan,
) -> Result<RerunSelection, EngineError> {
    let mut selection = compute_rerun_plan(previous, plan.definition())?;
    if selection.is_empty() {
        return Ok(selection);
    }
    for job_id in plan.topological_order() {
        if selection.selected_jobs.contains(job_id) {
            continue;
        }
        if let Some(spec) = plan.job(job_id)
            && spec
                .condition
                .as_ref()
                .is_some_and(|cond| cond.runs_on_abort())
            && spec
                .needs
                .iter()
                .any(|dep| selection.selected_jobs.contains(dep))
        {
            selection.selected_jobs.insert(job_id.clone());
            selection.skipped_jobs.remove(job_id);
        }
    }
    Ok(selection)
}

#[cfg(test)]
mod tests {
    use kat0_pipeline_protocol::{
        builder::PipelineBuilder,
        model::{JobState, Row},
    };

    use super::*;
    use crate::{Condition, DagJobSpec};

    #[test]
    fn selects_failed_and_cancelled_targets_with_transitive_dependencies() {
        let def = PipelineBuilder::new("CI", "Rerun test")
            .stage("Prepare", |s| {
                s.job("prep", "Prepare", |_| {});
            })
            .stage("Verify", |s| {
                s.test_job("auth", "Auth", |j| {
                    j.depends_on("prep").case("login", "Login", |_| {}).case(
                        "logout",
                        "Logout",
                        |_| {},
                    );
                });
                s.test_job("billing", "Billing", |j| {
                    j.depends_on("prep").case("charge", "Charge", |_| {});
                });
            })
            .stage("Cleanup", |s| {
                s.job("cleanup", "Cleanup", |j| {
                    j.depends_on_all(["auth", "billing"]);
                });
            })
            .build()
            .unwrap();

        let prev = Snapshot::from_parts(
            def.clone(),
            Status::Failed,
            100,
            BTreeMap::from([
                (
                    "prep".into(),
                    JobState {
                        row: Row::completed(Status::Passed, 0, 20),
                        steps: BTreeMap::new(),
                        cases: BTreeMap::new(),
                    },
                ),
                (
                    "auth".into(),
                    JobState {
                        row: Row::completed(Status::Failed, 20, 40),
                        steps: BTreeMap::new(),
                        cases: BTreeMap::from([
                            (
                                "login".into(),
                                kat0_pipeline_protocol::model::CaseState {
                                    row: Row::completed(Status::Passed, 20, 15),
                                    steps: BTreeMap::new(),
                                },
                            ),
                            (
                                "logout".into(),
                                kat0_pipeline_protocol::model::CaseState {
                                    row: Row::completed(Status::Failed, 35, 25),
                                    steps: BTreeMap::new(),
                                },
                            ),
                        ]),
                    },
                ),
                (
                    "billing".into(),
                    JobState {
                        row: Row::completed(Status::Passed, 20, 30),
                        steps: BTreeMap::new(),
                        cases: BTreeMap::from([(
                            "charge".into(),
                            kat0_pipeline_protocol::model::CaseState {
                                row: Row::completed(Status::Passed, 20, 30),
                                steps: BTreeMap::new(),
                            },
                        )]),
                    },
                ),
                (
                    "cleanup".into(),
                    JobState {
                        row: Row::completed(Status::Passed, 60, 40),
                        steps: BTreeMap::new(),
                        cases: BTreeMap::new(),
                    },
                ),
            ]),
        )
        .unwrap();

        let plan = compute_rerun_plan(&prev, &def).unwrap();
        assert_eq!(
            plan.selected_jobs,
            BTreeSet::from(["prep".into(), "auth".into()])
        );
        assert_eq!(
            plan.selected_cases.get("auth"),
            Some(&BTreeSet::from(["logout".into()]))
        );
        assert!(plan.should_run_case("auth", "logout"));
        assert!(!plan.should_run_case("auth", "login"));
        assert!(!plan.should_run_job("billing"));
        assert!(plan.skipped_jobs.contains("billing"));

        // Round-trip serialization check.
        let encoded = plan.encode_json().unwrap();
        assert_eq!(RerunSelection::decode_json(&encoded).unwrap(), plan);

        // DAG-aware plan keeps always() cleanup without pulling in passed sibling `billing`.
        let mut prep = DagJobSpec::new("prep", "Prepare");
        prep.is_test = false;
        let mut auth = DagJobSpec::new("auth", "Auth");
        auth.needs = vec!["prep".into()];
        let mut billing = DagJobSpec::new("billing", "Billing");
        billing.needs = vec!["prep".into()];
        let mut cleanup = DagJobSpec::new("cleanup", "Cleanup");
        cleanup.is_test = false;
        cleanup.needs = vec!["auth".into(), "billing".into()];
        cleanup.condition = Some(Condition::always());
        let dag = DagPlan::compile("CI", "Rerun", vec![prep, auth, billing, cleanup]).unwrap();

        let dag_selection = compute_rerun_plan_for_dag(&prev, &dag).unwrap();
        assert_eq!(
            dag_selection.selected_jobs,
            BTreeSet::from(["prep".into(), "auth".into(), "cleanup".into()])
        );
        assert_eq!(
            dag_selection.skipped_jobs,
            BTreeSet::from(["billing".into()])
        );
    }
}
