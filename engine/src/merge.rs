// SPDX-License-Identifier: AGPL-3.0-only

//! Deterministic merging of multiple shard [`Snapshot`] documents into a single validated
//! protocol v2 [`Snapshot`].

use std::collections::{BTreeMap, BTreeSet};

use kat0_pipeline_protocol::{
    limits::{
        MAX_ATTACHMENTS_PER_ITEM, MAX_CASES_PER_JOB, MAX_MERGE_SNAPSHOTS, MAX_STEPS_PER_CONTAINER,
        MAX_TOTAL_ATTACHMENTS, MAX_TOTAL_CASES, MAX_TOTAL_STEPS,
    },
    model::{
        AttachmentRecord, Case, CaseState, Column, Definition, Job, JobState, Row, SkipReason,
        Snapshot, Status, Step,
    },
    v2::validate_snapshot,
};

use crate::EngineError;

/// Merges `snapshots` produced by independent shards of the same pipeline definition into one
/// fully validated [`Snapshot`].
///
/// Validation & merge rules:
/// - Enforces `1 <= snapshots.len() <= MAX_MERGE_SNAPSHOTS`.
/// - Verifies every input snapshot passes [`validate_snapshot`] and shares a compatible column/job
///   topology (matching columns, job IDs, dependencies, `is_test`, and matrix metadata).
/// - Executed job/case rows win over `Skipped(ShardExcluded)` / `Skipped(Filtered)` / `Pending`.
/// - When multiple shards executed the same item, status precedence is
///   `Failed > Cancelled > Running > Passed > Skipped > Pending`.
/// - Dynamically discovered cases/steps across shards are unioned cleanly within protocol quotas,
///   and parent job spans are bounded to enclose all merged child case spans so the output always
///   passes [`validate_snapshot`].
pub fn merge_snapshots(snapshots: &[Snapshot]) -> Result<Snapshot, EngineError> {
    if snapshots.is_empty() {
        return Err(EngineError::new(
            "At least one snapshot is required to merge",
        ));
    }
    if snapshots.len() > MAX_MERGE_SNAPSHOTS {
        return Err(EngineError::new(format!(
            "Cannot merge {} snapshots; maximum is {MAX_MERGE_SNAPSHOTS}",
            snapshots.len()
        )));
    }
    for (idx, snapshot) in snapshots.iter().enumerate() {
        validate_snapshot(snapshot).map_err(|error| {
            EngineError::new(format!("Snapshot #{idx} failed validation: {error}"))
        })?;
    }

    let Some((first_snapshot, rest_snapshots)) = snapshots.split_first() else {
        return Err(EngineError::new("Cannot merge zero snapshots"));
    };
    if rest_snapshots.is_empty() {
        return Ok(first_snapshot.clone());
    }

    let base_def = first_snapshot.definition();
    for (idx, snapshot) in rest_snapshots.iter().enumerate() {
        verify_compatible_topology(base_def, snapshot.definition(), idx + 1)?;
    }

    // Build merged definition (preserving base columns/jobs and unioning dynamic cases/steps).
    let mut merged_columns = Vec::with_capacity(base_def.columns.len());
    let mut total_cases = 0usize;
    let mut total_steps = 0usize;

    for (col_idx, base_col) in base_def.columns.iter().enumerate() {
        let mut merged_jobs = Vec::with_capacity(base_col.jobs.len());
        for (job_idx, base_job) in base_col.jobs.iter().enumerate() {
            let job_variants: Vec<&Job> = snapshots
                .iter()
                .filter_map(|snap| {
                    snap.definition()
                        .columns
                        .get(col_idx)
                        .and_then(|col| col.jobs.get(job_idx))
                })
                .collect();

            let merged_steps = merge_step_defs(&job_variants, |j| j.steps.as_slice())?;
            total_steps = total_steps.saturating_add(merged_steps.len());
            if total_steps > MAX_TOTAL_STEPS {
                return Err(EngineError::new(format!(
                    "Merged snapshot exceeds maximum of {MAX_TOTAL_STEPS} total steps"
                )));
            }

            let merged_cases = merge_case_defs(&job_variants, &mut total_cases, &mut total_steps)?;
            merged_jobs.push(Job {
                id: base_job.id.clone(),
                title: base_job.title.clone(),
                is_test: base_job.is_test,
                dependencies: base_job.dependencies.clone(),
                steps: merged_steps,
                cases: merged_cases,
                matrix_group: base_job.matrix_group.clone(),
                matrix_values: base_job.matrix_values.clone(),
                origin: base_job.origin.clone(),
            });
        }
        merged_columns.push(Column {
            title: base_col.title.clone(),
            jobs: merged_jobs,
        });
    }

    let merged_def = Definition {
        title: base_def.title.clone(),
        description: base_def.description.clone(),
        columns: merged_columns,
    };
    merged_def.validate()?;

    let mut merged_elapsed_ms = snapshots
        .iter()
        .map(|snap| snap.elapsed_ms)
        .max()
        .unwrap_or(0);

    let mut merged_jobs_state: BTreeMap<String, JobState> = BTreeMap::new();
    for job in merged_def.jobs() {
        let state = merge_job_state(job, snapshots, &mut merged_elapsed_ms);
        merged_jobs_state.insert(job.id.clone(), state);
    }

    // Aggregate overall run status consistent with v2::validate_snapshot invariants.
    let overall_status = compute_overall_status(snapshots, &merged_jobs_state);
    if overall_status != Status::Running {
        // Ensure no stray Pending/Running rows violate finished-snapshot invariants.
        for state in merged_jobs_state.values_mut() {
            if matches!(state.row.status, Status::Pending) {
                state.row = Row::skipped(Some(SkipReason::ShardExcluded));
                for step in state.steps.values_mut() {
                    if step.status == Status::Pending {
                        *step = Row::skipped(Some(SkipReason::ShardExcluded));
                    }
                }
                for case in state.cases.values_mut() {
                    if case.row.status == Status::Pending {
                        case.row = Row::skipped(Some(SkipReason::ShardExcluded));
                        for step in case.steps.values_mut() {
                            if step.status == Status::Pending {
                                *step = Row::skipped(Some(SkipReason::ShardExcluded));
                            }
                        }
                    }
                }
            }
        }
    }

    let merged_attachments = merge_attachments(snapshots)?;

    Snapshot::from_parts_with_attachments(
        merged_def,
        overall_status,
        merged_elapsed_ms,
        merged_jobs_state,
        merged_attachments,
    )
    .map_err(|error| EngineError::new(format!("Merged snapshot validation failed: {error}")))
}

fn verify_compatible_topology(
    base: &Definition,
    other: &Definition,
    shard_idx: usize,
) -> Result<(), EngineError> {
    if base.columns.len() != other.columns.len() {
        return Err(EngineError::new(format!(
            "Snapshot #{shard_idx} has {} stage columns; expected {} to match snapshot #0",
            other.columns.len(),
            base.columns.len()
        )));
    }
    for (col_idx, (left_col, right_col)) in base.columns.iter().zip(&other.columns).enumerate() {
        if left_col.jobs.len() != right_col.jobs.len() {
            return Err(EngineError::new(format!(
                "Snapshot #{shard_idx} column {col_idx} ({:?}) has {} jobs; expected {}",
                right_col.title,
                right_col.jobs.len(),
                left_col.jobs.len()
            )));
        }
        for (left_job, right_job) in left_col.jobs.iter().zip(&right_col.jobs) {
            if left_job.id != right_job.id
                || left_job.is_test != right_job.is_test
                || left_job.dependencies != right_job.dependencies
                || left_job.matrix_group != right_job.matrix_group
                || left_job.matrix_values != right_job.matrix_values
            {
                return Err(EngineError::new(format!(
                    "Snapshot #{shard_idx} job {:?} topology differs from snapshot #0 ({:?})",
                    right_job.id, left_job.id
                )));
            }
        }
    }
    Ok(())
}

fn merge_step_defs<T>(
    items: &[&T],
    extract: impl Fn(&T) -> &[Step],
) -> Result<Vec<Step>, EngineError> {
    let mut steps = Vec::new();
    let mut seen = BTreeSet::new();
    for item in items {
        for step in extract(item) {
            if seen.insert(step.id.clone()) {
                steps.push(step.clone());
            }
        }
    }
    if steps.len() > MAX_STEPS_PER_CONTAINER {
        return Err(EngineError::new(format!(
            "Merged container exceeds maximum of {MAX_STEPS_PER_CONTAINER} steps"
        )));
    }
    Ok(steps)
}

fn merge_case_defs(
    jobs: &[&Job],
    total_cases: &mut usize,
    total_steps: &mut usize,
) -> Result<Vec<Case>, EngineError> {
    struct PendingCase {
        id: String,
        title: String,
        steps: Vec<Step>,
        seen_steps: BTreeSet<String>,
    }

    let mut pending: Vec<PendingCase> = Vec::new();
    let mut index_by_id: BTreeMap<String, usize> = BTreeMap::new();

    for job in jobs {
        for case in &job.cases {
            let slot_idx = match index_by_id.get(&case.id).copied() {
                Some(idx) => idx,
                None => {
                    let idx = pending.len();
                    index_by_id.insert(case.id.clone(), idx);
                    pending.push(PendingCase {
                        id: case.id.clone(),
                        title: case.title.clone(),
                        steps: Vec::new(),
                        seen_steps: BTreeSet::new(),
                    });
                    idx
                }
            };
            if let Some(slot) = pending.get_mut(slot_idx) {
                for step in &case.steps {
                    if slot.seen_steps.insert(step.id.clone()) {
                        slot.steps.push(step.clone());
                    }
                }
            }
        }
    }

    if pending.len() > MAX_CASES_PER_JOB {
        return Err(EngineError::new(format!(
            "Merged job exceeds maximum of {MAX_CASES_PER_JOB} cases"
        )));
    }
    *total_cases = total_cases.saturating_add(pending.len());
    if *total_cases > MAX_TOTAL_CASES {
        return Err(EngineError::new(format!(
            "Merged snapshot exceeds maximum of {MAX_TOTAL_CASES} total cases"
        )));
    }

    let mut merged = Vec::with_capacity(pending.len());
    for entry in pending {
        if entry.steps.len() > MAX_STEPS_PER_CONTAINER {
            return Err(EngineError::new(format!(
                "Merged case {:?} exceeds maximum of {MAX_STEPS_PER_CONTAINER} steps",
                entry.id
            )));
        }
        *total_steps = total_steps.saturating_add(entry.steps.len());
        if *total_steps > MAX_TOTAL_STEPS {
            return Err(EngineError::new(format!(
                "Merged snapshot exceeds maximum of {MAX_TOTAL_STEPS} total steps"
            )));
        }
        merged.push(Case {
            id: entry.id,
            title: entry.title,
            steps: entry.steps,
        });
    }
    Ok(merged)
}

fn merge_job_state(job: &Job, snapshots: &[Snapshot], elapsed_ms: &mut u64) -> JobState {
    if job.cases.is_empty() {
        // Pick the winning shard for this case-less job and keep its row + steps atomically
        // so direct step spans remain strictly non-overlapping inside the job span.
        let winning = snapshots
            .iter()
            .filter_map(|snap| snap.jobs().get(&job.id))
            .max_by_key(|state| row_priority(&state.row));

        let row = winning.map_or_else(Row::pending, |state| state.row.clone());
        let mut steps = BTreeMap::new();
        for step in &job.steps {
            let step_row = winning
                .and_then(|state| state.steps.get(&step.id).cloned())
                .unwrap_or_else(|| fallback_child_row(row.status, row.skip_reason));
            steps.insert(step.id.clone(), step_row);
        }
        extend_elapsed(elapsed_ms, &row);
        if matches!(row.status, Status::Pending | Status::Skipped) {
            for step in steps.values_mut() {
                *step = fallback_child_row(row.status, row.skip_reason);
            }
        }
        return JobState {
            row,
            steps,
            cases: BTreeMap::new(),
        };
    }

    // Job with nested cases: merge each case atomically from its winning shard.
    let mut merged_cases = BTreeMap::new();
    let mut min_start: Option<u64> = None;
    let mut max_end: Option<u64> = None;
    let mut any_failed = false;
    let mut any_cancelled = false;
    let mut any_running = false;
    let mut any_passed = false;
    let mut any_skipped = false;

    for case in &job.cases {
        let winning_case = snapshots
            .iter()
            .filter_map(|snap| snap.jobs().get(&job.id)?.cases.get(&case.id))
            .max_by_key(|cs| row_priority(&cs.row));

        let case_row = winning_case
            .map(|cs| cs.row.clone())
            .unwrap_or_else(|| Row::skipped(Some(SkipReason::ShardExcluded)));

        let mut case_steps = BTreeMap::new();
        for step in &case.steps {
            let step_row = winning_case
                .and_then(|cs| cs.steps.get(&step.id).cloned())
                .unwrap_or_else(|| fallback_child_row(case_row.status, case_row.skip_reason));
            case_steps.insert(step.id.clone(), step_row);
        }

        if let Some((start, end)) = row_bounding_span(&case_row, *elapsed_ms) {
            min_start = Some(min_start.map_or(start, |cur| cur.min(start)));
            max_end = Some(max_end.map_or(end, |cur| cur.max(end)));
            *elapsed_ms = (*elapsed_ms).max(end);
        }

        match case_row.status {
            Status::Failed => any_failed = true,
            Status::Cancelled => any_cancelled = true,
            Status::Running => any_running = true,
            Status::Passed => any_passed = true,
            Status::Skipped => any_skipped = true,
            _ => {}
        }

        merged_cases.insert(
            case.id.clone(),
            CaseState {
                row: case_row,
                steps: case_steps,
            },
        );
    }

    // Merge any direct job steps from the highest-priority shard that ran this job.
    let winning_job = snapshots
        .iter()
        .filter_map(|snap| snap.jobs().get(&job.id))
        .max_by_key(|state| row_priority(&state.row));

    let mut direct_steps = BTreeMap::new();
    for step in &job.steps {
        let step_row = winning_job
            .and_then(|state| state.steps.get(&step.id).cloned())
            .unwrap_or_else(|| Row::skipped(Some(SkipReason::ShardExcluded)));
        if let Some((start, end)) = row_bounding_span(&step_row, *elapsed_ms) {
            min_start = Some(min_start.map_or(start, |cur| cur.min(start)));
            max_end = Some(max_end.map_or(end, |cur| cur.max(end)));
            *elapsed_ms = (*elapsed_ms).max(end);
        }
        direct_steps.insert(step.id.clone(), step_row);
    }

    let job_status = if any_failed {
        Status::Failed
    } else if any_cancelled {
        Status::Cancelled
    } else if any_running {
        Status::Running
    } else if any_passed {
        Status::Passed
    } else if any_skipped {
        Status::Skipped
    } else {
        winning_job.map_or(Status::Pending, |state| state.row.status)
    };

    let job_row = match job_status {
        Status::Running => {
            let start = min_start.unwrap_or(0);
            Row::running(start)
        }
        Status::Passed | Status::Failed | Status::Cancelled => {
            let start = min_start
                .or_else(|| winning_job.and_then(|state| state.row.started_ms))
                .unwrap_or(0);
            let end = max_end
                .or_else(|| {
                    winning_job.and_then(|state| {
                        Some(state.row.started_ms?.saturating_add(state.row.duration_ms?))
                    })
                })
                .unwrap_or(start)
                .max(start);
            *elapsed_ms = (*elapsed_ms).max(end);
            Row::completed(job_status, start, end.saturating_sub(start))
        }
        Status::Skipped => {
            let reason = winning_job
                .and_then(|state| state.row.skip_reason)
                .or(Some(SkipReason::ShardExcluded));
            // Align all children to Skipped when parent job is Skipped.
            for cs in merged_cases.values_mut() {
                if cs.row.status != Status::Skipped {
                    cs.row = Row::skipped(reason);
                    for s in cs.steps.values_mut() {
                        *s = Row::skipped(reason);
                    }
                }
            }
            for s in direct_steps.values_mut() {
                *s = Row::skipped(reason);
            }
            Row::skipped(reason)
        }
        _ => Row::pending(),
    };

    // Ensure no child stays Pending when the parent job reached a terminal status.
    if !matches!(job_row.status, Status::Pending | Status::Running) {
        for cs in merged_cases.values_mut() {
            if matches!(cs.row.status, Status::Pending | Status::Running) {
                cs.row = Row::skipped(Some(SkipReason::ShardExcluded));
                for s in cs.steps.values_mut() {
                    *s = Row::skipped(Some(SkipReason::ShardExcluded));
                }
            }
        }
        for s in direct_steps.values_mut() {
            if matches!(s.status, Status::Pending | Status::Running) {
                *s = Row::skipped(Some(SkipReason::ShardExcluded));
            }
        }
    }

    JobState {
        row: job_row,
        steps: direct_steps,
        cases: merged_cases,
    }
}

fn row_priority(row: &Row) -> (u8, usize, u64) {
    let rank = match row.status {
        Status::Failed => 7,
        Status::Cancelled => 6,
        Status::Running => 5,
        Status::Passed => 4,
        Status::Skipped if row.skip_reason != Some(SkipReason::ShardExcluded) => 3,
        Status::Skipped => 2,
        Status::Pending | _ => 1,
    };
    let duration = row.duration_ms.unwrap_or(0);
    (rank, row.attempts.len(), duration)
}

fn fallback_child_row(parent_status: Status, skip_reason: Option<SkipReason>) -> Row {
    match parent_status {
        Status::Pending => Row::pending(),
        Status::Skipped => Row::skipped(skip_reason),
        _ => Row::skipped(Some(SkipReason::ShardExcluded)),
    }
}

fn row_bounding_span(row: &Row, elapsed_ms: u64) -> Option<(u64, u64)> {
    let cur_start = row.started_ms?;
    let cur_end = match row.status {
        Status::Running => elapsed_ms.max(cur_start),
        Status::Passed | Status::Failed | Status::Cancelled => {
            cur_start.saturating_add(row.duration_ms?)
        }
        _ => return None,
    };
    let earliest = row
        .attempts
        .first()
        .map_or(cur_start, |attempt| attempt.started_ms.min(cur_start));
    Some((earliest, cur_end))
}

fn extend_elapsed(elapsed_ms: &mut u64, row: &Row) {
    if let Some((_, end)) = row_bounding_span(row, *elapsed_ms) {
        *elapsed_ms = (*elapsed_ms).max(end);
    }
}

fn compute_overall_status(snapshots: &[Snapshot], jobs: &BTreeMap<String, JobState>) -> Status {
    if jobs
        .values()
        .any(|state| state.row.status == Status::Running)
        || snapshots.iter().any(|snap| snap.status == Status::Running)
    {
        return Status::Running;
    }
    if jobs
        .values()
        .any(|state| state.row.status == Status::Cancelled)
        || snapshots
            .iter()
            .any(|snap| snap.status == Status::Cancelled)
    {
        return Status::Cancelled;
    }
    if jobs
        .values()
        .any(|state| state.row.status == Status::Failed)
        || snapshots.iter().any(|snap| snap.status == Status::Failed)
    {
        return Status::Failed;
    }
    Status::Passed
}

fn merge_attachments(snapshots: &[Snapshot]) -> Result<Vec<AttachmentRecord>, EngineError> {
    let mut merged = Vec::new();
    let mut seen = BTreeSet::new();
    let mut per_item: BTreeMap<(String, Option<String>, Option<String>), usize> = BTreeMap::new();

    for snap in snapshots {
        for record in snap.attachments() {
            let dedup_key = (
                record.job_id.clone(),
                record.case_id.clone(),
                record.step_id.clone(),
                record.attachment.path.clone(),
                record.attachment.label.clone(),
                record.attachment.mime_type.clone(),
            );
            if !seen.insert(dedup_key) {
                continue;
            }
            let item_key = (
                record.job_id.clone(),
                record.case_id.clone(),
                record.step_id.clone(),
            );
            let count = per_item.entry(item_key).or_insert(0);
            if *count >= MAX_ATTACHMENTS_PER_ITEM {
                return Err(EngineError::new(format!(
                    "Merged item exceeds maximum of {MAX_ATTACHMENTS_PER_ITEM} attachments"
                )));
            }
            if merged.len() >= MAX_TOTAL_ATTACHMENTS {
                return Err(EngineError::new(format!(
                    "Merged snapshot exceeds maximum of {MAX_TOTAL_ATTACHMENTS} attachments"
                )));
            }
            *count += 1;
            merged.push(record.clone());
        }
    }
    Ok(merged)
}

#[cfg(test)]
mod tests {
    use kat0_pipeline_protocol::{builder::PipelineBuilder, model::Attachment, v2};

    use super::*;

    fn sharded_def() -> Definition {
        PipelineBuilder::new("Sharded Suite", "Two shards merged")
            .stage("Prepare", |s| {
                s.job("prep", "Prepare", |_| {});
            })
            .stage("Tests", |s| {
                s.test_job("suite", "Suite", |j| {
                    j.depends_on("prep")
                        .case("c1", "Case 1", |c| {
                            c.step("s1", "Step 1");
                        })
                        .case("c2", "Case 2", |c| {
                            c.step("s2", "Step 2");
                        });
                });
            })
            .build()
            .unwrap()
    }

    #[test]
    fn merges_sharded_snapshots_into_valid_v2_document_with_attachments() {
        let def = sharded_def();

        let shard1 = Snapshot::from_parts_with_attachments(
            def.clone(),
            Status::Passed,
            60,
            BTreeMap::from([
                (
                    "prep".into(),
                    JobState {
                        row: Row::completed(Status::Passed, 0, 10),
                        steps: BTreeMap::new(),
                        cases: BTreeMap::new(),
                    },
                ),
                (
                    "suite".into(),
                    JobState {
                        row: Row::completed(Status::Passed, 10, 50),
                        steps: BTreeMap::new(),
                        cases: BTreeMap::from([
                            (
                                "c1".into(),
                                CaseState {
                                    row: Row::completed(Status::Passed, 10, 50),
                                    steps: BTreeMap::from([(
                                        "s1".into(),
                                        Row::completed(Status::Passed, 15, 40),
                                    )]),
                                },
                            ),
                            (
                                "c2".into(),
                                CaseState {
                                    row: Row::skipped(Some(SkipReason::ShardExcluded)),
                                    steps: BTreeMap::from([(
                                        "s2".into(),
                                        Row::skipped(Some(SkipReason::ShardExcluded)),
                                    )]),
                                },
                            ),
                        ]),
                    },
                ),
            ]),
            vec![AttachmentRecord {
                job_id: "suite".into(),
                case_id: Some("c1".into()),
                step_id: None,
                attachment: Attachment {
                    label: "c1 shot".into(),
                    mime_type: "image/png".into(),
                    path: "evidence/c1.png".into(),
                },
            }],
        )
        .unwrap();

        let shard2 = Snapshot::from_parts_with_attachments(
            def,
            Status::Failed,
            90,
            BTreeMap::from([
                (
                    "prep".into(),
                    JobState {
                        row: Row::completed(Status::Passed, 0, 12),
                        steps: BTreeMap::new(),
                        cases: BTreeMap::new(),
                    },
                ),
                (
                    "suite".into(),
                    JobState {
                        row: Row::completed(Status::Failed, 12, 78),
                        steps: BTreeMap::new(),
                        cases: BTreeMap::from([
                            (
                                "c1".into(),
                                CaseState {
                                    row: Row::skipped(Some(SkipReason::ShardExcluded)),
                                    steps: BTreeMap::from([(
                                        "s1".into(),
                                        Row::skipped(Some(SkipReason::ShardExcluded)),
                                    )]),
                                },
                            ),
                            (
                                "c2".into(),
                                CaseState {
                                    row: Row::completed(Status::Failed, 12, 78),
                                    steps: BTreeMap::from([(
                                        "s2".into(),
                                        Row::completed(Status::Failed, 20, 65),
                                    )]),
                                },
                            ),
                        ]),
                    },
                ),
            ]),
            vec![AttachmentRecord {
                job_id: "suite".into(),
                case_id: Some("c2".into()),
                step_id: None,
                attachment: Attachment {
                    label: "c2 shot".into(),
                    mime_type: "image/png".into(),
                    path: "evidence/c2.png".into(),
                },
            }],
        )
        .unwrap();

        let merged = merge_snapshots(&[shard1, shard2]).unwrap();
        assert_eq!(merged.status, Status::Failed);
        assert_eq!(merged.elapsed_ms, 90);
        let summary = merged.summary();
        assert_eq!(summary.cases_total, 2);
        assert_eq!(summary.cases_passed, 1);
        assert_eq!(summary.cases_failed, 1);
        assert_eq!(summary.cases_skipped, 0);
        assert_eq!(merged.attachments().len(), 2);

        // Must round-trip cleanly through v2::encode and v2::decode.
        let bytes = v2::encode(&merged).unwrap();
        assert_eq!(v2::decode(&bytes).unwrap(), merged);
    }

    #[test]
    fn rejects_empty_or_incompatible_definitions() {
        assert!(merge_snapshots(&[]).is_err());
        let def_a = sharded_def();
        let def_b = PipelineBuilder::new("Other", "Mismatch")
            .stage("Only", |s| {
                s.test_job("different", "Different", |_| {});
            })
            .build()
            .unwrap();
        let snap_a = Snapshot::new(def_a).unwrap();
        let snap_b = Snapshot::new(def_b).unwrap();
        assert!(merge_snapshots(&[snap_a, snap_b]).is_err());
    }
}
