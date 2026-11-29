// SPDX-License-Identifier: AGPL-3.0-only

//! Persistent cron trigger evaluator backed by `kat0-pipeline-store` (`HistoryStore`) and
//! [`RunQueue`].

use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use kat0_pipeline_store::HistoryStore;

use crate::{
    config::RegisteredWorkflow,
    dispatcher::{EnqueueOutcome, RunQueue, RunRequest},
    error::DaemonError,
};

/// Result summary for a single cron evaluation tick.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CronTickReport {
    /// Number of schedules enqueued during this tick.
    pub triggered: usize,
    /// Number of due schedules skipped because `overlap = "forbid"` found an active run.
    pub skipped_overlap: usize,
    /// Number of due schedules rejected because the bounded queue was full.
    pub rejected_queue_full: usize,
}

/// Evaluates all declared `triggers.schedule` entries across `workflows` at `now_unix_secs`,
/// persists `last_fired_secs` in SQLite before enqueueing so restarts never duplicate ticks, and
/// dispatches due runs into `queue`.
pub fn evaluate_cron_tick(
    workflows: &[RegisteredWorkflow],
    history: &HistoryStore,
    queue: &RunQueue,
    now_unix_secs: u64,
) -> Result<CronTickReport, DaemonError> {
    let mut report = CronTickReport::default();
    let updated_at_ms = now_unix_secs.saturating_mul(1_000);

    for wf in workflows {
        for loaded in &wf.schedules {
            let last_fired = history
                .get_cron_last_fired(&loaded.schedule_key)
                .map_err(|err| DaemonError::Internal(err.to_string()))?;

            let Some(due_ts) = loaded.schedule.due_fire(
                last_fired,
                now_unix_secs,
                loaded.tz_offset_secs,
                loaded.spec.misfire,
            ) else {
                continue;
            };

            let mut event_fields = BTreeMap::new();
            event_fields.insert("type".to_owned(), "schedule".to_owned());
            event_fields.insert("cron".to_owned(), loaded.spec.cron.clone());
            event_fields.insert("timezone".to_owned(), loaded.spec.timezone.clone());
            event_fields.insert("scheduled_at".to_owned(), due_ts.to_string());
            if let Some(id) = &loaded.spec.id {
                event_fields.insert("schedule_id".to_owned(), id.clone());
            }

            let request = RunRequest {
                run_key: loaded.schedule_key.clone(),
                workflow_path: wf.path.clone(),
                trigger: "cron".to_owned(),
                event_fields,
                overlap: loaded.spec.overlap,
            };

            match queue.try_enqueue(request) {
                Ok(EnqueueOutcome::Queued) => {
                    history
                        .record_cron_fired(&loaded.schedule_key, due_ts, None, updated_at_ms)
                        .map_err(|err| DaemonError::Internal(err.to_string()))?;
                    report.triggered += 1;
                    tracing::info!(
                        schedule_key = %loaded.schedule_key,
                        due_ts,
                        "cron schedule triggered workflow run"
                    );
                }
                Ok(EnqueueOutcome::SkippedOverlap) => {
                    // Record watermark so overlap=forbid skips this tick instead of retrying every poll.
                    history
                        .record_cron_fired(&loaded.schedule_key, due_ts, None, updated_at_ms)
                        .map_err(|err| DaemonError::Internal(err.to_string()))?;
                    report.skipped_overlap += 1;
                    tracing::info!(
                        schedule_key = %loaded.schedule_key,
                        due_ts,
                        "cron tick skipped due to overlap=forbid"
                    );
                }
                Err(DaemonError::QueueFull(_)) => {
                    report.rejected_queue_full += 1;
                    tracing::warn!(
                        schedule_key = %loaded.schedule_key,
                        due_ts,
                        "cron tick deferred because run queue is full"
                    );
                }
                Err(err) => return Err(err),
            }
        }
    }

    Ok(report)
}

/// Runs the background cron evaluation loop until `shutdown` transitions to `true`.
pub async fn run_cron_loop(
    workflows: Arc<Vec<RegisteredWorkflow>>,
    history: HistoryStore,
    queue: Arc<RunQueue>,
    poll_interval: std::time::Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(poll_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                let now_secs = current_unix_secs();
                if let Err(err) = evaluate_cron_tick(&workflows, &history, &queue, now_secs) {
                    tracing::error!(error = %err, "cron evaluation tick failed");
                }
                let _ = history.prune_expired_deliveries(now_secs);
            }
        }
    }
}

/// Returns current wall-clock UNIX timestamp in seconds.
pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
