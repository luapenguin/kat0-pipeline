// SPDX-License-Identifier: AGPL-3.0-only

//! Retention pruning for [`HistoryStore`].

use std::collections::BTreeSet;

use kat0_pipeline_engine::EngineError;
use rusqlite::{OptionalExtension as _, TransactionBehavior, params};

use super::{HistoryStore, PruneReport, sql_err, u64_to_i64, usize_to_i64};

impl HistoryStore {
    /// Prunes historical runs exceeding `keep_last` (newest runs retained) and/or older than
    /// `max_age_ms` relative to `now_ms`. Cascade deletes associated job/case/artifact/audit rows.
    pub fn prune(
        &self,
        keep_last: Option<usize>,
        max_age_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<PruneReport, EngineError> {
        if keep_last.is_none() && max_age_ms.is_none() {
            return Err(EngineError::new(
                "History prune requires at least one of --keep-last or --max-age",
            ));
        }
        let mut conn = self.lock_conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err("Failed to begin prune transaction"))?;

        let cutoff_ms = max_age_ms.map(|age| u64_to_i64(now_ms.saturating_sub(age)));
        let mut report = PruneReport::default();
        let mut candidate_snapshots: Vec<String> = Vec::new();

        {
            let mut collect_deleted = |stmt: &mut rusqlite::Statement<'_>,
                                       params: &[&dyn rusqlite::ToSql]|
             -> Result<(), EngineError> {
                let rows = stmt
                    .query_map(params, |row| row.get::<_, Option<String>>(0))
                    .map_err(sql_err("Failed to execute prune delete"))?;
                for row in rows {
                    let snapshot_path = row.map_err(sql_err("Decode pruned run failed"))?;
                    report.runs_deleted += 1;
                    if let Some(path) = snapshot_path {
                        candidate_snapshots.push(path);
                    }
                }
                Ok(())
            };

            match (keep_last.map(usize_to_i64), cutoff_ms) {
                (Some(keep), Some(cutoff)) => {
                    let mut stmt = tx
                        .prepare(
                            "DELETE FROM runs
                             WHERE run_id IN (
                                 SELECT run_id FROM runs
                                 ORDER BY started_at_ms DESC, run_id DESC
                                 LIMIT -1 OFFSET ?1
                             )
                             OR started_at_ms <= ?2
                             RETURNING snapshot_path",
                        )
                        .map_err(sql_err("Failed to prepare prune delete"))?;
                    collect_deleted(&mut stmt, params![keep, cutoff])?;
                }
                (Some(keep), None) => {
                    let mut stmt = tx
                        .prepare(
                            "DELETE FROM runs
                             WHERE run_id IN (
                                 SELECT run_id FROM runs
                                 ORDER BY started_at_ms DESC, run_id DESC
                                 LIMIT -1 OFFSET ?1
                             )
                             RETURNING snapshot_path",
                        )
                        .map_err(sql_err("Failed to prepare prune delete"))?;
                    collect_deleted(&mut stmt, params![keep])?;
                }
                (None, Some(cutoff)) => {
                    let mut stmt = tx
                        .prepare(
                            "DELETE FROM runs
                             WHERE started_at_ms <= ?1
                             RETURNING snapshot_path",
                        )
                        .map_err(sql_err("Failed to prepare prune delete"))?;
                    collect_deleted(&mut stmt, params![cutoff])?;
                }
                (None, None) => {}
            }
        }

        // Exclude any pruned snapshot_path still referenced by a retained run inside the same
        // IMMEDIATE transaction so callers never delete a shared snapshot file.
        if !candidate_snapshots.is_empty() {
            let mut seen = BTreeSet::new();
            let mut stmt_ref = tx
                .prepare_cached("SELECT 1 FROM runs WHERE snapshot_path = ?1 LIMIT 1")
                .map_err(sql_err("Failed to prepare retained snapshot check"))?;
            for path in candidate_snapshots {
                if !seen.insert(path.clone()) {
                    continue;
                }
                let still_referenced = stmt_ref
                    .query_row(params![&path], |_| Ok(()))
                    .optional()
                    .map_err(sql_err("Failed to verify retained snapshot references"))?
                    .is_some();
                if !still_referenced {
                    report.pruned_snapshot_paths.push(path);
                }
            }
        }

        tx.commit()
            .map_err(sql_err("Failed to commit prune transaction"))?;
        if report.runs_deleted > 0
            && let Err(err) = conn.execute_batch("PRAGMA optimize; PRAGMA wal_checkpoint(PASSIVE);")
        {
            eprintln!("[kat0] warning: SQLite post-prune maintenance failed: {err}");
        }
        Ok(report)
    }
}
