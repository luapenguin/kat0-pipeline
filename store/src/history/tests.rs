// SPDX-License-Identifier: AGPL-3.0-only

use std::{collections::BTreeMap, thread};

use kat0_pipeline_engine::{HistoryFilter, SecretAuditRecord, analyze_flaky_history};
use kat0_pipeline_protocol::model::{
    Case, CaseState, Column, Definition, Job, JobOrigin, JobState, Row, Snapshot,
};

use super::*;

fn sample_snapshot(case_status: Status, elapsed_ms: u64) -> Snapshot {
    let definition = Definition {
        title: "CI".into(),
        description: "History test".into(),
        columns: vec![Column {
            title: "Verify".into(),
            jobs: vec![Job {
                id: "api".into(),
                title: "API".into(),
                is_test: true,
                dependencies: vec![],
                steps: vec![],
                cases: vec![Case {
                    id: "login".into(),
                    title: "Login".into(),
                    steps: vec![],
                }],
                matrix_group: None,
                matrix_values: BTreeMap::new(),
                origin: JobOrigin::Static,
            }],
        }],
    };
    let row = Row::completed(case_status, 0, elapsed_ms);
    Snapshot::from_parts(
        definition,
        case_status,
        elapsed_ms,
        BTreeMap::from([(
            "api".into(),
            JobState {
                row: row.clone(),
                steps: BTreeMap::new(),
                cases: BTreeMap::from([(
                    "login".into(),
                    CaseState {
                        row,
                        steps: BTreeMap::new(),
                    },
                )]),
            },
        )]),
    )
    .unwrap()
}

#[test]
fn records_queries_diffs_flaky_observations_and_prunes_history() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("history.db");
    let store = HistoryStore::open(&db_path).unwrap();
    assert_eq!(store.schema_version().unwrap(), HISTORY_SCHEMA_VERSION);
    // Re-opening applies migrations idempotently.
    let store = HistoryStore::open(&db_path).unwrap();
    assert_eq!(store.schema_version().unwrap(), HISTORY_SCHEMA_VERSION);

    for (idx, (status, dur)) in [
        (Status::Passed, 100u64),
        (Status::Failed, 250u64),
        (Status::Passed, 120u64),
        (Status::Failed, 300u64),
    ]
    .into_iter()
    .enumerate()
    {
        let run_id = format!("run-{}", idx + 1);
        let meta = RunMetadata {
            run_id: run_id.clone(),
            started_at_ms: (idx as u64 + 1) * 10_000,
            git_sha: Some(format!("deadbeef0{}", idx + 1)),
            git_branch: Some("main".into()),
            trigger: "exec".into(),
            snapshot_path: Some(format!("/tmp/{run_id}/snapshot.json")),
            parent_run_id: None,
        };
        let snap = sample_snapshot(status, dur);
        let audits = vec![SecretAuditRecord {
            job_id: "api".into(),
            secret_name: "API_TOKEN".into(),
            provider: "vault".into(),
            accessed_at_ms: meta.started_at_ms,
        }];
        store.record_run(&meta, &snap, &[], &audits).unwrap();
    }

    assert_eq!(store.list_runs(&HistoryFilter::default()).unwrap().len(), 4);
    assert_eq!(
        store
            .list_runs(&HistoryFilter {
                limit: Some(10),
                status: Some(Status::Failed),
            })
            .unwrap()
            .len(),
        2
    );
    assert_eq!(store.latest_run().unwrap().unwrap().run_id, "run-4");

    let detail = store.get_run("run-2").unwrap().unwrap();
    assert_eq!(detail.secret_audits.len(), 1);
    assert_eq!(detail.secret_audits[0].secret_name, "API_TOKEN");

    let diff = store.diff_runs("run-1", "run-2").unwrap();
    assert_eq!(diff.regressions.len(), 1);
    assert_eq!(diff.total_duration_delta_ms, 150);

    let durations = store.recent_job_durations(10).unwrap();
    assert_eq!(durations.get("api"), Some(&193));

    let obs = store.recent_case_observations(20).unwrap();
    let report = analyze_flaky_history(&obs, 20, 0.15, None).unwrap();
    assert_eq!(report.flaky_cases.len(), 1);
    assert!(report.flaky_cases[0].flake_score > 0.5);

    let diag_ctx = store.recent_diagnostic_context(20).unwrap();
    let api_job_hist = diag_ctx.jobs.get("api").unwrap();
    assert_eq!(api_job_hist.recent_statuses.len(), 4);
    assert_eq!(
        api_job_hist.classify_history(),
        kat0_pipeline_protocol::model::FailureOrigin::KnownFlaky
    );
    assert_eq!(api_job_hist.last_passed_run_id.as_deref(), Some("run-3"));
    assert_eq!(
        api_job_hist.last_passed_git_sha.as_deref(),
        Some("deadbeef03")
    );
    let login_case_hist = diag_ctx.cases.get(&("api".into(), "login".into())).unwrap();
    assert_eq!(
        login_case_hist.last_passed_git_sha.as_deref(),
        Some("deadbeef03")
    );

    let pruned = store.prune(Some(2), None, 50_000).unwrap();
    assert_eq!(pruned.runs_deleted, 2);
    assert_eq!(store.list_runs(&HistoryFilter::default()).unwrap().len(), 2);
}

#[test]
fn supports_concurrent_wal_reads_and_writes_across_threads() {
    let dir = tempfile::tempdir().unwrap();
    let store = HistoryStore::open(dir.path().join("wal.db")).unwrap();

    let mut handles = Vec::new();
    for worker in 0..4u64 {
        let store_clone = store.clone();
        handles.push(thread::spawn(move || {
            for step in 0..5u64 {
                let meta = RunMetadata {
                    run_id: format!("run-w{worker}-s{step}"),
                    started_at_ms: (worker * 100 + step + 1) * 1_000,
                    git_sha: None,
                    git_branch: None,
                    trigger: "exec".into(),
                    snapshot_path: None,
                    parent_run_id: None,
                };
                let snap = sample_snapshot(Status::Passed, 50);
                store_clone.record_run(&meta, &snap, &[], &[]).unwrap();
                let _ = store_clone.list_runs(&HistoryFilter::default()).unwrap();
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    assert_eq!(
        store.list_runs(&HistoryFilter::default()).unwrap().len(),
        20
    );
}

#[test]
fn persists_dynamic_job_origin_parent_and_payload_sha256_in_sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let store = HistoryStore::open(dir.path().join("dynamic.db")).unwrap();
    let digest = "a".repeat(64);
    let definition = Definition {
        title: "Dynamic History".into(),
        description: "Audit test".into(),
        columns: vec![
            Column {
                title: "Plan".into(),
                jobs: vec![Job {
                    id: "plan".into(),
                    title: "Plan".into(),
                    is_test: false,
                    dependencies: vec![],
                    steps: vec![],
                    cases: vec![],
                    matrix_group: None,
                    matrix_values: BTreeMap::new(),
                    origin: JobOrigin::Static,
                }],
            },
            Column {
                title: "Dynamic".into(),
                jobs: vec![Job {
                    id: "test__core".into(),
                    title: "Test core".into(),
                    is_test: true,
                    dependencies: vec!["plan".into()],
                    steps: vec![],
                    cases: vec![],
                    matrix_group: Some("test".into()),
                    matrix_values: BTreeMap::from([("pkg".into(), "core".into())]),
                    origin: JobOrigin::Dynamic {
                        parent_job_id: "plan".into(),
                        payload_sha256: digest.clone(),
                    },
                }],
            },
        ],
    };
    let snap = Snapshot::from_parts(
        definition,
        Status::Passed,
        200,
        BTreeMap::from([
            (
                "plan".into(),
                JobState {
                    row: Row::completed(Status::Passed, 0, 50),
                    steps: BTreeMap::new(),
                    cases: BTreeMap::new(),
                },
            ),
            (
                "test__core".into(),
                JobState {
                    row: Row::completed(Status::Passed, 50, 150),
                    steps: BTreeMap::new(),
                    cases: BTreeMap::new(),
                },
            ),
        ]),
    )
    .unwrap();
    let meta = RunMetadata {
        run_id: "run-dyn-1".into(),
        started_at_ms: 10_000,
        git_sha: None,
        git_branch: None,
        trigger: "exec".into(),
        snapshot_path: None,
        parent_run_id: None,
    };
    store.record_run(&meta, &snap, &[], &[]).unwrap();

    let detail = store.get_run("run-dyn-1").unwrap().unwrap();
    let plan_rec = detail.jobs.iter().find(|j| j.job_id == "plan").unwrap();
    assert_eq!(plan_rec.origin, JobOrigin::Static);
    let dyn_rec = detail
        .jobs
        .iter()
        .find(|j| j.job_id == "test__core")
        .unwrap();
    assert_eq!(
        dyn_rec.origin,
        JobOrigin::Dynamic {
            parent_job_id: "plan".into(),
            payload_sha256: digest,
        }
    );
}

#[test]
fn concurrent_open_migrates_safely_and_creates_secret_audit_index() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("concurrent_migrate.db");

    let mut handles = Vec::new();
    for _ in 0..8 {
        let path = db_path.clone();
        handles.push(thread::spawn(move || {
            let store = HistoryStore::open(&path).unwrap();
            assert_eq!(store.schema_version().unwrap(), HISTORY_SCHEMA_VERSION);
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }

    let conn = Connection::open(&db_path).unwrap();
    let index_exists: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_secret_audit_run'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(index_exists, 1);

    let applied_at: i64 = conn
        .query_row(
            "SELECT applied_at_ms FROM schema_migrations WHERE version = 4",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(applied_at > 0);
}

#[test]
fn rejects_negative_schema_version_as_corruption() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("corrupt.db");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at_ms INTEGER NOT NULL);
         INSERT INTO schema_migrations (version, applied_at_ms) VALUES (-1, 0);",
    )
    .unwrap();
    drop(conn);

    let err = HistoryStore::open(&db_path).unwrap_err();
    assert!(
        err.to_string()
            .contains("Invalid history database schema version")
    );
}

#[test]
fn prune_handles_keep_last_max_age_ties_and_null_snapshot_paths() {
    let dir = tempfile::tempdir().unwrap();
    let store = HistoryStore::open(dir.path().join("prune.db")).unwrap();

    for (run_id, started_at_ms, snapshot_path) in [
        ("run-a", 1_000u64, Some("/tmp/a.json")),
        ("run-b", 2_000u64, None),
        ("run-c", 2_000u64, Some("/tmp/c.json")),
        ("run-d", 5_000u64, Some("/tmp/d.json")),
    ] {
        let meta = RunMetadata {
            run_id: run_id.into(),
            started_at_ms,
            git_sha: None,
            git_branch: None,
            trigger: "exec".into(),
            snapshot_path: snapshot_path.map(str::to_owned),
            parent_run_id: None,
        };
        let audits = vec![SecretAuditRecord {
            job_id: "api".into(),
            secret_name: "TOKEN".into(),
            provider: "vault".into(),
            accessed_at_ms: started_at_ms,
        }];
        store
            .record_run(&meta, &sample_snapshot(Status::Passed, 10), &[], &audits)
            .unwrap();
    }

    // Keep top 2 (run-d @ 5000, run-c @ 2000 because run-c > run-b on tie) and also expire <= 1500.
    let report = store.prune(Some(2), Some(3_500), 5_000).unwrap();
    assert_eq!(report.runs_deleted, 2);
    assert_eq!(report.pruned_snapshot_paths, vec!["/tmp/a.json".to_owned()]);

    let remaining: Vec<String> = store
        .list_runs(&HistoryFilter::default())
        .unwrap()
        .into_iter()
        .map(|r| r.run_id)
        .collect();
    assert_eq!(remaining, vec!["run-d".to_owned(), "run-c".to_owned()]);

    // keep_last = 0 deletes all remaining runs.
    let report_all = store.prune(Some(0), None, 10_000).unwrap();
    assert_eq!(report_all.runs_deleted, 2);
    assert!(
        store
            .list_runs(&HistoryFilter::default())
            .unwrap()
            .is_empty()
    );
}

#[cfg(unix)]
#[test]
fn history_open_preserves_preexisting_parent_mode_and_rejects_symlink_db() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let dir = tempfile::tempdir().unwrap();
    let existing_parent = dir.path().join("repo");
    std::fs::create_dir(&existing_parent).unwrap();
    std::fs::set_permissions(&existing_parent, std::fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Opening history.db inside an existing directory preserves the parent's 0755 mode.
    let db_path = existing_parent.join("history.db");
    let _store = HistoryStore::open(&db_path).unwrap();
    assert_eq!(
        std::fs::metadata(&existing_parent)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755,
        "HistoryStore::open must never chmod pre-existing parent directories"
    );
    assert_eq!(
        std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // 2. Newly created subdirectories receive 0700 while keeping the existing parent at 0755.
    let nested_db = existing_parent.join(".kat0/hist/history.db");
    let _nested = HistoryStore::open(&nested_db).unwrap();
    assert_eq!(
        std::fs::metadata(&existing_parent)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
    assert_eq!(
        std::fs::metadata(existing_parent.join(".kat0"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(existing_parent.join(".kat0/hist"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );

    // 3. Symlink at history.db must be rejected before Connection::open or chmod 0600.
    let outside = dir.path().join("outside_target.txt");
    std::fs::write(&outside, "untouched").unwrap();
    std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o644)).unwrap();
    let link_db = existing_parent.join("symlink.db");
    symlink(&outside, &link_db).unwrap();

    let err = HistoryStore::open(&link_db).unwrap_err();
    assert!(
        err.to_string().contains("symlink"),
        "expected symlink rejection error, got: {err}"
    );
    assert_eq!(
        std::fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
        0o644,
        "target file permissions must remain untouched when symlink is rejected"
    );
}

#[test]
fn record_run_rejects_duplicate_run_id_fail_fast() {
    let dir = tempfile::tempdir().unwrap();
    let store = HistoryStore::open(dir.path().join("history.db")).unwrap();

    let meta = RunMetadata {
        run_id: "run-dup-1".into(),
        started_at_ms: 1_000,
        git_sha: Some("aaaa1111".into()),
        git_branch: Some("main".into()),
        trigger: "exec".into(),
        snapshot_path: None,
        parent_run_id: None,
    };
    let snap_pass = sample_snapshot(Status::Passed, 10);
    let snap_fail = sample_snapshot(Status::Failed, 20);

    store.record_run(&meta, &snap_pass, &[], &[]).unwrap();
    let err = store
        .record_run(&meta, &snap_fail, &[], &[])
        .expect_err("duplicate run_id must fail fast instead of overwriting");
    assert!(
        err.to_string().contains("Failed to insert run record"),
        "unexpected duplicate error: {err}"
    );

    // Original row and child rows must remain intact.
    let detail = store.get_run("run-dup-1").unwrap().unwrap();
    assert_eq!(detail.run.status, Status::Passed);
    assert_eq!(detail.jobs.len(), 1);
}

fn extract_sql_in_literals(ddl: &str, column_prefix: &str) -> Vec<String> {
    let (_, after_prefix) = ddl
        .split_once(column_prefix)
        .unwrap_or_else(|| panic!("missing `{column_prefix}` in DDL: {ddl}"));
    let (_, list_start) = after_prefix
        .split_once("IN (")
        .unwrap_or_else(|| panic!("missing `IN (` after `{column_prefix}` in DDL: {ddl}"));
    let (literals, _) = list_start
        .split_once(')')
        .unwrap_or_else(|| panic!("unterminated `IN (...)` after `{column_prefix}` in DDL"));
    literals
        .split(',')
        .map(|item| item.trim().trim_matches('\'').to_owned())
        .collect()
}

#[test]
fn sql_check_constraints_match_protocol_enum_variants_and_reject_invalid_values() {
    let dir = tempfile::tempdir().unwrap();
    let store = HistoryStore::open(dir.path().join("parity.db")).unwrap();

    let statuses = [
        Status::Pending,
        Status::Running,
        Status::Passed,
        Status::Failed,
        Status::Skipped,
        Status::Cancelled,
    ];
    let expected_statuses: Vec<String> = statuses
        .iter()
        .map(|&status| {
            let text = status_to_str(status).unwrap();
            assert_eq!(str_to_status(0, text).unwrap(), status);
            let wire = serde_json::to_value(status).unwrap();
            assert_eq!(wire.as_str(), Some(text));
            text.to_owned()
        })
        .collect();
    assert!(matches!(
        str_to_status(3, "bogus"),
        Err(rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            _
        ))
    ));

    let failure_kinds = [
        FailureKind::Startup,
        FailureKind::Assertion,
        FailureKind::Timeout,
        FailureKind::Execution,
    ];
    let expected_failure_kinds: Vec<String> = failure_kinds
        .iter()
        .map(|&kind| {
            let text = failure_kind_to_str(kind).unwrap();
            assert_eq!(str_to_failure_kind(0, text).unwrap(), kind);
            let wire = serde_json::to_value(kind).unwrap();
            assert_eq!(wire.as_str(), Some(text));
            text.to_owned()
        })
        .collect();
    assert!(matches!(
        str_to_failure_kind(8, "bogus"),
        Err(rusqlite::Error::FromSqlConversionFailure(
            8,
            rusqlite::types::Type::Text,
            _
        ))
    ));

    let skip_reasons = [
        SkipReason::ConditionFalse,
        SkipReason::DependencyFailed,
        SkipReason::FailFast,
        SkipReason::Filtered,
        SkipReason::ShardExcluded,
    ];
    let expected_skip_reasons: Vec<String> = skip_reasons
        .iter()
        .map(|&reason| {
            let text = skip_reason_to_str(reason).unwrap();
            assert_eq!(str_to_skip_reason(0, text).unwrap(), reason);
            let wire = serde_json::to_value(reason).unwrap();
            assert_eq!(wire.as_str(), Some(text));
            text.to_owned()
        })
        .collect();
    assert!(matches!(
        str_to_skip_reason(9, "bogus"),
        Err(rusqlite::Error::FromSqlConversionFailure(
            9,
            rusqlite::types::Type::Text,
            _
        ))
    ));

    let origins = [
        JobOrigin::Static,
        JobOrigin::Dynamic {
            parent_job_id: "gen".into(),
            payload_sha256: "a".repeat(64),
        },
    ];
    for origin in &origins {
        let (kind, parent, sha) = job_origin_to_sql(origin).unwrap();
        let decoded =
            sql_to_job_origin(10, kind, parent.map(str::to_owned), sha.map(str::to_owned)).unwrap();
        assert_eq!(&decoded, origin);
    }
    assert!(matches!(
        sql_to_job_origin(10, "bogus", None, None),
        Err(rusqlite::Error::FromSqlConversionFailure(
            10,
            rusqlite::types::Type::Text,
            _
        ))
    ));
    assert!(matches!(
        sql_to_job_origin(10, "dynamic", None, Some("a".repeat(64))),
        Err(rusqlite::Error::FromSqlConversionFailure(
            10,
            rusqlite::types::Type::Text,
            _
        ))
    ));
    assert!(matches!(
        sql_to_job_origin(10, "static", Some("gen".into()), None),
        Err(rusqlite::Error::FromSqlConversionFailure(
            10,
            rusqlite::types::Type::Text,
            _
        ))
    ));
    assert_eq!(i64_to_attempt_count(-5), 1);
    assert_eq!(i64_to_attempt_count(0), 1);
    assert_eq!(i64_to_attempt_count(3), 3);
    assert_eq!(i64_to_attempt_count(i64::from(u16::MAX)), u16::MAX);
    assert_eq!(i64_to_attempt_count(i64::from(u16::MAX) + 100), u16::MAX);

    let conn = store.lock_conn();
    let table_ddl = |table: &str| -> String {
        conn.query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [table],
            |row| row.get(0),
        )
        .unwrap()
    };

    let runs_ddl = table_ddl("runs");
    assert_eq!(
        extract_sql_in_literals(&runs_ddl, "status TEXT NOT NULL CHECK"),
        expected_statuses
    );

    for table in ["job_runs", "case_runs"] {
        let ddl = table_ddl(table);
        assert_eq!(
            extract_sql_in_literals(&ddl, "status TEXT NOT NULL CHECK"),
            expected_statuses,
            "{table}.status CHECK mismatch"
        );
        assert_eq!(
            extract_sql_in_literals(&ddl, "failure_kind TEXT CHECK"),
            expected_failure_kinds,
            "{table}.failure_kind CHECK mismatch"
        );
        assert_eq!(
            extract_sql_in_literals(&ddl, "skip_reason TEXT CHECK"),
            expected_skip_reasons,
            "{table}.skip_reason CHECK mismatch"
        );
    }

    let job_runs_ddl = table_ddl("job_runs");
    assert_eq!(
        extract_sql_in_literals(
            &job_runs_ddl,
            "origin_kind TEXT NOT NULL DEFAULT 'static' CHECK"
        ),
        vec!["static".to_owned(), "dynamic".to_owned()],
        "job_runs.origin_kind CHECK mismatch"
    );

    // Verify SQLite enforces every CHECK constraint at runtime for both valid and invalid literals.
    for (idx, status) in expected_statuses.iter().enumerate() {
        conn.execute(
            "INSERT INTO runs (
                 run_id, started_at_ms, duration_ms, status, title, description, trigger,
                 cases_total, cases_passed, cases_failed, cases_skipped, cases_cancelled,
                 cases_flaky, retries_total, jobs_skipped
             ) VALUES (?1, 1, 1, ?2, 't', 'd', 'exec', 0, 0, 0, 0, 0, 0, 0, 0)",
            rusqlite::params![format!("run-status-{idx}"), status],
        )
        .unwrap();
    }
    assert!(
        conn.execute(
            "INSERT INTO runs (
                 run_id, started_at_ms, duration_ms, status, title, description, trigger,
                 cases_total, cases_passed, cases_failed, cases_skipped, cases_cancelled,
                 cases_flaky, retries_total, jobs_skipped
             ) VALUES ('run-bad-status', 1, 1, 'bogus', 't', 'd', 'exec', 0, 0, 0, 0, 0, 0, 0, 0)",
            [],
        )
        .is_err()
    );

    for (idx, kind) in expected_failure_kinds.iter().enumerate() {
        conn.execute(
            "INSERT INTO job_runs (run_id, job_id, title, is_test, status, attempt_count, flaky, failure_kind)
             VALUES ('run-status-0', ?1, 'j', 1, 'failed', 1, 0, ?2)",
            rusqlite::params![format!("job-fk-{idx}"), kind],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO case_runs (run_id, job_id, case_id, title, status, attempt_count, flaky, failure_kind)
             VALUES ('run-status-0', ?1, 'c1', 'c', 'failed', 1, 0, ?2)",
            rusqlite::params![format!("job-fk-{idx}"), kind],
        )
        .unwrap();
    }
    assert!(
        conn.execute(
            "INSERT INTO job_runs (run_id, job_id, title, is_test, status, attempt_count, flaky, failure_kind)
             VALUES ('run-status-0', 'job-bad-fk', 'j', 1, 'failed', 1, 0, 'invalid_kind')",
            [],
        )
        .is_err()
    );
    assert!(
        conn.execute(
            "INSERT INTO case_runs (run_id, job_id, case_id, title, status, attempt_count, flaky, failure_kind)
             VALUES ('run-status-0', 'job-fk-0', 'case-bad-fk', 'c', 'failed', 1, 0, 'invalid_kind')",
            [],
        )
        .is_err()
    );

    for (idx, reason) in expected_skip_reasons.iter().enumerate() {
        conn.execute(
            "INSERT INTO job_runs (run_id, job_id, title, is_test, status, attempt_count, flaky, skip_reason)
             VALUES ('run-status-0', ?1, 'j', 1, 'skipped', 0, 0, ?2)",
            rusqlite::params![format!("job-sr-{idx}"), reason],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO case_runs (run_id, job_id, case_id, title, status, attempt_count, flaky, skip_reason)
             VALUES ('run-status-0', ?1, 'c1', 'c', 'skipped', 0, 0, ?2)",
            rusqlite::params![format!("job-sr-{idx}"), reason],
        )
        .unwrap();
    }
    assert!(
        conn.execute(
            "INSERT INTO job_runs (run_id, job_id, title, is_test, status, attempt_count, flaky, skip_reason)
             VALUES ('run-status-0', 'job-bad-sr', 'j', 1, 'skipped', 0, 0, 'invalid_reason')",
            [],
        )
        .is_err()
    );
    assert!(
        conn.execute(
            "INSERT INTO case_runs (run_id, job_id, case_id, title, status, attempt_count, flaky, skip_reason)
             VALUES ('run-status-0', 'job-sr-0', 'case-bad-sr', 'c', 'skipped', 0, 0, 'invalid_reason')",
            [],
        )
        .is_err()
    );
}

#[test]
fn migrates_populated_v4_database_to_v5_strict_preserving_rows_and_indexes_and_blocks_downgrade() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("legacy_v4.db");
    let payload_sha = "b".repeat(64);
    let artifact_sha = "c".repeat(64);

    // Seed a real v4 schema database (non-STRICT + AUTOINCREMENT on secret_audit).
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at_ms INTEGER NOT NULL);
             CREATE TABLE runs (
                 run_id TEXT PRIMARY KEY,
                 started_at_ms INTEGER NOT NULL,
                 duration_ms INTEGER NOT NULL,
                 status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'passed', 'failed', 'skipped', 'cancelled')),
                 title TEXT NOT NULL,
                 description TEXT NOT NULL,
                 git_sha TEXT,
                 git_branch TEXT,
                 trigger TEXT NOT NULL,
                 snapshot_path TEXT,
                 parent_run_id TEXT,
                 cases_total INTEGER NOT NULL,
                 cases_passed INTEGER NOT NULL,
                 cases_failed INTEGER NOT NULL,
                 cases_skipped INTEGER NOT NULL,
                 cases_cancelled INTEGER NOT NULL,
                 cases_flaky INTEGER NOT NULL,
                 retries_total INTEGER NOT NULL,
                 jobs_skipped INTEGER NOT NULL
             );
             CREATE INDEX idx_runs_started ON runs(started_at_ms DESC);
             CREATE INDEX idx_runs_status ON runs(status);
             CREATE TABLE job_runs (
                 run_id TEXT NOT NULL,
                 job_id TEXT NOT NULL,
                 title TEXT NOT NULL,
                 is_test INTEGER NOT NULL CHECK (is_test IN (0, 1)),
                 status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'passed', 'failed', 'skipped', 'cancelled')),
                 started_ms INTEGER,
                 duration_ms INTEGER,
                 attempt_count INTEGER NOT NULL,
                 flaky INTEGER NOT NULL CHECK (flaky IN (0, 1)),
                 failure_kind TEXT CHECK (failure_kind IS NULL OR failure_kind IN ('startup', 'assertion', 'timeout', 'execution')),
                 skip_reason TEXT CHECK (skip_reason IS NULL OR skip_reason IN ('condition_false', 'dependency_failed', 'fail_fast', 'filtered', 'shard_excluded')),
                 origin_kind TEXT NOT NULL DEFAULT 'static',
                 parent_job_id TEXT,
                 payload_sha256 TEXT,
                 PRIMARY KEY (run_id, job_id),
                 FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
             );
             CREATE TABLE case_runs (
                 run_id TEXT NOT NULL,
                 job_id TEXT NOT NULL,
                 case_id TEXT NOT NULL,
                 title TEXT NOT NULL,
                 status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'passed', 'failed', 'skipped', 'cancelled')),
                 started_ms INTEGER,
                 duration_ms INTEGER,
                 attempt_count INTEGER NOT NULL,
                 flaky INTEGER NOT NULL CHECK (flaky IN (0, 1)),
                 failure_kind TEXT CHECK (failure_kind IS NULL OR failure_kind IN ('startup', 'assertion', 'timeout', 'execution')),
                 skip_reason TEXT CHECK (skip_reason IS NULL OR skip_reason IN ('condition_false', 'dependency_failed', 'fail_fast', 'filtered', 'shard_excluded')),
                 PRIMARY KEY (run_id, job_id, case_id),
                 FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
             );
             CREATE INDEX idx_case_runs_lookup ON case_runs(job_id, case_id);
             CREATE TABLE run_artifacts (
                 run_id TEXT NOT NULL,
                 job_id TEXT NOT NULL,
                 name TEXT NOT NULL,
                 sha256 TEXT NOT NULL,
                 size_bytes INTEGER NOT NULL,
                 original_rel_path TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL,
                 ttl_secs INTEGER,
                 PRIMARY KEY (run_id, job_id, name),
                 FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
             );
             CREATE TABLE secret_audit (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 run_id TEXT NOT NULL,
                 job_id TEXT NOT NULL,
                 secret_name TEXT NOT NULL,
                 provider TEXT NOT NULL,
                 accessed_at_ms INTEGER NOT NULL,
                 FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
             );
             CREATE INDEX idx_secret_audit_run ON secret_audit(run_id);
             INSERT INTO schema_migrations (version, applied_at_ms) VALUES (1, 100), (2, 100), (3, 100), (4, 100);",
        )
        .unwrap();

        conn.execute(
            "INSERT INTO runs (
                 run_id, started_at_ms, duration_ms, status, title, description,
                 git_sha, git_branch, trigger, snapshot_path, parent_run_id,
                 cases_total, cases_passed, cases_failed, cases_skipped, cases_cancelled,
                 cases_flaky, retries_total, jobs_skipped
             ) VALUES ('run-v4-1', 1000, 250, 'failed', 'Legacy v4', 'Desc',
                       'deadbeef', 'main', 'exec', '/tmp/snap.json', NULL,
                       1, 0, 1, 0, 0, 0, 1, 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO job_runs (
                 run_id, job_id, title, is_test, status, started_ms, duration_ms,
                 attempt_count, flaky, failure_kind, skip_reason,
                 origin_kind, parent_job_id, payload_sha256
             ) VALUES ('run-v4-1', 'dyn_job', 'Dynamic Job', 1, 'failed', 10, 240,
                       2, 0, 'assertion', NULL, 'dynamic', 'plan', ?1)",
            rusqlite::params![&payload_sha],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO case_runs (
                 run_id, job_id, case_id, title, status, started_ms, duration_ms,
                 attempt_count, flaky, failure_kind, skip_reason
             ) VALUES ('run-v4-1', 'dyn_job', 'login', 'Login', 'failed', 10, 240,
                       2, 0, 'assertion', NULL)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO run_artifacts (
                 run_id, job_id, name, sha256, size_bytes, original_rel_path, created_at_ms, ttl_secs
             ) VALUES ('run-v4-1', 'dyn_job', 'trace.zip', ?1, 128, 'traces/trace.zip', 1050, 3600)",
            rusqlite::params![&artifact_sha],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO secret_audit (run_id, job_id, secret_name, provider, accessed_at_ms)
             VALUES ('run-v4-1', 'dyn_job', 'DEPLOY_TOKEN', 'vault', 1005)",
            [],
        )
        .unwrap();
    }

    // Open with HistoryStore -> must migrate v4 -> v5 -> v6 atomically and preserve 100% of rows & v6 indexes.
    let store = HistoryStore::open(&db_path).unwrap();
    assert_eq!(store.schema_version().unwrap(), HISTORY_SCHEMA_VERSION);

    let detail = store.get_run("run-v4-1").unwrap().unwrap();
    assert_eq!(detail.run.status, Status::Failed);
    assert_eq!(detail.run.git_sha.as_deref(), Some("deadbeef"));
    assert_eq!(detail.jobs.len(), 1);
    assert_eq!(
        detail.jobs[0].origin,
        JobOrigin::Dynamic {
            parent_job_id: "plan".into(),
            payload_sha256: payload_sha,
        }
    );
    assert_eq!(detail.cases.len(), 1);
    assert_eq!(detail.cases[0].case_id, "login");
    assert_eq!(detail.artifacts.len(), 1);
    assert_eq!(detail.artifacts[0].sha256, artifact_sha);
    assert_eq!(detail.secret_audits.len(), 1);
    assert_eq!(detail.secret_audits[0].secret_name, "DEPLOY_TOKEN");

    // Verify STRICT enforcement, absence of AUTOINCREMENT, restored PRAGMA foreign_keys, and indexes.
    {
        let conn = store.lock_conn();
        let fk_enabled: i64 = conn
            .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            fk_enabled, 1,
            "foreign_keys must be re-enabled after migration"
        );

        for table in [
            "runs",
            "job_runs",
            "case_runs",
            "run_artifacts",
            "secret_audit",
        ] {
            let ddl: String = conn
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    [table],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(
                ddl.contains("STRICT"),
                "table {table} must be STRICT after v5 migration: {ddl}"
            );
            if table == "secret_audit" {
                assert!(
                    !ddl.to_ascii_uppercase().contains("AUTOINCREMENT"),
                    "secret_audit must use INTEGER PRIMARY KEY without AUTOINCREMENT: {ddl}"
                );
            }
        }

        for index in [
            "idx_runs_started_id",
            "idx_runs_status_started",
            "idx_secret_audit_run",
        ] {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?1",
                    [index],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 1, "index {index} must exist after v6 migration");
        }
        for dropped in [
            "idx_runs_started",
            "idx_runs_status",
            "idx_case_runs_lookup",
        ] {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?1",
                    [dropped],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 0, "redundant index {dropped} must be dropped in v6");
        }

        // STRICT rejects text stored in an INTEGER column.
        assert!(
            conn.execute(
                "INSERT INTO secret_audit (run_id, job_id, secret_name, provider, accessed_at_ms)
                 VALUES ('run-v4-1', 'dyn_job', 'BAD_TYPE', 'vault', 'not-an-integer')",
                [],
            )
            .is_err(),
            "STRICT table must reject TEXT value in INTEGER column"
        );
    }

    // Anti-downgrade guard: a database marked with version > HISTORY_SCHEMA_VERSION must be rejected.
    let future_version = HISTORY_SCHEMA_VERSION + 1;
    let future_db = dir.path().join("future_v7.db");
    {
        let conn = Connection::open(&future_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at_ms INTEGER NOT NULL);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (?1, 999)",
            [i64::from(future_version)],
        )
        .unwrap();
    }
    let err = HistoryStore::open(&future_db).unwrap_err();
    assert!(
        err.to_string().contains(&format!(
            "newer than supported version {HISTORY_SCHEMA_VERSION}"
        )),
        "expected anti-downgrade rejection for v{future_version} DB, got: {err}"
    );
}

#[test]
fn migrates_populated_v5_database_to_v6_preserving_rows_fks_and_optimizing_indexes() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("legacy_v5.db");
    let payload_sha = "d".repeat(64);
    let artifact_sha = "e".repeat(64);

    // Seed a real v5 STRICT schema database with the 4 legacy v5 indexes.
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at_ms INTEGER NOT NULL);
             CREATE TABLE runs (
                 run_id TEXT PRIMARY KEY,
                 started_at_ms INTEGER NOT NULL,
                 duration_ms INTEGER NOT NULL,
                 status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'passed', 'failed', 'skipped', 'cancelled')),
                 title TEXT NOT NULL,
                 description TEXT NOT NULL,
                 git_sha TEXT,
                 git_branch TEXT,
                 trigger TEXT NOT NULL,
                 snapshot_path TEXT,
                 parent_run_id TEXT,
                 cases_total INTEGER NOT NULL,
                 cases_passed INTEGER NOT NULL,
                 cases_failed INTEGER NOT NULL,
                 cases_skipped INTEGER NOT NULL,
                 cases_cancelled INTEGER NOT NULL,
                 cases_flaky INTEGER NOT NULL,
                 retries_total INTEGER NOT NULL,
                 jobs_skipped INTEGER NOT NULL
             ) STRICT;
             CREATE TABLE job_runs (
                 run_id TEXT NOT NULL,
                 job_id TEXT NOT NULL,
                 title TEXT NOT NULL,
                 is_test INTEGER NOT NULL CHECK (is_test IN (0, 1)),
                 status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'passed', 'failed', 'skipped', 'cancelled')),
                 started_ms INTEGER,
                 duration_ms INTEGER,
                 attempt_count INTEGER NOT NULL,
                 flaky INTEGER NOT NULL CHECK (flaky IN (0, 1)),
                 failure_kind TEXT CHECK (failure_kind IS NULL OR failure_kind IN ('startup', 'assertion', 'timeout', 'execution')),
                 skip_reason TEXT CHECK (skip_reason IS NULL OR skip_reason IN ('condition_false', 'dependency_failed', 'fail_fast', 'filtered', 'shard_excluded')),
                 origin_kind TEXT NOT NULL DEFAULT 'static',
                 parent_job_id TEXT,
                 payload_sha256 TEXT,
                 PRIMARY KEY (run_id, job_id),
                 FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
             ) STRICT;
             CREATE TABLE case_runs (
                 run_id TEXT NOT NULL,
                 job_id TEXT NOT NULL,
                 case_id TEXT NOT NULL,
                 title TEXT NOT NULL,
                 status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'passed', 'failed', 'skipped', 'cancelled')),
                 started_ms INTEGER,
                 duration_ms INTEGER,
                 attempt_count INTEGER NOT NULL,
                 flaky INTEGER NOT NULL CHECK (flaky IN (0, 1)),
                 failure_kind TEXT CHECK (failure_kind IS NULL OR failure_kind IN ('startup', 'assertion', 'timeout', 'execution')),
                 skip_reason TEXT CHECK (skip_reason IS NULL OR skip_reason IN ('condition_false', 'dependency_failed', 'fail_fast', 'filtered', 'shard_excluded')),
                 PRIMARY KEY (run_id, job_id, case_id),
                 FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
             ) STRICT;
             CREATE TABLE run_artifacts (
                 run_id TEXT NOT NULL,
                 job_id TEXT NOT NULL,
                 name TEXT NOT NULL,
                 sha256 TEXT NOT NULL,
                 size_bytes INTEGER NOT NULL,
                 original_rel_path TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL,
                 ttl_secs INTEGER,
                 PRIMARY KEY (run_id, job_id, name),
                 FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
             ) STRICT;
             CREATE TABLE secret_audit (
                 id INTEGER PRIMARY KEY,
                 run_id TEXT NOT NULL,
                 job_id TEXT NOT NULL,
                 secret_name TEXT NOT NULL,
                 provider TEXT NOT NULL,
                 accessed_at_ms INTEGER NOT NULL,
                 FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
             ) STRICT;
             CREATE INDEX idx_runs_started ON runs(started_at_ms DESC);
             CREATE INDEX idx_runs_status ON runs(status);
             CREATE INDEX idx_case_runs_lookup ON case_runs(job_id, case_id);
             CREATE INDEX idx_secret_audit_run ON secret_audit(run_id);
             INSERT INTO schema_migrations (version, applied_at_ms)
             VALUES (1, 100), (2, 100), (3, 100), (4, 100), (5, 200);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO runs (
                 run_id, started_at_ms, duration_ms, status, title, description,
                 git_sha, git_branch, trigger, snapshot_path, parent_run_id,
                 cases_total, cases_passed, cases_failed, cases_skipped, cases_cancelled,
                 cases_flaky, retries_total, jobs_skipped
             ) VALUES ('run-v5-1', 2000, 180, 'passed', 'Legacy v5', 'Desc v5',
                       'cafebabe', 'main', 'exec', '/tmp/v5.json', NULL,
                       1, 1, 0, 0, 0, 0, 0, 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO job_runs (
                 run_id, job_id, title, is_test, status, started_ms, duration_ms,
                 attempt_count, flaky, failure_kind, skip_reason,
                 origin_kind, parent_job_id, payload_sha256
             ) VALUES ('run-v5-1', 'unit', 'Unit', 1, 'passed', 5, 175,
                       1, 0, NULL, NULL, 'dynamic', 'plan', ?1)",
            rusqlite::params![&payload_sha],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO case_runs (
                 run_id, job_id, case_id, title, status, started_ms, duration_ms,
                 attempt_count, flaky, failure_kind, skip_reason
             ) VALUES ('run-v5-1', 'unit', 'smoke', 'Smoke', 'passed', 5, 175,
                       1, 0, NULL, NULL)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO run_artifacts (
                 run_id, job_id, name, sha256, size_bytes, original_rel_path, created_at_ms, ttl_secs
             ) VALUES ('run-v5-1', 'unit', 'log.txt', ?1, 64, 'logs/log.txt', 2050, 7200)",
            rusqlite::params![&artifact_sha],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO secret_audit (run_id, job_id, secret_name, provider, accessed_at_ms)
             VALUES ('run-v5-1', 'unit', 'SIGNING_KEY', 'vault', 2005)",
            [],
        )
        .unwrap();
    }

    let store = HistoryStore::open(&db_path).unwrap();
    assert_eq!(store.schema_version().unwrap(), HISTORY_SCHEMA_VERSION);
    assert_eq!(HISTORY_SCHEMA_VERSION, 7);

    let detail = store.get_run("run-v5-1").unwrap().unwrap();
    assert_eq!(detail.run.status, Status::Passed);
    assert_eq!(detail.run.git_sha.as_deref(), Some("cafebabe"));
    assert_eq!(detail.jobs.len(), 1);
    assert_eq!(
        detail.jobs[0].origin,
        JobOrigin::Dynamic {
            parent_job_id: "plan".into(),
            payload_sha256: payload_sha,
        }
    );
    assert_eq!(detail.cases.len(), 1);
    assert_eq!(detail.cases[0].case_id, "smoke");
    assert_eq!(detail.artifacts.len(), 1);
    assert_eq!(detail.artifacts[0].sha256, artifact_sha);
    assert_eq!(detail.secret_audits.len(), 1);
    assert_eq!(detail.secret_audits[0].secret_name, "SIGNING_KEY");

    let conn = store.lock_conn();
    let fk_enabled: i64 = conn
        .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
        .unwrap();
    assert_eq!(fk_enabled, 1);

    let fk_violations: usize = conn
        .prepare("PRAGMA foreign_key_check")
        .unwrap()
        .query_map([], |_| Ok(()))
        .unwrap()
        .count();
    assert_eq!(fk_violations, 0);

    let temp_store: i64 = conn
        .query_row("PRAGMA temp_store", [], |row| row.get(0))
        .unwrap();
    assert_eq!(temp_store, 2, "PRAGMA temp_store must be MEMORY (2)");

    let journal_size_limit: i64 = conn
        .query_row("PRAGMA journal_size_limit", [], |row| row.get(0))
        .unwrap();
    assert_eq!(journal_size_limit, 67_108_864);

    for index in [
        "idx_runs_started_id",
        "idx_runs_status_started",
        "idx_secret_audit_run",
    ] {
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?1",
                [index],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1, "index {index} must exist after v5->v6 migration");
    }
    for dropped in [
        "idx_runs_started",
        "idx_runs_status",
        "idx_case_runs_lookup",
    ] {
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?1",
                [dropped],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            count, 0,
            "redundant index {dropped} must not exist after v5->v6 migration"
        );
    }
}

#[test]
fn explain_query_plan_uses_v6_composite_indexes_without_temp_btree() {
    let dir = tempfile::tempdir().unwrap();
    let store = HistoryStore::open(dir.path().join("plan.db")).unwrap();
    for (idx, status) in [
        Status::Passed,
        Status::Failed,
        Status::Passed,
        Status::Failed,
        Status::Cancelled,
    ]
    .into_iter()
    .enumerate()
    {
        let meta = RunMetadata {
            run_id: format!("run-plan-{idx}"),
            started_at_ms: (idx as u64 + 1) * 1_000,
            git_sha: None,
            git_branch: None,
            trigger: "exec".into(),
            snapshot_path: None,
            parent_run_id: None,
        };
        store
            .record_run(&meta, &sample_snapshot(status, 50), &[], &[])
            .unwrap();
    }

    let conn = store.lock_conn();
    let explain = |sql: &str| -> String {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        stmt.query_map([], |row| row.get::<_, String>(3))
            .unwrap()
            .map(|r| r.unwrap())
            .collect::<Vec<_>>()
            .join("\n")
    };

    let list_all_plan = explain(
        "SELECT run_id, started_at_ms, duration_ms, status, title, description,
                git_sha, git_branch, trigger, snapshot_path, parent_run_id,
                cases_total, cases_passed, cases_failed, cases_skipped,
                cases_cancelled, cases_flaky, retries_total, jobs_skipped
         FROM runs
         ORDER BY started_at_ms DESC, run_id DESC
         LIMIT 20",
    );
    assert!(
        list_all_plan.contains("idx_runs_started_id"),
        "expected idx_runs_started_id in plan: {list_all_plan}"
    );
    assert!(
        !list_all_plan.contains("TEMP B-TREE"),
        "list_runs without filter must not use TEMP B-TREE: {list_all_plan}"
    );

    let list_status_plan = explain(
        "SELECT run_id, started_at_ms, duration_ms, status, title, description,
                git_sha, git_branch, trigger, snapshot_path, parent_run_id,
                cases_total, cases_passed, cases_failed, cases_skipped,
                cases_cancelled, cases_flaky, retries_total, jobs_skipped
         FROM runs
         WHERE status = 'failed'
         ORDER BY started_at_ms DESC, run_id DESC
         LIMIT 20",
    );
    assert!(
        list_status_plan.contains("idx_runs_status_started"),
        "expected idx_runs_status_started in plan: {list_status_plan}"
    );
    assert!(
        !list_status_plan.contains("TEMP B-TREE"),
        "list_runs with WHERE status = ? must not use TEMP B-TREE: {list_status_plan}"
    );

    let covering_all_plan =
        explain("SELECT run_id FROM runs ORDER BY started_at_ms DESC, run_id DESC LIMIT 20");
    assert!(
        covering_all_plan.contains("USING COVERING INDEX idx_runs_started_id"),
        "expected covering idx_runs_started_id in plan: {covering_all_plan}"
    );
    assert!(
        !covering_all_plan.contains("TEMP B-TREE"),
        "covering run_id scan must not use TEMP B-TREE: {covering_all_plan}"
    );

    let covering_status_plan = explain(
        "SELECT run_id FROM runs WHERE status = 'failed' ORDER BY started_at_ms DESC, run_id DESC LIMIT 20",
    );
    assert!(
        covering_status_plan.contains("USING COVERING INDEX idx_runs_status_started"),
        "expected covering idx_runs_status_started in plan: {covering_status_plan}"
    );
    assert!(
        !covering_status_plan.contains("TEMP B-TREE"),
        "covering status scan must not use TEMP B-TREE: {covering_status_plan}"
    );
}

#[test]
fn corrupted_enum_rows_return_explicit_decode_error_instead_of_silent_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("corrupt_enums.db");
    let store = HistoryStore::open(&db_path).unwrap();

    let meta = RunMetadata {
        run_id: "run-corrupt-1".into(),
        started_at_ms: 1_000,
        git_sha: None,
        git_branch: None,
        trigger: "exec".into(),
        snapshot_path: None,
        parent_run_id: None,
    };
    store
        .record_run(&meta, &sample_snapshot(Status::Passed, 25), &[], &[])
        .unwrap();

    // 1. Corrupt runs.status (bypassing CHECK to simulate external DB corruption).
    {
        let conn = store.lock_conn();
        conn.execute_batch(
            "PRAGMA ignore_check_constraints = ON;
             UPDATE runs SET status = 'corrupt_status' WHERE run_id = 'run-corrupt-1';
             PRAGMA ignore_check_constraints = OFF;",
        )
        .unwrap();
    }
    let err = store
        .list_runs(&HistoryFilter::default())
        .expect_err("corrupted runs.status must return a decode error");
    assert!(
        err.to_string()
            .contains("unrecognized SQLite status value \"corrupt_status\""),
        "unexpected error for corrupted runs.status: {err}"
    );

    // Restore runs.status and corrupt job_runs.failure_kind.
    {
        let conn = store.lock_conn();
        conn.execute_batch(
            "PRAGMA ignore_check_constraints = ON;
             UPDATE runs SET status = 'failed' WHERE run_id = 'run-corrupt-1';
             UPDATE job_runs SET failure_kind = 'corrupt_fk' WHERE run_id = 'run-corrupt-1';
             PRAGMA ignore_check_constraints = OFF;",
        )
        .unwrap();
    }
    let err = store
        .get_run("run-corrupt-1")
        .expect_err("corrupted job_runs.failure_kind must return a decode error");
    assert!(
        err.to_string()
            .contains("unrecognized SQLite failure_kind value \"corrupt_fk\""),
        "unexpected error for corrupted job_runs.failure_kind: {err}"
    );

    // Restore job_runs.failure_kind and corrupt case_runs.skip_reason.
    {
        let conn = store.lock_conn();
        conn.execute_batch(
            "PRAGMA ignore_check_constraints = ON;
             UPDATE job_runs SET failure_kind = NULL WHERE run_id = 'run-corrupt-1';
             UPDATE case_runs SET skip_reason = 'corrupt_sr' WHERE run_id = 'run-corrupt-1';
             PRAGMA ignore_check_constraints = OFF;",
        )
        .unwrap();
    }
    let err = store
        .get_run("run-corrupt-1")
        .expect_err("corrupted case_runs.skip_reason must return a decode error");
    assert!(
        err.to_string()
            .contains("unrecognized SQLite skip_reason value \"corrupt_sr\""),
        "unexpected error for corrupted case_runs.skip_reason: {err}"
    );

    // Corrupt case_runs.failure_kind and job_runs.status to verify recent_* queries fail explicitly too.
    {
        let conn = store.lock_conn();
        conn.execute_batch(
            "PRAGMA ignore_check_constraints = ON;
             UPDATE case_runs SET skip_reason = NULL, failure_kind = 'corrupt_case_fk' WHERE run_id = 'run-corrupt-1';
             PRAGMA ignore_check_constraints = OFF;",
        )
        .unwrap();
    }
    let err = store
        .recent_case_observations(20)
        .expect_err("corrupted case_runs.failure_kind must fail recent_case_observations");
    assert!(
        err.to_string()
            .contains("unrecognized SQLite failure_kind value \"corrupt_case_fk\""),
        "unexpected error for corrupted case_runs.failure_kind: {err}"
    );

    {
        let conn = store.lock_conn();
        conn.execute_batch(
            "PRAGMA ignore_check_constraints = ON;
             UPDATE job_runs SET status = 'corrupt_job_status' WHERE run_id = 'run-corrupt-1';
             PRAGMA ignore_check_constraints = OFF;",
        )
        .unwrap();
    }
    let err = store
        .recent_diagnostic_context(20)
        .expect_err("corrupted job_runs.status must fail recent_diagnostic_context");
    assert!(
        err.to_string()
            .contains("unrecognized SQLite status value \"corrupt_job_status\""),
        "unexpected error for corrupted job_runs.status: {err}"
    );
}

#[cfg(unix)]
#[test]
fn history_open_enforces_0600_on_db_and_wal_shm_sidecars() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let nested_dir = dir.path().join("private/history");
    let db_path = nested_dir.join("history.db");

    let store = HistoryStore::open(&db_path).unwrap();
    let meta = RunMetadata {
        run_id: "run-perm-1".into(),
        started_at_ms: 1_000,
        git_sha: None,
        git_branch: None,
        trigger: "exec".into(),
        snapshot_path: None,
        parent_run_id: None,
    };
    store
        .record_run(&meta, &sample_snapshot(Status::Passed, 10), &[], &[])
        .unwrap();

    assert_eq!(
        std::fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777,
        0o700,
        "newly created history directory must have 0700 permissions"
    );
    assert_eq!(
        std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
        0o600,
        "history.db must have 0600 permissions"
    );
    for suffix in ["-wal", "-shm"] {
        let mut raw = db_path.as_os_str().to_os_string();
        raw.push(suffix);
        let sidecar = std::path::PathBuf::from(raw);
        if sidecar.exists() {
            assert_eq!(
                std::fs::metadata(&sidecar).unwrap().permissions().mode() & 0o777,
                0o600,
                "SQLite sidecar {} must have 0600 permissions",
                sidecar.display()
            );
        }
    }

    // Re-opening a pre-existing 0644 database must tighten it and its WAL/SHM sidecars to 0600.
    drop(store);
    std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let _reopened = HistoryStore::open(&db_path).unwrap();
    assert_eq!(
        std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
        0o600,
        "re-opened history.db must be tightened to 0600"
    );
    for suffix in ["-wal", "-shm"] {
        let mut raw = db_path.as_os_str().to_os_string();
        raw.push(suffix);
        let sidecar = std::path::PathBuf::from(raw);
        if sidecar.exists() {
            assert_eq!(
                std::fs::metadata(&sidecar).unwrap().permissions().mode() & 0o777,
                0o600,
                "re-opened SQLite sidecar {} must have 0600 permissions",
                sidecar.display()
            );
        }
    }
}

#[test]
fn open_existing_and_reads_succeed_fast_under_concurrent_begin_immediate() {
    use std::time::Instant;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("concurrent.db");
    let writer_store = HistoryStore::open(&db_path).unwrap();
    for (idx, status) in [(1_u64, Status::Passed), (2_u64, Status::Failed)] {
        let meta = RunMetadata {
            run_id: format!("run-{idx}"),
            started_at_ms: idx * 1_000,
            git_sha: Some(format!("sha-{idx}")),
            git_branch: Some("main".into()),
            trigger: "exec".into(),
            snapshot_path: None,
            parent_run_id: None,
        };
        writer_store
            .record_run(&meta, &sample_snapshot(status, 25), &[], &[])
            .unwrap();
    }
    drop(writer_store);

    // Hold an independent SQLite write lock (`BEGIN IMMEDIATE`) while another connection opens
    // the v6 database and runs all read queries + close-time Drop.
    let writer_conn = rusqlite::Connection::open(&db_path).unwrap();
    writer_conn.execute_batch("BEGIN IMMEDIATE;").unwrap();

    let started = Instant::now();
    {
        let reader = HistoryStore::open_existing(&db_path).unwrap();
        let runs = reader.list_runs(&HistoryFilter::default()).unwrap();
        assert_eq!(runs.len(), 2);
        let detail = reader.get_run("run-1").unwrap().unwrap();
        assert_eq!(detail.run.run_id, "run-1");
        let diff = reader.diff_runs("run-1", "run-2").unwrap();
        assert_eq!(diff.run_a, "run-1");
        assert_eq!(diff.run_b, "run-2");
        let diag = reader.recent_diagnostic_context(10).unwrap();
        assert!(!diag.jobs.is_empty());
        let obs = reader.recent_case_observations(10).unwrap();
        assert!(!obs.is_empty());
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "open_existing + WAL reads + Drop stalled under BEGIN IMMEDIATE: {elapsed:?}"
    );

    // Even `HistoryStore::open` on an up-to-date v6 DB must not block on BEGIN IMMEDIATE.
    let started_open = Instant::now();
    {
        let reader = HistoryStore::open(&db_path).unwrap();
        assert_eq!(reader.schema_version().unwrap(), HISTORY_SCHEMA_VERSION);
    }
    assert!(
        started_open.elapsed() < Duration::from_secs(1),
        "HistoryStore::open on v6 stalled under BEGIN IMMEDIATE"
    );

    writer_conn.execute_batch("ROLLBACK;").unwrap();
}

#[test]
fn open_existing_rejects_missing_future_version_and_literal_file_uri_is_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let missing_dir = dir.path().join("does-not-exist");
    let missing_db = missing_dir.join("history.db");

    let err = HistoryStore::open_existing(&missing_db).unwrap_err();
    assert!(
        err.to_string().contains("does not exist yet"),
        "unexpected error: {err}"
    );
    assert!(!missing_db.exists(), "open_existing must not create DB");
    assert!(
        !missing_dir.exists(),
        "open_existing must not create parent directories"
    );

    // Future schema version must be rejected without taking a write lock.
    let future_db = dir.path().join("future.db");
    let store = HistoryStore::open(&future_db).unwrap();
    drop(store);
    let raw = rusqlite::Connection::open(&future_db).unwrap();
    raw.execute(
        "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (?1, ?2)",
        rusqlite::params![99_i64, 1_000_i64],
    )
    .unwrap();
    raw.execute_batch("BEGIN IMMEDIATE;").unwrap();
    let err = HistoryStore::open_existing(&future_db).unwrap_err();
    assert!(
        err.to_string().contains("newer than supported version"),
        "unexpected future-schema error: {err}"
    );
    raw.execute_batch("ROLLBACK;").unwrap();
    drop(raw);

    // `SQLITE_OPEN_URI` must be disabled so a `file:`-prefixed path is opened literally on disk.
    let literal_uri_like = dir.path().join("file:literal.db?mode=memory");
    let store = HistoryStore::open(&literal_uri_like).unwrap();
    assert_eq!(store.schema_version().unwrap(), HISTORY_SCHEMA_VERSION);
    drop(store);
    assert!(
        literal_uri_like.is_file(),
        "file:-prefixed path must be created as a literal file, not parsed as SQLite URI"
    );
    let reopened = HistoryStore::open_existing(&literal_uri_like).unwrap();
    assert_eq!(reopened.schema_version().unwrap(), HISTORY_SCHEMA_VERSION);
}

#[cfg(unix)]
#[test]
fn open_existing_rejects_symlinked_database() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let real_db = dir.path().join("real.db");
    let _store = HistoryStore::open(&real_db).unwrap();
    let link_db = dir.path().join("link.db");
    symlink(&real_db, &link_db).unwrap();

    let err = HistoryStore::open_existing(&link_db).unwrap_err();
    assert!(
        err.to_string().contains("symlinks rejected"),
        "expected symlink rejection, got: {err}"
    );
}

#[test]
fn enable_wal_mode_rejects_non_wal_journal_mode() {
    let mem = rusqlite::Connection::open_in_memory().unwrap();
    let err = migrations::enable_wal_mode(&mem).unwrap_err();
    assert!(
        err.to_string().contains("journal_mode=\"memory\""),
        "expected explicit non-WAL rejection, got: {err}"
    );
}

#[test]
fn snapshot_isolation_keeps_get_run_and_diff_runs_consistent_under_concurrent_prune() {
    use std::sync::{Arc, Barrier};

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("isolation.db");
    let seed = HistoryStore::open(&db_path).unwrap();
    for idx in 1..=20_u64 {
        let meta = RunMetadata {
            run_id: format!("run-{idx:02}"),
            started_at_ms: idx * 1_000,
            git_sha: Some(format!("sha-{idx:02}")),
            git_branch: Some("main".into()),
            trigger: "exec".into(),
            snapshot_path: None,
            parent_run_id: None,
        };
        let status = if idx % 2 == 0 {
            Status::Passed
        } else {
            Status::Failed
        };
        seed.record_run(&meta, &sample_snapshot(status, 20), &[], &[])
            .unwrap();
    }
    drop(seed);

    // Part A: deterministic WAL snapshot isolation across two independent connections.
    let reader_conn = rusqlite::Connection::open(&db_path).unwrap();
    let writer_store = HistoryStore::open_existing(&db_path).unwrap();
    reader_conn.execute_batch("BEGIN DEFERRED;").unwrap();
    let seen_runs: i64 = reader_conn
        .query_row(
            "SELECT COUNT(*) FROM runs WHERE run_id = 'run-01'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(seen_runs, 1);

    // Concurrent prune deletes `run-01` while `reader_conn` holds its DEFERRED snapshot.
    let pruned = writer_store.prune(Some(5), None, 30_000).unwrap();
    assert_eq!(pruned.runs_deleted, 15);

    let seen_jobs_in_snapshot: i64 = reader_conn
        .query_row(
            "SELECT COUNT(*) FROM job_runs WHERE run_id = 'run-01'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        seen_jobs_in_snapshot > 0,
        "DEFERRED WAL snapshot must still see child rows of run-01 until transaction ends"
    );
    reader_conn.execute_batch("COMMIT;").unwrap();
    drop(reader_conn);

    // Part B: multi-threaded concurrent reads (`get_run`/`diff_runs`/`recent_*`) vs writes+prune.
    let barrier = Arc::new(Barrier::new(2));
    let reader_barrier = Arc::clone(&barrier);
    let reader_path = db_path.clone();
    let reader_handle = std::thread::spawn(move || {
        let reader = HistoryStore::open_existing(&reader_path).unwrap();
        reader_barrier.wait();
        for _ in 0..40 {
            let runs = reader.list_runs(&HistoryFilter::default()).unwrap();
            for run in runs.iter().take(2) {
                if let Some(detail) = reader.get_run(&run.run_id).unwrap() {
                    assert!(
                        !detail.jobs.is_empty(),
                        "torn read: get_run returned run {} without job_runs",
                        detail.run.run_id
                    );
                    assert!(
                        !detail.cases.is_empty(),
                        "torn read: get_run returned run {} without case_runs",
                        detail.run.run_id
                    );
                }
            }
            if runs.len() >= 2 {
                let _ = reader.diff_runs(&runs[1].run_id, &runs[0].run_id);
            }
            let _ = reader.recent_diagnostic_context(10).unwrap();
            let _ = reader.recent_case_observations(10).unwrap();
        }
    });

    barrier.wait();
    for idx in 21..=45_u64 {
        let meta = RunMetadata {
            run_id: format!("run-{idx:02}"),
            started_at_ms: idx * 1_000,
            git_sha: Some(format!("sha-{idx:02}")),
            git_branch: Some("main".into()),
            trigger: "exec".into(),
            snapshot_path: None,
            parent_run_id: None,
        };
        writer_store
            .record_run(&meta, &sample_snapshot(Status::Passed, 15), &[], &[])
            .unwrap();
        if idx % 5 == 0 {
            writer_store.prune(Some(5), None, idx * 1_000).unwrap();
        }
    }
    reader_handle.join().unwrap();
}

#[test]
fn corrupted_origin_kind_fails_and_attempt_count_overflow_saturates_to_u16_max() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("strict-decode.db");
    let store = HistoryStore::open(&db_path).unwrap();
    let meta = RunMetadata {
        run_id: "run-strict-1".into(),
        started_at_ms: 1_000,
        git_sha: None,
        git_branch: None,
        trigger: "exec".into(),
        snapshot_path: None,
        parent_run_id: None,
    };
    store
        .record_run(&meta, &sample_snapshot(Status::Passed, 10), &[], &[])
        .unwrap();

    // Overflowing `attempt_count` (> u16::MAX) must saturate to `u16::MAX`, not wrap to `1`.
    let raw = rusqlite::Connection::open(&db_path).unwrap();
    raw.execute(
        "UPDATE job_runs SET attempt_count = 100000 WHERE run_id = 'run-strict-1'",
        [],
    )
    .unwrap();
    raw.execute(
        "UPDATE case_runs SET attempt_count = 100000 WHERE run_id = 'run-strict-1'",
        [],
    )
    .unwrap();

    let detail = store.get_run("run-strict-1").unwrap().unwrap();
    assert!(detail.jobs.iter().all(|job| job.attempt_count == u16::MAX));
    assert!(
        detail
            .cases
            .iter()
            .all(|case| case.attempt_count == u16::MAX)
    );
    let obs = store.recent_case_observations(5).unwrap();
    assert!(
        obs.values()
            .flatten()
            .all(|item| item.attempt_count == u16::MAX)
    );

    // In v7, SQLite enforces `origin_kind` and dynamic provenance consistency via CHECK constraints.
    assert!(
        raw.execute(
            "UPDATE job_runs SET origin_kind = 'dynamic', parent_job_id = NULL, payload_sha256 = NULL
             WHERE run_id = 'run-strict-1'",
            [],
        )
        .is_err(),
        "v7 CHECK constraint must reject dynamic origin_kind with NULL parent_job_id/payload_sha256"
    );

    // Corrupted `origin_kind` / missing dynamic metadata (bypassing CHECK to simulate external DB
    // corruption) must still fail explicitly instead of silently decoding as `JobOrigin::Static`.
    raw.execute_batch(
        "PRAGMA ignore_check_constraints = ON;
         UPDATE job_runs SET origin_kind = 'dynamic', parent_job_id = NULL, payload_sha256 = NULL
         WHERE run_id = 'run-strict-1';
         PRAGMA ignore_check_constraints = OFF;",
    )
    .unwrap();
    let err = store.get_run("run-strict-1").unwrap_err();
    assert!(
        err.to_string().contains("origin_kind"),
        "expected origin_kind decode error, got: {err}"
    );
}

#[test]
fn prune_excludes_snapshot_path_still_referenced_by_retained_run() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("prune-shared.db");
    let store = HistoryStore::open(&db_path).unwrap();

    let shared_snap = dir.path().join("flat/snapshot.json").display().to_string();
    let unique_snap = dir.path().join("old/snapshot.json").display().to_string();

    for (run_id, started_at_ms, snap) in [
        ("run-oldest", 1_000_u64, &unique_snap),
        ("run-middle", 2_000_u64, &shared_snap),
        ("run-latest", 3_000_u64, &shared_snap),
    ] {
        let meta = RunMetadata {
            run_id: run_id.into(),
            started_at_ms,
            git_sha: None,
            git_branch: None,
            trigger: "exec".into(),
            snapshot_path: Some(snap.clone()),
            parent_run_id: None,
        };
        store
            .record_run(&meta, &sample_snapshot(Status::Passed, 10), &[], &[])
            .unwrap();
    }

    let report = store.prune(Some(1), None, 4_000).unwrap();
    assert_eq!(report.runs_deleted, 2);
    assert_eq!(
        report.pruned_snapshot_paths,
        vec![unique_snap],
        "shared snapshot_path still referenced by retained run-latest must not be marked for deletion"
    );
}

#[test]
fn recent_case_observations_separates_cases_test_jobs_without_cases_and_non_test_jobs() {
    use kat0_pipeline_engine::analyze_flaky_history;

    let dir = tempfile::tempdir().unwrap();
    let store = HistoryStore::open(dir.path().join("flaky-equiv.db")).unwrap();

    let def = Definition {
        title: "Mixed Jobs".into(),
        description: String::new(),
        columns: vec![Column {
            title: "CI".into(),
            jobs: vec![
                Job {
                    id: "build".into(),
                    title: "Build".into(),
                    is_test: false,
                    dependencies: vec![],
                    steps: vec![],
                    cases: vec![],
                    matrix_group: None,
                    matrix_values: BTreeMap::new(),
                    origin: JobOrigin::Static,
                },
                Job {
                    id: "unit".into(),
                    title: "Unit".into(),
                    is_test: true,
                    dependencies: vec![],
                    steps: vec![],
                    cases: vec![
                        Case {
                            id: "alpha".into(),
                            title: "Alpha".into(),
                            steps: vec![],
                        },
                        Case {
                            id: "beta".into(),
                            title: "Beta".into(),
                            steps: vec![],
                        },
                    ],
                    matrix_group: None,
                    matrix_values: BTreeMap::new(),
                    origin: JobOrigin::Static,
                },
                Job {
                    id: "smoke".into(),
                    title: "Smoke".into(),
                    is_test: true,
                    dependencies: vec![],
                    steps: vec![],
                    cases: vec![],
                    matrix_group: None,
                    matrix_values: BTreeMap::new(),
                    origin: JobOrigin::Static,
                },
            ],
        }],
    };

    for (idx, status) in [
        (1_u64, Status::Passed),
        (2_u64, Status::Failed),
        (3_u64, Status::Passed),
    ] {
        let mut snap = Snapshot::new(def.clone()).unwrap();
        snap.status = status;
        snap.elapsed_ms = 50;
        let mut jobs = snap.jobs().clone();
        let set_row = |row: &mut kat0_pipeline_protocol::model::Row, st: Status| {
            row.status = st;
            row.started_ms = Some(0);
            row.duration_ms = Some(10);
        };
        if let Some(u) = jobs.get_mut("unit") {
            set_row(&mut u.row, status);
            if let Some(c) = u.cases.get_mut("alpha") {
                set_row(&mut c.row, status);
            }
            if let Some(c) = u.cases.get_mut("beta") {
                set_row(&mut c.row, Status::Passed);
            }
        }
        if let Some(s) = jobs.get_mut("smoke") {
            set_row(&mut s.row, status);
        }
        if let Some(b) = jobs.get_mut("build") {
            set_row(&mut b.row, status);
        }
        let snap = Snapshot::from_parts(def.clone(), status, 50, jobs).unwrap();
        let meta = RunMetadata {
            run_id: format!("run-{idx}"),
            started_at_ms: idx * 1_000,
            git_sha: Some(format!("sha-{idx}")),
            git_branch: Some("main".into()),
            trigger: "exec".into(),
            snapshot_path: None,
            parent_run_id: None,
        };
        store.record_run(&meta, &snap, &[], &[]).unwrap();
    }

    let obs = store.recent_case_observations(10).unwrap();
    // Must include `unit/alpha`, `unit/beta`, and `smoke/smoke` (test job without sub-cases),
    // and must NOT include `unit/unit` (already has sub-cases) or `build/build` (is_test = false).
    assert_eq!(
        obs.len(),
        3,
        "unexpected keys: {:?}",
        obs.keys().collect::<Vec<_>>()
    );
    assert!(obs.contains_key(&("unit".into(), "alpha".into())));
    assert!(obs.contains_key(&("unit".into(), "beta".into())));
    assert!(obs.contains_key(&("smoke".into(), "smoke".into())));
    assert!(!obs.contains_key(&("unit".into(), "unit".into())));
    assert!(!obs.contains_key(&("build".into(), "build".into())));

    let report = analyze_flaky_history(&obs, 10, 0.1, None).unwrap();
    assert_eq!(report.total_cases_analyzed, 3);
    assert_eq!(report.flaky_cases.len(), 2);
}

#[test]
fn migrates_populated_v6_database_to_v7_enforcing_origin_check_and_full_fk_diagnostics() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("legacy-v6.db");
    let payload_sha = "c".repeat(64);

    // 1. Seed a genuine v6 database (without `job_runs.origin_kind` CHECK constraints).
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_migrations (
                 version INTEGER PRIMARY KEY,
                 applied_at_ms INTEGER NOT NULL
             );
             CREATE TABLE runs (
                 run_id TEXT PRIMARY KEY,
                 started_at_ms INTEGER NOT NULL,
                 duration_ms INTEGER NOT NULL,
                 status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'passed', 'failed', 'skipped', 'cancelled')),
                 title TEXT NOT NULL,
                 description TEXT NOT NULL,
                 git_sha TEXT,
                 git_branch TEXT,
                 trigger TEXT NOT NULL,
                 snapshot_path TEXT,
                 parent_run_id TEXT,
                 cases_total INTEGER NOT NULL,
                 cases_passed INTEGER NOT NULL,
                 cases_failed INTEGER NOT NULL,
                 cases_skipped INTEGER NOT NULL,
                 cases_cancelled INTEGER NOT NULL,
                 cases_flaky INTEGER NOT NULL,
                 retries_total INTEGER NOT NULL,
                 jobs_skipped INTEGER NOT NULL
             ) STRICT;
             CREATE TABLE job_runs (
                 run_id TEXT NOT NULL,
                 job_id TEXT NOT NULL,
                 title TEXT NOT NULL,
                 is_test INTEGER NOT NULL CHECK (is_test IN (0, 1)),
                 status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'passed', 'failed', 'skipped', 'cancelled')),
                 started_ms INTEGER,
                 duration_ms INTEGER,
                 attempt_count INTEGER NOT NULL,
                 flaky INTEGER NOT NULL CHECK (flaky IN (0, 1)),
                 failure_kind TEXT CHECK (failure_kind IS NULL OR failure_kind IN ('startup', 'assertion', 'timeout', 'execution')),
                 skip_reason TEXT CHECK (skip_reason IS NULL OR skip_reason IN ('condition_false', 'dependency_failed', 'fail_fast', 'filtered', 'shard_excluded')),
                 origin_kind TEXT NOT NULL DEFAULT 'static',
                 parent_job_id TEXT,
                 payload_sha256 TEXT,
                 PRIMARY KEY (run_id, job_id),
                 FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
             ) STRICT;
             CREATE TABLE case_runs (
                 run_id TEXT NOT NULL,
                 job_id TEXT NOT NULL,
                 case_id TEXT NOT NULL,
                 title TEXT NOT NULL,
                 status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'passed', 'failed', 'skipped', 'cancelled')),
                 started_ms INTEGER,
                 duration_ms INTEGER,
                 attempt_count INTEGER NOT NULL,
                 flaky INTEGER NOT NULL CHECK (flaky IN (0, 1)),
                 failure_kind TEXT CHECK (failure_kind IS NULL OR failure_kind IN ('startup', 'assertion', 'timeout', 'execution')),
                 skip_reason TEXT CHECK (skip_reason IS NULL OR skip_reason IN ('condition_false', 'dependency_failed', 'fail_fast', 'filtered', 'shard_excluded')),
                 PRIMARY KEY (run_id, job_id, case_id),
                 FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
             ) STRICT;
             CREATE TABLE run_artifacts (
                 run_id TEXT NOT NULL,
                 job_id TEXT NOT NULL,
                 name TEXT NOT NULL,
                 sha256 TEXT NOT NULL,
                 size_bytes INTEGER NOT NULL,
                 original_rel_path TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL,
                 ttl_secs INTEGER,
                 PRIMARY KEY (run_id, job_id, name),
                 FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
             ) STRICT;
             CREATE TABLE secret_audit (
                 id INTEGER PRIMARY KEY,
                 run_id TEXT NOT NULL,
                 job_id TEXT NOT NULL,
                 secret_name TEXT NOT NULL,
                 provider TEXT NOT NULL,
                 accessed_at_ms INTEGER NOT NULL,
                 FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
             ) STRICT;
             CREATE INDEX idx_runs_started_id ON runs(started_at_ms DESC, run_id DESC);
             CREATE INDEX idx_runs_status_started ON runs(status, started_at_ms DESC, run_id DESC);
             CREATE INDEX idx_secret_audit_run ON secret_audit(run_id);
             INSERT INTO schema_migrations (version, applied_at_ms)
             VALUES (1, 100), (2, 100), (3, 100), (4, 100), (5, 200), (6, 300);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO runs (
                 run_id, started_at_ms, duration_ms, status, title, description,
                 git_sha, git_branch, trigger, snapshot_path, parent_run_id,
                 cases_total, cases_passed, cases_failed, cases_skipped, cases_cancelled,
                 cases_flaky, retries_total, jobs_skipped
             ) VALUES ('run-v6-1', 3000, 120, 'passed', 'Legacy v6', 'Desc v6',
                       'deadbeef', 'main', 'exec', NULL, NULL,
                       0, 0, 0, 0, 0, 0, 0, 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO job_runs (
                 run_id, job_id, title, is_test, status, started_ms, duration_ms,
                 attempt_count, flaky, failure_kind, skip_reason,
                 origin_kind, parent_job_id, payload_sha256
             ) VALUES
                 ('run-v6-1', 'plan', 'Plan', 0, 'passed', 0, 20, 1, 0, NULL, NULL, 'static', NULL, NULL),
                 ('run-v6-1', 'shard-1', 'Shard 1', 1, 'passed', 20, 100, 1, 0, NULL, NULL, 'dynamic', 'plan', ?1)",
            rusqlite::params![&payload_sha],
        )
        .unwrap();
    }

    let store = HistoryStore::open(&db_path).unwrap();
    assert_eq!(store.schema_version().unwrap(), 7);
    let detail = store.get_run("run-v6-1").unwrap().unwrap();
    assert_eq!(detail.jobs.len(), 2);
    assert_eq!(detail.jobs[0].origin, JobOrigin::Static);
    assert_eq!(
        detail.jobs[1].origin,
        JobOrigin::Dynamic {
            parent_job_id: "plan".into(),
            payload_sha256: payload_sha.clone(),
        }
    );

    // 2. Verify v7 CHECK constraints reject every invalid origin_kind / provenance combination.
    {
        let conn = store.lock_conn();
        for (job_id, kind, parent, sha) in [
            ("bad-kind", "bogus", None, None),
            ("static-with-parent", "static", Some("plan"), None),
            (
                "static-with-sha",
                "static",
                None,
                Some(payload_sha.as_str()),
            ),
            (
                "dynamic-no-parent",
                "dynamic",
                None,
                Some(payload_sha.as_str()),
            ),
            ("dynamic-no-sha", "dynamic", Some("plan"), None),
        ] {
            assert!(
                conn.execute(
                    "INSERT INTO job_runs (
                         run_id, job_id, title, is_test, status, attempt_count, flaky,
                         origin_kind, parent_job_id, payload_sha256
                     ) VALUES ('run-v6-1', ?1, 'Bad', 1, 'passed', 1, 0, ?2, ?3, ?4)",
                    rusqlite::params![job_id, kind, parent, sha],
                )
                .is_err(),
                "v7 CHECK must reject {job_id}"
            );
        }
    }

    // 3. Verify `verify_foreign_keys` collects and reports ALL violations across multiple tables.
    let fk_db = dir.path().join("multi-fk.db");
    let _fk_store = HistoryStore::open(&fk_db).unwrap();
    let mut raw = rusqlite::Connection::open(&fk_db).unwrap();
    raw.execute_batch(
        "PRAGMA foreign_keys = OFF;
         INSERT INTO job_runs (run_id, job_id, title, is_test, status, attempt_count, flaky)
             VALUES ('missing-run-1', 'orphan-job', 'Orphan', 1, 'passed', 1, 0);
         INSERT INTO case_runs (run_id, job_id, case_id, title, status, attempt_count, flaky)
             VALUES ('missing-run-2', 'orphan-job', 'orphan-case', 'Orphan', 'passed', 1, 0);",
    )
    .unwrap();
    let tx = raw.transaction().unwrap();
    let err = migrations::verify_foreign_keys(&tx, 7)
        .expect_err("multiple FK violations must fail verification");
    let msg = err.to_string();
    assert!(
        msg.contains("2 violation(s)") && msg.contains("job_runs") && msg.contains("case_runs"),
        "expected all FK violations in error, got: {msg}"
    );
}
