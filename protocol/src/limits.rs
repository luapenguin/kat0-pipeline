// SPDX-License-Identifier: AGPL-3.0-only

//! Size limits enforced across protocol versions to keep wire payloads bounded.

/// Maximum UTF-8 byte length for any job, case, or step identifier.
pub const MAX_ID_BYTES: usize = 64;
/// Maximum UTF-8 byte length for any pipeline, column, job, case, or step title.
pub const MAX_TITLE_BYTES: usize = 256;
/// Maximum UTF-8 byte length for a pipeline description.
pub const MAX_DESCRIPTION_BYTES: usize = 512;
/// Maximum byte size accepted for a v1 external smoke result document.
pub const MAX_V1_BYTES: usize = 64 * 1024;
/// Maximum byte size accepted for an encoded v2 snapshot document.
pub const MAX_SNAPSHOT_BYTES: usize = 512 * 1024;
/// Maximum byte size accepted for a standard NDJSON v3 event line.
pub const MAX_EVENT_LINE_BYTES: usize = 16 * 1024;
/// Maximum byte size accepted for the initial `run_started` NDJSON v3 event line.
pub const MAX_RUN_STARTED_LINE_BYTES: usize = 128 * 1024;
/// Maximum number of stage columns allowed in a pipeline definition.
pub const MAX_COLUMNS: usize = 64;
/// Maximum total number of jobs allowed across all columns in a pipeline definition.
pub const MAX_JOBS: usize = 256;
/// Maximum number of nested cases allowed inside a single job.
pub const MAX_CASES_PER_JOB: usize = 512;
/// Maximum number of steps allowed inside a single job or case.
pub const MAX_STEPS_PER_CONTAINER: usize = 256;
/// Maximum total number of nested cases allowed across an entire pipeline run.
pub const MAX_TOTAL_CASES: usize = 2_048;
/// Maximum total number of steps allowed across an entire pipeline run.
pub const MAX_TOTAL_STEPS: usize = 8_192;
/// Maximum number of typed failures retained in memory by [`crate::v3::RunState`].
pub const MAX_RECORDED_FAILURES: usize = 1_024;
/// Maximum number of attachments allowed on a single job, case, or step.
pub const MAX_ATTACHMENTS_PER_ITEM: usize = 8;
/// Maximum total number of attachments allowed across an entire pipeline run.
pub const MAX_TOTAL_ATTACHMENTS: usize = 256;
/// Maximum UTF-8 byte length for an attachment relative path.
pub const MAX_ATTACHMENT_PATH_BYTES: usize = 256;
/// Maximum UTF-8 byte length for an attachment MIME type.
pub const MAX_ATTACHMENT_MIME_BYTES: usize = 64;
/// Maximum number of retry attempts allowed for a single job, case, or step.
///
/// With up to `MAX_RETRIES_PER_ITEM` retries, an item may execute at most `MAX_RETRIES_PER_ITEM + 1`
/// total attempts (`1..=11`).
pub const MAX_RETRIES_PER_ITEM: usize = 10;
/// Maximum UTF-8 byte length for a conditional expression (`if` / `when`).
pub const MAX_EXPR_BYTES: usize = 1_024;
/// Maximum AST nesting depth allowed when parsing or evaluating a conditional expression.
pub const MAX_EXPR_AST_DEPTH: usize = 16;
/// Maximum number of output key/value pairs recorded for a single job.
pub const MAX_JOB_OUTPUTS: usize = 64;
/// Maximum UTF-8 byte length for a single job output value.
pub const MAX_OUTPUT_VALUE_BYTES: usize = 4_096;
/// Maximum byte size accepted for a declarative workflow document (TOML or JSON).
pub const MAX_WORKFLOW_BYTES: usize = 256 * 1024;
/// Maximum number of axes declared in a single job matrix specification.
pub const MAX_MATRIX_AXES: usize = 8;
/// Maximum number of values allowed per matrix axis.
pub const MAX_MATRIX_VALUES_PER_AXIS: usize = 32;
/// Maximum number of expanded combinations allowed for a single matrix job.
pub const MAX_MATRIX_COMBINATIONS: usize = 64;
/// Maximum UTF-8 byte length for a matrix axis name.
pub const MAX_MATRIX_KEY_BYTES: usize = 64;
/// Maximum UTF-8 byte length for a matrix axis value.
pub const MAX_MATRIX_VALUE_BYTES: usize = 128;
/// Maximum total shard count accepted for deterministic sharding (`1..=MAX_SHARDS`).
pub const MAX_SHARDS: u16 = 256;
/// Maximum number of shard snapshot files accepted by a single `merge` operation.
pub const MAX_MERGE_SNAPSHOTS: usize = 256;
/// Maximum nested inclusion depth allowed when resolving reusable workflows (`uses`).
pub const MAX_WORKFLOW_INCLUDE_DEPTH: usize = 8;
/// Maximum number of declared inputs on a single reusable workflow.
pub const MAX_WORKFLOW_INPUTS: usize = 64;
/// Maximum number of declared secret names on a single workflow or job.
pub const MAX_WORKFLOW_SECRETS: usize = 64;
/// Maximum number of capabilities declared by a single adapter manifest.
pub const MAX_ADAPTER_CAPABILITIES: usize = 16;
/// Maximum number of artifacts uploaded or downloaded by a single job.
pub const MAX_ARTIFACTS_PER_JOB: usize = 16;
/// Maximum total number of artifacts stored for a single pipeline run.
pub const MAX_ARTIFACTS_PER_RUN: usize = 128;
/// Maximum UTF-8 byte length for a pipeline artifact name.
pub const MAX_ARTIFACT_NAME_BYTES: usize = 128;
/// Default maximum byte size allowed for a single pipeline artifact (64 MiB).
pub const MAX_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;
/// Default maximum combined artifact bytes allowed for a single pipeline run (256 MiB).
pub const MAX_RUN_ARTIFACTS_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum number of runs returned in a single history query (`history list`).
pub const MAX_HISTORY_QUERY_LIMIT: usize = 500;
/// Maximum sliding-window size (runs per case) for historical flaky test analysis.
pub const MAX_FLAKY_WINDOW: usize = 200;
/// Maximum number of secrets stored in a single local encrypted vault.
pub const MAX_VAULT_SECRETS: usize = 256;
/// Maximum UTF-8 byte length for a secret identifier name.
pub const MAX_SECRET_NAME_BYTES: usize = 128;
/// Maximum UTF-8 byte length for a single secret value (32 KiB).
pub const MAX_SECRET_VALUE_BYTES: usize = 32 * 1024;
/// Maximum serialized byte size of an encrypted local vault file (4 MiB).
pub const MAX_VAULT_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum number of cron schedules declared under `triggers.schedule` in a workflow.
pub const MAX_WORKFLOW_SCHEDULES: usize = 32;
/// Maximum number of webhook triggers declared under `triggers.webhooks` in a workflow.
pub const MAX_WORKFLOW_WEBHOOKS: usize = 32;
/// Maximum number of branch, tag, or path filters declared on a single trigger.
pub const MAX_TRIGGER_FILTERS: usize = 32;
/// Maximum UTF-8 byte length for a cron expression string.
pub const MAX_CRON_EXPR_BYTES: usize = 128;
/// Maximum HTTP request body size accepted by webhook endpoints (256 KiB).
pub const MAX_WEBHOOK_BODY_BYTES: usize = 256 * 1024;
/// Maximum UTF-8 byte length for a webhook delivery ID or anti-replay nonce.
pub const MAX_WEBHOOK_DELIVERY_ID_BYTES: usize = 128;
/// Maximum number of `event.*` key/value pairs extracted from a webhook or trigger payload.
pub const MAX_WEBHOOK_EVENT_FIELDS: usize = 32;
/// Maximum UTF-8 byte length for a single `event.*` field value.
pub const MAX_WEBHOOK_EVENT_VALUE_BYTES: usize = 1_024;
/// Maximum number of triggered runs queued concurrently in `kat0-pipeline-daemon`.
pub const MAX_QUEUED_RUNS: usize = 64;
/// Maximum number of filesystem paths watched by `kat0-pipeline watch`.
pub const MAX_WATCH_PATHS: usize = 64;
/// Maximum number of directory entries scanned per poll cycle in `kat0-pipeline watch`.
pub const MAX_WATCH_ENTRIES: usize = 50_000;
/// Maximum number of `runs_on` capability labels declared on a single workflow job.
pub const MAX_JOB_LABELS: usize = 16;
/// Maximum number of capability labels advertised by a single distributed runner agent.
pub const MAX_AGENT_LABELS: usize = 32;
/// Maximum UTF-8 byte length for any runner or job capability label.
pub const MAX_LABEL_BYTES: usize = 64;
/// Maximum number of agents registered concurrently on a single `kat0-pipeline-hub`.
pub const MAX_REGISTERED_AGENTS: usize = 256;
/// Maximum number of active distributed runs tracked concurrently on a hub.
pub const MAX_ACTIVE_DISTRIBUTED_RUNS: usize = 64;
/// Maximum JSON control-plane request body accepted by `kat0-pipeline-hub` (512 KiB).
pub const MAX_HUB_BODY_BYTES: usize = 512 * 1024;
/// Maximum number of NDJSON v3 events accepted in a single agent event batch.
pub const MAX_LEASE_EVENT_BATCH: usize = 128;
/// Default job lease TTL in milliseconds before automatic expiration and re-dispatch.
pub const DEFAULT_LEASE_TTL_MS: u64 = 30_000;
/// Default agent heartbeat interval in milliseconds.
pub const DEFAULT_HEARTBEAT_INTERVAL_MS: u64 = 5_000;
/// Maximum number of changed repository paths accepted for impact filtering (`--changed-since`).
pub const MAX_CHANGED_PATHS: usize = 4_096;
/// Maximum byte size accepted for an external test runner report ingested into NDJSON v3 (4 MiB).
pub const MAX_INGEST_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of failed entries included in a compact [`crate::model::PreflightSummary`].
pub const MAX_PREFLIGHT_SUMMARY_FAILURES: usize = 64;
/// Maximum UTF-8 byte length for a sandbox image reference or `.sif` path.
pub const MAX_SANDBOX_IMAGE_BYTES: usize = 256;
/// Maximum UTF-8 byte length for a sandbox image digest string (e.g. `sha256:<64-hex>`).
pub const MAX_SANDBOX_DIGEST_BYTES: usize = 128;
/// Maximum number of environment variables forwarded into a sandbox invocation.
pub const MAX_SANDBOX_ENV_KEYS: usize = 64;
/// Maximum number of command arguments passed to a sandboxed step invocation.
pub const MAX_SANDBOX_ARGS: usize = 64;
/// Maximum number of dynamic `GraphExpanded` operations allowed within a single pipeline run.
pub const MAX_DYNAMIC_EXPANSIONS_PER_RUN: usize = 16;
/// Maximum dynamic graph expansion nesting depth (`1` means only static jobs may expand dynamic branches).
pub const MAX_DYNAMIC_EXPANSION_DEPTH: usize = 1;
/// Maximum byte size accepted for a `graph_expanded` NDJSON v3 event line (128 KiB).
pub const MAX_GRAPH_EXPANDED_LINE_BYTES: usize = 128 * 1024;
/// Maximum number of actionable [`crate::model::DiagnosticHint`] entries attached to a single run.
pub const MAX_DIAGNOSTICS_PER_RUN: usize = 64;
/// Maximum UTF-8 byte length for a diagnostic summary line.
pub const MAX_DIAGNOSTIC_SUMMARY_BYTES: usize = 512;
/// Maximum UTF-8 byte length for a diagnostic probable-cause explanation.
pub const MAX_DIAGNOSTIC_CAUSE_BYTES: usize = 1_024;
/// Maximum UTF-8 byte length for a single suggested fix entry.
pub const MAX_DIAGNOSTIC_FIX_BYTES: usize = 512;
/// Maximum UTF-8 byte length for a diagnostic rerun command string.
pub const MAX_DIAGNOSTIC_RERUN_BYTES: usize = 512;
/// Maximum number of suggested fix steps included in a single [`crate::model::DiagnosticHint`].
pub const MAX_SUGGESTED_FIXES: usize = 5;
