# `kat0-pipeline` Wire Protocol Specification

This document specifies the wire formats accepted and emitted by `kat0-pipeline` (`kat0-pipeline-protocol`):

- **NDJSON v3** (`schema_version = 3`): live streaming event protocol over IPC (`kat0-pipeline run`).
- **Snapshot JSON v2** (`schema_version = 2`): complete validated pipeline snapshot (`snapshot.json`, `kat0-pipeline import`, `kat0-pipeline serve`, and `GET /snapshot`).

Any producer — in Rust (via `kat0-pipeline-reporter`) or any other language — can integrate with `kat0-pipeline` by implementing the NDJSON v3 stream below.

---

## 1. Live IPC Transport (`KAT0_PIPELINE_EVENTS_SOCK`)

When `kat0-pipeline run` launches a child command:

1. On **Unix** (Linux/macOS), the orchestrator creates a private temporary directory with mode `0700`, binds a Unix domain stream socket (`events.sock`), and verifies connecting peer UIDs via `peer_cred()`.
   On **Windows**, the orchestrator hosts a unique local-only Named Pipe (`\\.\pipe\kat0-pipeline-<pid>-<random>`, created with `first_pipe_instance(true)` and `reject_remote_clients(true)`).
2. The endpoint path is passed to the child process in the environment variable:
   ```text
   KAT0_PIPELINE_EVENTS_SOCK
   ```
   When `kat0-pipeline run --fail-fast` is passed, the orchestrator also sets:
   ```text
   KAT0_PIPELINE_FAIL_FAST=1
   ```
   When `kat0-pipeline run --shard <K/N>` or `--rerun-failed <SNAPSHOT>` is passed, the orchestrator sets:
   ```text
   KAT0_PIPELINE_SHARD=<K/N>
   KAT0_PIPELINE_SELECTION_FILE=<path-to-temp-selection.json>
   ```
3. Child `stdout` and `stderr` are left untouched for human/CI diagnostics.
4. The producer connects to the IPC endpoint and writes **UTF-8, `\n`-delimited JSON objects** (one event per line; no embedded `\n` or `\r` inside a record).
5. Blank lines are ignored. Up to `32` concurrent connections are accepted on the same endpoint, though a single serialized connection (as used by `kat0-pipeline-reporter`) guarantees ordering. Connections that send oversized lines or exceed consecutive protocol error limits are closed immediately.

---

## 2. Size & Validation Limits

All wire limits are enforced by `kat0-pipeline-protocol` (`protocol/src/limits.rs`):

| Constant | Limit | Applies to |
| --- | --- | --- |
| `MAX_ID_BYTES` | `64` bytes | `job_id`, `case_id`, `step_id` (ASCII `[A-Za-z0-9_-]`) |
| `MAX_TITLE_BYTES` | `256` bytes | Pipeline, column, job, case, and step titles (non-empty, no control characters) |
| `MAX_DESCRIPTION_BYTES` | `512` bytes | Pipeline description (no control characters) |
| `MAX_SNAPSHOT_BYTES` | `512 KiB` | Complete v2 snapshot JSON document |
| `MAX_EVENT_LINE_BYTES` | `16 KiB` | Any NDJSON v3 event line except `run_started` and `graph_expanded` |
| `MAX_RUN_STARTED_LINE_BYTES` | `128 KiB` | Initial `run_started` NDJSON v3 event line |
| `MAX_GRAPH_EXPANDED_LINE_BYTES` | `128 KiB` | Monotonic `graph_expanded` NDJSON v3 event line |
| `MAX_DYNAMIC_EXPANSIONS_PER_RUN` | `16` | Maximum `graph_expanded` events accepted in a single run |
| `MAX_DYNAMIC_EXPANSION_DEPTH` | `1` | Maximum dynamic expansion depth (only static jobs may expand dynamic children) |
| `MAX_DIAGNOSTICS_PER_RUN` | `64` | Maximum actionable `DiagnosticHint` entries attached to a snapshot or `PreflightSummary` |
| `MAX_DIAGNOSTIC_SUMMARY_BYTES` | `512` | Maximum UTF-8 byte length for `DiagnosticHint.summary` |
| `MAX_DIAGNOSTIC_CAUSE_BYTES` | `1,024` | Maximum UTF-8 byte length for `DiagnosticHint.probable_cause` |
| `MAX_DIAGNOSTIC_FIX_BYTES` | `512` | Maximum UTF-8 byte length per entry in `DiagnosticHint.suggested_fixes` |
| `MAX_DIAGNOSTIC_RERUN_BYTES` | `512` | Maximum UTF-8 byte length for `DiagnosticHint.rerun_command` |
| `MAX_SUGGESTED_FIXES` | `5` | Maximum suggested remediation entries per `DiagnosticHint` |
| `MAX_STEP_STDERR_EXCERPT_BYTES` | `4 KiB` | Maximum bounded, secret-redacted `stderr` excerpt retained per failed step for diagnostics |
| `MAX_SOURCE_FILE_BYTES` | `256` | Maximum UTF-8 byte length for a validated relative POSIX `DiagnosticHint.source_file` |
| `MAX_GIT_SHA_BYTES` | `64` | Maximum ASCII hex length for `DiagnosticHint.last_passed_git_sha` |
| `MAX_COLUMNS` | `64` | Stage columns per pipeline definition |
| `MAX_JOBS` | `256` | Total jobs across all columns |
| `MAX_CASES_PER_JOB` | `512` | Nested cases per job (static + dynamic) |
| `MAX_STEPS_PER_CONTAINER` | `256` | Direct steps per job or steps per case (static + dynamic) |
| `MAX_TOTAL_CASES` | `2,048` | Total nested cases across an entire run |
| `MAX_TOTAL_STEPS` | `8,192` | Total steps across an entire run |
| `MAX_RECORDED_FAILURES` | `1,024` | Typed failures retained in memory by `RunState` |
| `MAX_ATTACHMENTS_PER_ITEM` | `8` | Evidence attachments per job, case, or step |
| `MAX_TOTAL_ATTACHMENTS` | `256` | Total attachments across an entire run |
| `MAX_ATTACHMENT_PATH_BYTES` | `256` | Relative POSIX attachment path |
| `MAX_ATTACHMENT_MIME_BYTES` | `64` | Allowlisted attachment MIME type (`image/png`, `image/webp`, `image/jpeg`, `text/plain`, `application/json`) |
| `MAX_RETRIES_PER_ITEM` | `10` | Maximum retry attempts after attempt 1 (`attempt` in `1..=11`) |
| `MAX_EXPR_BYTES` | `1,024` | Conditional expression source length (`if` / `when`) |
| `MAX_EXPR_AST_DEPTH` | `16` | Maximum AST nesting depth (`(...)`, `!`, nested operands) for conditional expressions; flat left-associative `\|\|` / `&&` chains are bounded by the lexer's `MAX_TOKENS = 256` limit |
| `MAX_JOB_OUTPUTS` | `64` | Maximum `KEY=VALUE` output entries recorded per job |
| `MAX_OUTPUT_VALUE_BYTES` | `4,096` | Maximum UTF-8 byte length of a single job output value |
| `MAX_WORKFLOW_BYTES` | `256 KiB` | Maximum declarative TOML/JSON workflow document size |
| `MAX_MATRIX_AXES` | `8` | Maximum axes per matrix specification (`Job.matrix_values`) |
| `MAX_MATRIX_VALUES_PER_AXIS` | `32` | Maximum distinct values per matrix axis |
| `MAX_MATRIX_COMBINATIONS` | `64` | Maximum expanded combinations per matrix template job |
| `MAX_MATRIX_KEY_BYTES` | `64` | Maximum UTF-8 byte length of a matrix axis key |
| `MAX_MATRIX_VALUE_BYTES` | `128` | Maximum UTF-8 byte length of a matrix axis value |
| `MAX_SHARDS` | `256` | Maximum total shard count (`1..=256`) |
| `MAX_MERGE_SNAPSHOTS` | `256` | Maximum shard snapshot files accepted by `kat0-pipeline merge` |
| `MAX_PATH_FILTERS` | `32` | Maximum `paths` or `paths_ignore` glob filters per job |
| `MAX_EVENT_FIELDS` | `32` | Maximum `event.*` key/value pairs supplied via `--event` or `--event-file` |
| `MAX_EVENT_VALUE_BYTES` | `1,024` | Maximum UTF-8 byte length for an `event.*` value or path filter |
| `MAX_WATCH_PATHS` | `64` | Maximum filesystem paths watched by `kat0-pipeline watch` |
| `MAX_WATCH_ENTRIES` | `50,000` | Maximum directory entries scanned per poll cycle in `kat0-pipeline watch` |
| `MAX_OCI_RUNTIME_BYTES` | `32` | Maximum ASCII byte length for a validated `OciRuntimeName` (`[a-z0-9][a-z0-9._-]*`) |
| `MAX_SANDBOX_CLI_BYTES` | `64` | Maximum ASCII byte length for a validated OCI `engine_cli` binary name |
| `MAX_SANDBOX_DRIVER_MANIFEST_BYTES` | `64 KiB` | Maximum byte size for a `SandboxDriverManifest` or external sandbox driver JSON-line RPC message |
| `MAX_SERVICES_PER_JOB` | `8` | Maximum ephemeral service containers declared on a single job (`[jobs.<id>.services.<name>]`) |
| `MAX_SERVICE_PORTS` | `16` | Maximum exposed TCP ports per service container |
| `MAX_SERVICE_ENV_KEYS` | `64` | Maximum environment variable keys per service container |
| `MAX_SERVICE_STARTUP_TIMEOUT_MS` | `300,000` | Maximum readiness startup timeout in milliseconds for a service container (5 minutes) |

---

## 3. Domain Model

A pipeline `Definition` is a directed acyclic graph organized into ordered stage columns (`columns`), rendered left-to-right:

```text
Definition
 └── Column[] (stages, left-to-right)
      └── Job[] (id, title, is_test, dependencies[], steps[], cases[], matrix_group?, matrix_values?)
           ├── Step[] (direct steps on the job)
           └── Case[] (nested test cases: id, title, steps[])
                └── Step[] (steps inside a case)
```

- Every `Job.id` is unique across the entire `Definition`.
- Every `Job.dependencies` entry must reference a `Job.id` declared in a **strictly earlier** column (guaranteeing acyclicity).
- Optional `Job.matrix_group` and `Job.matrix_values` tag jobs expanded from a matrix template so UI panels can group them collapsibly and display axis badges while remaining 100% backward compatible when omitted.
- Optional `Job.origin` (`JobOrigin`) records static vs. governed dynamic provenance (`{"kind":"static"}` omitted by default when static, or `{"kind":"dynamic","parent_job_id":"<static-job-id>","payload_sha256":"<64-hex>"}`). Dynamic jobs must reference a static parent in a strictly earlier column (`MAX_DYNAMIC_EXPANSION_DEPTH = 1`), preserving full backward compatibility for static definitions.
- Structured `SkipReason` values accepted on `skipped` transitions: `condition_false`, `dependency_failed`, `fail_fast`, `filtered`, and `shard_excluded`.
- `is_test: true` includes the job in the **Jobs**, **Failed Jobs**, and **Tests** tabs.
- Unknown JSON fields are rejected (`deny_unknown_fields`).

### Statuses (`Status`)

| JSON value | Meaning |
| --- | --- |
| `"pending"` | Waiting to start |
| `"running"` | Currently executing |
| `"passed"` | Completed successfully |
| `"failed"` | Completed with failure |
| `"skipped"` | Not executed |
| `"cancelled"` | Terminated early due to cancellation |

### Failure Classification (`FailureKind`)

Optional typed failure reason on failed cases or steps:

| JSON value | Meaning |
| --- | --- |
| `"startup"` | Environment setup, driver, or service launch failure |
| `"assertion"` | Test expectation or assertion failure |
| `"timeout"` | Deadline or wait timeout exceeded |
| `"execution"` | Other runtime or operational error |

---

## 4. NDJSON v3 Events (`schema_version = 3`)

Every line is a JSON object tagged by `"type"` (snake_case):

### 4.1 `run_started` (must be first)

```json
{
  "type": "run_started",
  "schema_version": 3,
  "workers": 1,
  "definition": {
    "title": "Web regression",
    "description": "End-to-end verification pipeline",
    "columns": [
      {
        "title": "Prepare",
        "jobs": [
          {
            "id": "setup",
            "title": "Test env",
            "is_test": false,
            "dependencies": [],
            "steps": [
              { "id": "boot", "title": "Start server" }
            ]
          }
        ]
      },
      {
        "title": "Test",
        "jobs": [
          {
            "id": "smoke",
            "title": "Smoke",
            "is_test": true,
            "dependencies": ["setup"],
            "steps": [],
            "cases": [
              { "id": "login", "title": "User login", "steps": [] }
            ]
          }
        ]
      }
    ]
  }
}
```

- `workers` is optional (`>= 1`).
- Must be received before any other event.

### 4.2 `job_started` / `job_finished`

```json
{"type":"job_started","job_id":"setup","at_ms":0}
{"type":"job_finished","job_id":"setup","status":"passed","at_ms":120}
```

- `attempt` is optional on `job_started` (`1` for initial attempt; `2..=MAX_RETRIES_PER_ITEM + 1` to retry a `failed` job).
- `status` in `job_finished`: `"passed" | "failed" | "skipped" | "cancelled"`.
- `kind` is optional and only valid when `status` is `"failed"`.
- `reason` (`SkipReason`: `"condition_false" | "dependency_failed" | "fail_fast" | "filtered"`) is optional and only valid when `status` is `"skipped"`.

### 4.3 `case_started` / `case_finished`

```json
{"type":"case_started","job_id":"smoke","case_id":"login","title":"User login","at_ms":120}
{"type":"case_finished","job_id":"smoke","case_id":"login","status":"failed","at_ms":450,"kind":"assertion"}
{"type":"case_started","job_id":"smoke","case_id":"login","at_ms":480,"attempt":2}
{"type":"case_finished","job_id":"smoke","case_id":"login","status":"passed","at_ms":520}
```

- `title` is optional: if `case_id` was not predeclared in `definition`, providing `title` registers the case dynamically under `job_id`.
- `attempt` is optional (`1` for initial run; `current_attempt + 1` to retry a `failed` case, archiving the prior failed attempt into `row.attempts`).
- `status` in `case_finished`: `"passed" | "failed" | "skipped" | "cancelled"`.
- `kind` is optional and only valid when `status` is `"failed"`.
- `reason` is optional and only valid when `status` is `"skipped"`.

### 4.4 `step_started` / `step_finished`

```json
{"type":"step_started","job_id":"smoke","case_id":"login","step_id":"submit","title":"Submit form","at_ms":150}
{"type":"step_finished","job_id":"smoke","case_id":"login","step_id":"submit","status":"passed","at_ms":300}
```

- Omit `case_id` for direct job steps; include `case_id` for steps belonging to a nested case.
- Providing `title` dynamically registers an undeclared step.
- `attempt` is optional (`current_attempt + 1` retries the most recently executed `failed` step in that container).
- `status` in `step_finished`: `"passed" | "failed" | "skipped" | "cancelled"`.
- `kind` is optional in `step_finished` and only valid when `status` is `"failed"`.
- `reason` is optional in `step_finished` and only valid when `status` is `"skipped"`.

### 4.5 `tick`

```json
{"type":"tick","elapsed_ms":1000}
```

Advances the live elapsed clock without modifying task statuses (useful during long-running steps).

### 4.6 `attachment_added`

```json
{"type":"attachment_added","job_id":"smoke","case_id":"login","step_id":"submit","label":"Failure screenshot","mime_type":"image/png","path":"evidence/login.png","at_ms":300}
```

- `case_id` and `step_id` are optional depending on whether the evidence attaches to a job, case, or step.
- `mime_type` must be in the allowlist (`image/png`, `image/webp`, `image/jpeg`, `text/plain`, `application/json`).
- `path` must be a safe relative POSIX path with no leading `/`, `..`, `\`, or URL scheme.

### 4.7 `graph_expanded` (governed append-only dynamic expansion)

```json
{
  "type": "graph_expanded",
  "parent_job_id": "plan",
  "payload_sha256": "81c44ff45c52b2a47f8697f9768e324bf571bc1f7378440e741f62f26269c0a1",
  "added_columns": [
    {
      "title": "Dynamic Test",
      "jobs": [
        {
          "id": "test_pkg__alpha",
          "title": "Test alpha",
          "is_test": true,
          "dependencies": ["plan"],
          "steps": [{ "id": "run", "title": "Cargo test alpha" }],
          "matrix_group": "test_pkg",
          "matrix_values": { "pkg": "alpha" },
          "origin": {
            "kind": "dynamic",
            "parent_job_id": "plan",
            "payload_sha256": "81c44ff45c52b2a47f8697f9768e324bf571bc1f7378440e741f62f26269c0a1"
          }
        }
      ]
    }
  ],
  "added_jobs": []
}
```

- Monotonic append-only: existing columns and jobs are never modified or removed (`Definition::is_monotonic_extension`).
- Bounded by `MAX_DYNAMIC_EXPANSIONS_PER_RUN` (`16`), `MAX_DYNAMIC_EXPANSION_DEPTH` (`1`), `MAX_GRAPH_EXPANDED_LINE_BYTES` (`128 KiB`), `MAX_COLUMNS`, `MAX_JOBS`, `MAX_TOTAL_CASES`, and `MAX_TOTAL_STEPS`.
- `parent_job_id` must identify an existing static job; every appended job must declare matching `JobOrigin::Dynamic { parent_job_id, payload_sha256 }` and depend strictly on earlier columns (acyclicity preserved).
- All appended jobs start in `pending` state. Invalid expansions are rejected transactionally without mutating `RunState`.

### 4.8 `run_finished` (must be last)

```json
{"type":"run_finished","status":"passed","elapsed_ms":450}
```

- `status`: `"passed" | "failed" | "cancelled"`.
- No further events are accepted after `run_finished`.

### Ordering, Clock & Abort Invariants

- Timestamps (`at_ms`, `elapsed_ms`) are monotonic non-decreasing milliseconds since run start.
- Child spans (cases and steps) must fall within their parent's active time span and steps within the same container may not overlap.
- If the child process exits before sending `run_finished`, the orchestrator finalizes the snapshot as aborted: any `running` items become `failed`, any `pending` items become `skipped`, and both `snapshot.json` and `index.html` are still published.

---

## 5. Snapshot JSON v2 (`schema_version = 2`)

Persisted as `snapshot.json`, served at `GET /snapshot`, and accepted by `kat0-pipeline import` (finished runs only) and `kat0-pipeline serve`:

```json
{
  "schema_version": 2,
  "summary": {
    "cases_total": 1,
    "cases_passed": 1,
    "cases_failed": 0,
    "cases_skipped": 0,
    "cases_cancelled": 0,
    "jobs_skipped": 0,
    "duration_ms": 450
  },
  "snapshot": {
    "definition": { "...": "..." },
    "status": "passed",
    "elapsed_ms": 450,
    "jobs": {
      "setup": {
        "row": { "status": "passed", "started_ms": 0, "duration_ms": 120 },
        "steps": {
          "boot": { "status": "passed", "started_ms": 0, "duration_ms": 120 }
        }
      }
    }
  }
}
```

- `summary` is emitted at the document root by `v2::encode` and verified against `snapshot` on `v2::decode` (both `summary` and `summary.cases_cancelled` are optional on decode for compatibility with earlier v2 files).
- Each `Row` obeys strict timing invariants:
  - `pending` / `skipped`: `started_ms` and `duration_ms` must be omitted (`None`).
  - `running`: `started_ms <= elapsed_ms`, `duration_ms` omitted.
  - `passed` / `failed` / `cancelled`: `started_ms + duration_ms <= elapsed_ms`.
- Optional `snapshot.diagnostics` (and `PreflightSummary.diagnostics`) carries bounded, secret-redacted `DiagnosticHint` entries (`job_id`, optional `case_id`/`step_id`, `code`, `origin: "new_regression" | "known_flaky" | "persistent_failure" | "environment_issue"`, `summary`, `probable_cause`, `suggested_fixes[]`, optional `rerun_command`, optional `last_passed_git_sha`, optional `source_file` + `source_line`), validated against `MAX_DIAGNOSTICS_PER_RUN`, `MAX_SUGGESTED_FIXES`, `MAX_GIT_SHA_BYTES`, and `MAX_SOURCE_FILE_BYTES`.

---

## 6. External Adapter RPC, Reusable Lockfile & CAS Artifacts (`v0.5` extensions)

- **External Adapter JSON-Line RPC (`schema_version = 1`, `<= 256 KiB` per line):**
  - Orchestrator writes one `AdapterRequest` JSON line (`schema_version`, `adapter`, `job_id`, `step_id`, `inputs`, `capabilities`) to `stdin` and closes `stdin`, after verifying the binary's on-disk SHA-256 matches `ExternalAdapterConfig.sha256` and that no symlink escapes the workspace.
  - Adapter responds on `stdout` with one `AdapterResponse` JSON line (`schema_version`, `status: "passed"|"failed"|"cancelled"`, optional `failure_kind`, optional sanitized `outputs`, optional `message`).
- **Reusable Workflow Lockfile (`.kat0/workflows.lock`, `schema_version = 1`):**
  - Maps canonical workspace-relative workflow paths under `[workflows."<path>"]` to a 64-hex `sha256` digest verified before resolving `uses = "./..."` inclusions (max depth `MAX_WORKFLOW_INCLUDE_DEPTH = 8`, strict cycle detection, zero implicit secret inheritance).
- **Content-Addressed Artifact Store (`kat0-pipeline-store`) & Safe HTTP Download:**
  - Blobs are stored under `blobs/<2-hex>/<64-hex>` with per-run `runs/<run_id>/index.json` (`schema_version = 1`), enforced quotas (`MAX_ARTIFACTS_PER_JOB = 16`, `MAX_ARTIFACTS_PER_RUN = 128`, `MAX_ARTIFACT_BYTES = 64 MiB`, `MAX_RUN_ARTIFACTS_BYTES = 256 MiB`), and SHA-256 read verification.
  - When live browser mode runs with an artifact store, `GET /artifacts/{sha256}/{filename}` validates the digest and filename, blocks cross-site `Sec-Fetch-Site`, and returns `application/octet-stream` with `Content-Disposition: attachment; filename="<filename>"` and `X-Content-Type-Options: nosniff`.

---

## 7. Run History Index, Flaky Quarantine & Encrypted Vault (`v0.6` extensions)

- **Embedded SQLite Run History (`schema_migrations` v1–v3, WAL mode):**
  - Opt-in via `--history-db <PATH>` (stateless by default). Normalizes `runs`, `job_runs`, `case_runs`, `run_artifacts`, and name-only `secret_audit` tables with `ON DELETE CASCADE` foreign keys and strictly parameterized SQL.
  - Feeds `ShardStrategy::DurationWeighted` averages (`recent_job_durations`), `--rerun-failed latest`, and historical `DiagnosticHint` classification automatically.
- **Flaky Quarantine Policy (`schema_version = 1`, TOML/JSON):**
  - Informational annotations (`[[cases]] job_id, case_id, reason`) evaluated in `stats --flaky [--window 20] [--quarantine-file <FILE>]`; never silences real run failures (*Secure by Default*).
- **Encrypted Local Vault Envelope (`schema_version = 1`, JSON):**
  - Authenticated `ChaCha20-Poly1305` AEAD with `PBKDF2-HMAC-SHA256` (`100_000` default iterations, 16-byte OS CSPRNG salt, 12-byte OS CSPRNG nonce, AAD `kat0-pipeline-vault-v1`), `0600` Unix permissions, symlink rejection, and zeroized key/plaintext memory (`MAX_VAULT_SECRETS = 256`, `MAX_VAULT_FILE_BYTES = 4 MiB`).

---

## 8. Event Context, Ephemeral Sandboxes, Portability & Current Schema Versions

- **Expression Context (`event.<KEY>`):**
  - `Condition` expressions may reference `event.<KEY>` (bounded by `MAX_EVENT_FIELDS = 32`, `MAX_EVENT_VALUE_BYTES = 1024`, control-character stripped), populated via `--event KEY=VALUE`, `--event-file <JSON>`, or `kat0-pipeline watch`.
- **Ephemeral Sandbox Profiles (`[sandbox]` / `[jobs.<id>.sandbox]` / `[sandbox_drivers.<name>]`):**
  - `backend`: `"native"` (default) | `"podman"` | `"docker"` | `"oci"` | `"microsandbox"` | `"apptainer"` | `"external"`.
  - Generic OCI engines (`backend = "oci"` + validated `engine_cli` such as `podman`, `docker`, `nerdctl`, `finch`, `lima-nerdctl`) and extensible validated `oci_runtime` (`OciRuntimeName`: `[a-z0-9][a-z0-9._-]{0,31}`, e.g. `default`, `krun`, `runsc`, `kata`, `youki`, `crun`, `runc`).
  - `image` (`<= MAX_SANDBOX_IMAGE_BYTES = 256`), `image_digest` (`sha256:<64-hex>`, mandatory under `--strict-digests`), `network` (`"none"` default | `"host"` | `"restricted"`), `read_only_workspace` (`true` default), `ephemeral` (`true` default).
  - External sandbox drivers (`backend = "external"` + `driver = "<name>"` declared under `[sandbox_drivers.<name>]`): mandatory SHA-256 verification of the driver binary (and optional `SandboxDriverManifest`, `schema_version = 1`), bounded JSON-line RPC (`SandboxDriverRequest` / `SandboxDriverResponse`, `schema_version = 1`, `<= 64 KiB`, `env_keys` only — never secret values), and forced `cleanup` RPC on non-passed outcomes.
- **Declarative Ephemeral Service Containers (`[jobs.<id>.services.<name>]`):**
  - Built on `OciDriver` (`image`, optional `image_digest` mandatory under `--strict-digests`, inherited or explicit `engine_cli`, `oci_runtime`, `ports`, `env` via `-e KEY`, `command`, `ready_check` via `tcp_port` or `command`, `startup_timeout_ms`).
  - Launches an isolated ephemeral per-job network (`network create`) and hardened containers (`--rm --cap-drop=ALL --security-opt=no-new-privileges -p 127.0.0.1::<port>`), injects `KAT0_SERVICE_<NAME>_HOST` and `KAT0_SERVICE_<NAME>_PORT_<P>` into both native jobs (loopback ephemeral port) and OCI sandboxed jobs (shared job network alias), and guarantees reverse-order teardown (`rm -f`, then `network rm`) on completion, failure, timeout, or cancellation.
- **Compact Pre-Flight Summary (`PreflightSummary`, `schema_version = 1`, `exec --json`):**
  - Single-line JSON emitted on `stdout` (`MAX_PREFLIGHT_SUMMARY_FAILURES = 64`, `MAX_DIAGNOSTICS_PER_RUN = 64`), with child step stdout redirected to `stderr` and all secrets redacted.
- **SQLite Migration v3 (`job_runs` provenance):**
  - Adds `origin_kind`, `parent_job_id`, and `payload_sha256` to `job_runs` so dynamic expansions remain queryable in `HistoryStore` (`history show`).
- **Current wire and storage schema versions:**
  - Declarative workflow (`kat0-pipeline.toml` / `.json`): `schema_version = 1`
  - Complete Snapshot JSON (`snapshot.json`, `GET /snapshot`, `serve`, `import`, `merge`, `export`): `schema_version = 2`
  - Live Event Stream (NDJSON IPC & SSE): `schema_version = 3`
  - Compact Pre-Flight Summary (`exec --json`): `schema_version = 1`
  - Reusable Workflow Lockfile (`.kat0/workflows.lock`): `schema_version = 1`
  - External Adapter RPC (`AdapterRequest` / `AdapterResponse`): `schema_version = 1`
  - External Sandbox Driver Manifest & RPC (`SandboxDriverManifest`, `SandboxDriverRequest` / `SandboxDriverResponse`): `schema_version = 1`
  - SQLite `HistoryStore`: `HISTORY_SCHEMA_VERSION = 3` (forward-migrated automatically)
  - These versions describe the current implementation, not a stability freeze. `#[serde(default)]` can let a newer reader accept older payloads that omit a field, but an older reader using `#[serde(deny_unknown_fields)]` can reject newer payloads that include it.
