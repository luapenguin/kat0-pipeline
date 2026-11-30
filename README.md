# `kat0-pipeline`

Live terminal and browser pipeline runner, NDJSON v3 event protocol, and standalone offline HTML report generator in Rust.

![Kat0 Web Regression — live and offline pipeline viewer](docs/demo-panel.png)

## Workspace layout

This workspace contains twelve crates sharing a single `Cargo.lock` and producing the core CLI binary (`kat0-pipeline`) plus opt-in `kat0-pipeline-daemon`, `kat0-pipeline-hub`, and `kat0-pipeline-agent` binaries:

- [`protocol`](protocol/src/lib.rs) (`kat0-pipeline-protocol`): pure `serde` library with zero I/O or async runtime dependencies. Defines the hierarchical `Job -> Case -> Step` model (`Definition`, `Snapshot`, `RunSummary`, `Status` including `Cancelled`, `FailureKind`, `SkipReason`, `AttemptRecord`, `Attachment`), `PipelineBuilder`, size/security quotas, v2 snapshot codec (with verified root `summary` including `cases_flaky` and `retries_total`), and NDJSON v3 event/reducer state machine with bounded retries.
- [`engine`](engine/src/lib.rs) (`kat0-pipeline-engine`): pure, I/O-free orchestration domain engine (Layer 1) with zero Tokio or browser dependencies. Provides arbitrary acyclic DAG planning and automatic topological stage layout (`DagPlan`, `DagScheduler`), safe bounded conditional expressions (`Condition`, `EvalContext` including `matrix.<key>`), deterministic retry policies and budgets (`RetryPolicy`, `BackoffStrategy`, `RetryBudget`), deterministic matrix expansion (`MatrixSpec`), sharding (`ShardSpec`, `ShardStrategy::{RoundRobin, ConsistentHash, DurationWeighted}`), failed-task rerun planning (`compute_rerun_plan`), snapshot merging (`merge_snapshots`), step adapter contracts (`StepAdapter`, `AdapterManifest`, `ExternalAdapterConfig`, `AdapterRequest`/`AdapterResponse`), reusable workflow resolution with SHA-256 lockfile verification (`resolve_workflow`, `WorkflowLockfile`), artifact handoff specs (`ArtifactStore`, `JobArtifactsSpec`), and the declarative TOML (primary) + JSON (secondary) workflow compiler (`WorkflowDoc`).
- [`reporter`](reporter/src/lib.rs) (`kat0-pipeline-reporter`): async producer library (Tokio + private Unix socket / Windows Named Pipe IPC) with zero `axum`, `leptos`, or `playwright-rs` dependencies. Provides clonable `Send + Sync` `Reporter` + `ReporterBuilder` (secret redaction & `--fail-fast`), scoped `JobReporter`/`CaseReporter`, generic scoped fixtures (`FixtureRegistry` with `Run`/`Worker`/`Job`/`Case` scopes and guaranteed LIFO async teardown), `TypedFailure` constructors, orchestrator-aware `SnapshotSink`, DAG-powered `PipelineHarness` (`matrix_job`, `needs`, `when`/`when_fn`, `--retries`, `--shard`, `--rerun-failed`, `--filter`/`--list`/`--fail-fast`/`--workers`), and execution combinators (`execute::retry`, `execute::within`, `execute::with_cleanup`).
- [`store`](store/src/lib.rs) (`kat0-pipeline-store`): local content-addressed artifact store (CAS, Layer 2) implementing `kat0_pipeline_engine::ArtifactStore` with SHA-256 deduplication and read-time integrity checks, atomic staging (`sync_all` + `persist_noclobber`), anti-symlink/anti-traversal workspace upload/download, per-artifact/per-run quotas, and TTL retention pruning with unreferenced blob GC.
- [`playwright`](playwright/src/lib.rs) (`kat0-pipeline-playwright`): optional, independent adapter crate isolating `playwright-rs` error classification (`classify_error`, `assertion_error`, `startup_error`), `StepAdapter` integration (`PlaywrightAdapter`), browser-agnostic context/page lifecycle helpers (`with_context<T>`, `with_page<T>`), composable `Fixture` wrappers (`BrowserFixture`, `StorageStateFixture`, `ContextFixture`, `PageFixture`, `with_trace_on_failure`), and Firefox session/pinned-binary helpers (`FirefoxSession::launch`, `FirefoxSession::pinned_executable`).
- [`server`](server/src/main.rs) (`kat0-pipeline`): host-only CLI binary (`init`, `check`, `output`, `export-ci`, `ingest`, `run`, `exec`, `watch`, `merge`, `export`, `history`, `stats`, `vault`, `sample`, `import`, `serve`) with built-in (`exec`, `ndjson`, `http`) and SHA-256-pinned external adapters, opt-in ephemeral sandboxes (`podman`/`krun`, `docker`/`runsc`, `microsandbox`, `apptainer`), governed dynamic matrix expansion (`matrix.from_output`), reusable workflow lockfile verification, CAS artifact handoffs (`GET /artifacts/{sha256}/{filename}` with `Content-Disposition: attachment`), actionable redacted failure diagnostics, and embedded WASM/JS/CSS panel assets (no `leptos`, `playwright-rs`, or external webhook listener dependency; loopback-only `127.0.0.1`).
- [`daemon`](daemon/src/lib.rs) (`kat0-pipeline-daemon`): opt-in Layer 3 cron scheduler and signed webhook ingestion service (Axum + Tokio + SQLite) verifying GitHub (`X-Hub-Signature-256`), GitLab (`X-Gitlab-Token`), and Generic (`X-Kat0-Timestamp` + `X-Kat0-Signature-256`) webhooks in constant time with SQLite anti-replay deduplication, rate limiting, bounded queue backpressure, persistent cron watermarks (`overlap`/`misfire`), and graceful shutdown draining.
- [`hub`](hub/src/lib.rs) (`kat0-pipeline-hub`): opt-in Layer 3 distributed control plane with TLS 1.3 / mTLS (`rustls` + `ring`, zero OpenSSL), runner label matching (`runs_on`), heartbeats, expiring job leases with automatic re-dispatch, least-privilege CAS artifact and secret brokering, and real-time NDJSON v3 SSE aggregation.
- [`agent`](agent/src/lib.rs) (`kat0-pipeline-agent`): opt-in Layer 3 outbound-only distributed worker (zero inbound ports) connecting over TLS/mTLS (`rustls`), executing leased jobs inside isolated ephemeral `0700` workspaces with Unix process groups, SHA-256 artifact verification, secret redaction, and graceful drain on `SIGTERM` or distributed cancellation.
- [`client`](client/src/lib.rs) (`kat0-pipeline-client`, `publish = false`): Leptos CSR WASM panel rendering live SSE (`/events`, `/snapshot` resync), live reactive graph redraw for governed dynamic expansions (`Dynamic` badges and `parent_job_id` / `payload_sha256` provenance), actionable diagnostic cards (`New regression`, `Known flaky`, `Persistent failure`, `Environment issue`), collapsible matrix job groups, matrix axis badges, `Cancelled` status, `Flaky` badges, prior retry attempts, structured skip reasons, evidence attachments, and standalone offline reports.
- [`xtask`](xtask/src/main.rs) (`publish = false`): reproducible build and SHA-256 verification of the embedded panel assets under [`server/assets/`](server/assets/), workspace policy checks (`check-policy`), and local 6-stage CI mirror (`ci`).
- [`e2e`](e2e/README.md) (`kat0-pipeline-e2e`, `publish = false`): Firefox browser verification suite (`pipeline_viewer`) for offline reports, live SSE updates, live dynamic expansion redraw, diagnostic cards, and orchestrated `run`, plus multi-agent mTLS distributed runner tests (`distributed_runners`).

See also: [Wire Protocol Specification](docs/PROTOCOL.md), [Changelog](CHANGELOG.md), and [Security Policy](SECURITY.md).

## Installing the CLI

Prebuilt binaries for **`kat0-pipeline`**, **`kat0-pipeline-daemon`**, **`kat0-pipeline-hub`**, and **`kat0-pipeline-agent`** across Linux (`x86_64`, `aarch64`), macOS (`aarch64`, `x86_64`), and Windows (`x86_64`) are published on [GitHub Releases](https://github.com/luapenguin/kat0-pipeline/releases) alongside `SHA256SUMS.txt` and `LICENSE`.

From `crates.io` or source:

```sh
cargo install kat0-pipeline --locked
# or from a local checkout:
cargo install --path server --locked
kat0-pipeline --version
kat0-pipeline --help
```

## Usage

### Scaffold, lint portability, export CI wrappers, and ingest external reports (`init`, `check`, `output`, `export-ci`, `ingest`)

```sh
# Generate a starter workflow (rust, playwright-e2e, monorepo-shard-merge, ephemeral-sandbox, hub-agent-mtls)
kat0-pipeline init --template rust

# Validate DAG, lockfile SHA-256, sandbox digests, and cross-platform shell portability
kat0-pipeline check --strict-portable --strict-digests kat0-pipeline.toml

# Generate or verify a thin GitHub Actions / GitLab CI wrapper synced with kat0-pipeline.toml
kat0-pipeline export-ci --github --shards 2
kat0-pipeline export-ci --github --shards 2 --check

# Write validated job outputs portably on Linux/macOS/Windows without shell redirection
kat0-pipeline output set matrix '{"include":[{"pkg":"protocol"},{"pkg":"engine"}]}'

# Convert nextest, JUnit XML, pytest, or Vitest/Jest reports into NDJSON v3 or offline HTML
kat0-pipeline ingest --format junit --report-dir target/report report.xml
```

### Orchestrate a live run (`run`)

```sh
# Live terminal presenter + standalone HTML report
kat0-pipeline run --ui terminal -- <command> [args...]

# Live browser viewer (loopback Axum + SSE) + standalone HTML report
kat0-pipeline run --ui browser -- <command> [args...]

# Both presenters simultaneously without auto-opening a browser
kat0-pipeline run --ui both --no-open -- <command> [args...]
# Flat CI output directory + JUnit XML + fail-fast
kat0-pipeline run --output-dir target/ci-report --junit target/junit.xml --fail-fast -- <command> [args...]
```

Options for `run`:

- `--ui terminal|browser|both` (default: `terminal`)
- `--no-html`: writes `snapshot.json` and skips generating `index.html`
- `--no-open`: suppresses automatic OS browser launch (`xdg-open` / `open` / `cmd /C start`; also honored via `PIPELINE_NO_OPEN=1`)
- `--report-dir <DIR>`: root output directory for `run-*/` (default: `PIPELINE_REPORT_ROOT`, `./target/pipeline`, or `<temp>/kat0-pipeline`)
- `--output-dir <DIR>`: writes `index.html` and `snapshot.json` directly into `<DIR>` without a `run-*/` subdirectory (must be empty/new; mutually exclusive with `--report-dir`)
- `--junit <FILE>`: also exports results as JUnit XML 1.0 to `<FILE>` (atomic, refuses overwriting existing files)
- `--fail-fast`: sets `KAT0_PIPELINE_FAIL_FAST=1` so producers can stop dispatching after the first failure and proceed to `Cleanup`
- `--shard <K/N>`: sets `KAT0_PIPELINE_SHARD=<K/N>` for deterministic sharded execution
- `--rerun-failed <SNAPSHOT>`: computes a minimal failed-task rerun plan from a prior v2 snapshot and passes it to the child via `KAT0_PIPELINE_SELECTION_FILE`
- `--verbose`: prints individual step lines in `--ui terminal` output
- `--grace-ms <MS>`: loopback server grace period after completion (`0..=60000`, default `2000`)
- `--shutdown-grace-ms <MS>`: grace period after `SIGINT`/`SIGTERM` for the child process to finish `Cleanup` before process-group `SIGKILL` (`0..=120000`, default `15000`)

The orchestrator binds a private `0700` Unix domain socket (with peer UID verification on Unix) or a local-only Named Pipe (`reject_remote_clients(true)` on Windows) and passes its path to the child process via `KAT0_PIPELINE_EVENTS_SOCK`. Child `stdout`/`stderr` stay untouched for human diagnostics.

### Execute a declarative DAG workflow (`exec`)

Run a declarative TOML (`kat0-pipeline.toml`, primary) or JSON workflow with inter-job dependencies (`needs`), conditional expressions (`if`), job outputs (`KAT0_PIPELINE_OUTPUT`), automatic retries with backoff, live terminal/browser UI, offline HTML, and JUnit XML:

```sh
kat0-pipeline exec --ui terminal --workers 2 --var env=ci kat0-pipeline.toml
kat0-pipeline exec --ui both --output-dir target/ci-report --junit target/junit.xml kat0-pipeline.toml
kat0-pipeline exec --changed-since origin/main --json --no-html kat0-pipeline.toml
kat0-pipeline exec --strict-digests --history-db .kat0/history.db kat0-pipeline.toml
kat0-pipeline exec --shard 1/2 --shard-strategy duration --shard-timings prev/snapshot.json kat0-pipeline.toml
kat0-pipeline exec --rerun-failed prev/snapshot.json kat0-pipeline.toml
kat0-pipeline exec --artifact-store target/cas --lockfile .kat0/workflows.lock kat0-pipeline.toml
kat0-pipeline exec --history-db .kat0/history.db --vault .kat0/vault.enc --rerun-failed latest kat0-pipeline.toml
```

### Inspect run history, flaky test stats, and encrypted local vault (`history`, `stats`, `vault`)

```sh
# Query, compare, and prune SQLite run history (opt-in via --history-db)
kat0-pipeline history list --limit 20 --status failed
kat0-pipeline history show <RUN_ID>
kat0-pipeline history diff <RUN_A> <RUN_B>
kat0-pipeline history prune --keep-last 20 --max-age 30d

# Historical multi-run flaky test analytics (informational quarantine never masks failures)
kat0-pipeline stats --flaky --window 20 --quarantine-file .kat0/quarantine.toml --json

# Authenticated encrypted local secrets vault (ChaCha20-Poly1305, 0600 permissions)
KAT0_PIPELINE_VAULT_KEY="..." kat0-pipeline vault set API_TOKEN --from-env API_TOKEN
KAT0_PIPELINE_VAULT_KEY="..." kat0-pipeline vault list
```

### Local file watch (`watch`) and opt-in cron/webhook daemon (`kat0-pipeline-daemon`)

```sh
# Local development watch mode (zero network exposure, debounced graceful restart)
kat0-pipeline watch --paths src --debounce-ms 300 kat0-pipeline.toml

# Opt-in cron scheduler & signed webhook ingestion daemon
KAT0_GITHUB_WEBHOOK_SECRET="..." cargo run --locked -p kat0-pipeline-daemon -- \
  --workflow kat0-pipeline.toml \
  --history-db .kat0/history.db \
  --bind 127.0.0.1:8787
```

### Opt-in distributed runners (`kat0-pipeline-hub` + `kat0-pipeline-agent`)

```sh
# Control plane with mTLS and CAS artifact broker
KAT0_HUB_ADMIN_TOKEN="..." KAT0_HUB_REGISTRATION_TOKEN="..." \
  cargo run --locked -p kat0-pipeline-hub -- \
  --artifact-store .kat0/cas \
  --history-db .kat0/history.db \
  --tls-cert certs/server.crt --tls-key certs/server.key --tls-client-ca certs/ca.crt \
  --bind 127.0.0.1:8844

# Outbound-only worker agent (zero inbound ports) advertising capability labels
KAT0_HUB_REGISTRATION_TOKEN="..." \
  cargo run --locked -p kat0-pipeline-agent -- \
  --hub https://127.0.0.1:8844 \
  --name worker-linux-1 --label linux --label x86_64 \
  --ca-cert certs/ca.crt --client-cert certs/client.crt --client-key certs/client.key
```

### Merge sharded snapshots (`merge`)

Combine multiple sharded v2 `snapshot.json` files into a single validated `snapshot.json`, standalone offline `index.html`, and optional JUnit XML:

```sh
kat0-pipeline merge shard1/snapshot.json shard2/snapshot.json --output-dir target/merged --junit target/merged.xml
```

### Export a v2 snapshot to JUnit XML (`export`)

```sh
kat0-pipeline export --junit target/junit.xml path/to/snapshot.json
```

### Generate a standalone sample report (`sample`)

```sh
kat0-pipeline sample
```

### Import a finished v1 or v2 JSON file (`import`)

```sh
kat0-pipeline import path/to/snapshot.json
```

### Serve a v2 snapshot file with live SSE (`serve`)

```sh
kat0-pipeline serve path/to/snapshot.json
```

### Quickstart without Playwright (Rust or any language)

`kat0-pipeline` is completely independent of `playwright-rs`. Any Rust binary using `kat0-pipeline-reporter` (imperatively or via `PipelineHarness`) — or any script in Python, Shell, Go, or Node that writes NDJSON v3 lines to `KAT0_PIPELINE_EVENTS_SOCK` — works out of the box:

**Generic NDJSON v3 producer (zero Rust/Playwright dependencies):**

```sh
kat0-pipeline run --ui terminal -- python3 -c '
import json, os, socket
events = [
    {"type":"run_started","schema_version":3,"workers":1,"definition":{"title":"Build check","description":"Generic NDJSON producer","columns":[{"title":"Verify","jobs":[{"id":"lint","title":"Lint","is_test":True,"dependencies":[],"steps":[],"cases":[{"id":"fmt","title":"Format check","steps":[]}]}]}]}},
    {"type":"job_started","job_id":"lint","at_ms":0},
    {"type":"case_started","job_id":"lint","case_id":"fmt","at_ms":0},
    {"type":"case_finished","job_id":"lint","case_id":"fmt","status":"passed","at_ms":45},
    {"type":"job_finished","job_id":"lint","status":"passed","at_ms":50},
    {"type":"run_finished","status":"passed","elapsed_ms":50},
]
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
    s.connect(os.environ["KAT0_PIPELINE_EVENTS_SOCK"])
    for ev in events:
        s.sendall((json.dumps(ev) + "\n").encode("utf-8"))
'
```

**Rust producer using `kat0-pipeline-reporter` (`PipelineHarness` + `with_job`/`with_case`):**

```rust
use kat0_pipeline_reporter::{HarnessArgs, PipelineHarness, box_case, box_value};

let harness = PipelineHarness::<()>::new("Service checks", "No browser required")
    .prepare("prepare", "Prepare", |_| box_value(async { Ok(()) }))
    .test_job("api", "API", |job| {
        job.case("health", "GET /healthz returns 200", |_ctx, case| {
            box_case(async move {
                case.step("probe", "Check endpoint", async { Ok::<_, std::io::Error>(()) }).await
            })
        });
    });

let args = HarnessArgs::from_env()?;
harness.run(&args).await?;
```

### Quickstart with `playwright-rs` (optional adapter)

Run the bundled self-contained Firefox demo (requires Playwright Firefox installed via `cargo run --locked -p kat0-pipeline-e2e --example install-browsers -- firefox`):

```sh
kat0-pipeline run --ui browser -- cargo run --locked -p kat0-pipeline-playwright --example playwright_demo
```

## Rebuilding and verifying embedded panel assets (`xtask`)

Whenever [`client/`](client/) or [`client/report.css`](client/report.css) changes, rebuild and verify the embedded assets using `cargo-leptos 0.3.12`:

```sh
cargo run --locked -p xtask -- build-panel
cargo run --locked -p xtask -- verify-panel
```

## Verification

Run all 6 pre-push CI checks locally in one command via `xtask`:

```sh
# List the 6 local pre-push checks
cargo run --locked -p xtask -- ci --list

# Run all 6 checks (mirrors .github/workflows/ci.yml)
cargo run --locked -p xtask -- ci

# Or run a subset while iterating
cargo run --locked -p xtask -- ci --only lint-and-unit,package-and-install
```

*(The two MSRV checks require `rustup toolchain install 1.89.0 1.95.0 --profile minimal` once, and `e2e-firefox` requires Playwright Firefox from [`e2e/README.md`](e2e/README.md).)*

Individual checks:

```sh
cargo fmt --all -- --check
cargo clippy --locked -p kat0-pipeline-protocol -p kat0-pipeline-reporter -p kat0-pipeline-playwright -p kat0-pipeline -p xtask -p kat0-pipeline-e2e --all-targets -- -D warnings
cargo clippy --locked -p kat0-pipeline-client --lib --target wasm32-unknown-unknown -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked -p kat0-pipeline-protocol -p kat0-pipeline-reporter -p kat0-pipeline-playwright --no-deps
cargo test --locked -p kat0-pipeline-protocol -p kat0-pipeline-reporter -p kat0-pipeline-playwright -p kat0-pipeline -p xtask -p kat0-pipeline-e2e
cargo run --locked -p xtask -- verify-panel
```

## License

Copyright (C) 2026 Rios

This project is licensed under the GNU Affero General Public License v3.0 only (`AGPL-3.0-only`). See [LICENSE](LICENSE) for the full license text.
