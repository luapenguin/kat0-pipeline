# kat0-pipeline

> **If it passes locally, it passes in CI.**
>
> *Define once. Run anywhere.*

Run declarative TOML or JSON workflows with dependency-aware scheduling, or wrap an instrumented test command that emits NDJSON v3 events. Follow each job in the terminal or in a local browser dashboard, then export a self-contained HTML report or JUnit XML for CI.

> **Status:** `v0.24.1` — the CLI ships as a single native binary written in Rust (Edition 2024), with the browser dashboard bundled in. See the [changelog](CHANGELOG.md) for release details.

## What problem does it solve?

When verification steps live in separate local scripts and CI YAML, they can drift: a check that passes on your machine may run differently in CI. `kat0-pipeline` lets you **use the same workflow definition locally and in CI**, with job dependencies, conditions, and retries defined in one place. It runs inside your existing CI system rather than replacing it; differences in tools or environment can still affect results.

When a run fails, you shouldn't have to piece together which job failed and which jobs were skipped. The live terminal and browser views show that context as the run unfolds, and the self-contained HTML report lets you share the results without hosting a dashboard.

![Kat0 Web Regression — live and offline pipeline viewer](docs/demo-panel.png)

## Features

- **Declarative DAG Workflows (`exec`, `check`, `init`):** Run TOML/JSON pipelines with automatic topological stage layering, safe bounded `if` expressions (`success()`, `failure()`, `always()`, `cancelled()`, `needs.*`, `env.*`, `vars.*`, `matrix.*`, `event.*`), portable `KAT0_PIPELINE_OUTPUT` (`output set`), static matrices, runtime dynamic graph expansion (`matrix.from_output`), and SHA-256-locked reusable workflows (`uses`).
- **Live Terminal, Loopback Browser UI & 100% Offline HTML Reports:** Watch progress in real time via an adaptive TTY/CI terminal presenter or a loopback-only Axum + SSE Leptos WASM panel (`Pipeline` SVG DAG with collapsible matrix groups, `Jobs`, `Failed`, `Tests`, `#timeline` drawer), and export self-contained single-file `index.html` reports (zero external network requests) plus JUnit XML 1.0 and compact `--json` pre-flight summaries.
- **Ephemeral Sandboxes, Per-Job Services & Adapters:** Isolate jobs in hardened ephemeral sandboxes (`podman`, `docker`, OCI runtimes like `krun`, `microsandbox`, SHA-256-verified `apptainer` `.sif`, or SHA-256-pinned external drivers), spin up ephemeral per-job OCI service containers with readiness probes and guaranteed reverse teardown, and extend steps via built-in (`exec`, `ndjson`, `http`) or SHA-256-pinned external adapters.
- **Fast Dev & CI Loops (`watch`, `--changed-since`, `--rerun-failed`, `--shard`, `merge`):** Local debounced file watch (zero network), linear-time Git path-impact filtering, minimal failure-only reruns, deterministic sharding (`hash`, `round-robin`, duration-weighted LPT) with multi-shard snapshot merging, and configurable retries with fixed/exponential backoff and global retry budgets.
- **Local CAS, SQLite History, Flaky Analytics, Encrypted Vault & Diagnostics:** SHA-256 content-addressed artifact handoffs with TTL GC, embedded SQLite WAL history (`history list/show/diff/prune`), historical flaky test scoring with informational quarantine (`stats --flaky`), ChaCha20-Poly1305 local secrets vault (`vault`) with automatic longest-first secret redaction, and deterministic failure diagnostics (`NewRegression`, `KnownFlaky`, `PersistentFailure`, `EnvironmentIssue`, `file:line`, last green SHA, suggested fixes).
- **External Report Ingestion, Portable CI & Release Export (`ingest`, `export-ci`, `export-release`):** Convert `cargo-nextest`/`libtest`, anti-XXE JUnit XML, `pytest` JSON, and `vitest`/`jest` JSON into NDJSON v3 or offline HTML reports; lint cross-platform shell portability (`check --strict-portable`), generate or drift-check SHA-pinned multi-OS CI wrappers (`export-ci`), and generate hardened release workflows (`export-release`) with composable GitHub Releases and/or crates.io publication channels (`publish_github` / `publish_crates`).
- **Composable Rust & Playwright SDKs:** Embed `kat0-pipeline-protocol`, `kat0-pipeline-engine`, `kat0-pipeline-reporter` (`Reporter`, scoped `FixtureRegistry`, `PipelineHarness`), and optional `kat0-pipeline-playwright` (browser/context/page/storage fixtures and automatic `with_trace_on_failure` traces/screenshots) — or stream NDJSON v3 over IPC from any language.
- **Security by Design:** Workspace-wide `#![forbid(unsafe_code)]`, zero recoverable panics in production, `#[serde(deny_unknown_fields)]`, private IPC (`0700` + `peer_cred()` / Windows Named Pipe `reject_remote_clients`), hardened loopback HTTP/SSE (`Host` anti-DNS-rebinding, `Sec-Fetch-Site` anti-CSRF, SHA-256 CSP), atomic `sync_all` + `persist_noclobber` publishing, and 9 `libfuzzer` targets.

See the [Full Feature Reference](docs/FEATURES.md) ([Español](docs/FEATURES.es.md)) for the complete breakdown of all 16 CLI subcommands, workflow capabilities, storage/security controls, environment variables, and workspace tooling.

## Workspace layout

This workspace contains nine crates sharing a single `Cargo.lock` and producing a single CLI binary (`kat0-pipeline`):

- [`protocol`](protocol/src/lib.rs) (`kat0-pipeline-protocol`): pure `serde` library with zero I/O or async runtime dependencies. Defines the hierarchical `Job -> Case -> Step` model (`Definition`, `Snapshot`, `RunSummary`, `Status` including `Cancelled`, `FailureKind`, `SkipReason`, `AttemptRecord`, `Attachment`), `PipelineBuilder`, size/security quotas, v2 snapshot codec (with verified root `summary` including `cases_flaky` and `retries_total`), and NDJSON v3 event/reducer state machine with bounded retries.
- [`engine`](engine/src/lib.rs) (`kat0-pipeline-engine`): pure, I/O-free orchestration domain engine (Layer 1) with zero Tokio or browser dependencies. Provides arbitrary acyclic DAG planning and automatic topological stage layout (`DagPlan`, `DagScheduler`), safe bounded conditional expressions (`Condition`, `EvalContext` including `matrix.<key>` and `event.<key>`), deterministic retry policies and budgets (`RetryPolicy`, `BackoffStrategy`, `RetryBudget`), deterministic matrix expansion (`MatrixSpec`), sharding (`ShardSpec`, `ShardStrategy::{RoundRobin, ConsistentHash, DurationWeighted}`), path-based impact filtering (`compute_impact_selection`, `glob_matches`), failed-task rerun planning (`compute_rerun_plan`), snapshot merging (`merge_snapshots`), external test report ingestion (`ingest_report`), CI wrapper generation (`export_ci_yaml`), step adapter contracts (`StepAdapter`, `AdapterManifest`, `ExternalAdapterConfig`, `AdapterRequest`/`AdapterResponse`), reusable workflow resolution with SHA-256 lockfile verification (`resolve_workflow`, `WorkflowLockfile`), ephemeral sandbox planning (`SandboxSpec`), artifact handoff specs (`ArtifactStore`, `JobArtifactsSpec`), failure diagnostics (`diagnose_failures`), and the declarative TOML (primary) + JSON (secondary) workflow compiler (`WorkflowDoc`).
- [`reporter`](reporter/src/lib.rs) (`kat0-pipeline-reporter`): async producer library (Tokio + private Unix socket / Windows Named Pipe IPC) with zero `axum`, `leptos`, or `playwright-rs` dependencies. Provides clonable `Send + Sync` `Reporter` + `ReporterBuilder` (secret redaction & `--fail-fast`), scoped `JobReporter`/`CaseReporter`, generic scoped fixtures (`FixtureRegistry` with `Run`/`Worker`/`Job`/`Case` scopes and guaranteed LIFO async teardown), `TypedFailure` constructors, orchestrator-aware `SnapshotSink`, DAG-powered `PipelineHarness` (`matrix_job`, `needs`, `when`/`when_fn`, `--retries`, `--shard`, `--rerun-failed`, `--filter`/`--list`/`--fail-fast`/`--workers`), and execution combinators (`execute::retry`, `execute::within`, `execute::with_cleanup`).
- [`store`](store/src/lib.rs) (`kat0-pipeline-store`): local content-addressed artifact store (CAS, Layer 2) implementing `kat0_pipeline_engine::ArtifactStore` with SHA-256 deduplication and read-time integrity checks, atomic staging (`sync_all` + `persist_noclobber`), anti-symlink/anti-traversal workspace upload/download, per-artifact/per-run quotas, TTL retention pruning with unreferenced blob GC, SQLite run history (`HistoryStore`), and encrypted local vault (`EncryptedVaultProvider`).
- [`playwright`](playwright/src/lib.rs) (`kat0-pipeline-playwright`): optional, independent adapter crate isolating `playwright-rs` error classification (`classify_error`, `assertion_error`, `startup_error`), `StepAdapter` integration (`PlaywrightAdapter`), browser-agnostic context/page lifecycle helpers (`with_context<T>`, `with_page<T>`), composable `Fixture` wrappers (`BrowserFixture`, `StorageStateFixture`, `ContextFixture`, `PageFixture`, `with_trace_on_failure`), and Firefox session/pinned-binary helpers (`FirefoxSession::launch`, `FirefoxSession::pinned_executable`).
- [`server`](server/src/main.rs) (`kat0-pipeline`): host-only CLI binary (`init`, `check`, `output`, `export-ci`, `export-release`, `ingest`, `run`, `exec`, `watch`, `merge`, `export`, `history`, `stats`, `vault`, `sample`, `import`, `serve`) with built-in (`exec`, `ndjson`, `http`) and SHA-256-pinned external adapters, opt-in ephemeral sandboxes (`podman`/`krun`, `docker`/`runsc`, `microsandbox`, `apptainer`), governed dynamic matrix expansion (`matrix.from_output`), reusable workflow lockfile verification, CAS artifact handoffs (`GET /artifacts/{sha256}/{filename}` with `Content-Disposition: attachment`), actionable redacted failure diagnostics, and embedded WASM/JS/CSS panel assets (no `leptos`, `playwright-rs`, or external webhook listener dependency; loopback-only `127.0.0.1`).
- [`client`](client/src/lib.rs) (`kat0-pipeline-client`, `publish = false`): Leptos CSR WASM panel rendering live SSE (`/events`, `/snapshot` resync), live reactive graph redraw for governed dynamic expansions (`Dynamic` badges and `parent_job_id` / `payload_sha256` provenance), actionable diagnostic cards (`New regression`, `Known flaky`, `Persistent failure`, `Environment issue`), collapsible matrix job groups, matrix axis badges, `Cancelled` status, `Flaky` badges, prior retry attempts, structured skip reasons, evidence attachments, and standalone offline reports.
- [`xtask`](xtask/src/main.rs) (`publish = false`): reproducible build and SHA-256 verification of the embedded panel assets under [`server/assets/`](server/assets/), workspace policy checks (`check-policy`), and local 6-stage CI mirror (`ci`).
- [`e2e`](e2e/README.md) (`kat0-pipeline-e2e`, `publish = false`): Firefox browser verification suite (`pipeline_viewer`) for offline reports, live SSE updates, live dynamic expansion redraw, diagnostic cards, and orchestrated `run`.

See also: [Full Feature Reference](docs/FEATURES.md) ([Español](docs/FEATURES.es.md)), [Release Adoption Guide](docs/RELEASE-ADOPTION.md), [Wire Protocol Specification](docs/PROTOCOL.md), [Changelog](CHANGELOG.md), and [Security Policy](SECURITY.md).

## Installing the CLI

Prebuilt **`kat0-pipeline`** binaries across Linux (`x86_64`, `aarch64`), macOS (`aarch64`, `x86_64`), and Windows (`x86_64`) are published on [GitHub Releases](https://github.com/luapenguin/kat0-pipeline/releases) alongside `SHA256SUMS.txt` and `LICENSE`.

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
# Generate a starter workflow (rust, playwright-e2e, monorepo-shard-merge, ephemeral-sandbox)
kat0-pipeline init --template rust

# Validate DAG, lockfile SHA-256, sandbox digests, and cross-platform shell portability
kat0-pipeline check --strict-portable --strict-digests kat0-pipeline.toml
kat0-pipeline check --workspace-root . workflows/release-verify.toml

# Generate or verify a thin GitHub Actions / GitLab CI wrapper synced with kat0-pipeline.toml
kat0-pipeline export-ci --github --shards 2
kat0-pipeline export-ci --github --os linux,windows,macos --check

# Write validated job outputs portably on Linux/macOS/Windows without shell redirection
kat0-pipeline output set matrix '{"include":[{"pkg":"protocol"},{"pkg":"engine"}]}'

# Convert nextest, JUnit XML, pytest, or Vitest/Jest reports into NDJSON v3 or offline HTML
kat0-pipeline ingest --format junit --report-dir target/report report.xml
```

#### Declarative GitHub Actions triggers & concurrency (`export-ci --github`)

By default, `export-ci --github` keeps its legacy triggers (`push` on `[main, development]`, `pull_request`, and `workflow_dispatch`) with no `concurrency:` block. Any project can customize GitHub Actions events and deduplicate overlapping `push` / `pull_request` / merge runs declaratively in `kat0-pipeline.toml` (without altering DAG execution or GitLab CI output):

```toml
[ci.github.triggers]
push = false
pull_request = { branches = ["main", "release/*"], types = ["opened", "synchronize", "reopened"] }
workflow_dispatch = true

[ci.github.concurrency]
enabled = true
cancel_in_progress = true
# Optional custom group (defaults to "${{ github.workflow }}-${{ github.ref }}"):
# group = "${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}"
```

When `[ci.github.triggers]` is present, only explicitly enabled events (`push`, `pull_request`, `workflow_dispatch`) are emitted and at least one event must be enabled. Both boolean shorthands (`push = false`), inline tables (`pull_request = { branches = ["main"] }`), and subtables (`[ci.github.triggers.push]`) are supported. `[ci.github.concurrency]` defaults `enabled = true` and `group = "${{ github.workflow }}-${{ github.ref }}"`, and can be toggled off with `enabled = false`. All settings are validated by `kat0-pipeline check` and drift-checked by `kat0-pipeline export-ci --github --check`.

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
kat0-pipeline exec --workspace-root . workflows/release-verify.toml
kat0-pipeline exec --history-db .kat0/history.db --vault .kat0/vault.enc --rerun-failed latest kat0-pipeline.toml
```

Use `--workspace-root <DIR>` (on `exec` and `check`) when running a workflow stored in a subdirectory (such as `workflows/*.toml`) so step working directories (`cwd`), reusable `uses` confinement, `.kat0/workflows.lock`, workspace artifact handoffs, `--changed-since`, git metadata detection, and adapters all resolve against the repository root. Note that `--artifact-store <DIR>` remains relative to the invoking process `cwd` (or uses an ephemeral temporary directory when omitted).

### Export and drift-check hardened release workflows (`export-release`)

Define your release verification, build matrix, and publication channels once in [`release.toml`](release.toml) + reusable `workflows/release-*.toml` sub-workflows, run pre-release checks locally, and keep CI in exact sync:

```sh
# Local repeatable pre-release verification (zero secrets)
kat0-pipeline exec --report-dir target/kat0-release/local-runs release.toml

# Generate or drift-check .github/workflows/release.yml / .gitlab/release.yml
kat0-pipeline export-release --github
kat0-pipeline export-release --github --check
kat0-pipeline export-release --gitlab --check
```

`[ci.release]` supports independent, composable publication channels per provider (`publish_github`, `publish_gitlab`, and `publish_crates`, all defaulting to `true`) so any project can automate **GitHub Releases only**, **GitLab Releases only** (Generic Package Registry + `glab`), **crates.io only** (`oidc` or `token`), **both together**, or **pre-release verification only**, plus opt-in supply-chain traceability (`[ci.release.supply_chain]` for deterministic CycloneDX 1.5 SBOMs, SHA-pinned `actions/attest-build-provenance`, and keyless Cosign/Sigstore signing, plus `kat0_verify = "sha256" | "attestation" | "both"` for `gh attestation verify`). Generated GitHub workflows pin every Action by full 40-hex commit SHA-1, set global `permissions: {}`, isolate attestation/signing from `cargo`, precompile `xtask` without tokens, and confine `GH_TOKEN`/`CARGO_REGISTRY_TOKEN` strictly to the publication `exec` step. For third-party setup, `.kat0/workflows.lock` (`xtask release lock`), `xtask release clean --runs`, and workspace-pinned external Release Adapters (`[adapters.<name>]`), see the [Release Adoption Guide](docs/RELEASE-ADOPTION.md).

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

### Local file watch (`watch`)

```sh
# Local development watch mode (zero network exposure, debounced graceful restart)
kat0-pipeline watch --paths src --debounce-ms 300 kat0-pipeline.toml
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

### Import a finished v2 JSON snapshot (`import`)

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

Whenever [`client/`](client/) or [`client/report.css`](client/report.css) changes, rebuild and verify the embedded assets using the same versions as CI: Rust `1.100.1` and `cargo-leptos 0.3.13`.

```sh
cargo +1.100.1 run --locked -p xtask -- build-panel
cargo +1.100.1 run --locked -p xtask -- verify-panel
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
cargo clippy --locked -p kat0-pipeline-protocol -p kat0-pipeline-engine -p kat0-pipeline-reporter -p kat0-pipeline-store -p kat0-pipeline-playwright -p kat0-pipeline -p xtask -p kat0-pipeline-e2e --all-targets -- -D warnings
cargo clippy --locked -p kat0-pipeline-client --lib --target wasm32-unknown-unknown -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked -p kat0-pipeline-protocol -p kat0-pipeline-engine -p kat0-pipeline-reporter -p kat0-pipeline-store -p kat0-pipeline-playwright --no-deps
cargo test --locked -p kat0-pipeline-protocol -p kat0-pipeline-engine -p kat0-pipeline-reporter -p kat0-pipeline-store -p kat0-pipeline-playwright -p kat0-pipeline -p xtask -p kat0-pipeline-e2e
cargo run --locked -p xtask -- verify-panel
```

## License

Copyright (C) 2026 Rios

This project is licensed under the GNU Affero General Public License v3.0 only (`AGPL-3.0-only`). See [LICENSE](LICENSE) for the full license text.
