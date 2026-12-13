# Capabilities and Features of `kat0-pipeline`

> Document generated directly from the workspace source code (`protocol`, `engine`, `reporter`, `store`, `playwright`, `client`, `server`, `xtask`, `e2e`, and `fuzz`).

---

## What Can You Do with `kat0-pipeline`?

`kat0-pipeline` is a local-first CLI orchestrator, DAG workflow engine, live/offline interactive viewer, and suite of composable Rust libraries. In practice, it lets you:

1. **Run declarative pipelines locally or in CI (local GitHub Actions / GitLab CI style):** define DAG workflows in TOML or JSON with static or dynamic matrices, `if` conditions, retries with backoff, sharding, cross-job artifacts, encrypted secrets, and ephemeral sandboxes/containers + per-job services (e.g., databases or caches).
2. **Orchestrate and visualize any external runner or test suite live:** launch commands via `run` over private local IPC (NDJSON v3) or integrate the `kat0-pipeline-reporter` / `kat0-pipeline-playwright` libraries to follow progress in real time in the terminal and browser (SSE).
3. **Generate 100% offline interactive HTML reports and JUnit XML:** produce a self-contained `index.html` (with the Leptos WASM panel embedded via `data:` URLs and zero external network requests) along with v2 JSON snapshots and CI-ready JUnit XML 1.0 reports.
4. **Ingest reports from other test runners:** translate output from `cargo-nextest` / `libtest`, JUnit XML, `pytest` JSON, and `vitest` / `jest` JSON into NDJSON v3, interactive HTML reports, JUnit XML, and automated diagnostics.
5. **Speed up development and CI loops:** run only jobs impacted by `git diff` (`--changed-since`), rerun only prior failures (`--rerun-failed`), use debounced `watch` mode, split suites into shards balanced by historical duration (`--shard` + `merge`), and detect flaky tests using SQLite history.
6. **Keep CI and releases portable and in sync:** audit cross-platform portability (`check --strict-portable`), generate or verify drift on SHA-pinned GitHub Actions and GitLab CI wrappers (`export-ci`), and generate hardened release pipelines (`export-release`) supporting GitHub Releases only, crates.io only, or both channels together.

---

## 1. CLI: 16 Subcommands

The `kat0-pipeline` binary ([`server/src/cli/mod.rs`](../server/src/cli/mod.rs)) supports `-h`/`--help`, `help <subcommand>`, `-V`/`--version`, and the following 16 subcommands:

| Subcommand | Description | Key Options | Implementation |
|---|---|---|---|
| `init` | Generates a starter `kat0-pipeline.toml` workflow from built-in templates. | `--template <rust\|playwright-e2e\|monorepo-shard-merge\|ephemeral-sandbox>`, `--out <FILE>`, `--force` | [`server/src/cli/init.rs`](../server/src/cli/init.rs) |
| `check` | Validates a workflow (DAG, lockfile SHA-256, pinned digests) and runs the portability linter. | `--lockfile <FILE>`, `--strict-digests`, `--strict-portable`, `--json` | [`server/src/cli/check.rs`](../server/src/cli/check.rs) |
| `exec` | Executes a full declarative TOML or JSON workflow with DAG, matrices, sharding, Git impact, sandboxes, services, CAS, vault, and history. | `--ui <terminal\|browser\|both>`, `--workers`, `--fail-fast`, `--shard`, `--shard-strategy`, `--shard-timings`, `--rerun-failed`, `--changed-since`, `--strict-digests`, `--json`, `--artifact-store`, `--lockfile`, `--history-db`, `--vault`, `--var`, `--event`, `--event-file`, `--trigger`, `--junit`, `--report-dir`/`--output-dir`, `--no-html`, `--no-open`, `--verbose`, `--grace-ms`, `--shutdown-grace-ms` | [`server/src/cli/exec.rs`](../server/src/cli/exec.rs), [`server/src/exec/mod.rs`](../server/src/exec/mod.rs) |
| `run` | Orchestrates an arbitrary command connected over private IPC (NDJSON v3) with live progress and a final report. | `--ui`, `--fail-fast`, `--shard`, `--rerun-failed`, `--history-db`, `--junit`, `--report-dir`/`--output-dir`, `--no-html`, `--no-open`, `--verbose`, `--grace-ms`, `--shutdown-grace-ms` | [`server/src/cli/run.rs`](../server/src/cli/run.rs), [`server/src/runner.rs`](../server/src/runner.rs) |
| `watch` | Watches local paths via polling (no network) with debounce; gracefully cancels the active run on changes and re-runs the workflow. | `--paths`/`--path`, `--debounce-ms` (`50..=30000`), `--poll-ms` (`50..=5000`), `--max-runs`, `--ui`, `--workers`, `--fail-fast`, `--history-db`, `--vault`, `--var`, `--report-dir`, `--no-html`, `--no-open`, `--verbose` | [`server/src/cli/watch.rs`](../server/src/cli/watch.rs), [`server/src/watch.rs`](../server/src/watch.rs) |
| `output` | Writes validated `KEY=VALUE` pairs to `KAT0_PIPELINE_OUTPUT` (`output set`) without relying on shell redirection syntax. | `set [--file <PATH>] <KEY> <VALUE>` | [`server/src/cli/output.rs`](../server/src/cli/output.rs) |
| `ingest` | Translates external test reports (`nextest`/`libtest`, `junit`, `pytest`, `vitest`/`jest`) into NDJSON v3 or a snapshot + HTML + JUnit with diagnostics. | `--format`, `--title`, `--job-id`, `--job-title`, `--stdout`, `--ndjson`, `--report-dir`/`--output-dir`, `--no-html`, `--junit` | [`server/src/cli/ingest.rs`](../server/src/cli/ingest.rs) |
| `export-ci` | Generates or verifies drift (`--check`) on thin SHA-pinned GitHub Actions or GitLab CI wrappers synced with `kat0-pipeline.toml`. | `--github` / `--gitlab`, `--workflow`, `--out`, `--os <linux,macos,windows>`, `--shards`, `--shard-strategy`, `--strict-digests`, `--check-portable`/`--no-check-portable`, `--version`, `--sha256`, `--repo`, `--check`, `--force` | [`server/src/cli/export_ci.rs`](../server/src/cli/export_ci.rs) |
| `export-release` | Generates or verifies drift (`--check`) on hardened GitHub Actions or GitLab CI release workflows synced with `release.toml` and `[ci.release]` (`publish_github` / `publish_crates`). | `--github` / `--gitlab`, `--workflow`, `--out`, `--kat0-from <release\|source>`, `--version`, `--repo`, `--check`, `--force` | [`server/src/cli/export_release.rs`](../server/src/cli/export_release.rs) |
| `merge` | Merges 1 to 256 sharded v2 snapshots into a single snapshot, offline HTML report, and JUnit XML. | `--report-dir`/`--output-dir`, `--junit`, `--no-html` | [`server/src/cli/merge.rs`](../server/src/cli/merge.rs) |
| `export` | Exports a validated v2 JSON snapshot to JUnit XML 1.0. | `--junit <OUTPUT_XML> <SNAPSHOT_JSON>` | [`server/src/cli/export.rs`](../server/src/cli/export.rs) |
| `history` | Queries, inspects, diffs, and prunes persisted SQLite history (`.kat0/history.db`). | `list [--limit --status --json]`, `show <RUN_ID> [--json]`, `diff <RUN_A> <RUN_B> [--json]`, `prune [--keep-last --max-age --artifact-store --json]` | [`server/src/cli/history.rs`](../server/src/cli/history.rs) |
| `stats` | Computes historical flaky test scores across recent runs. | `--flaky`, `--history-db`, `--window`, `--threshold`, `--quarantine-file`, `--json` | [`server/src/cli/stats.rs`](../server/src/cli/stats.rs) |
| `vault` | Manages encrypted local secrets (`.kat0/vault.enc`) using ChaCha20-Poly1305. | `set <NAME> [--vault --from-env\|--value]`, `list [--vault]`, `remove <NAME> [--vault]` | [`server/src/cli/vault.rs`](../server/src/cli/vault.rs) |
| `sample` | Generates a sample offline HTML report from the bundled fixture without running commands or opening the network. | — | [`server/src/cli/preview.rs`](../server/src/cli/preview.rs) |
| `import` | Validates a finished v2 JSON snapshot and writes a standalone offline HTML report. | `<FILE>` | [`server/src/cli/publication.rs`](../server/src/cli/publication.rs), [`server/src/import.rs`](../server/src/import.rs) |
| `serve` | Serves a v2 JSON snapshot file on `127.0.0.1` with live SSE updates until `stdin` EOF. | `<FILE>` | [`server/src/cli/live.rs`](../server/src/cli/live.rs) |

---

## 2. DAG Engine, Declarative Workflows, and Automation (`kat0-pipeline-engine`)

The [`engine/`](../engine/src/lib.rs) crate is a 100% pure domain engine (zero I/O, zero async/Tokio, `#![forbid(unsafe_code)]`) providing:

### 2.1 DAG Planning and Execution ([`engine/src/dag/mod.rs`](../engine/src/dag/mod.rs), [`engine/src/workflow/mod.rs`](../engine/src/workflow/mod.rs))
- **Validation and topological ordering:** detects cycles and duplicate or missing dependencies using Kahn's algorithm while preserving declaration order on ties.
- **Automatic stage/column layering:** longest-path depth dynamic programming (`layer[j] = max(layer[dep] + 1)`) ensuring every dependency sits in a strictly earlier column.
- **Scheduler (`DagScheduler`):** manages global concurrency (`workers`), per-matrix-group concurrency (`matrix.max_parallel`), fixed-point skip cascades, global and matrix-level `fail_fast`, cancellation, and retries while preserving state consistency.
- **Formats:** declarative workflows in **TOML** and **JSON** (`schema_version = 1`, `#[serde(deny_unknown_fields)]`, `256 KiB` limit).

### 2.2 Conditional Expression Language (`if`) ([`engine/src/expr.rs`](../engine/src/expr.rs))
- Total (non-panicking) boolean evaluator bounded in size (`MAX_EXPR_BYTES = 1024`), AST depth (`MAX_EXPR_AST_DEPTH = 16`), and token count (`256`).
- **Built-in predicates:** `success()`, `failure()`, `always()`, `cancelled()`.
- **Scoped references:**
  - `needs.<job_id>.result`
  - `needs.<job_id>.outputs.<key>`
  - `env.<KEY>`, `vars.<KEY>`, `matrix.<KEY>`, `event.<KEY>`
- **Operators:** `||`, `&&`, `!`, `==`, `!=`, parentheses `(...)`, boolean literals, and single- or double-quoted strings.
- **Portable job outputs:** `KAT0_PIPELINE_OUTPUT` + `kat0-pipeline output set KEY VALUE` (with a built-in fast path in `exec` that skips spawning a child process when argv is `["kat0-pipeline", "output", "set", ...]`).

### 2.3 Static Matrices and Runtime Dynamic Graph Expansion ([`engine/src/matrix.rs`](../engine/src/matrix.rs), [`protocol/src/v3/reducer/expand.rs`](../protocol/src/v3/reducer/expand.rs))
- **Static matrices:** deterministic Cartesian product over `axes`, partial-match `exclude` filters, `include` additions/overrides, `max_parallel`, `fail_fast`, `${{ matrix.<key> }}` / `${matrix.<key>}` interpolation, and automatic fan-in for downstream `needs`.
- **Dynamic graph expansion (`matrix.from_output`):** a template job can declare `matrix.from_output = "needs.<parent>.outputs.<key>"`. Once the parent job succeeds and outputs a JSON list (`{"include": [...]}` or `[...]`), `exec` expands the graph live by emitting `Event::GraphExpanded` with verifiable provenance (`JobOrigin::Dynamic { parent_job_id, payload_sha256 }`), bounded depth (`<= 1`), and `--strict-digests` validation on expanded jobs.

### 2.4 Reusable Workflows (`uses`) and SHA-256 Lockfile ([`engine/src/reusable.rs`](../engine/src/reusable.rs))
- Modularizes pipelines by invoking local workflow files (`uses = "./ci/build.toml"`), with bounded include depth (`<= 8`) and cycle detection.
- **Cryptographic lockfile (`.kat0/workflows.lock`):** verifies the SHA-256 digest of every reused workflow before compilation.
- **Typed inputs:** strict validation of `string`, `bool`, `int`, and `enum` with defaults and `${{ inputs.<key> }}` interpolation.
- **Zero implicit secret inheritance:** callers must explicitly declare and pass the exact secrets required by the called workflow.

### 2.5 Retries, Sharding, Git Impact, and Rerun
- **Retry policies and budgets ([`engine/src/retry.rs`](../engine/src/retry.rs)):** fixed or exponential backoff (with deterministic jitter via `splitmix64`, capped at 10 min), filtering by `FailureKind` (`startup`, `assertion`, `timeout`, `execution`), and a global per-run `RetryBudget`.
- **Deterministic sharding ([`engine/src/shard.rs`](../engine/src/shard.rs)):** up to 256 shards (`--shard K/N`) across 3 strategies:
  - `hash` (consistent SHA-256 hashing, default)
  - `round-robin`
  - `duration` (LPT bin-packing using timings from a prior `--shard-timings` snapshot or SQLite history averages)
- **Snapshot merging ([`engine/src/merge.rs`](../engine/src/merge.rs)):** merges up to 256 sharded v2 snapshots verifying identical topology, deterministic status priority (`Failed > Cancelled > Running > Passed > Skipped > ShardExcluded > Pending`), case/step/attachment unioning, and full re-validation.
- **Path-based impact analysis ([`engine/src/impact.rs`](../engine/src/impact.rs)):** `--changed-since <git-ref>` filters jobs via `paths` / `paths_ignore` globs using linear-time DP (immune to ReDoS/catastrophic backtracking) and expands transitive `needs`.
- **Failed-task rerun ([`engine/src/rerun.rs`](../engine/src/rerun.rs)):** `--rerun-failed <snapshot|latest>` selects only failed, cancelled, or newly added jobs/cases, their transitive `needs`, and affected `always()` jobs.

### 2.6 Static Portability Linter ([`engine/src/workflow/mod.rs`](../engine/src/workflow/mod.rs))
Automatically audits native jobs (skipping hermetic sandboxed jobs) and flags actionable issues:
- `output_shell_redirection`: shell redirections targeting `$KAT0_PIPELINE_OUTPUT` / `%KAT0_PIPELINE_OUTPUT%`.
- `posix_shell_construct`: non-portable POSIX syntax (`if [`, `[[ `, `export `, `$(`, `set -e`, `rm -rf`, `chmod`, `sh -c`, etc.).
- `windows_shell_construct`: non-portable Windows syntax (`cmd /c`, `powershell`, `pwsh`, `if exist`, `%errorlevel%`, etc.).
- `shell_binary_invocation`: `command = [...]` steps invoking `sh`, `bash`, `zsh`, `dash`, `cmd.exe`, `powershell`, or `pwsh` directly.

### 2.7 External Report Ingestion and CI Export
- **Ingestion ([`engine/src/ingest/mod.rs`](../engine/src/ingest/mod.rs)):** converts up to `4 MiB` of reports from `cargo-nextest`/`libtest`, **JUnit XML** (zero-dependency XML 1.0 scanner with anti-XXE defense rejecting `<!DOCTYPE` and `<!ENTITY`), `pytest` JSON, and `vitest`/`jest` JSON into monotonic NDJSON v3 streams with `FailureKind` classification and source location metadata for diagnostics.
- **CI export ([`engine/src/ci_export/`](../engine/src/ci_export/mod.rs)):** generates thin workflows for **GitHub Actions** and **GitLab CI**, supporting declarative GitHub Actions triggers (`[ci.github.triggers]` for `push`, `pull_request` with `branches`/`types`, and `workflow_dispatch`) and workflow concurrency (`[ci.github.concurrency]` with `enabled`, optional `group` defaulting to `${{ github.workflow }}-${{ github.ref }}`, and `cancel_in_progress`), multi-OS matrices (`linux`, `macos`, `windows`), SHA-256-verified binary downloads (`sha256sum`, `shasum -a 256`, `Get-FileHash`), automatic `--strict-digests` propagation, optional portability checks, sharding + artifact merging, and drift checks (`--check`).
- **`init` templates:** `rust`, `playwright-e2e`, `monorepo-shard-merge`, and `ephemeral-sandbox`.

---

## 3. Ephemeral Sandboxes, Service Containers, and Adapters

### 3.1 Ephemeral Sandboxes ([`engine/src/sandbox/`](../engine/src/sandbox/mod.rs), [`server/src/sandbox/`](../server/src/sandbox/mod.rs))
- **Built-in backends:**
  - `native` (default)
  - `podman`, `docker`, `oci` (any OCI-compatible CLI: `podman`, `docker`, `nerdctl`, `finch`, `lima-nerdctl`, plus `oci_runtime` such as `krun`)
  - `microsandbox` (`msb`)
  - `apptainer` (with streaming constant-time SHA-256 verification of the `.sif` image prior to execution)
  - `external`: custom drivers declared under `[sandbox_drivers.<name>]`, confined to the workspace, verified by SHA-256 and `SandboxDriverManifest`, and invoked over JSON-line RPC (`Run` / `Cleanup`) without placing secret values in `argv` or JSON ([`server/src/sandbox/external.rs`](../server/src/sandbox/external.rs)).
- **Automatic container hardening:** `--rm`, `--init`, `--read-only`, `--tmpfs /tmp:rw,noexec,nosuid,size=256m`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `network = "none"` by default, `cpu` / `memory_mb` limits, optional read-only workspace mount (`read_only_workspace = true` by default), private exchange mounts (`/kat0-out`, `/kat0-artifacts`), `--strict-digests` enforcement, and forced cleanup (`kill` + `rm -f`) on failure, timeout, or cancellation.

### 3.2 Ephemeral Per-Job Service Containers ([`engine/src/sandbox/services.rs`](../engine/src/sandbox/services.rs), [`server/src/sandbox/services.rs`](../server/src/sandbox/services.rs))
- Declared under `[jobs.<id>.services.<name>]` (up to 8 services per job).
- Creates an isolated ephemeral bridge network per job, starts each hardened service (`--cap-drop=ALL`, `--security-opt=no-new-privileges`) with ephemeral ports bound to `127.0.0.1::<port>`, runs readiness probes (`tcp_port` or `exec` `command`), injects `KAT0_SERVICE_<NAME>_HOST` and `KAT0_SERVICE_<NAME>_PORT_<P>` (`127.0.0.1` for native jobs or DNS service alias inside OCI sandboxes), and guarantees reverse-order teardown both asynchronously and via `Drop`.

### 3.3 Step Adapters (`StepAdapter`) ([`engine/src/adapter.rs`](../engine/src/adapter.rs), [`server/src/adapters.rs`](../server/src/adapters.rs))
- **Built-in adapters:**
  - `exec`: shell command execution with `KAT0_PIPELINE_OUTPUT`, timeout, and cancellation.
  - `ndjson`: spawns a child process connected to a private NDJSON v3 IPC socket and propagates failures or protocol errors.
  - `http`: pure-Tokio HTTP probe with zero external HTTP client dependencies (`GET`/`HEAD`/`POST`, `expect_status` and `expect_body_contains` assertions, `64 KiB` response cap).
- **External adapters (`[adapters.<name>]`):** local workspace-confined binaries verified by SHA-256 before execution, with explicit capability allowlists (`ExecProcess`, `NetworkHttp`, `ReadWorkspace`, `WriteArtifacts`, `EmitNdjson`, `BrowserAutomation`), bounded JSON-line RPC (`64 KiB`), and validated `outputs` collection.

---

## 4. Local Storage, Secrets, History, Flakiness, and Diagnostics

### 4.1 Content-Addressed Artifact Store (`kat0-pipeline-store`) ([`store/src/cas.rs`](../store/src/cas.rs))
- SHA-256 content-addressed store (`blobs/<2-hex>/<sha256>` + `runs/<run_id>/index.json` manifests) with `0700` directory permissions.
- Cross-job `artifacts.upload` / `artifacts.download` with TTL (`retention_days`), SHA-256 verification on every read, idempotent retries, symlink/workspace-escape/clobber protection, strict quotas (`64 MiB`/artifact, `256 MiB`/run), and garbage collection (`prune_expired`).
- In live HTTP mode, artifacts are safely downloadable via `GET /artifacts/{sha256}/{filename}` with `Content-Type: application/octet-stream` and `Content-Disposition: attachment`.

### 4.2 Embedded SQLite WAL Run History ([`store/src/history/mod.rs`](../store/src/history/mod.rs), [`engine/src/history.rs`](../engine/src/history.rs))
- Embedded database (`rusqlite` in `WAL` mode, `foreign_keys = ON`, `0600` file permissions) with versioned migrations (schema v3).
- Records runs, jobs (including `static`/`dynamic` provenance + `parent_job_id` + `payload_sha256`), cases, artifacts, and secret access audits (names and provider only, never values).
- Supports listing, inspection, `diff` (regressions, fixes, and duration deltas), pruning DB rows + orphaned snapshots + expired CAS blobs, feeding historical timings to LPT sharding, supplying historical context to diagnostics, and resolving `--rerun-failed latest`.

### 4.3 Flaky Test Analysis and Quarantine ([`engine/src/flaky.rs`](../engine/src/flaky.rs))
- Analyzes up to `200` recent runs per case (`stats --flaky`) and computes a `flake_score` in `[0.0, 1.0]`:
  - `50%` oscillation rate (pass↔fail flips)
  - `20%` contradictory pass/fail outcomes on the same commit SHA
  - `25%` retry success rate
  - `5%` variance `4 * p * (1 - p)`
- Supports TOML/JSON `QuarantinePolicy` files to annotate known-flaky cases strictly for informational reporting (never suppresses or hides failures).

### 4.4 Encrypted Local Vault and Secret Redaction ([`store/src/vault.rs`](../store/src/vault.rs), [`engine/src/secret.rs`](../engine/src/secret.rs), [`reporter/src/redact.rs`](../reporter/src/redact.rs))
- **Encrypted vault:** `EncryptedVaultProvider` encrypts local secrets using **ChaCha20-Poly1305**, **PBKDF2-HMAC-SHA256** key derivation (100,000 iterations, fresh random 16 B salt and 12 B nonce from the OS CSPRNG), AAD (`kat0-pipeline-vault-v1`), `zeroize` memory wiping, and atomic writes with `0600` permissions.
- **Least-privilege resolution:** `ChainedSecretProvider` chains `EncryptedVaultProvider` and `EnvAllowlistProvider`, resolving only secrets explicitly declared by each job and emitting name-only audit records.
- **Automatic redaction:** `SecretRedactor` / `Redactor` masks registered secrets sorted *longest-first* (preventing partial substring leaks), and `redact_common_credentials` masks URL userinfo (`scheme://user:pass@host`) and `Bearer <token>` headers. Applied to streaming stdout/stderr, errors, job outputs, JUnit XML, diagnostics, and JSON summaries.

### 4.5 Actionable Diagnostics Engine ([`engine/src/diagnostics/mod.rs`](../engine/src/diagnostics/mod.rs))
- Correlates typed failures, redacted `stderr` excerpts, SQLite history, sandbox metadata, and portability linter findings.
- **9 ordered deterministic rules:** `port_in_use`, `digest_mismatch`, `sandbox_runtime_error`, `non_portable_shell`, `missing_binary`, `step_timeout`, `startup_failure`, `assertion_failed`, and `execution_failed`.
- **Origin classification (`FailureOrigin`):** `NewRegression`, `KnownFlaky`, `PersistentFailure`, `EnvironmentIssue`.
- Extracts `file:line` source locations (Rust, Python, Jest/Vitest, JUnit), attaches the last green commit (`last_passed_git_sha`), explains probable cause, lists up to 5 suggested fixes, and produces the exact `rerun` command.

---

## 5. Visualization: WASM Panel, Offline Reports, Terminal, JSON, and JUnit

### 5.1 Leptos CSR WASM Interactive Panel ([`client/src/`](../client/src/lib.rs))
Compiled to `wasm32-unknown-unknown` (pure CSR, `opt-level = "z"`, LTO) and embedded directly into the `server` binary:
- **4 tabs:**
  - `Pipeline`: interactive SVG DAG graph organized by stage columns with orthogonal/curved connectors, **collapsible matrix groups** that dynamically reroute edges when collapsed, and live reactive redraws on `GraphExpanded` without reloading the page ([`client/src/graph.rs`](../client/src/graph.rs)).
  - `Jobs`: list of all test jobs.
  - `Failed`: reactively filtered view of failed jobs + full actionable diagnostics cards ([`client/src/components/diagnostics.rs`](../client/src/components/diagnostics.rs)).
  - `Tests`: inline expanded view of all steps and cases per test job.
- **Details drawer (`#timeline`):** displays metrics, `Flaky (attempt N)` / `Attempt N` / `Dynamic` badges, dynamic provenance (parent job + SHA-256), matrix tags (`key=value`), prior failed attempts, attachments, nested steps/cases, and job-scoped diagnostics.
- **Live mode (SSE `/events` + `/snapshot`):** streams updates via `EventSource`, handles transient disconnects by resyncing against `GET /snapshot`, and closes cleanly upon reaching a terminal state ([`client/src/stream.rs`](../client/src/stream.rs)).
- **100% offline mode:** `Bundle` embeds CSS, JS, and WASM as `data:` URLs inside a single `index.html` with zero external requests ([`server/src/bundle.rs`](../server/src/bundle.rs)).
- **Accessibility and responsive design:** automatic light/dark theme (`prefers-color-scheme`), `prefers-reduced-motion` support, visible focus outlines (`:focus-visible`), full keyboard navigation (`ArrowLeft`, `ArrowRight`, `Home`, `End`, `Escape` restoring focus to the originating button), and contained horizontal scrolling ([`client/src/components/tabbar.rs`](../client/src/components/tabbar.rs), [`client/report.css`](../client/report.css)).

### 5.2 Terminal, Pre-flight JSON, and JUnit XML
- **Terminal presenter ([`server/src/ui/terminal.rs`](../server/src/ui/terminal.rs)):** auto-detects TTY, `TERM=dumb`, `CI`, and terminal width (`COLUMNS` / `stty size`); uses ANSI colors and single-line in-place redraw in TTYs, or clean untruncated output in CI; displays dynamic expansion notices, `--verbose` step completions, flaky/retry/skip metadata, and formatted diagnostics.
- **Pre-flight JSON (`exec --json`):** outputs a compact, redacted `PreflightSummary` JSON line to `stdout` (routing child `stdout` to `stderr`) tailored for scripts and automated agents ([`protocol/src/v3/reducer/summary.rs`](../protocol/src/v3/reducer/summary.rs)).
- **JUnit XML 1.0 ([`server/src/junit.rs`](../server/src/junit.rs)):** renders `<testsuite>`, `<testcase>`, `<flakyFailure>`, `<rerunFailure>`, `<failure type="...">`, and `<skipped message="..."/>`, escaping XML entities and stripping illegal XML control characters.

---

## 6. Rust SDK for Custom Producers and Playwright E2E

### 6.1 `kat0-pipeline-protocol` ([`protocol/src/`](../protocol/src/lib.rs))
- Typed domain model (`Definition`, `Column`, `Job`, `Case`, `Step`, `Status`, `FailureKind`, `SkipReason`, `JobOrigin`, `AttemptRecord`, `Attachment`, `DiagnosticHint`, `Snapshot`, `PreflightSummary`), fluent `PipelineBuilder`, v2 and NDJSON v3 codecs (11 events), `RunState` reducer, and centralized limits in [`protocol/src/limits.rs`](../protocol/src/limits.rs).

### 6.2 `kat0-pipeline-reporter` ([`reporter/src/`](../reporter/src/lib.rs))
- **`Reporter`, `JobReporter`, and `CaseReporter`:** stream NDJSON v3 events over private local IPC (Unix socket / Windows Named Pipe) with bounded backpressure, automatic fallback to standalone mode when no orchestrator is present, cancellation-safe RAII `ScopeGuard`, `TickGuard`, async combinators (`join`, `within`, `retry`, `with_cleanup`), and atomic `SnapshotFile` persistence.
- **`FixtureRegistry` ([`reporter/src/fixtures.rs`](../reporter/src/fixtures.rs)):** async dependency injection with 4 hierarchical scopes (`Run -> Worker -> Job -> Case`), topological ordering, strict LIFO teardown, and automatic rollback on mid-chain setup failures.
- **`PipelineHarness` ([`reporter/src/harness/mod.rs`](../reporter/src/harness/mod.rs)):** full lifecycle framework for Rust test binaries (`Prepare -> DAG Test Jobs/Cases -> Checks -> Guaranteed Cleanup`) with built-in CLI parsing (`--filter`, `--list`, `--fail-fast`, `--workers`, `--retries`, `--shard`, `--shard-strategy`, `--shard-timings`, `--rerun-failed`, `--report-dir`) and matrix support.

### 6.3 `kat0-pipeline-playwright` ([`playwright/src/`](../playwright/src/lib.rs))
- **`PlaywrightAdapter`:** `StepAdapter` implementation for Firefox, Chromium, and WebKit with strict `http://`/`https://` URL validation and timeouts.
- **`FirefoxSession`:** browser lifecycle management with pinned browser executable support (`pinned_executable`) and automatic error classification (`Assertion`, `Timeout`, `Startup`).
- **Composable fixtures:** `BrowserFixture` (`Worker`), `StorageStateFixture` (`Run`), `ContextFixture` (`Case`, automatically inherits `StorageState`), and `PageFixture` (`Case`).
- **`with_trace_on_failure`:** enables Playwright tracing with screenshots; discards the trace with zero disk I/O when a test passes, and automatically saves `trace.zip` and attaches a PNG screenshot (`image/png`) to `CaseReporter` when a test fails.

---

## 7. Security, Integrity, and Environment Variables

### Built-In Security Controls
- **Zero `unsafe` and zero recoverable panics:** `#![forbid(unsafe_code)]` workspace-wide (Unix signals and process groups handled safely via `rustix::process`); `unwrap`/`expect`/`dbg!`/`todo!`/`unimplemented!` denied via workspace lints.
- **Private local IPC ([`server/src/transport/ipc.rs`](../server/src/transport/ipc.rs)):** Unix domain socket inside a `0700` directory with UID verification (`peer_cred()`); Windows Named Pipe with `first_pipe_instance(true)` and `reject_remote_clients(true)`; max 32 concurrent connections and bounded per-line reads.
- **Hardened loopback-only HTTP/SSE ([`server/src/transport/http/mod.rs`](../server/src/transport/http/mod.rs), [`server/src/transport/sse.rs`](../server/src/transport/sse.rs)):** binds exclusively to `127.0.0.1` on an ephemeral port; exact `Host` header verification (`421` anti-DNS-rebinding); rejects `Sec-Fetch-Site` values other than `same-origin`/`none` with `403` on `/events`, `/snapshot`, and `/artifacts/`; sends strict security headers (`CSP` with loader SHA-256 hash and no `script-src 'unsafe-inline'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`); caps concurrent SSE clients at 8.
- **Safe escaping and atomic publishing:** escapes `<` as `\u003c` inside `<script id="run-data">`; strict attachment MIME allowlist (`image/png`, `image/webp`, `image/jpeg`, `text/plain`, `application/json`; never HTML/SVG/JS); atomic writes via temp file + `sync_all()` + `persist_noclobber` for HTML, snapshots, JUnit, CAS blobs, and workflows; SHA-256 verification for lockfiles, external adapters, sandbox drivers, `.sif` images, and CAS reads.

### Supported Environment Variables
| Variable | Purpose |
|---|---|
| `KAT0_PIPELINE_EVENTS_SOCK` | Unix socket or Windows Named Pipe path for NDJSON v3 streaming. |
| `KAT0_PIPELINE_FAIL_FAST` | Propagates `--fail-fast` (`1`) to child processes under `run`. |
| `KAT0_PIPELINE_SHARD` | Propagates `<K/N>` to child processes under `run` / `PipelineHarness`. |
| `KAT0_PIPELINE_SELECTION_FILE` | Path to the temporary `selection.json` staged by `--rerun-failed`. |
| `KAT0_PIPELINE_OUTPUT` | `KEY=VALUE` file path for job outputs in `exec`, `output set`, adapters, and sandboxes. |
| `KAT0_PIPELINE_ARTIFACTS_DIR` | Artifact exchange directory inside sandboxes (`/kat0-artifacts`). |
| `KAT0_PIPELINE_VAULT_KEY` | Master passphrase for the ChaCha20-Poly1305 encrypted vault. |
| `KAT0_SERVICE_<NAME>_HOST` / `_PORT_<P>` | Connection coordinates automatically injected for ephemeral per-job services. |
| `PIPELINE_REPORT_ROOT` | Overrides the default report root directory (`target/pipeline`). |
| `PIPELINE_NO_OPEN` | When set to `1`, disables automatic browser opening. |
| `PLAYWRIGHT_BROWSERS_PATH` | Custom browser root used by `FirefoxSession::pinned_executable`. |

---

## 8. Workspace Tooling, E2E Suite, and Fuzzing

- **`xtask` ([`xtask/src/`](../xtask/src/main.rs)):**
  - `build-panel` / `verify-panel`: builds the Leptos WASM panel bit-for-bit reproducibly (`--remap-path-prefix` + `WASM_SPLIT_MARKER_` normalization), enforces the `<= 5 MiB` asset budget, and verifies hashes in `server/assets/manifest.json`.
  - `check-policy`: verifies `SPDX` headers on every `.rs` file and enforces dependency layer boundaries across all 9 crates using `cargo metadata`.
  - `ci`: local 6-stage mirror of GitHub Actions (`lint-and-unit`, `msrv-core` 1.89, `msrv-playwright` 1.95, `package-and-install` with `< 10 MiB` `.crate` budget, `assets-reproducibility`, `e2e-firefox`).
- **Real-browser E2E suite ([`e2e/tests/pipeline_viewer.rs`](../e2e/tests/pipeline_viewer.rs)):** Playwright Firefox tests covering offline reports (with network blocked), live SSE streaming, live `GraphExpanded` topology updates, `run` over Unix sockets, `exec` with matrices/retries/sharding/merge/rerun, diagnostic cards, keyboard accessibility, dark mode, and responsive layout (`390px`).
- **Fuzzing ([`fuzz/fuzz_targets/`](../fuzz/fuzz_targets/)):** 9 `libfuzzer` targets covering `v2_decode`, `v3_stream`, `attachment_validator`, `expr_and_workflow`, `reusable_and_artifacts`, `flaky_and_vault`, `ingest_and_ci_export`, `sandbox_spec`, and `diagnostics_and_portability` (including secret non-leakage invariants).
