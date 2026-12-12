# Security Policy

## Supported Versions

Security fixes are provided for the latest release on the active minor series:

| Version | Supported |
| --- | --- |
| `0.21.x` | Yes |
| `0.20.x` | No |
| `0.19.x` | No |
| `0.18.x` | No |
| `0.17.x` | No |
| `0.16.x` | No |
| `0.15.x` | No |
| `0.14.x` | No |
| `0.13.x` | No |
| `0.12.x` | No |
| `0.11.x` | No |
| `0.10.x` | No |
| `0.9.x` | No |
| `0.8.x` | No |
| `0.7.x` | No |
| `0.6.x` | No |
| `0.5.x` | No |
| `0.4.x` | No |
| `0.3.x` | No |
| `0.2.x` | No |
| `0.1.x` | No |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, open a private report via **GitHub Security Advisories** in this repository (`Security` → `Report a vulnerability` at <https://github.com/luapenguin/kat0-pipeline/security/advisories/new>).

When reporting an issue, please include:
- The affected crate(s) and version (`kat0-pipeline`, `kat0-pipeline-protocol`, `kat0-pipeline-engine`, `kat0-pipeline-reporter`, `kat0-pipeline-store`, or `kat0-pipeline-playwright`).
- Minimal steps to reproduce (or a sample NDJSON v3 / JSON v2 input).
- Expected vs. observed behavior and estimated impact.

You can expect an initial acknowledgement within 5 business days. Once confirmed, a fix and release notes will be coordinated before public disclosure.

## Security Model & Hardening Invariants

`kat0-pipeline` is designed for local development and CI environments and enforces the following invariants across its crates:

- **Memory safety:** Every workspace crate enforces `#![forbid(unsafe_code)]` (also enforced workspace-wide via `[workspace.lints]`).
- **Private local IPC channel:** `kat0-pipeline run` binds a private `0700` Unix domain socket with peer UID verification (`peer_cred()`) on Unix, or a local-only Named Pipe (`first_pipe_instance(true)`, `reject_remote_clients(true)`) with a randomized per-run name on Windows (note: on multi-user Windows hosts the pipe relies on default local pipe permissions without an explicit per-SID DACL), passes the endpoint via `KAT0_PIPELINE_EVENTS_SOCK`, caps concurrent IPC clients (`MAX_IPC_CONNECTIONS = 32`), closes misbehaving/oversized streams immediately, and cleans up on shutdown.
- **Hardened loopback-only HTTP/SSE:** The live browser viewer binds exclusively to `127.0.0.1` on an ephemeral port, enforces strict `Host` header validation against the bound address (mitigating DNS rebinding), rejects non-`same-origin`/`none` `Sec-Fetch-Site` reads (including `cross-site` and `same-site`) on `/events`, `/snapshot`, `/assets/`, and `/artifacts/{sha256}/{filename}` (requests without a `Sec-Fetch-Site` header are explicitly accepted so local non-browser CLI tools such as `curl` remain usable on loopback, while modern browsers always attach Fetch Metadata), attaches security headers (`Content-Security-Policy` pinning the live inline loader via `'sha256-<digest>'` with `'self'` `/assets/panel.{js,wasm}` and without `script-src 'unsafe-inline'` or `script-src data:`, scoping inline styles to `style-src-attr 'unsafe-inline'` with `style-src-elem data:`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`), scopes `/artifacts/{sha256}/{filename}` strictly to digests recorded by the active run and serves them exclusively as `application/octet-stream` with `Content-Disposition: attachment`, caps concurrent SSE subscribers (`MAX_CLIENTS`), and terminates streams cleanly on completion or shutdown (`204 No Content`).
- **Bounded wire payloads and structural quotas:** All v2, NDJSON v3, conditional expression, reusable workflow, adapter RPC, and declarative TOML/JSON workflow inputs enforce strict payload size limits, structural quotas (`MAX_COLUMNS`, `MAX_JOBS`, `MAX_CASES_PER_JOB`, `MAX_STEPS_PER_CONTAINER`, `MAX_TOTAL_CASES`, `MAX_TOTAL_STEPS`, `MAX_RECORDED_FAILURES`, `MAX_ATTACHMENTS_PER_ITEM`, `MAX_TOTAL_ATTACHMENTS`, `MAX_RETRIES_PER_ITEM`, `MAX_EXPR_BYTES`, `MAX_EXPR_AST_DEPTH`, `MAX_JOB_OUTPUTS`, `MAX_OUTPUT_VALUE_BYTES`, `MAX_WORKFLOW_BYTES`, `MAX_MATRIX_AXES`, `MAX_MATRIX_VALUES_PER_AXIS`, `MAX_MATRIX_COMBINATIONS`, `MAX_MATRIX_KEY_BYTES`, `MAX_MATRIX_VALUE_BYTES`, `MAX_SHARDS`, `MAX_MERGE_SNAPSHOTS`, `MAX_WORKFLOW_INCLUDE_DEPTH`, `MAX_WORKFLOW_INPUTS`, `MAX_WORKFLOW_SECRETS`, `MAX_ADAPTER_CAPABILITIES`, `MAX_ARTIFACTS_PER_JOB`, `MAX_ARTIFACTS_PER_RUN`, `MAX_ARTIFACT_NAME_BYTES`, `MAX_ARTIFACT_BYTES`, `MAX_RUN_ARTIFACTS_BYTES`, `MAX_PATH_FILTERS`, `MAX_EVENT_FIELDS`, `MAX_EVENT_VALUE_BYTES` in `protocol/src/limits.rs`), linear-time non-backtracking glob matching (ReDoS-resistant), allowlisted attachment MIME types (excluding HTML/SVG/JS), strict relative POSIX paths (rejecting traversal, symlinks, and URL schemes), total non-Turing-complete condition evaluation (no `eval`), and bounded line reads to prevent unbounded allocations.
- **Pinned external adapters, reusable lockfiles, and CAS integrity:** External process adapters require an explicit workspace-relative path (no symlinks) and a mandatory 64-hex SHA-256 digest verified on disk prior to execution, plus an explicit capability allowlist and bounded JSON-line RPC (`<= 256 KiB`). Reusable workflows (`uses = "./..."`) prohibit implicit secret inheritance, enforce acyclicity and `MAX_WORKFLOW_INCLUDE_DEPTH = 8`, reject symlinks/escapes outside the workspace, and verify SHA-256 digests when `.kat0/workflows.lock` or `--lockfile` is active. `kat0-pipeline-store` content-addresses blobs by SHA-256, verifies integrity on every read, refuses symlink traversal or clobbering, and enforces per-artifact/per-run quotas and TTL pruning.
- **Centralized secret management & automatic redaction:** `kat0-pipeline-engine` defines zeroizing `SecretString` (opaque `Debug`/`Display`), `SecretProvider`, least-privilege `resolve_job_secrets`, and `SecretRedactor`. `kat0-pipeline-store` implements `EnvAllowlistProvider` (explicit allowlist only) and `EncryptedVaultProvider` (RustCrypto PBKDF2-HMAC-SHA256 defaulting to `600_000` iterations + ChaCha20-Poly1305 AEAD, atomic `0600` files created with restricted permissions, symlink rejection). During `exec`, only secrets explicitly declared by each job are resolved, registered in the run-wide redactor (scrubbing piped `stdout`/`stderr`, `KAT0_PIPELINE_OUTPUT`, JUnit XML, HTML, and error strings), and recorded in SQLite `secret_audit` by *name and provider only* (never values). `kat0-pipeline-reporter` additionally provides `Reporter::builder(...).redact_secret(...).redact_secret_string(...).with_redactor(...)` with `RedactedError` wrapping.
- **Hardened local SQLite history:** `HistoryStore` uses embedded SQLite in WAL mode with enforced `0700`/`0600` Unix permissions, atomic `BEGIN IMMEDIATE` versioned schema migrations (`v1` runs/cases/audit, `v2` reserved compatibility slot, `v3` dynamic `JobOrigin` provenance `origin_kind`/`parent_job_id`/`payload_sha256`, `v4` `idx_secret_audit_run` index on `secret_audit(run_id)`), and strictly parameterized queries (`MAX_HISTORY_QUERY_LIMIT = 500`, `MAX_FLAKY_WINDOW = 200`); stateless/ephemeral execution remains the default unless `--history-db` is explicitly enabled.
- **Opt-in ephemeral sandboxes (`[sandbox]` & `--strict-digests`):** Workflows may isolate jobs inside ephemeral Podman (including `crun-krun` microVMs), Docker (including gVisor `runsc`), MicroSandbox, or Apptainer (`.sif` verified by SHA-256) sandboxes without embedding C FFI or `unsafe` code. Sandboxes default to `network = "none"`, `read_only_workspace = true`, and `ephemeral = true` (`--rm` + forced cleanup on cancellation/failure), reject flag/argument injection in image references, never expose secret values on command-line `argv` (delivering secrets exclusively via child env or private `0600` env-files), and enforce pinned `sha256:<64-hex>` digests under `--strict-digests`.
- **Governed dynamic DAG expansion (`GraphExpanded` & `matrix.from_output`):** Dynamic expansion is strictly monotonic append-only (`Definition::is_monotonic_extension`), bounded to depth `MAX_DYNAMIC_EXPANSION_DEPTH = 1` and `MAX_DYNAMIC_EXPANSIONS_PER_RUN = 16`, and restricts generator outputs to flat `String -> String` parameter maps (`DynamicMatrixPayload` with `#[serde(deny_unknown_fields)]`) applied only to statically declared templates or SHA-256-locked child workflows (preventing arbitrary command injection). Every expanded job records `JobOrigin::Dynamic { parent_job_id, payload_sha256 }` in `snapshot.json`, SQLite `HistoryStore`, and offline HTML. `kat0-pipeline output set` validates keys/values against newline/NUL injection and refuses symlinks.
- **Redacted actionable diagnostics (`DiagnosticHint`):** All diagnostic hints generated from pipeline/test failures and historical SQLite context enforce strict protocol bounds (`MAX_DIAGNOSTICS_PER_RUN = 64`, `MAX_SUGGESTED_FIXES = 5`, control-character normalization) and pass mandatorily through `SecretRedactor` before being rendered to terminal, `--json` (`PreflightSummary`), SSE, `snapshot.json`, or offline HTML.
- **Continuous fuzzing surface (`fuzz/`):** 9 libFuzzer targets (`v2_decode`, `v3_stream`, `attachment_validator`, `expr_and_workflow`, `reusable_and_artifacts`, `flaky_and_vault`, `ingest_and_ci_export`, `sandbox_spec`, and `diagnostics_and_portability`) plus permanent in-workspace adversarial regression tests guard every wire parser, validator, and redaction invariant.
- **Safe HTML embedding & browser launch:** Snapshot JSON embedded inside `<script id="run-data" type="application/json">` escapes `<` to `\u003c` so untrusted strings cannot break out of the script element, JUnit XML exports escape all XML 1.0 special characters and strip illegal control characters, and automatic browser launching validates a strict `http://127.0.0.1:<port>/` format before invoking OS openers.
- **Atomic report publication & safe cancellation:** Offline HTML reports, `snapshot.json`, and JUnit XML exports are staged in the destination directory, flushed, and published with `persist_noclobber` (`--output-dir` rejects non-empty directories and `--junit` rejects existing targets upfront before spawning the child command). Graceful cancellation (`SIGINT`/`SIGTERM`) isolates Unix child processes with `process_group(0)` and delivers signals via safe `rustix::process` without `unsafe`.
- **Offline self-contained reports:** Generated HTML reports embed all CSS, JS, and WASM as `data:` URLs and make zero external network requests.
- **Release orchestration & publication hardening (`export-release` + `xtask release`):**
  - **Least-privilege CI & SHA-pinned Actions:** `export-ci` and `export-release` pin all referenced GitHub Actions to full 40-hex lowercase commit SHA-1 hashes (`engine/src/ci_export/github/actions_pins.rs`, overridable via validated `[ci.github.action_pins]`) and emit global `permissions: {}` on release workflows with per-job minimum scopes (`contents: read`, `contents: write` only on `publish-draft`/`promote`, `id-token: write` only on `publish-crates` in OIDC mode).
  - **Zero token exposure during compilation:** Publication jobs precompile `xtask` (`cargo build --locked -p xtask`) in a token-free step before invoking `target/debug/xtask` under `kat0-pipeline exec`, and `xtask release publish-crates` always passes `--locked --no-verify` so no `build.rs` or proc-macro executes while `GH_TOKEN` or `CARGO_REGISTRY_TOKEN` is in the environment.
  - **Token confinement & secret scrubbing:** `GH_TOKEN` and `CARGO_REGISTRY_TOKEN` are scoped exclusively to the publication `exec` step's `env:` block (never job-level or workflow-level), declared in `secrets = [...]` so `kat0-pipeline exec` activates `scrub_stdio` + longest-first redaction across NDJSON, stderr, `snapshot.json`, HTML, and JUnit XML, and additionally scrubbed by `xtask` before formatting subprocess errors.
  - **OIDC & composable channels:** Supports crates.io Trusted Publishing OIDC (`rust-lang/crates-io-auth-action` in the same job) or static token fallback (`crates_auth = "token"`), plus independent `publish_github`, `publish_gitlab`, and `publish_crates` toggles. Local `release.toml` declares zero `secrets`, and CI publication jobs are gated behind `github.event_name == 'push' && startsWith(github.ref, 'refs/tags/<prefix>')` + protected `environment`.
  - **Orchestrator download verification scope (`kat0_from = "release"`):** Pinning `[ci.release.kat0_digests]` verifies downloaded `kat0-pipeline` archives against repository-committed SHA-256 hashes; omitting `kat0_digests` falls back to `SHA256SUMS.txt` from the same release (protecting against download corruption only, not remote release tampering).
  - **No shared PR caches in release jobs:** Generated release workflows omit build caches (`rust-cache`) and transfer verified artifacts (`dist/*.sha256`, `SHA256SUMS.txt`, `kat0-pipeline.sha256`) strictly within the same CI run.
