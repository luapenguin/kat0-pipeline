# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.24.1] - 2026-12-18

### Changed

- Clarify in the README how to use `kat0-pipeline` for local and CI workflows.

## [0.24.0] - 2026-12-14

### Security

- `kat0-pipeline-store` & `kat0-pipeline` (`server`):
  - Hardened Windows file opens (`store/src/fs_util.rs`, `server/src/fs_read.rs`, `server/src/exec/output_file.rs`) using `FILE_FLAG_OPEN_REPARSE_POINT` (`0x0020_0000`) and verifying `FILE_ATTRIBUTE_REPARSE_POINT` (`0x0000_0400`) + `Metadata::is_file()` directly on the open handle, eliminating open-time symlink/reparse-point TOCTOU windows on Windows without `unsafe` code.

### Changed

- Avoid cloning the DAG order, rereading unchanged snapshots, and allocating repeated history lookup keys. Move vault I/O off the async runtime.
- `kat0-pipeline-store`:
  - **SQLite schema migration `v6 → v7` (`HISTORY_SCHEMA_VERSION = 7`):** rebuilds `job_runs` (`STRICT`) with `CHECK (origin_kind IN ('static', 'dynamic'))` and cross-column provenance consistency (`static` requires NULL `parent_job_id`/`payload_sha256`; `dynamic` requires both non-NULL), derives all `CHECK (... IN (...))` clauses from shared constants across `migrate_v1`/`migrate_v5`/`migrate_v7`, and collects **all** rows from `PRAGMA foreign_key_check` on failure. Back up `history.db` before upgrading from `0.23.x`: older binaries reject v7 databases via the anti-downgrade guard.
- **Public API visibility cleanup:**

  | Crate | Symbol | Change | Rationale / Replacement |
  | --- | --- | --- | --- |
  | `kat0-pipeline-store` | `cas::RunArtifactsManifest` (and root re-export) | `pub` → `pub(crate)` | Internal on-disk CAS index representation; use `LocalCasStore::list_run_artifacts` returning `Vec<ArtifactDescriptor>`. |
  | `kat0-pipeline-store` | `vault::VaultEnvelope` (and root re-export) | `pub` → `pub(crate)` | Internal on-disk AEAD envelope representation; use `EncryptedVaultProvider`. |
  | `kat0-pipeline-store` | `vault::decrypt_envelope_json` (and root re-export) | Added `#[doc(hidden)]` | Low-level fuzzing entry point; external callers should use `EncryptedVaultProvider`. |
  | `kat0-pipeline-engine` | `sandbox::services::DEFAULT_SERVICE_ENGINE_CLI` (and re-exports) | `pub` → private `const` | Internal fallback default used only within `sandbox::services`. |
  | `kat0-pipeline-engine` | `sandbox::KNOWN_OCI_ENGINE_CLIS` (and root re-export) | Moved to `#[cfg(test)]` in `sandbox::drivers` | Test-only list not used by production code. |
  | `kat0-pipeline-engine` | `matrix::parse_from_output_ref` (and root re-export) | Added `#[doc(hidden)]` | Internal workflow parser helper exposed for fuzzing (`WorkflowDoc::compile` validates `matrix.from_output`). |
  | `kat0-pipeline-engine` | `sandbox::{validate_sandbox_cli, validate_sandbox_digest, validate_service_name}` (and re-exports) | Added `#[doc(hidden)]` | Low-level field validators exposed for fuzzing (`SandboxSpec::validate` / `ServiceContainerSpec::validate`). |
  | `kat0-pipeline-protocol` | `v2::{validate_label, validate_title}` | Added `#[doc(hidden)]` | Low-level field validators exposed for fuzzing (`Definition::validate` / `validate_snapshot` / `validate_attachment`). |

### Fixed

- Bound synchronous service teardown across all commands so aborted jobs cannot stall the runtime for an extended period.

## [0.23.3] - 2026-12-14

### Fixed

- Prevent delayed `/snapshot` responses from overwriting newer live updates or a completed run. Repeated SSE errors now share a single in-flight resync request.

## [0.23.2] - 2026-12-14

### Security

- Reject symlinks and non-regular files during artifact I/O and server-side file verification, and require download filenames to match the active run.
- Validate CAS manifests before mutation and confine history snapshot cleanup to trusted roots, reporting skipped files.

### Fixed

- Allow history reads from existing WAL databases while a writer is active.
- Coordinate CAS instances with file locks and prune stale staging blobs without disrupting active uploads.
- Handle live snapshot encoding failures without panicking, strip fragments from HTTP adapter URLs, and surface clearer, redacted startup diagnostics.

### Changed

- Split the CAS implementation into focused modules for blob storage, manifests, pruning, and workspace transfers.

## [0.23.1] - 2026-12-14

### Security

- Enforce the encrypted vault size limit before publishing an update, preserve the strongest key derivation setting when updating the vault, and wipe partially read secrets if `vault set` fails to read stdin.

### Fixed

- Serialize concurrent vault mutations and reload the current vault before each update to prevent writers from overwriting one another’s changes.

## [0.23.0] - 2026-12-13

This release includes all changes from [0.23.0-rc.1](https://github.com/luapenguin/kat0-pipeline/blob/v0.23.0-rc.1/CHANGELOG.md#0230-rc1---2026-12-13), including live report improvements and the SQLite history migration from v5 to v6. Back up the history database before upgrading from 0.22.x: older binaries cannot open the migrated database.

### Security

- `kat0-pipeline-engine` & `kat0-pipeline` (`server`):
  - Hardened `engine::sha256::ct_eq` with `core::hint::black_box(diff) == 0`, stripped XML 1.0 §2.2 noncharacters `U+FFFE`/`U+FFFF` in `junit::escape_xml`, and bounded Unix IPC shutdown backlog draining in `transport/ipc.rs` to `MAX_IPC_CONNECTIONS` within `DRAIN_TIMEOUT`.

### Changed

- `kat0-pipeline-engine` (SemVer minor cleanup for `0.23.0`):
  - Removed deprecated `engine::sha256::pbkdf2_hmac_sha256` and unused `engine::sha256::hmac_sha256` (vault key derivation continues to use RustCrypto `pbkdf2` 0.12 + `sha2` 0.10 verified against RFC 6070/7914 vectors).
  - Narrowed internal `ci_export::github::actions_pins` (`ACTION_*` / `resolve_action_uses`) and individual `builtin_{exec,ndjson,http}_manifest` helpers to `pub(crate)` (use `builtin_adapter_manifest(name)`).
  - Extracted `engine::is_valid_output_key(&str) -> bool` as the single source of truth shared by `engine::validate_output_entry`, `server/src/exec/output_file.rs`, and `server/src/adapters/external.rs`.
- `kat0-pipeline` (`server`), `kat0-pipeline-client`, `kat0-pipeline-engine` & `xtask`:
  - Split `server/src/adapters.rs` into `server/src/adapters/{mod,builtin,http,external,tests}.rs`, decomposed >200 LOC functions in `diagnostics/rules.rs`, `ingest/mod.rs`, `workflow/mod.rs`, `client/src/graph.rs`, and `cli/watch.rs`, documented the bounded synchronous `Drop` safety net in `sandbox/services.rs`, and updated `AGENTS.md` §45.
  - Hardened `xtask/src/panel.rs::write_atomic` to write `0o644` permissions on Unix, lowered `xtask` binary items to `pub(crate)` (`missing_docs_audit = 0`), consolidated duplicate `WorkspaceManifest` structs in `xtask/src/release/`, and rebuilt reproducible `server/assets/` via `xtask build-panel`.

## [0.23.0-rc.1] - 2026-12-13

### Fixed

- `kat0-pipeline` (`server`):
  - Fixed `serve` HTTP routes (`/snapshot` and `/`) returning `503` after monotonic dynamic graph expansions (`GraphExpanded` / `origin: dynamic` jobs) by sharing `is_compatible_snapshot` (`is_monotonic_extension`) between `transport/sse.rs` and `transport/http/routes.rs`.

### Changed

- `kat0-pipeline` (`server`):
  - Deferred live `PublishedSnapshot` JSON serialization via a shared `Arc<OnceLock<Arc<str>>>` (zero JSON work when no browser client is connected, warning logged on serialization error), added bounded 75 ms live browser snapshot coalescing in `exec` and `run` event loops (with immediate flush on `RunStarted`, `GraphExpanded`, terminal transitions, and loop exit), and avoided cloning `Event` when no terminal presenter is active.
  - Offloaded all 7 remaining synchronous SQLite `HistoryStore` calls in `runner.rs`, `exec/mod.rs`, `exec/workflow.rs`, and `exec/diagnostics.rs` onto `tokio::task::spawn_blocking` via shared `open_history_store_async` and `run_history_blocking` helpers so SQLite I/O and WAL retries never stall the `current_thread` Tokio reactor.
  - Canonicalized `workspace_root` once per `exec` run in `JobRuntimeContext` instead of re-canonicalizing on every sandboxed step, made `Bundle`'s offline data-URL template lazy via `OnceLock`, and shared a single `Arc<Bundle>` across `watch` re-runs.
- `kat0-pipeline-store` & workspace dependencies:
  - Aligned `pbkdf2` to `0.12` (`features = ["hmac"]`) with `sha2 = "0.10"` (same RustCrypto generation as `chacha20poly1305`), eliminating all 7 duplicate RustCrypto crates from `kat0-pipeline` while preserving SHA-NI acceleration and full vault compatibility.
- `kat0-pipeline-engine`, `kat0-pipeline-reporter` & `kat0-pipeline` (`server`):
  - Added zero-allocation `SecretRedactor::redact_cow<'a>` and `SecretRedactor::len` in `engine`, delegated `reporter::Redactor` literal secret masking and `REDACTED` constant to `engine::SecretRedactor` / `REDACTED_MARKER` with additive `sanitize_cow<'a>`, and adopted `redact_cow` in `server`'s live stdio pumps (`exec/step.rs` + `exec/diagnostics.rs`).
- `kat0-pipeline-client` & embedded WASM panel (`server/assets/`):
  - Mounted `Tab::Tests` job detail subtrees lazily inside `<Show when=move || active.get() == Tab::Tests>` while keeping the `tabpanel` ARIA landmark mounted, avoiding $O(J \times (A + D + C))$ reactive `Memo` work per live SSE frame on inactive tabs, and rebuilt reproducible `server/assets/` via `xtask build-panel`.
- `kat0-pipeline-store` & `kat0-pipeline` (`server`):
  - **SQLite schema migration `v5 → v6` (`HISTORY_SCHEMA_VERSION = 6`):** split `HistoryStore` migrations into per-version functions (`migrate_v1`..`migrate_v6`), added composite indexes `idx_runs_started_id` and `idx_runs_status_started` (eliminating `TEMP B-TREE` sorts on `list_runs` with and without `WHERE status = ?` and serving `run_id` subqueries via covering index), dropped redundant `idx_runs_started`, `idx_runs_status`, and `idx_case_runs_lookup`, and enabled `PRAGMA temp_store = MEMORY` and `PRAGMA journal_size_limit = 67108864`. Note: older `0.22.x` binaries reject v6 databases via the anti-downgrade guard.
  - Replaced silent SQLite enum fallbacks in `str_to_status`, `str_to_failure_kind`, and `str_to_skip_reason` with strict `rusqlite::Error::FromSqlConversionFailure` errors, and added bounded single-line `stderr` warnings via `load_recent_diagnostic_history` when loading diagnostic history fails in `runner.rs` or `exec/diagnostics.rs`.

## [0.22.2] - 2026-12-13

### Security

- `kat0-pipeline-store`:
  - Pre-created `history.db` with `0600` permissions on Unix before WAL initialization and enforced `0600` on `history.db`, `-wal`, and `-shm` sidecars (rejecting symlink sidecars).
  - Created newly allocated private directories in `fs_util::create_dir_all_restricted` atomically with `DirBuilderExt::mode(0o700)` on Unix (closing the `umask` race window) and unified CAS directory creation onto the same helper.
  - Eliminated open-time symlink TOCTOU in `LocalCasStore::open_verified_blob` and `EncryptedVaultProvider::open_with_iterations` via shared `fs_util::open_regular_nofollow` (`rustix::fs::open` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` + `fstat` regular-file verification on Unix).
- `kat0-pipeline` (`server`) & `kat0-pipeline-reporter`:
  - Added unified bounded, anti-symlink, non-blocking regular-file readers in `server/src/fs_read.rs`, consolidating `exec/output_file.rs` and migrating all bounded CLI/workflow/sandbox readers (`ingest`, `--event-file`, `stats --quarantine-file`, reusable workflows, lockfiles, `export-ci`/`export-release`, and external sandbox driver manifests) onto `Read::take(max + 1)`.
  - Bounded `kat0-pipeline vault set` `stdin` reads to `MAX_SECRET_VALUE_BYTES` (trimming `\r\n` in-place into zeroizing `SecretString`) and documented preferring `--from-env` or `stdin` over `--value` in `--help` and `SECURITY.md`.
  - Hardened `kat0-pipeline-reporter` `read_bounded_file` to open the descriptor first, verify `is_file()`, and cap reads with `AsyncReadExt::take(max + 1)`.

### Fixed

- `kat0-pipeline-store`:
  - Replaced locale-dependent string matching in `LocalCasStore` (`is_already_exists_error`) with typed `io::ErrorKind::AlreadyExists` handling in `stage_and_persist_noclobber` for reliable concurrent blob deduplication on localized Windows and Unix hosts.

## [0.22.1] - 2026-12-13

### Security

- `kat0-pipeline` (`server`):
  - Closed a secret-redaction bypass in step adapters (`adapter = "exec"`, `adapter = "ndjson"`, and external adapters `stderr`) by unifying child `stdout`/`stderr` piping, `SecretRedactor` scrubbing, `--json` stdout routing, and bounded diagnostic capture (`step_error_notes`) behind shared helpers (`RedactedStdioConfig`, `configure_redacted_stdio`, `attach_redacted_pumps`, `attach_redacted_stderr_pump`) across `exec/step.rs`, `adapters.rs`, `sandbox/mod.rs`, and `sandbox/external.rs`.

### Fixed

- `kat0-pipeline` (`server`):
  - Propagated `append_sanitized_outputs` I/O failures in external adapters (`adapters.rs`) as `FailureKind::Execution` with redacted diagnostic notes, emitted warnings on skipped invalid/excess output entries, and recorded redacted spawn/probe errors for built-in `exec`, `ndjson`, and `http` adapters into `step_error_notes`.
  - Fixed a race where external adapter outputs written through `tokio::fs::File` could be dropped before reaching `KAT0_PIPELINE_OUTPUT` (and their write errors silently lost). Job output reads and appends now share a hardened `exec/output_file.rs` module that writes and `sync_data()`s on a single blocking task, refuses symlinks (`O_NOFOLLOW`), FIFOs, and other non-regular files, and no longer blocks the `current_thread` runtime for the built-in `output set` fast path.
  - Ensured `terminate_child` (`exec/step.rs` + `signal.rs`) reaps orphaned grandchildren remaining in the child's isolated Unix process group even when the direct child exits within the graceful `SIGTERM` window, and bounded post-termination `stdout`/`stderr` pump draining (`RedactedStdioPumps::finish_after_terminate`) so escaped grandchildren cannot hang step teardown.

## [0.22.0] - 2026-12-13

### Security

- `kat0-pipeline` (`server`):
  - Isolated workspace-pinned external adapters (`adapters.rs`) and external sandbox drivers (`sandbox/external.rs`) with least-privilege host environment clearing (`.env_clear()` + minimal host allowlist `PATH`, `HOME`, `LANG`, `TMPDIR`, `SystemRoot`, `USERPROFILE`) plus explicitly declared job/step variables (never `KAT0_PIPELINE_VAULT_KEY`).
  - Eliminated the TOCTOU window between SHA-256 verification and `spawn()` for external adapters and external sandbox drivers by streaming-verifying into a private `0700` staging directory (`VerifiedExecutable` in `server/src/confined.rs`) and executing the verified private copy.
  - Compared `Sec-Fetch-Site` by raw bytes in loopback HTTP middleware (`transport/http/guards.rs`), rejecting malformed/non-UTF-8 header values with `403 Forbidden`, and documented the conscious `style-src-attr 'unsafe-inline'` CSP scope in `SECURITY.md`.
- Workspace & fuzzing:
  - Promoted `clippy::indexing_slicing = "deny"` to `[workspace.lints.clippy]` across all 9 workspace crates (with `allow-indexing-slicing-in-tests = true` in `clippy.toml`).
  - Added `#![forbid(unsafe_code)]` to all 9 `fuzz/fuzz_targets/*.rs` targets and seeded `fuzz/corpus/` for all 6 previously unseeded targets (9/9 coverage).
  - Enforced `#[serde(deny_unknown_fields)]` on `AssetManifest` and `AssetEntry` in `xtask/src/panel.rs`.

### Changed

- **Behavior change (external adapters & external sandbox drivers):** Workspace-pinned external adapters and external sandbox drivers no longer inherit arbitrary host environment variables; third-party adapters depending on extra host variables must declare them explicitly in workflow/job/step `env`.
- **SQLite schema migration `v4 → v5` (`kat0-pipeline-store`):** Elevated `HISTORY_SCHEMA_VERSION` from `4` to `5`. Opening an existing `v4` history database atomically migrates all five domain tables (`runs`, `job_runs`, `case_runs`, `run_artifacts`, `secret_audit`) to SQLite `STRICT` tables inside `BEGIN IMMEDIATE` (preserving 100% of rows, foreign keys, `CHECK` constraints, and indexes) and replaces `secret_audit.id INTEGER PRIMARY KEY AUTOINCREMENT` with `INTEGER PRIMARY KEY`. Databases migrated to `v5` trigger the anti-downgrade check on older `0.21.x` binaries.
- **Public API cleanup (`kat0-pipeline-engine`, SemVer Minor):** Narrowed 19 undocumented internal helpers from `pub` to `pub(crate)` (and removed 6 unused internal helpers in `ci_export::release_layout` and `workflow::portability`) while preserving all documented domain contracts and `CompiledWorkflow::check_portability()`.
- `kat0-pipeline` (`server` & `store`):
  - Replaced full-buffer reads in `GET /artifacts/{sha256}/{filename}` with two-pass 64 KiB verified streaming (`LocalCasStore::open_verified_blob` + `axum::body::Body::from_stream` over `futures-util`), verifying SHA-256 on pass 1 and returning `404` with zero body bytes on tampering before rewinding and streaming the exact same open `File` descriptor.
  - Served embedded `/assets/panel.{js,wasm}` zero-copy via `axum::body::Bytes` (`Bytes::from_static`).
  - Renamed `server::validate::FailureKind` to `ValidationFailureKind` to eliminate cross-crate ambiguity with `kat0_pipeline_protocol::model::FailureKind`, and centralized `xtask::TaskResult`.
  - Modularized large source files (`engine/src/{ingest,workflow}/`, `server/src/transport/http/`, `store/src/history/`, `reporter/src/{harness,reporter}/`), eliminated all 10 `#[allow(clippy::too_many_arguments)]` attributes in production, and reduced cyclomatic complexity across all 7 hotspot functions.
- Documentation & repository hygiene:
  - Standardized feature reference filenames to `docs/FEATURES.md` and `docs/FEATURES.es.md`, documented `MAX_EXPR_AST_DEPTH = 16` (nesting) vs. `MAX_TOKENS = 256` (flat `||`/`&&` chains) in `engine/src/expr.rs` and `docs/PROTOCOL.md`, repaired all internal doc links, added `.playwright-mcp/` to `.gitignore`, and documented `client::mount_report` (`#![warn(missing_docs)]`).

### Fixed

- `kat0-pipeline` (`server`):
  - Added bounded async retry (`spawn_verified_executable` in `server/src/confined.rs`, up to 6 attempts with exponential backoff `10 → 160 ms`) on `io::ErrorKind::ExecutableFileBusy` (`ETXTBSY`) when spawning workspace-pinned external adapters and external sandbox drivers from freshly staged private `0700` copies, preventing transient `fork`/`execve` descriptor-inheritance races under parallel `exec --workers N` runs and concurrent test suites.

### Deprecated

- `kat0-pipeline-engine`: Marked `kat0_pipeline_engine::sha256::pbkdf2_hmac_sha256` as `#[deprecated(since = "0.22.0")]` in favor of the `pbkdf2` crate directly, while preserving both the legacy helper and fixed RFC 6070/7914 test vectors as independent compatibility oracles in `store/src/vault.rs`.

## [0.21.3] - 2026-12-13

### Fixed

- `kat0-pipeline` (`server`):
  - Generated collision-free `run_id` values using timestamp, PID, and a monotonic sequence counter (`next_run_id`), paired with fail-fast `INSERT INTO runs` in SQLite history.
  - Recovered poisoned mutexes uniformly via `lock_recover` across remaining diagnostic, artifact, secret-audit, and stderr-capture slots (`exec/{diagnostics,job,artifacts,report,step}.rs`, `sandbox/mod.rs`).
  - Consolidated workspace-confined anti-symlink resolution and streaming 64 KiB SHA-256 verification into `server/src/confined.rs`, eliminating full-file `fs::read` in `verify_pinned_adapter_binary` and duplicated path-walk code across `adapters.rs`, `sandbox/mod.rs`, and `sandbox/external.rs`.
  - Bounded `run_oci_command` stdout/stderr capture to 64 KiB with `terminate_child` on cancel/timeout, bounded synchronous `ActiveJobServices::drop` teardown per command, and made `ipc::read_bounded_line` return `LineRead::TooLong` immediately without draining non-newline streams.
  - Emitted `Content-Length: 0` on built-in HTTP `POST` probes, stripped query/fragment strings from HTTP probe error logs, and kept per-job secret env maps wrapped in zeroizing `SecretString` values.
- `kat0-pipeline-store`:
  - Reused a single persistent WAL-configured `rusqlite::Connection` inside `HistoryStore` (preserving `Clone + Debug`), used `prepare_cached` for `record_run` loops and repeated queries, changed `runs` inserts to fail-fast `INSERT INTO runs`, and ran `PRAGMA optimize; PRAGMA wal_checkpoint(PASSIVE)` after pruning deleted runs.
  - Streamed CAS `upload_from_workspace` and `download_to_workspace` in 64 KiB chunks ($O(1)$ RAM) while preserving strict verify-before-publish (`sync_all()` + SHA-256 verification before `persist_noclobber`).
  - Zeroized decrypted vault values on all validation/quota error paths in `EncryptedVaultProvider`.
- `kat0-pipeline-engine`:
  - Deduplicated `sha256::digest` onto streaming `Sha256`, eliminated the temporary heap `Vec` in `sha256::hmac_sha256`, and added NIST `1_000_000 × 'a'` plus differential RustCrypto verification tests.
- `kat0-pipeline-reporter`:
  - Stored registered literal secrets inside `Redactor` as zeroizing `SecretString` values.

## [0.21.2] - 2026-12-13

### Fixed

- `kat0-pipeline` (`server`):
  - Eliminated stdout pipe deadlock and unreachable length checks in external adapters (`adapters.rs`) and external sandbox drivers (`sandbox/external.rs`) by moving `stdin` writes inside the `timeout`/`cancel_rx` `select!`, rejecting oversized stdout (`> max_len`) before `child.wait()`, and ensuring `terminate_child` runs on every error/cancel path.
  - Replaced unbounded `read_until(b'\n')` buffering in `pump_redacted_stream` and `pump_redacted_stream_with_capture` with 64 KiB bounded chunk streaming and secret-length overlap carry (`SecretRedactor::max_secret_len`) so arbitrarily long unterminated lines cannot exhaust memory or split secrets across chunk boundaries.
  - Offloaded blocking filesystem, hashing, SQLite, and Git operations in `current_thread` async routes (`HistoryStore::record_run`, `download_job_artifacts`, `upload_job_artifacts`, `verify_pinned_adapter_binary`, `verify_pinned_sandbox_driver`, `verify_and_resolve_sif`, `EncryptedVaultProvider::open`, `watch::scan_paths`, and `detect_git_metadata`) to `tokio::task::spawn_blocking` or `tokio::process::Command`.
  - Converted `watch::scan_paths` to iterative stack traversal with combined directory+file entry quota (`MAX_WATCH_ENTRIES`) and depth cap (`MAX_WATCH_DEPTH = 64`), and explicitly rejected symlink roots passed via `--paths`.
- `kat0-pipeline-store`:
  - Restricted `0700` directory chmod in `EncryptedVaultProvider::save` and `HistoryStore::open` strictly to newly created directories (never altering permissions on pre-existing parent directories such as `.`, `/tmp`, or repository roots), and rejected symlink or non-regular paths in `HistoryStore::open` before opening SQLite.
- `kat0-pipeline-engine`:
  - Corrected rustdoc on `SandboxDriverRequest::{output_host_dir, artifacts_host_dir}` to document `0777` exchange subdirectories inside a private `0700` parent directory, and added `SecretRedactor::max_secret_len`.

## [0.21.1] - 2026-12-13

### Security

- `kat0-pipeline` (`server`):
  - Hardened per-job `output.env` ingestion (`read_job_outputs`) with `rustix::fs` `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `fstat` regular-file verification on Unix (`symlink_metadata` on Windows), and bounded `.take()` reads (`<= MAX_JOB_OUTPUTS * (MAX_OUTPUT_VALUE_BYTES + 128)`) to prevent container-to-host symlink exfiltration, FIFO deadlocks, and unbounded memory reads.
  - Isolated `KAT0_PIPELINE_VAULT_KEY` by scrubbing it from every spawned child process environment (`signal::scrub_child_env` / `scrub_std_child_env`), removing it from workflow `EvalContext.env`, and registering the vault master key in `SecretRedactor` (both for explicit keys and `open_from_env`).
  - Enforced workspace confinement and non-symlink directory validation on job `working_dir` prior to step execution and CAS artifact transfers, passing the workspace root with composed relative paths to `LocalCasStore`.
  - Replaced all fail-open `SecretRedactor` mutex locks in production with fail-closed `PoisonError::into_inner` recovery (`lock_recover`), preventing a panicked thread from disabling secret redaction.

### Changed

- `kat0-pipeline` (`server`):
  - `KAT0_PIPELINE_VAULT_KEY` is no longer exposed in workflow expression `EvalContext.env` (`env.KAT0_PIPELINE_VAULT_KEY`).

## [0.21.0] - 2026-12-12

### Added

- `kat0-pipeline-engine`:
  - Reorganized `ci_export` into independent provider modules (`ci_export::github::{actions_pins, ci, release}` and `ci_export::gitlab::{ci, release}`) with centralized 40-hex SHA-1 GitHub Actions pins and validated `[ci.github.action_pins]` override lookup.
  - Added independent `publish_github`, `publish_gitlab`, and `publish_crates` toggles (all defaulting to `true`) under `[ci.release]`, with provider-aware `[ci.release.workflows]` validation (`workflows/github/...`, `workflows/gitlab/...`, `workflows/release-publish-crates.toml`) supporting GitHub-only, GitLab-only, crates.io-only (`oidc` or `token`), dual-channel, or pre-release-only workflows.
  - Added deterministic, pure `export_release_yaml` (`ReleaseExportOptions`, `GENERATED_RELEASE_CI_HEADER`) generating hardened GitHub Actions and GitLab CI release pipelines with global `permissions: {}`, SHA-pinned Actions, `--workspace-root .`, token-free `xtask` precompilation, step-confined tokens, and zero shared caches.
  - Added the domain Release Publisher Adapter contract (`release_publisher_adapter_manifest` and `validate_release_adapter_capabilities`) enforcing the exact capability allowlist (`ExecProcess`, `NetworkHttp`, `ReadWorkspace`) and typed `action`/`provider` inputs for workspace-pinned external release adapters.
  - Added supply-chain traceability configuration under `[ci.release]` (`kat0_verify = "sha256" | "attestation" | "both"` for `gh attestation verify` in `kat0_from = "release"` mode, and `[ci.release.supply_chain]` with `sbom`, `attest_provenance`, and `cosign`), SHA-pinned `actions/attest-build-provenance` (`v3.2.0`) and `sigstore/cosign-installer` (`v4.1.4`) in `actions_pins`, a token-isolated `attest` job (zero `cargo`, least-privilege `id-token: write` + `attestations: write`) in GitHub release exports, and `release_sign_cosign` (`SIGSTORE_ID_TOKEN`) in GitLab release exports.
- `kat0-pipeline` CLI (`export-release`):
  - Added `kat0-pipeline export-release (--github | --gitlab) [--workflow] [--out] [--kat0-from] [--version] [--repo] [--check | --force]` validating `release.toml` and all declared sub-workflows (anti-symlink/anti-traversal + compilation), extracted shared export helpers into `server/src/cli/export_common.rs`, and regenerated `.github/workflows/release.yml` with `--check` drift enforcement in `.github/workflows/ci.yml` and `kat0-pipeline.toml`.
- Workspace release automation, GitLab backend, supply chain, adapters & documentation:
  - Reorganized `xtask/src/release/` into provider-isolated modules (`crates/{mod,sparse_index}.rs`, `github/mod.rs`, `gitlab/mod.rs`), moved GitHub publication sub-workflows into `workflows/github/`, and updated `xtask release promote` to read `[ci.release].publish_crates` from `release.toml` (skipping the crates.io sparse-index check when `publish_crates = false` while always re-verifying draft asset SHA-256 digests against `SHA256SUMS.txt`).
  - Added `xtask release sbom` generating a byte-reproducible CycloneDX 1.5 JSON SBOM (`dist/sbom.cdx.json` + `.sha256`) directly from `Cargo.toml`, `Cargo.lock`, and staged `dist/` archives (zero network/external tools), integrated SBOM verification into `xtask release checksums` (`SHA256SUMS.txt`) and `workflows/release-gate.toml`, added validated upload & SHA-256 verification of optional `dist/SHA256SUMS.txt.sigstore.json` Cosign bundles in `load_verified_expected_assets`, and enabled `sbom`, `attest_provenance`, and `cosign` in `release.toml` + regenerated `.github/workflows/release.yml`.
  - Added the full GitLab CI publisher (`xtask release publish-gitlab` and `workflows/gitlab/release-publish.toml`) uploading archives and `SHA256SUMS.txt` to the persistent GitLab Generic Package Registry using private `0600` `curl --config` files (zero tokens in `argv`), performing SHA-256 round-trip verification of every uploaded asset, honoring `[ci.release].publish_crates` via the crates.io sparse index, and creating the release with permanent package links via `glab release create` (with redaction for `GITLAB_TOKEN` and `CI_JOB_TOKEN`).
  - Added `xtask release adapter-rpc` (bounded `<= 64 KiB` JSON-line RPC entrypoint implementing `[adapters.<name>]`), `xtask release lock [--check]` (atomic `.kat0/workflows.lock` generation and drift check across all release sub-workflows), and `xtask release clean --runs` (explicit purge of `target/kat0-release/local-runs/`).
  - Added the external [Release Platform Adoption Guide](docs/RELEASE-ADOPTION.md), extended `server/tests/release_workflows.rs` with GitLab sub-workflow/export contracts and an E2E workspace-pinned external release adapter test (positive RPC + outputs propagation and fail-closed SHA-256 tampering rejection), and extended `fuzz/fuzz_targets/ingest_and_ci_export.rs` to fuzz `ReleaseCiConfig`, `ActionPinsConfig`, and `export_release_yaml` determinism across GitHub Actions and GitLab CI.

### Changed

- `kat0-pipeline-engine` (`export-ci`):
  - Hardened GitHub Actions wrappers emitted by `export-ci --github` to pin `actions/checkout`, `actions/upload-artifact`, and `actions/download-artifact` to full 40-hex commit SHA-1 hashes from `actions_pins` (honoring `[ci.github.action_pins]` overrides).

## [0.20.1] - 2026-12-12

### Changed

- Upgraded `.github/workflows/release.yml` to run all six `workflows/release-*.toml` via `kat0-pipeline exec --workspace-root .`. The workflow pins Actions to full commit SHAs, grants permissions only to jobs that need them, builds `xtask` before providing publication credentials, authenticates to crates.io via OIDC, and merges the five target build snapshots into one report.

## [0.20.0] - 2026-12-12

### Added

- Workspace release publication automation (`xtask` & CI publication sub-workflows):
  - Added crates.io RFC 2789 sparse index client (`xtask/src/release/sparse_index.rs`) over HTTPS (`curl --proto =https`, without `-f`) classifying `Missing`, `Published`, and `Yanked` with bounded retries on transient 5xx/429/transport errors.
  - Added atomic, idempotent GitHub release publication commands (`xtask release publish-draft` with `--draft --verify-tag`, `gh api` draft-discovery fallback, and remote SHA-256 verification via asset `digest` or `gh release download` fallback; `xtask release promote` requiring all 6 workspace crates to be `Published` and non-yanked before `gh release edit --draft=false`).
  - Added idempotent crates.io workspace publisher (`xtask release publish-crates`) always passing `--locked --no-verify`, skipping `Published`/`Yanked` crates via `--exclude`, providing a bounded sequential fallback (`<= 240s`/crate) for partial resumes, and reporting clear OIDC re-authentication guidance on 401/403 while redacting tokens from diagnostics.
  - Added CI publication sub-workflows (`workflows/release-publish-draft.toml`, `workflows/release-publish-crates.toml`, `workflows/release-promote.toml`) invoking only precompiled `target/debug/xtask` (zero `cargo` under secrets), extended Contract Tests 1–7, and added end-to-end secret non-leakage tests covering NDJSON, `snapshot.json`, JUnit XML, HTML, and stderr.


## [0.19.0] - 2026-12-12

### Added

- `kat0-pipeline-protocol`:
  - Added release and CI tag/pin quota constants (`MAX_CI_TRIGGER_TAGS`, `MAX_CI_TAG_BYTES`, `MAX_RELEASE_TARGETS`, `MAX_RELEASE_ENV_NAME_BYTES`, `MAX_RELEASE_CROSS_APT_PACKAGES`, `MAX_RELEASE_APT_PACKAGE_BYTES`, `MAX_RELEASE_KAT0_DIGESTS`, `MAX_CI_ACTION_PIN_OVERRIDES`) in `limits.rs`.
- `kat0-pipeline-engine`:
  - Added `GithubPushTrigger.tags` (`[ci.github.triggers.push].tags`), rendered immediately by `export-ci --github`, and `[ci.github.action_pins]` SHA-1 override validation.
  - Added declarative `[ci.release]` configuration types (`ReleaseCiConfig`, `ReleaseWorkflowsConfig`, `ReleaseTargetSpec`, `ReleaseArchiveFormat`, `ReleaseKat0Source`, `ReleaseCratesAuth`) with `#[serde(deny_unknown_fields)]`, Debian Policy §5.6.1 `cross_apt` validation, and canonical Layer 1 path constants in `ci_export::release_layout`.
- Workspace release automation (`xtask` & declarative workflows):
  - Linked `xtask` directly to `kat0-pipeline-engine` and `toml` (zero new external crates in `Cargo.lock`), removed duplicated `xtask/src/sha256.rs`, enforced explicit `xtask` layer boundaries in `xtask/src/policy.rs`, and implemented `xtask release` pre-release subcommands (`clean`, `validate-version`, `tool-versions`, `notes`, `build`, `package` via `tar` / `tar -a`, `checksums`).
  - Added root `release.toml`, reusable pre-release sub-workflows (`workflows/release-{verify,build,gate}.toml`), and extended the contract test suite (`server/tests/release_workflows.rs`).

## [0.18.0] - 2026-12-12

### Added

- `kat0-pipeline` CLI (`exec` / `check`):
  - Added `--workspace-root <DIR>` to `exec` and `check` (defaulting to the workflow parent directory for backwards compatibility), validating containment and anti-symlink invariants via `std::fs::canonicalize` while storing `std::path::absolute(...)` as `runtime.workspace_root` (always absolute across Unix and Windows without Windows `\\?\` UNC verbatim prefixes).
  - Resolved and passed the real repository-relative POSIX `root_rel_path` (e.g. `workflows/release-verify.toml` or `release.toml`) to `resolve_workflow` in both `--workspace-root` and default modes, preserving `.kat0/workflows.lock` parity and direct cycle detection with real filenames.

### Changed

- `kat0-pipeline` CLI (`exec`):
  - **Windows behavior change:** `StepCommand::Argv` steps whose `program` is a relative path containing a path separator (`/` or `\`, e.g. `target/debug/xtask` or `./scripts/tool`) now deterministically resolve against the step's absolute `cwd` (`<workspace_root>/<working_dir>`) before spawning, matching Unix semantics instead of resolving relative to the parent process `cwd` when combined with `working_dir`. Bare executable names (`cargo`, `gh`, `git`) continue using `PATH` lookup unchanged.

## [0.17.2] - 2026-12-11

### Added

- `kat0-pipeline-protocol`:
  - Added CI trigger and concurrency bounds (`MAX_CI_TRIGGER_BRANCHES`, `MAX_CI_BRANCH_BYTES`, `MAX_CI_PR_TYPES`, `MAX_CI_CONCURRENCY_GROUP_BYTES`) in `limits.rs`.
- `kat0-pipeline-engine` & `kat0-pipeline` CLI (`export-ci` / `check`):
  - Added declarative GitHub Actions trigger and concurrency configuration under `[ci.github.triggers]` (`push`, `pull_request` with `branches`/`types`, and `workflow_dispatch`, supporting boolean, inline-table, and subtable forms) and `[ci.github.concurrency]` (`enabled`, optional `group` defaulting to `${{ github.workflow }}-${{ github.ref }}`, and `cancel_in_progress` / `cancel-in-progress`) in `WorkflowDoc` (`kat0-pipeline.toml` / `.json`).
  - Added strict validation (rejecting configurations with zero enabled triggers, invalid `pull_request` activity types, duplicate/empty/control-character branch filters or concurrency groups, unknown fields, and quota overflows) enforced in both `WorkflowDoc::compile` (`check`) and `export_ci_yaml` (`export-ci --github` / `--check`).
  - Preserved 100% backwards compatibility when `[ci.github.*]` is omitted, deterministic YAML generation, zero impact on DAG execution, and zero impact on GitLab CI export.

## [0.17.1] - 2026-12-11

### Security

- Updated `serde_json` (`1.0.154` → `1.0.157`), `serde`/`serde_core`/`serde_derive` (`1.0.229` → `1.0.230`), and `pin-project-lite` (`0.2.18` → `0.2.19`) in `Cargo.lock` and `fuzz/Cargo.lock`, resolving `RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`, `RUSTSEC-2026-0659`, and all yanked crate advisories.
- Hardened live HTTP CSP (`server/src/transport/http.rs`, `server/src/bundle.rs`) by serving `/assets/panel.js` and `/assets/panel.wasm` from `'self'` (protected by `Sec-Fetch-Site`) and removing `data:` from `script-src` in live mode while keeping offline HTML reports 100% self-contained.
- Scoped `/artifacts/{sha256}/{filename}` strictly to digests recorded by the active run (`RunArtifactStore`), returning `404` for unrelated blobs in the same CAS store.
- Upgraded `kat0-pipeline-store` vault KDF to RustCrypto `pbkdf2` (`PBKDF2-HMAC-SHA256`) with `DEFAULT_PBKDF2_ITERATIONS = 600_000` (OWASP recommendation, backwards-compatible with existing v1 vaults) and enforced error propagation for Unix `0700`/`0600` permissions (creating staged vault tempfiles directly with `0600`).
- Documented the explicit loopback acceptance of requests without `Sec-Fetch-Site` for local CLI tools in `SECURITY.md`.

### Changed

- Offloaded CAS artifact reads and SHA-256 verification in `live_artifact_download` to `tokio::task::spawn_blocking` so large downloads never block the single-threaded Tokio executor.
- Hardened SQLite `HistoryStore` (`kat0-pipeline-store`): atomic `BEGIN IMMEDIATE` migrations with `rusqlite::Transaction` and WAL contention retry, migration `v4` adding `idx_secret_audit_run` on `secret_audit(run_id)` and real `applied_at_ms` timestamps, explicit errors on corrupt schema versions, single-statement `DELETE ... RETURNING snapshot_path` pruning, and a unified `sql_err` helper.
- Enabled workspace-wide `clippy::panic`, `clippy::unreachable`, and `clippy::exit` deny lints (`Cargo.toml`) plus `clippy::indexing_slicing = deny` across `protocol`, `engine`, and `client`, replacing production `[]` indexing with safe accessors and rebuilding reproducible WASM panel assets (`543,888` bytes).
- Modularized large source files (`protocol/src/model/`, `engine/src/workflow/`, `engine/src/ingest/`, `reporter/src/harness/`, `reporter/src/reporter/`, `store/src/history/`, `server/src/transport/`), narrowed internal `server` visibility to `pub(crate)`, and added `Debug` implementations to public types (preserving opaque redaction on secret-holding types).

## [0.17.0] - 2026-12-01

### Added

- `kat0-pipeline-engine` & `kat0-pipeline` CLI (`export-ci`):
  - Added `CiTargetOs` (`linux`, `macos`, `windows`) and `--os <LIST>` multi-OS matrix generation for both GitHub Actions and GitLab CI with native SHA-256 verification matching release archives (`sha256sum` on Linux, `shasum -a 256` on macOS, PowerShell `Get-FileHash -Algorithm SHA256` + `Expand-Archive` on Windows) and isolated per-OS artifact names.
  - Added automatic `--strict-digests` propagation (via `workflow_has_pinned_digests`) whenever a workflow pins `image_digest` (or `@sha256:`) on `[sandbox]` or `[jobs.<id>.services.<name>]`, plus explicit `--strict-digests`, `--check-portable`, and `--no-check-portable` options.
- Workspace dogfooding & CI:
  - Added root `kat0-pipeline.toml` verified with `kat0-pipeline check --strict-portable` (0 portability issues) and a real `dogfood` matrix job (`ubuntu-latest`, `windows-latest`) in `.github/workflows/ci.yml` executing `kat0-pipeline exec --json --output-dir ... --junit ... kat0-pipeline.toml` and asserting generated offline HTML, snapshot JSON, and JUnit XML artifacts.

### Changed

- Modularized `protocol/src/v3/reducer.rs` (2,958 LOC) into focused internal submodules under `protocol/src/v3/reducer/` (`mod.rs`, `transitions.rs`, `expand.rs`, `summary.rs`, `tests.rs`, `tests_quotas.rs`) preserving 100% of the public `kat0_pipeline_protocol::v3` API.
- Expanded `fuzz/fuzz_targets/ingest_and_ci_export.rs` to fuzz `CiTargetOs::parse`, `workflow_has_pinned_digests`, and multi-OS `export_ci_yaml`.
- Added Git attributes to enforce LF line endings across platforms without rewriting embedded panel assets or binary files.

## [0.16.0] - 2026-12-01

### Added

- `kat0-pipeline-protocol`:
  - Added `MAX_SERVICES_PER_JOB` (`8`), `MAX_SERVICE_PORTS` (`16`), `MAX_SERVICE_ENV_KEYS` (`64`), and `MAX_SERVICE_STARTUP_TIMEOUT_MS` (`300,000`) to `limits.rs`.
- `kat0-pipeline-engine`:
  - Added declarative ephemeral service container specifications (`ServiceContainerSpec`, `ServiceReadyCheck`) under `[jobs.<id>.services.<name>]`, pure lifecycle planner `ServiceLifecyclePlan` (`network create`, `--rm --cap-drop=ALL --security-opt=no-new-privileges`, loopback-only `-p 127.0.0.1::<port>`, secret-safe `-e KEY`, and reverse-order teardown), `SandboxMountRequest.network_override` for OCI sandbox network sharing, and `CompiledWorkflow::validate_strict_digests` enforcing `image_digest` across sandboxes and services.
- `kat0-pipeline` CLI (`server`) & CI:
  - Added `server/src/sandbox/services.rs` managing ephemeral per-job service startup, reactive readiness probing (`tcp_port` / `exec` with timeout and `SIGINT`/`SIGTERM` cancellation), automatic `KAT0_SERVICE_<NAME>_HOST` and `KAT0_SERVICE_<NAME>_PORT_<P>` injection for both native and OCI-sandboxed jobs, and guaranteed async + `Drop` reverse-order teardown.
  - Added real OCI service container parity tests (`real_oci_service_containers_parity_and_zero_residue`) in `server/tests/sandbox_oci_real.rs` running in the CI `sandbox-oci-real` Docker job, proving native + OCI service parity, `--strict-digests` enforcement, and zero leftover containers or networks.

### Changed

- Expanded `fuzz/fuzz_targets/sandbox_spec.rs` to also fuzz `ServiceContainerSpec`, `validate_service_name`, and `ServiceLifecyclePlan::build` (asserting zero secret leakage into service `argv`).

## [0.15.0] - 2026-11-30

### Added

- `kat0-pipeline-protocol`:
  - Added `MAX_OCI_RUNTIME_BYTES` (`32`), `MAX_SANDBOX_CLI_BYTES` (`64`), and `MAX_SANDBOX_DRIVER_MANIFEST_BYTES` (`64 KiB`) to `limits.rs`.
- `kat0-pipeline-engine`:
  - Introduced the pure Layer 1 `SandboxDriver` trait with decoupled `OciDriver`, `MicrosandboxDriver`, and `ApptainerDriver` implementations plus `builtin_sandbox_driver`.
  - Added generic OCI engine support (`backend = "oci"` + validated `engine_cli` such as `podman`, `docker`, `nerdctl`, `finch`, `lima-nerdctl`) while preserving `podman` and `docker` presets.
  - Added `SandboxDriverManifest`, `ExternalSandboxDriverConfig`, `SandboxDriverAction`, `SandboxDriverRequest`, and `SandboxDriverResponse` (with `[sandbox_drivers.<name>]` workflow support) for SHA-256-verified pluggable external microVM/sandbox drivers.
- `kat0-pipeline` CLI (`server`) & CI:
  - Added `server/src/sandbox/external.rs` enforcing workspace confinement, symlink rejection, constant-time SHA-256 verification of external sandbox driver binaries and manifests, redacted `stderr` capture, process-group isolation, and forced `cleanup` RPC on failure/timeout/cancellation.
  - Added real OCI integration tests in `server/tests/sandbox_oci_real.rs` (non-ignored) and a dedicated `sandbox-oci-real` Docker job in `.github/workflows/ci.yml` verifying `--rm --read-only --network=none`, `/kat0-out/output.env`, CAS artifact extraction, real `stderr` diagnostics, and zero residual containers after success, failure, and `SIGINT` cancellation.

### Changed

- Replaced the closed `OciRuntime` enum with the validated `OciRuntimeName` newtype (`[a-z0-9][a-z0-9._-]{0,31}`, no leading `-`) so OCI runtimes including `krun`, `runsc`, `kata`, `youki`, `crun`, and `runc` work without recompiling.
- Modularized `engine/src/sandbox.rs` into `engine/src/sandbox/{mod,drivers,manifest}.rs` and expanded `fuzz/fuzz_targets/sandbox_spec.rs` to cover `OciRuntimeName`, `validate_sandbox_cli`, `SandboxDriverManifest`, and external driver RPC envelopes.

### Fixed

- Corrected permissions for non-native sandbox jobs so container users can write job outputs and artifacts and read downloaded artifacts, while host staging remains private.

## [0.14.0] - 2026-11-30

### Added

- `kat0-pipeline-protocol`:
  - Added `MAX_STEP_STDERR_EXCERPT_BYTES` (`4 KiB`), `MAX_SOURCE_FILE_BYTES` (`256`), and `MAX_GIT_SHA_BYTES` (`64`) to `limits.rs`.
  - Extended `DiagnosticHint` with optional fields `last_passed_git_sha`, `source_file`, and `source_line`, with strict ASCII hex SHA and safe relative POSIX path validation.
- `kat0-pipeline-engine`:
  - Added linear-time `extract_source_location` parsing for `rustc`/`cargo test`, `pytest`, `vitest`/`jest`, and JUnit XML failures, plus `NewRegression` Git SHA correlation (`last_passed_git_sha` vs `current_git_sha`).
  - Added `IngestedRun` and `ingest_report_with_diagnostics` extracting bounded failure excerpts and source locations from Nextest, JUnit XML, Pytest, and Vitest/Jest reports.
- `kat0-pipeline-store`:
  - Populated `DiagnosticHistoryItem.last_passed_git_sha` in `HistoryStore::recent_diagnostic_context` from the existing `runs.git_sha` column.
- `kat0-pipeline` CLI (`server`) & WASM panel (`client`):
  - Added bounded (`<= 4 KiB`), secret-redacted `stderr` tee capture for both native and sandboxed steps so `missing_binary`, `sandbox_runtime_error`, and source-location diagnostics fire automatically on real execution failures while keeping live `stderr` intact.
  - Wired `kat0-pipeline ingest` report publication to attach actionable `DiagnosticHint` entries automatically on failed ingested reports.
  - Rendered `Location` (`source_file:source_line`) and `Last green` (`last_passed_git_sha`) in terminal summaries and WASM live/offline diagnostic cards (rebuilt and verified reproducible panel assets).

### Changed

- Modularized `server/src/exec.rs` into focused submodules under `server/src/exec/` (`mod.rs`, `workflow.rs`, `job.rs`, `step.rs`, `diagnostics.rs`, `artifacts.rs`, `report.rs`, `tests_core.rs`, `tests_diagnostics.rs`) so every file stays concise and maintainable.
- Updated `fuzz/fuzz_targets/diagnostics_and_portability.rs` to also fuzz `extract_source_location` and `StepFailureMetadata.source_location`.

## [0.13.0] - 2026-11-30

### Added

- `fuzz/`: added `diagnostics_and_portability` libFuzzer target covering `DiagnosticHint`, `PreflightSummary`, `validate_output_entry`, `check_portability`, and secret redaction invariants, plus permanent in-workspace adversarial fuzz-corpus regression tests in `kat0-pipeline-engine`.

### Changed

- Consolidated the workspace into 9 crates (6 publishable crates: `kat0-pipeline-protocol`, `kat0-pipeline-engine`, `kat0-pipeline-reporter`, `kat0-pipeline-store`, `kat0-pipeline-playwright`, and `kat0-pipeline`) producing a single CLI binary (`kat0-pipeline`), keeping `kat0-pipeline-playwright` and `kat0-pipeline-e2e` intact for Firefox browser E2E regression.
- Moved linear-time non-backtracking `glob_matches` into `kat0_pipeline_engine::impact` (still re-exported at the crate root) and renamed remaining active protocol limits in `kat0_pipeline_protocol::limits` to `MAX_PATH_FILTERS`, `MAX_EVENT_FIELDS`, and `MAX_EVENT_VALUE_BYTES`.
- Updated `kat0-pipeline import` and `--version` (`protocol v2/v3`) to accept completed v2 JSON snapshots exclusively.
- Updated `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `xtask`, `README.md`, `SECURITY.md`, `AGENTS.md`, and `docs/PROTOCOL.md` to match the 9-crate, single-binary architecture and multi-platform release packaging (`SHA256SUMS.txt` + `LICENSE`).

### Removed

- Removed the three CI-server/fleet satellite crates (`kat0-pipeline-daemon`, `kat0-pipeline-hub`, `kat0-pipeline-agent`), their workspace TLS dependencies (`rustls`, `rustls-pki-types`, `tokio-rustls`), the `e2e/tests/distributed_runners.rs` suite, and the `cron_and_webhooks` and `distributed_protocol` fuzz targets.
- Removed daemon/distributed-only modules and fields from `kat0-pipeline-engine` (`cron`, `trigger`, `distributed`, `WorkflowDoc.triggers`, `WorkflowJob.runs_on`, `InitTemplate::HubAgentMtls`), daemon-only `cron_state`/`webhook_deliveries` APIs from `kat0-pipeline-store::HistoryStore` (while preserving SQLite schema v1->v2->v3 migration continuity), and orphaned protocol quota constants (`MAX_V1_BYTES`, cron/webhook/distributed quotas).
- Removed legacy v1 external smoke JSON decoding from `kat0-pipeline import`.

## [0.12.0] - 2026-11-30

### Added

- Actionable pipeline failure diagnostics use run history and execution metadata to distinguish regressions, flaky tests, persistent failures, and environment issues.
- Terminal output, snapshots, and live and offline reports show redacted causes, suggested fixes, and rerun commands.

## [0.11.0] - 2026-11-30

### Added

- Dynamic matrix expansion from validated job outputs, with bounded `graph_expanded` events and provenance for generated jobs in reports and run history.
- `kat0-pipeline check` validates workflows and reports shell portability issues in native steps, with JSON output and strict checks for portability and sandbox image digests.
- `kat0-pipeline output set` writes validated job outputs without shell redirection. `exec` handles the argv form directly without spawning a subprocess.

## [0.10.0] - 2026-11-29

### Added

- Opt-in ephemeral sandboxes for local and distributed workflow jobs, with support for Podman, Docker, MicroSandbox, and Apptainer. Native execution remains the default.
- Optional SHA-256 image pinning for sandbox profiles. `kat0-pipeline exec --strict-digests` requires an explicit `image_digest` on every non-native profile.

## [0.9.0] - 2026-11-29

### Added

- `kat0-pipeline init` generates starter workflows from built-in templates for Rust, Playwright E2E, monorepo sharding, ephemeral sandboxes, and distributed mTLS runners.
- `kat0-pipeline export-ci` generates deterministic GitHub Actions and GitLab CI wrappers with optional sharding, release checksum verification, and a `--check` mode to detect drift.
- `kat0-pipeline ingest` converts nextest, libtest, JUnit XML, pytest, Vitest, and Jest reports into NDJSON v3 or offline reports.
- `kat0-pipeline exec --changed-since` selects jobs affected by changed paths and includes their dependencies; `exec --json` emits a compact run summary.

## [0.8.0] - 2026-11-29

### Added

- `kat0-pipeline-protocol`:
  - Etapa 6 distributed runner quotas in `limits.rs`: `MAX_JOB_LABELS`, `MAX_AGENT_LABELS`, `MAX_LABEL_BYTES`, `MAX_REGISTERED_AGENTS`, `MAX_ACTIVE_DISTRIBUTED_RUNS`, `MAX_HUB_BODY_BYTES`, `MAX_LEASE_EVENT_BATCH`, `DEFAULT_LEASE_TTL_MS`, and `DEFAULT_HEARTBEAT_INTERVAL_MS`.
- `kat0-pipeline-engine`:
  - Added declarative `runs_on` runner capability labels to `WorkflowJob` and `CompiledJob` (with matrix and reusable-workflow interpolation and validation).
  - Added pure Layer 1 distributed control-plane coordination engine (`distributed::{HubCoordinator, CoordinatorConfig, AgentRegisterRequest, AgentRegisterResponse, AgentHeartbeatRequest, AgentHeartbeatResponse, JobAssignment, DistributedStepSpec, DistributedStepCommand, ArtifactDownloadAssignment, LeasePollResponse, LeaseEventBatchRequest, LeaseCompleteRequest, SubmitRunRequest, SubmitRunResponse, RunStatusResponse, AgentInfo, CompletedDistributedRun, ExpiredLeaseEvent, PollAssignmentResult, ReapLeasesResult, labels_match, validate_runner_label, validate_job_labels}`) with least-privilege secret/artifact scope enforcement, lease expiration/re-dispatch, and distributed cancellation.
- `kat0-pipeline-store`:
  - Implemented `SecretProvider` for `ChainedSecretProvider` to enable composable secret brokering in `kat0-pipeline-hub`.
- `kat0-pipeline-hub` *(new opt-in Layer 3 distributed control plane)*:
  - Standalone Axum + Hyper + `rustls`/`tokio-rustls` (`ring`, zero OpenSSL, `#![forbid(unsafe_code)]`) coordinator supporting TLS 1.3 and mandatory mutual TLS (`--tls-client-ca` + `WebPkiClientVerifier`), registration tokens exchanged for rotatable 256-bit `agent_token`s, ephemeral per-lease `lease_token`s, CAS artifact brokering (restricted to upstream `needs` digests), least-privilege secret brokering, live NDJSON v3 SSE aggregation (`GET /v1/runs/{run_id}/events`), background lease reaper with automatic re-dispatch, and SQLite `HistoryStore` persistence.
- `kat0-pipeline-agent` *(new opt-in Layer 3 outbound-only worker)*:
  - Outbound-only HTTP/TLS/mTLS worker (zero inbound ports) advertising capability labels (`--label`), executing leased jobs inside private `0700` ephemeral workspaces with Unix process-group isolation, verifying downloaded artifact SHA-256 digests, redacting secrets from outputs, streaming real-time NDJSON v3 step events to the hub, and draining gracefully on `SIGTERM` or hub-initiated cancellation.
- `e2e/` & `fuzz/`:
  - Added `e2e/tests/distributed_runners.rs` verifying `1 Hub + N Agents` over real loopback mTLS (mTLS client-cert enforcement, parallel label-routed DAG, cross-agent CAS artifact handoff, least-privilege secret isolation & zero leakage, simulated agent crash recovery via lease expiration/re-dispatch, and distributed cancellation).
  - Added `fuzz/fuzz_targets/distributed_protocol.rs` covering all distributed RPC DTOs and runner label validation.
- `xtask` & CI:
  - Extended `xtask check-policy`, `xtask ci`, and `.github/workflows/ci.yml` across all 12 workspace crates (9 publishable crates, MSRV `1.89`, strict Layer 3 isolation for `hub` and `agent`).

## [0.7.0] - 2026-11-29

### Added

- `kat0-pipeline-protocol`:
  - Etapa 5 quotas in `limits.rs`: `MAX_WORKFLOW_SCHEDULES`, `MAX_WORKFLOW_WEBHOOKS`, `MAX_TRIGGER_FILTERS`, `MAX_CRON_EXPR_BYTES`, `MAX_WEBHOOK_BODY_BYTES`, `MAX_WEBHOOK_DELIVERY_ID_BYTES`, `MAX_WEBHOOK_EVENT_FIELDS`, `MAX_WEBHOOK_EVENT_VALUE_BYTES`, `MAX_QUEUED_RUNS`, `MAX_WATCH_PATHS`, and `MAX_WATCH_ENTRIES`.
- `kat0-pipeline-engine`:
  - Extended conditional expression DSL (`EvalContext.event` and `SchedulerOptions.event`) with bounded `event.<KEY>` references.
  - Zero-dependency 5-field cron parser and fixed-offset timezone scheduler (`cron::{CronSchedule, CronTriggerSpec, OverlapPolicy, MisfirePolicy, parse_timezone_offset}`) with leap-year calendar arithmetic and deterministic `due_fire` misfire coalescing/skipping.
  - Declarative `triggers.schedule` and `triggers.webhooks` workflow schema (`trigger::{WorkflowTriggers, WebhookProvider, WebhookTriggerSpec, WebhookEvent}`), constant-time webhook verifiers (`verify_github_signature`, `verify_gitlab_token`, `verify_generic_signature`), bounded JSON payload summarizer (`parse_webhook_event`), and ReDoS-resistant linear-time glob routing (`glob_matches`, `match_webhook_trigger`).
- `kat0-pipeline-store`:
  - Incremental SQLite schema migration v2 adding `cron_state` (`get_cron_last_fired`, `record_cron_fired`) and `webhook_deliveries` (`claim_webhook_delivery`, `prune_expired_deliveries`) for restart-safe cron scheduling and anti-replay deduplication.
- `kat0-pipeline` CLI (`server`):
  - Local zero-network watch trigger `kat0-pipeline watch <workflow.toml> [--paths <PATH>...] [--debounce-ms N] [--max-runs N]` with debounced graceful cancellation of in-flight runs.
  - Added `--event <KEY=VALUE>`, `--event-file <FILE>`, and `--trigger <NAME>` flags to `kat0-pipeline exec` without adding any external network dependencies to the CLI.
- `kat0-pipeline-daemon` *(new opt-in Layer 3 crate)*:
  - Standalone Axum + Tokio cron scheduler and cryptographically verified webhook ingestion daemon (`GET /healthz`, `POST /webhooks/{github,gitlab,generic}`) enforcing `403` when unconfigured, constant-time HMAC/token verification (`401`), SQLite anti-replay (`409`), `DefaultBodyLimit` (`413`), per-source rate limiting (`429`), bounded `RunQueue` backpressure (`503`), process-group isolated `CliRunDispatcher` with private `0600` `--event-file` handoffs, and graceful shutdown draining.
- `fuzz/`:
  - Added `cron_and_webhooks` libFuzzer target covering `CronSchedule::parse`, `parse_timezone_offset`, `WorkflowTriggers`, webhook signature verifiers, `parse_webhook_event`, and `glob_matches`.
- `xtask` & CI:
  - Extended `xtask check-policy`, `xtask ci`, and `.github/workflows/ci.yml` to enforce SPDX headers, strict 10-crate layer boundaries, linting, rustdoc, tests (Linux + Windows), MSRV `1.89`, and `< 10 MiB` packaging for `kat0-pipeline-daemon`.

## [0.6.0] - 2026-11-29

### Added

- `kat0-pipeline-protocol`:
  - Etapa 4 bounds in `limits.rs`: `MAX_HISTORY_QUERY_LIMIT`, `MAX_FLAKY_WINDOW`, `MAX_VAULT_SECRETS`, `MAX_SECRET_NAME_BYTES`, `MAX_SECRET_VALUE_BYTES`, and `MAX_VAULT_FILE_BYTES`.
- `kat0-pipeline-engine`:
  - Zero-dependency RFC 2104 `sha256::hmac_sha256`, RFC 2898 `sha256::pbkdf2_hmac_sha256` (with zeroized key buffers), and constant-time `sha256::ct_eq`.
  - Historical multi-run flaky test statistical engine (`flaky::{CaseRunObservation, FlakyCaseStats, FlakyReport, QuarantinePolicy, QuarantineEntry, analyze_flaky_history}`) computing deterministic `FlakeScore` (`0.0..=1.0`), oscillation rates, retry-recovery rates, and `FailureKind` breakdowns over sliding windows with strictly informational quarantine policies.
  - Layer 1 secret management contracts (`secret::{SecretString, SecretProvider, MemorySecretProvider, SecretAuditRecord, SecretRedactor, resolve_job_secrets, validate_secret_name, validate_secret_value}`) backed by `zeroize` with opaque `Debug`/`Display` and longest-first redaction.
  - Run history domain types and deterministic diff engine (`history::{RunRecord, JobRunRecord, CaseRunRecord, RunDetail, HistoryFilter, HistoryDiff, CaseStatusChange, DurationDelta, compute_history_diff}`).
- `kat0-pipeline-store`:
  - Embedded SQLite run history store (`HistoryStore`, `RunMetadata`, `PruneReport`) using WAL mode, versioned schema migrations, strictly parameterized SQL, automatic duration aggregation for `ShardStrategy::DurationWeighted`, flaky observation queries, run diffing, and retention pruning.
  - Centralized secret providers (`EnvAllowlistProvider`, `EncryptedVaultProvider` using PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305 AEAD with `0600` atomic writes and symlink rejection, and `ChainedSecretProvider` with provider-attributed name-only audit trails).
- `kat0-pipeline-reporter`:
  - Added `ReporterBuilder::redact_secret_string(&SecretString)` for zero-friction interoperability with zeroizing secrets.
- `kat0-pipeline` CLI (`server`):
  - New `kat0-pipeline history <list|show|diff|prune>`, `kat0-pipeline stats --flaky`, and `kat0-pipeline vault <set|list|remove>` subcommands.
  - Added `--history-db <PATH>` and `--vault <FILE>` to `exec` (and `--history-db` to `run`), automatic `--rerun-failed latest` resolution from SQLite history, automatic `DurationWeighted` timings from history, least-privilege secret resolution, real-time redacted child `stdout`/`stderr` piping for secret-bearing jobs, and zero-leak verification across `stdout`/`stderr`, `KAT0_PIPELINE_OUTPUT`, `snapshot.json`, `history.db`, JUnit XML, and `index.html`.
- `fuzz/`:
  - Added `flaky_and_vault` libFuzzer target covering `QuarantinePolicy`, `decrypt_envelope_json`, secret name/value validators, and `SecretRedactor`.

### Changed

- Bumped core workspace MSRV from Rust `1.88` to `1.89` so `kat0-pipeline-store` uses `rusqlite` `0.41` (bundling SQLite `>= 3.54.0` via `libsqlite3-sys >= 0.39.0`, mitigating `RUSTSEC-2026-0459` / `CVE-2026-119375`).
- `.github/workflows/release.yml`: configured `CC_aarch64_unknown_linux_gnu` alongside the Linux `aarch64` cross-linker so bundled SQLite cross-compiles cleanly for release binaries.

## [0.5.0] - 2026-11-29

### Added

- `kat0-pipeline-protocol`:
  - Etapa 3 security and resource quotas in `limits.rs`: `MAX_WORKFLOW_INCLUDE_DEPTH`, `MAX_WORKFLOW_INPUTS`, `MAX_WORKFLOW_SECRETS`, `MAX_ADAPTER_CAPABILITIES`, `MAX_ARTIFACTS_PER_JOB`, `MAX_ARTIFACTS_PER_RUN`, `MAX_ARTIFACT_NAME_BYTES`, `MAX_ARTIFACT_BYTES`, and `MAX_RUN_ARTIFACTS_BYTES`.
- `kat0-pipeline-engine`:
  - Step adapter domain contracts (`StepAdapter`, `AdapterManifest`, `AdapterInputSchema`, `AdapterInputType`, `AdapterCapability`, `ExternalAdapterConfig`, `AdapterRequest`/`AdapterResponse` JSON-line RPC envelopes, and built-in manifests for `exec`, `ndjson`, and `http`).
  - Reusable workflow composition (`resolve_workflow`, `WorkflowSource`, `MemoryWorkflowSource`, `WorkflowInputSpec`, `WorkflowOutputSpec`, `WorkflowLockfile`, `WorkflowLockEntry`, `normalize_workflow_ref`, `interpolate_inputs`) with typed inputs, explicit secret passing (zero implicit inheritance), static job ID prefixing, downstream `needs` rewriting, cycle/depth checks (`<= 8`), and SHA-256 lockfile verification.
  - Content-addressed artifact domain contracts (`ArtifactStore`, `ArtifactDescriptor`, `ArtifactQuota`, `JobArtifactsSpec`, `ArtifactUploadSpec`, `ArtifactDownloadSpec`, `validate_artifact_name`, `validate_safe_rel_path`, `validate_sha256_hex`) and declarative `artifacts.upload`/`download` validation in `WorkflowDoc::compile()`.
- `kat0-pipeline-store` *(new Layer 2 local CAS crate)*:
  - `LocalCasStore` implementing `kat0_pipeline_engine::ArtifactStore` with SHA-256 content addressing (`blobs/<2-hex>/<64-hex>`), atomic staging (`sync_all` + `persist_noclobber`), read-time integrity checks, anti-traversal and anti-symlink workspace `upload_from_workspace`/`download_to_workspace`, per-artifact/per-run quotas, and TTL retention pruning with unreferenced blob GC.
- `kat0-pipeline` CLI (`server`):
  - Built-in runtime adapters (`exec`, `ndjson` over private `EventSocket`, and bounded zero-dependency `http` probe) plus SHA-256-pinned external process adapters with capability allowlists and bounded JSON-line RPC (`server/src/adapters.rs`).
  - Workspace reusable workflow resolution (`FsWorkflowSource`), automatic `.kat0/workflows.lock` or `--lockfile <FILE>` SHA-256 verification, and declarative CAS artifact upload/download handoff via `--artifact-store <DIR>` in `kat0-pipeline exec`.
  - Safe loopback artifact download endpoint `GET /artifacts/{sha256}/{filename}` enforcing `Host`, `Sec-Fetch-Site`, `Content-Disposition: attachment`, `application/octet-stream`, `X-Content-Type-Options: nosniff`, and strict digest/filename validation.
- `kat0-pipeline-playwright`:
  - `PlaywrightAdapter` implementing `kat0_pipeline_engine::StepAdapter` with typed `PlaywrightStepConfig` validation while keeping `kat0-pipeline` core completely independent of `playwright-rs`.
- `fuzz/`:
  - Added `reusable_and_artifacts` libFuzzer target covering reusable workflow resolution, lockfiles, artifact validators, and adapter RPC envelopes.

### Changed

- `xtask` and GitHub Actions (`ci.yml`, `release.yml`) now lint, rustdoc, test (Linux, Windows, and MSRV `1.88`), and package `kat0-pipeline-store` alongside the other publishable crates.

## [0.4.0] - 2026-11-29

### Added

- `kat0-pipeline-protocol`:
  - Optional wire-compatible matrix metadata on `Job` (`matrix_group`, `matrix_values`) with bounded validation in `Definition::validate()`.
  - `SkipReason::ShardExcluded` (`"shard excluded"`) and propagation of `JobFinished(Skipped)` reason to pending child cases/steps in `RunState`.
  - `Snapshot::from_parts_with_attachments(...)` for constructing validated snapshots preserving evidence attachments.
  - Protocol bounds in `limits.rs`: `MAX_MATRIX_AXES`, `MAX_MATRIX_VALUES_PER_AXIS`, `MAX_MATRIX_COMBINATIONS`, `MAX_MATRIX_KEY_BYTES`, `MAX_MATRIX_VALUE_BYTES`, `MAX_SHARDS`, and `MAX_MERGE_SNAPSHOTS`.
- `kat0-pipeline-engine`:
  - Deterministic matrix expansion (`MatrixSpec`, `ExpandedMatrixEntry`, `interpolate_matrix`) with `axes`, `include`, `exclude`, group-scoped `max_parallel` and `fail_fast`, collision-safe ASCII job IDs, `matrix.<key>` expression support in `Condition`/`EvalContext`, and automatic downstream `needs` fan-in rewriting in `WorkflowDoc::compile()`.
  - Deterministic sharding (`ShardSpec`, `ShardStrategy::{RoundRobin, ConsistentHash, DurationWeighted}`, `assign_shard`, `durations_from_snapshot`) backed by zero-dependency RFC 6234 SHA-256 (`sha256::digest`).
  - Failed-task rerun planning (`RerunSelection`, `compute_rerun_plan`, `compute_rerun_plan_for_dag`) selecting `Failed`/`Cancelled` items plus minimal transitive `needs` closure and `always()` cleanup jobs.
  - Deterministic sharded snapshot merging (`merge_snapshots`) validating topology compatibility, aggregating executed rows/attachments/spans, and verifying v2 protocol invariants.
- `kat0-pipeline-reporter`:
  - Browser-agnostic scoped fixture registry (`fixtures::{Fixture, FixtureRegistry, FixturePlan, FixtureScope::{Run, Worker, Job, Case}, FixtureContext, FixtureScopeGuard}`) with topological dependency resolution, scope-hierarchy validation, and guaranteed LIFO asynchronous teardown (including mid-setup rollback).
  - `PipelineHarness::matrix_job(...)` and CLI/env support for `--shard` (`KAT0_PIPELINE_SHARD`), `--shard-strategy`, `--shard-timings`, and `--rerun-failed` (`KAT0_PIPELINE_SELECTION_FILE`).
- `kat0-pipeline-playwright`:
  - Composable optional `Fixture` wrappers over native `playwright-rs` primitives (`BrowserKind`, `BrowserFixture`, `BrowserHandle`, `StorageStateFixture`, `ContextFixture`, `PageFixture`, `TraceOnFailureConfig`, and `with_trace_on_failure` guaranteeing `tracing().stop()` before `context.close()`).
- `kat0-pipeline` CLI (`server`):
  - New `kat0-pipeline merge <SNAPSHOT_1> [<SNAPSHOT_2> ...] [--output-dir <DIR> | --report-dir <DIR>] [--junit <FILE>] [--no-html]` subcommand.
  - Added `--shard`, `--shard-strategy`, `--shard-timings`, and `--rerun-failed` to `kat0-pipeline exec`, and `--shard` + `--rerun-failed` environment propagation to `kat0-pipeline run`.
- `kat0-pipeline-client`:
  - Accessible collapsible `.matrix-group` containers in the DAG graph view (with dynamic SVG edge anchoring when collapsed/expanded) and `.matrix-tag` axis badges in job details.

### Changed

- `kat0-pipeline` CLI (`server`): removed duplicated `server/src/sha256.rs` module and reused `kat0_pipeline_engine::sha256::digest` for CSP script hashing.

## [0.3.1] - 2026-11-28

### Fixed

- `kat0-pipeline` CLI (`exec` on Windows):
  - Store per-job `KAT0_PIPELINE_OUTPUT` files inside a private temporary directory instead of holding an open `NamedTempFile` handle in the parent process, preventing Windows file-sharing violations when child shells append outputs.
  - Invoke `cmd /C` using `std::os::windows::process::CommandExt::raw_arg` (safe, zero `unsafe`) so embedded quotes in workflow shell commands are not escaped with backslashes.

## [0.3.0] - 2026-11-28

### Added

- `kat0-pipeline-protocol`:
  - Bounded retry metadata (`AttemptRecord`, `Row::{attempt, attempts, current_attempt, retry_count, is_flaky, running, completed, skipped}`), structured skip reasons (`SkipReason::{ConditionFalse, DependencyFailed, FailFast, Filtered}`), and flaky/retry counters (`RunSummary::{cases_flaky, retries_total}`) with full wire backward compatibility for v2 snapshots and NDJSON v3 streams.
  - `RunState` retry transitions (`Failed -> Running` with strictly sequential `attempt` up to `MAX_RETRIES_PER_ITEM`), pruning superseded failures when retries pass while preserving archived failed attempts in `Row.attempts` and enforcing monotonic spans in `v2::validate_snapshot`.
  - Protocol bounds in `limits.rs`: `MAX_RETRIES_PER_ITEM`, `MAX_EXPR_BYTES`, `MAX_EXPR_AST_DEPTH`, `MAX_JOB_OUTPUTS`, `MAX_OUTPUT_VALUE_BYTES`, and `MAX_WORKFLOW_BYTES`.
  - Derived `PartialOrd`, `Ord`, and `Hash` on `FailureKind` and `SkipReason`.
- `kat0-pipeline-engine` *(new Layer 1 pure-domain crate)*:
  - Deterministic, I/O-free DAG planner and scheduler state machine (`DagPlan::compile`, Kahn's cycle detection, automatic longest-path topological column layout, `DagScheduler` with worker concurrency, fail-fast, job outputs, and `always()` cleanup semantics).
  - Safe, total, bounded conditional expression parser and evaluator (`Condition`, `EvalContext`) supporting `success()`, `failure()`, `always()`, `cancelled()`, `needs.<id>.result`, `needs.<id>.outputs.<key>`, `env.<KEY>`, `vars.<KEY>`, `&&`, `||`, `!`, `==`, and `!=`.
  - Deterministic retry policies (`RetryPolicy`, `BackoffStrategy::{Fixed, Exponential}`, deterministic jitter, `FailureKind` filtering, and run-wide `RetryBudget`).
  - Declarative workflow compiler (`WorkflowDoc::parse_toml` as primary format + `WorkflowDoc::parse_json` as secondary format, strict `deny_unknown_fields`, safe relative `working_dir` validation, and `run` / direct `command` argv steps).
- `kat0-pipeline-reporter`:
  - Automatic retry helpers (`execute::retry`, `Reporter::{job_attempt, job_with_retry, case_with_retry, step_with_retry}`, `JobReporter::{step_with_retry, with_case_retry}`, `CaseReporter::step_with_retry`) and structured skip methods (`skip_job_with_reason`, `skip_case_with_reason`, `skip_step_with_reason`).
  - Upgraded `PipelineHarness` backed by `kat0-pipeline-engine` supporting inter-job DAG dependencies (`needs`/`needs_all`), stage hints, declarative (`when`) and Rust closure (`when_fn`) conditions, job/case retry policies (`retries`, `case_retries`, `case_with_retry`, `default_case_retries`, `retry_budget`), workflow `var`, and CLI `--retries <N>`.
- `kat0-pipeline` CLI (`server`):
  - New `kat0-pipeline exec [OPTIONS] <WORKFLOW_FILE>` subcommand executing declarative TOML or JSON workflow DAGs with dependencies, conditional expressions, `KAT0_PIPELINE_OUTPUT` inter-job outputs, job/step retries, process-group isolation, live terminal/browser SSE presentation, standalone offline HTML, and JUnit XML export.
  - Live terminal rendering of retry attempts, `(flaky, attempt N)` indicators, structured `skipped (<reason>)` labels, and flaky counts in run summaries.
  - JUnit XML 1.0 `<flakyFailure>` elements for passed-after-retry items, `<rerunFailure>` elements for failed-after-retry items, and `<skipped message="..."/>` for structured skip reasons.
- `kat0-pipeline-client`:
  - Accessible WCAG 2.2 AA `Flaky` badges, retry attempt history lists in job/case/step details, run-level flaky summary pill, and structured skip reason labels in live and offline reports.
- `fuzz/`:
  - Added `expr_and_workflow` libFuzzer target covering `Condition::parse`, `WorkflowDoc::parse_toml`, `WorkflowDoc::parse_json`, and `compile()`.

### Changed

- `kat0-pipeline-protocol`: `Event::{JobStarted, CaseStarted, StepStarted}` gained optional `attempt` and `Event::{JobFinished, CaseFinished, StepFinished}` gained optional `reason` (and `kind` on `JobFinished`); all new wire fields default cleanly on decode for backward compatibility with existing v2/v3 producers.
- `xtask` and GitHub Actions (`ci.yml`, `release.yml`) now lint, rustdoc, test (including MSRV `1.88`), and package `kat0-pipeline-engine` alongside the existing publishable crates.

## [0.2.1] - 2026-11-28

### Added

- `kat0-pipeline-reporter`:
  - Lazy `#[inline(never)]` helpers `box_case_with` and `box_value_with` (re-exported at the crate root) so large imperative `match` dispatches outside `PipelineHarness` construct futures inside an isolated stack frame instead of accumulating state on the caller's debug stack.

### Changed

- `kat0-pipeline` CLI:
  - `--ui terminal` now automatically switches to plain, untruncated output without `\r` `running` redraws or ANSI escapes when `TERM=dumb` or `CI` is set to a truthy value (in addition to non-TTY stdout), keeping captured CI/PTY logs clean.

## [0.2.0] - 2026-11-28

### Added

- `kat0-pipeline-protocol`:
  - `RunSummary` (`Snapshot::summary()`) emitted and verified at the root of v2 `snapshot.json` documents (retrocompatible with earlier v2 snapshots omitting `summary` or `cases_cancelled`), separating executed test cases (`cases_passed`, `cases_failed`, `cases_skipped`, `cases_cancelled`) from skipped empty test jobs.
  - `Status::Cancelled`, `TerminalStatus::Cancelled`, `RunOutcome::Cancelled`, and `RunState::finalize_cancelled(...)`.
  - Bounded evidence metadata (`Attachment`, `AttachmentRecord`, `Event::AttachmentAdded`, `Snapshot::attachments_for(...)`) with strict MIME allowlist, relative POSIX path validation, and quotas (`MAX_ATTACHMENTS_PER_ITEM`, `MAX_TOTAL_ATTACHMENTS`, `MAX_ATTACHMENT_PATH_BYTES`, `MAX_ATTACHMENT_MIME_BYTES`).
- `kat0-pipeline-reporter`:
  - Scoped `JobReporter` and `CaseReporter` handles via additive `Reporter::with_job`, `Reporter::with_case`, and `JobReporter::with_case` with integrated `step_within(...)` and `with_default_timeout(...)`.
  - Concise `TypedFailure::{assertion, timeout, startup, execution}` constructors and `.boxed()`.
  - Orchestrator-aware `SnapshotSink` (`SnapshotFile::for_reporter`) avoiding duplicate `snapshot.json` files when `reporter.is_orchestrated()` is `true`.
  - Centralized secret redaction via `Reporter::builder(...).redact_secret(...).with_redactor(...)`, `Redactor`, and `redact_common_credentials`.
  - Fail-fast support (`FAIL_FAST_ENV`, `Reporter::{fail_fast, has_failed, should_stop}`) and `Reporter::finish_cancelled()`.
  - Optional domain-agnostic `PipelineHarness` with `#[inline(never)]` `box_case` dispatch (preventing debug stack overflows on large async suites), guaranteed `cleanup`, `--filter`/`--list`/`--fail-fast`/`--workers`, and bounded parallel job execution.
  - Generic `execute::with_cleanup<R, T>` and `execute::combine_value`.
- `kat0-pipeline` CLI:
  - Flat `--output-dir <DIR>` (mutually exclusive with `--report-dir`) rejecting non-empty directories upfront and publishing atomically with `persist_noclobber`.
  - Separate case vs skipped empty job summaries (`42 cases passed, 0 failed (1 job skipped)`).
  - Enhanced `--ui terminal` readability: untruncated job titles in non-TTY/CI logs, live active step display with smart TTY budget preservation, and `--verbose` step lines.
  - Graceful `SIGINT`/`SIGTERM` cancellation via safe `rustix::process` + Unix `process_group(0)` with `--shutdown-grace-ms` (default 15 000 ms) draining `Cleanup` events before escalating to process-group `SIGKILL`.
  - `--fail-fast` propagating `KAT0_PIPELINE_FAIL_FAST=1`.
  - Zero-dependency JUnit XML 1.0 exporter via `kat0-pipeline export --junit <FILE> <SNAPSHOT_JSON>` and `kat0-pipeline run --junit <FILE>` (with upfront target validation before spawning the child command and accurate failure counts for `Status::Cancelled`).
- `kat0-pipeline-playwright`:
  - Generic `with_context<T>` and `with_page<T>` returning `RunResult<T>`.
  - `FirefoxSession::pinned_executable(revision)` validating revision format, `PLAYWRIGHT_BROWSERS_PATH`/platform cache resolution, and executable permissions with `FailureKind::Startup`.
- `kat0-pipeline-client`:
  - Visual `Cancelled` status badge/icon and offline CSP-compliant evidence attachment rendering in job/case/step details.
- `fuzz/`:
  - Isolated `cargo-fuzz` package (excluded from the root Cargo workspace) with targets and initial seed corpora for `v2_decode`, `v3_stream`, and `attachment_validator`.

### Changed

- `kat0-pipeline` HTTP loopback CSP now pins the embedded module loader script with a zero-dependency SHA-256 digest (`script-src 'sha256-...' data: 'wasm-unsafe-eval'`), removing `script-src 'unsafe-inline'` and scoping inline styles to `style-src-attr 'unsafe-inline'` with `style-src-elem data:`.
- `kat0-pipeline-client` light-mode `--pass` and passed icon tokens unified on `#0f7a42` (`>= 5.0:1` WCAG 2.2 AA contrast on surface, background, and hover), `#timeline` detail titles upgraded to `<h3>` under `<h2>Job details</h2>`, and direct map/slice indexing in `graph.rs` replaced with fallible `.get(...)` lookups.
- `kat0-pipeline import` now reports `Status::Cancelled` v2 snapshots as unsuccessful runs (matching `kat0-pipeline run`).
- GitHub Actions `release.yml` now runs `cargo-deny`, shared fixture parity, and `< 10 MiB` `.crate` size checks; `ci.yml` also runs MSRV, panel reproducibility, and Firefox E2E jobs on `push` to `main`.

## [0.1.0] - 2026-11-26

### Added

- Initial standalone workspace release of `kat0-pipeline` under `AGPL-3.0-only`:
  - `kat0-pipeline-protocol`: I/O-free pipeline model (`Job -> Case -> Step`), `PipelineBuilder`, v2 snapshot codec with validated `Snapshot::from_parts(...)`, `O(1)` NDJSON v3 event reducer, and structural DoS quotas (`MAX_COLUMNS`, `MAX_JOBS`, `MAX_CASES_PER_JOB`, `MAX_STEPS_PER_CONTAINER`, `MAX_TOTAL_CASES`, `MAX_TOTAL_STEPS`, `MAX_RECORDED_FAILURES`).
  - `kat0-pipeline-reporter`: async clonable `Send + Sync` NDJSON v3 reporter over local IPC (Unix domain sockets and local-only Windows Named Pipes) with a decoupled background wire writer, RAII cancellation safety for `job`/`case`/`step`, atomic snapshot persistence, and execution combinators.
  - `kat0-pipeline-playwright`: optional `playwright-rs` error classification and Firefox/context/page lifecycle adapter.
  - `kat0-pipeline`: standalone binary-only CLI (`run`, `sample`, `import`, `serve`) with live terminal and browser SSE presenters (pre-serialized `PublishedSnapshot` broadcast and shared file poller), hardened loopback HTTP/IPC security (strict `Host` validation, `Sec-Fetch-Site` check, CSP/security headers, Unix `peer_cred()` UID checks, `MAX_IPC_CONNECTIONS = 32`, strict loopback URL validation for browser launch), and embedded offline WASM report panel.
  - `xtask`: reproducible embedded panel asset build, SHA-256 verification, shared NDJSON v3 fixture parity checks, and local pre-push CI runner.
- Workspace-wide `[workspace.lints]` policy (`unsafe_code = "forbid"`, `clippy::{dbg_macro, todo, unimplemented} = "deny"`), `deny.toml` supply-chain and license auditing, and automatic GitHub Actions CI (Linux, Windows Named Pipes, MSRV `1.88`/`1.95`, panel reproducibility, Playwright Firefox E2E).
- Automated multi-platform GitHub Releases (Linux `x86_64`/`aarch64`, macOS `aarch64`/`x86_64`, Windows `x86_64`) with `LICENSE`, `SHA256SUMS.txt`, and `cargo-binstall` metadata.
