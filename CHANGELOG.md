# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
