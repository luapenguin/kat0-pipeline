# Security Policy

## Supported Versions

Security fixes are provided for the latest release on the active minor series:

| Version | Supported |
| --- | --- |
| `0.12.x` | Yes |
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
- The affected crate(s) and version (`kat0-pipeline`, `kat0-pipeline-daemon`, `kat0-pipeline-hub`, `kat0-pipeline-agent`, `kat0-pipeline-protocol`, `kat0-pipeline-engine`, `kat0-pipeline-reporter`, `kat0-pipeline-store`, or `kat0-pipeline-playwright`).
- Minimal steps to reproduce (or a sample NDJSON v3 / JSON v2 input).
- Expected vs. observed behavior and estimated impact.

You can expect an initial acknowledgement within 5 business days. Once confirmed, a fix and release notes will be coordinated before public disclosure.

## Security Model & Hardening Invariants

`kat0-pipeline` is designed for local development and CI environments and enforces the following invariants across its crates:

- **Memory safety:** Every workspace crate enforces `#![forbid(unsafe_code)]` (also enforced workspace-wide via `[workspace.lints]`).
- **Private local IPC channel:** `kat0-pipeline run` binds a private `0700` Unix domain socket with peer UID verification (`peer_cred()`) on Unix, or a local-only Named Pipe (`first_pipe_instance(true)`, `reject_remote_clients(true)`) with a randomized per-run name on Windows (note: on multi-user Windows hosts the pipe relies on default local pipe permissions without an explicit per-SID DACL), passes the endpoint via `KAT0_PIPELINE_EVENTS_SOCK`, caps concurrent IPC clients (`MAX_IPC_CONNECTIONS = 32`), closes misbehaving/oversized streams immediately, and cleans up on shutdown.
- **Hardened loopback-only HTTP/SSE:** The live browser viewer binds exclusively to `127.0.0.1` on an ephemeral port, enforces strict `Host` header validation against the bound address (mitigating DNS rebinding), rejects non-`same-origin`/`none` `Sec-Fetch-Site` reads (including `cross-site` and `same-site`) on `/events`, `/snapshot`, and `/artifacts/{sha256}/{filename}`, attaches security headers (`Content-Security-Policy` pinning the inline loader script via `'sha256-<digest>'` without `script-src 'unsafe-inline'` and scoping inline styles to `style-src-attr 'unsafe-inline'` with `style-src-elem data:`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`), serves artifacts exclusively as `application/octet-stream` with `Content-Disposition: attachment`, caps concurrent SSE subscribers (`MAX_CLIENTS`), and terminates streams cleanly on completion or shutdown (`204 No Content`).
- **Bounded wire payloads and structural quotas:** All v1, v2, NDJSON v3, conditional expression, reusable workflow, adapter RPC, and declarative TOML/JSON workflow inputs enforce strict payload size limits, structural quotas (`MAX_COLUMNS`, `MAX_JOBS`, `MAX_CASES_PER_JOB`, `MAX_STEPS_PER_CONTAINER`, `MAX_TOTAL_CASES`, `MAX_TOTAL_STEPS`, `MAX_RECORDED_FAILURES`, `MAX_ATTACHMENTS_PER_ITEM`, `MAX_TOTAL_ATTACHMENTS`, `MAX_RETRIES_PER_ITEM`, `MAX_EXPR_BYTES`, `MAX_EXPR_AST_DEPTH`, `MAX_JOB_OUTPUTS`, `MAX_OUTPUT_VALUE_BYTES`, `MAX_WORKFLOW_BYTES`, `MAX_MATRIX_AXES`, `MAX_MATRIX_VALUES_PER_AXIS`, `MAX_MATRIX_COMBINATIONS`, `MAX_MATRIX_KEY_BYTES`, `MAX_MATRIX_VALUE_BYTES`, `MAX_SHARDS`, `MAX_MERGE_SNAPSHOTS`, `MAX_WORKFLOW_INCLUDE_DEPTH`, `MAX_WORKFLOW_INPUTS`, `MAX_WORKFLOW_SECRETS`, `MAX_ADAPTER_CAPABILITIES`, `MAX_ARTIFACTS_PER_JOB`, `MAX_ARTIFACTS_PER_RUN`, `MAX_ARTIFACT_NAME_BYTES`, `MAX_ARTIFACT_BYTES`, `MAX_RUN_ARTIFACTS_BYTES` in `protocol/src/limits.rs`), allowlisted attachment MIME types (excluding HTML/SVG/JS), strict relative POSIX paths (rejecting traversal, symlinks, and URL schemes), total non-Turing-complete condition evaluation (no `eval`), and bounded line reads to prevent unbounded allocations.
- **Pinned external adapters, reusable lockfiles, and CAS integrity:** External process adapters require an explicit workspace-relative path (no symlinks) and a mandatory 64-hex SHA-256 digest verified on disk prior to execution, plus an explicit capability allowlist and bounded JSON-line RPC (`<= 256 KiB`). Reusable workflows (`uses = "./..."`) prohibit implicit secret inheritance, enforce acyclicity and `MAX_WORKFLOW_INCLUDE_DEPTH = 8`, reject symlinks/escapes outside the workspace, and verify SHA-256 digests when `.kat0/workflows.lock` or `--lockfile` is active. `kat0-pipeline-store` content-addresses blobs by SHA-256, verifies integrity on every read, refuses symlink traversal or clobbering, and enforces per-artifact/per-run quotas and TTL pruning.
- **Centralized secret management & automatic redaction:** `kat0-pipeline-engine` defines zeroizing `SecretString` (opaque `Debug`/`Display`), `SecretProvider`, least-privilege `resolve_job_secrets`, and `SecretRedactor`. `kat0-pipeline-store` implements `EnvAllowlistProvider` (explicit allowlist only) and `EncryptedVaultProvider` (PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305 AEAD, atomic `0600` files, symlink rejection). During `exec`, only secrets explicitly declared by each job are resolved, registered in the run-wide redactor (scrubbing piped `stdout`/`stderr`, `KAT0_PIPELINE_OUTPUT`, JUnit XML, HTML, and error strings), and recorded in SQLite `secret_audit` by *name and provider only* (never values). `kat0-pipeline-reporter` additionally provides `Reporter::builder(...).redact_secret(...).redact_secret_string(...).with_redactor(...)` with `RedactedError` wrapping.
- **Hardened local SQLite history:** `HistoryStore` uses embedded SQLite in WAL mode with `0700`/`0600` Unix permissions, versioned schema migrations (`v1` runs/cases/audit, `v2` cron watermarks & webhook anti-replay), and strictly parameterized queries (`MAX_HISTORY_QUERY_LIMIT = 500`, `MAX_FLAKY_WINDOW = 200`); stateless/ephemeral execution remains the default unless `--history-db` is explicitly enabled.
- **Opt-in cron & webhook daemon isolation (`kat0-pipeline-daemon`):** Persistent network webhook ingestion lives exclusively in the opt-in `kat0-pipeline-daemon` crate so the core `kat0-pipeline` CLI remains strictly loopback-only (`127.0.0.1`) with zero external ingestion endpoints. Webhook routes fail closed (`403 Forbidden`) when no verification secret is configured, verify GitHub (`X-Hub-Signature-256`), GitLab (`X-Gitlab-Token`), and Generic (`X-Kat0-Timestamp` + `X-Kat0-Signature-256`) credentials in constant time (`ct_eq`), reject replayed delivery IDs (`409 Conflict`, SQLite-persisted TTL) and stale timestamps, enforce `DefaultBodyLimit` (`256 KiB`, `413`), per-source rate limiting (`429`), bounded queue backpressure (`MAX_QUEUED_RUNS = 64`, `503`), linear-time non-backtracking glob matching (ReDoS-resistant), private `0600` `--event-file` handoffs (avoiding command-line leakage), and graceful shutdown draining.
- **Opt-in distributed control plane & outbound agents (`kat0-pipeline-hub` + `kat0-pipeline-agent`):** Distributed execution uses pure-Rust TLS 1.3 / mTLS (`rustls` + `ring`, `#![forbid(unsafe_code)]`, zero OpenSSL), mandatory client certificate verification (`WebPkiClientVerifier`) when `--tls-client-ca` is supplied, constant-time bearer/registration token verification, ephemeral 256-bit CSPRNG `lease_token`s scoped strictly to `(run_id, job_id, lease_id)` (restricting artifact reads solely to upstream `needs` SHA-256 digests and preventing cross-job event spoofing), least-privilege per-job secret delivery with agent-side redaction, outbound-only agents with zero inbound listening sockets, and isolated `0700` ephemeral workspaces with Unix process groups.
- **Safe HTML embedding & browser launch:** Snapshot JSON embedded inside `<script id="run-data" type="application/json">` escapes `<` to `\u003c` so untrusted strings cannot break out of the script element, JUnit XML exports escape all XML 1.0 special characters and strip illegal control characters, and automatic browser launching validates a strict `http://127.0.0.1:<port>/` format before invoking OS openers.
- **Atomic report publication & safe cancellation:** Offline HTML reports, `snapshot.json`, and JUnit XML exports are staged in the destination directory, flushed, and published with `persist_noclobber` (`--output-dir` rejects non-empty directories and `--junit` rejects existing targets upfront before spawning the child command). Graceful cancellation (`SIGINT`/`SIGTERM`) isolates Unix child processes with `process_group(0)` and delivers signals via safe `rustix::process` without `unsafe`.
- **Offline self-contained reports:** Generated HTML reports embed all CSS, JS, and WASM as `data:` URLs and make zero external network requests.
