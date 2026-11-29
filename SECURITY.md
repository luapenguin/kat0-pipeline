# Security Policy

## Supported Versions

Security fixes are provided for the latest release on the active minor series:

| Version | Supported |
| --- | --- |
| `0.4.x` | Yes |
| `0.3.x` | No |
| `0.2.x` | No |
| `0.1.x` | No |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, open a private report via **GitHub Security Advisories** in this repository (`Security` → `Report a vulnerability` at <https://github.com/luapenguin/kat0-pipeline/security/advisories/new>).

When reporting an issue, please include:
- The affected crate(s) and version (`kat0-pipeline`, `kat0-pipeline-protocol`, `kat0-pipeline-engine`, `kat0-pipeline-reporter`, or `kat0-pipeline-playwright`).
- Minimal steps to reproduce (or a sample NDJSON v3 / JSON v2 input).
- Expected vs. observed behavior and estimated impact.

You can expect an initial acknowledgement within 5 business days. Once confirmed, a fix and release notes will be coordinated before public disclosure.

## Security Model & Hardening Invariants

`kat0-pipeline` is designed for local development and CI environments and enforces the following invariants across its crates:

- **Memory safety:** Every workspace crate enforces `#![forbid(unsafe_code)]` (also enforced workspace-wide via `[workspace.lints]`).
- **Private local IPC channel:** `kat0-pipeline run` binds a private `0700` Unix domain socket with peer UID verification (`peer_cred()`) on Unix, or a local-only Named Pipe (`first_pipe_instance(true)`, `reject_remote_clients(true)`) with a randomized per-run name on Windows (note: on multi-user Windows hosts the pipe relies on default local pipe permissions without an explicit per-SID DACL), passes the endpoint via `KAT0_PIPELINE_EVENTS_SOCK`, caps concurrent IPC clients (`MAX_IPC_CONNECTIONS = 32`), closes misbehaving/oversized streams immediately, and cleans up on shutdown.
- **Hardened loopback-only HTTP/SSE:** The live browser viewer binds exclusively to `127.0.0.1` on an ephemeral port, enforces strict `Host` header validation against the bound address (mitigating DNS rebinding), rejects non-`same-origin`/`none` `Sec-Fetch-Site` reads (including `cross-site` and `same-site`) on `/events` and `/snapshot`, attaches security headers (`Content-Security-Policy` pinning the inline loader script via `'sha256-<digest>'` without `script-src 'unsafe-inline'` and scoping inline styles to `style-src-attr 'unsafe-inline'` with `style-src-elem data:`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`), caps concurrent SSE subscribers (`MAX_CLIENTS`), and terminates streams cleanly on completion or shutdown (`204 No Content`).
- **Bounded wire payloads and structural quotas:** All v1, v2, NDJSON v3, conditional expression, and declarative TOML/JSON workflow inputs enforce strict payload size limits, structural quotas (`MAX_COLUMNS`, `MAX_JOBS`, `MAX_CASES_PER_JOB`, `MAX_STEPS_PER_CONTAINER`, `MAX_TOTAL_CASES`, `MAX_TOTAL_STEPS`, `MAX_RECORDED_FAILURES`, `MAX_ATTACHMENTS_PER_ITEM`, `MAX_TOTAL_ATTACHMENTS`, `MAX_RETRIES_PER_ITEM`, `MAX_EXPR_BYTES`, `MAX_EXPR_AST_DEPTH`, `MAX_JOB_OUTPUTS`, `MAX_OUTPUT_VALUE_BYTES`, `MAX_WORKFLOW_BYTES`, `MAX_MATRIX_AXES`, `MAX_MATRIX_VALUES_PER_AXIS`, `MAX_MATRIX_COMBINATIONS`, `MAX_MATRIX_KEY_BYTES`, `MAX_MATRIX_VALUE_BYTES`, `MAX_SHARDS`, `MAX_MERGE_SNAPSHOTS` in `protocol/src/limits.rs`), allowlisted attachment MIME types (excluding HTML/SVG/JS), strict relative POSIX attachment and `working_dir` paths (rejecting traversal and URL schemes), total non-Turing-complete condition evaluation (no `eval`), and bounded line reads to prevent unbounded allocations.
- **Centralized secret redaction:** `kat0-pipeline-reporter` provides `Reporter::builder(...).redact_secret(...).with_redactor(...)` with opaque `Debug` formatting, longest-first masking, and `RedactedError` wrapping so registered credentials, URL userinfo, or bearer tokens do not leak through returned errors, NDJSON events, `snapshot.json`, JUnit XML, or HTML reports.
- **Safe HTML embedding & browser launch:** Snapshot JSON embedded inside `<script id="run-data" type="application/json">` escapes `<` to `\u003c` so untrusted strings cannot break out of the script element, JUnit XML exports escape all XML 1.0 special characters and strip illegal control characters, and automatic browser launching validates a strict `http://127.0.0.1:<port>/` format before invoking OS openers.
- **Atomic report publication & safe cancellation:** Offline HTML reports, `snapshot.json`, and JUnit XML exports are staged in the destination directory, flushed, and published with `persist_noclobber` (`--output-dir` rejects non-empty directories and `--junit` rejects existing targets upfront before spawning the child command). Graceful cancellation (`SIGINT`/`SIGTERM`) isolates Unix child processes with `process_group(0)` and delivers signals via safe `rustix::process` without `unsafe`.
- **Offline self-contained reports:** Generated HTML reports embed all CSS, JS, and WASM as `data:` URLs and make zero external network requests.
