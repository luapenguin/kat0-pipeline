# Fuzzing `kat0-pipeline`

Isolated `cargo-fuzz` workspace (excluded from the root Cargo workspace so `cargo test --locked`, `cargo deny --locked check`, MSRV `1.89`/`1.95`, and `cargo package` remain unaffected).

## Targets (9)

- `v2_decode`: fuzzes `kat0_pipeline_protocol::v2::decode`, `schema_version`, `validate_snapshot`, `summary`, `active_label`, and `encode`/`decode` round-trips.
- `v3_stream`: fuzzes `kat0_pipeline_protocol::v3::decode_line`, `encode_line`, `RunState::start`, `RunState::apply`, and `finalize_aborted`, asserting `validate_snapshot` after every accepted transition.
- `attachment_validator`: fuzzes `validate_attachment`, `validate_title`, and `validate_label`, asserting MIME allowlist and relative POSIX path safety invariants on every accepted input.
- `expr_and_workflow`: fuzzes `Condition`, `WorkflowDoc` (TOML/JSON), `ShardSpec`, `DynamicMatrixPayload`, and `RerunSelection`.
- `reusable_and_artifacts`: fuzzes reusable workflow resolution, lockfile validation, artifact paths, and adapter manifests/RPC payloads.
- `flaky_and_vault`: fuzzes flaky history scoring and encrypted vault parsing/redaction.
- `ingest_and_ci_export`: fuzzes external report ingestion (`nextest`, JUnit XML, `pytest`, Vitest/Jest), `glob_matches`, `compute_impact_selection`, and deterministic `export_ci_yaml`.
- `sandbox_spec`: fuzzes `[sandbox]` profile parsing, digest validation, and invocation plan generation.
- `diagnostics_and_portability`: fuzzes `DiagnosticHint`, `PreflightSummary`, `validate_output_entry`, `check_portability`, and secret redaction invariants.

## Running locally

Requires a Rust nightly toolchain and [`cargo-fuzz`](https://rust-fuzz.github.io/book/cargo-fuzz.html):

```sh
cargo install cargo-fuzz --locked
rustup toolchain install nightly --profile minimal

cargo +nightly fuzz run v2_decode -- -max_total_time=60
cargo +nightly fuzz run v3_stream -- -max_total_time=60
cargo +nightly fuzz run attachment_validator -- -max_total_time=60
```

Convert any discovered crash input under `fuzz/artifacts/` into a permanent regression unit test in the corresponding workspace crate.
