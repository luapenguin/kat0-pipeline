# Release Platform Adoption Guide (`kat0-pipeline`)

This guide shows how to adopt `kat0-pipeline`'s declarative, provider-independent release pipeline in any Rust or multi-target repository, with parity between local runs (`kat0-pipeline exec release.toml`) and CI (GitHub Actions and GitLab CI).

---

## 1. Repository Layout

Keep the release graph declarative in TOML so local dry runs and CI execute the exact same sub-workflows:

```text
release.toml                                 # Local DAG (verify -> build -> gate, zero secrets) + [ci.release]
workflows/
  release-verify.toml                        # Lint, unit tests, cargo deny, panel/artifact checks
  release-build.toml                         # Cross-platform build + archive packaging + .sha256 sidecars
  release-gate.toml                          # Checksums, changelog, asset verification + merged snapshot
  release-publish-crates.toml                # Optional crates.io publisher (OIDC or CARGO_REGISTRY_TOKEN)
  github/
    release-publish-draft.toml               # Idempotent GitHub Draft Release + SHA-256 round-trip verify
    release-promote.toml                     # Verifies draft assets (and crates.io if enabled) + promotes
  gitlab/
    release-publish.toml                     # Uploads to GitLab Generic Package Registry + verifies + glab release
.kat0/
  workflows.lock                             # Optional SHA-256 lockfile for reusable sub-workflows
```

> **Local safety invariant:** `release.toml` only composes `verify -> build -> gate`. It declares **zero secrets** and never executes publication jobs when run locally (`kat0-pipeline exec release.toml`).

---

## 2. Configuring `[ci.release]` and Composable Channels

Every publication channel is controlled independently under `[ci.release]` in `release.toml`:

```toml
schema_version = 1
title = "Release Pipeline"
description = "Local dry-run and declarative CI release source of truth."

[ci.release]
tag_pattern = "v*"
environment = "release"
kat0_from = "release"                        # "workspace" (self-hosted) or "release" (third-party repos)
kat0_version = "0.20.1"
kat0_repo = "luapenguin/kat0-pipeline"
publish_github = true                        # Enable GitHub Draft -> Promote jobs
publish_gitlab = false                       # Enable GitLab Generic Package Registry + glab release
publish_crates = true                        # Enable crates.io publishing (independent of GitHub/GitLab)
crates_auth = "oidc"                         # "oidc" (Trusted Publishing) or "token" (CARGO_REGISTRY_TOKEN)
debian_package = "my-tool"                   # Optional .deb build target

[ci.release.kat0_digests]
x86_64-unknown-linux-gnu = "<64-hex-sha256>"
aarch64-apple-darwin = "<64-hex-sha256>"
x86_64-pc-windows-msvc = "<64-hex-sha256>"

[ci.release.workflows]
verify = "workflows/release-verify.toml"
build = "workflows/release-build.toml"
gate = "workflows/release-gate.toml"
publish_draft = "workflows/github/release-publish-draft.toml"
publish_crates = "workflows/release-publish-crates.toml"
promote = "workflows/github/release-promote.toml"
publish_gitlab = "workflows/gitlab/release-publish.toml"

[[ci.release.targets]]
target = "x86_64-unknown-linux-gnu"
runner = "ubuntu-latest"
archive = "tar.gz"
```

### Channel Combinations

| Scenario | `publish_github` | `publish_gitlab` | `publish_crates` | Behavior |
|---|---:|---:|---:|---|
| GitHub Releases only | `true` | `false` | `false` | Runs `publish-draft -> promote`; `promote` skips crates.io index wait. |
| crates.io only (GitHub Actions) | `false` | `false` | `true` | Runs `verify -> build -> gate -> publish-crates` only. |
| GitHub + crates.io | `true` | `false` | `true` | `publish-draft` + `publish-crates` run in parallel; `promote` waits for both and verifies all crates in the sparse index. |
| GitLab Releases only | `false` | `true` | `false` | Uploads archives + `SHA256SUMS.txt` to GitLab Generic Package Registry, verifies SHA-256 round-trip, creates release via `glab`. |
| GitLab + crates.io | `false` | `true` | `true` | Publishes crates first; `publish-gitlab` verifies all crates are published (non-yanked) before creating the public GitLab Release. |

> **Third-party repos (`kat0_from = "release"`):** Always pin `[ci.release.kat0_digests]` for every runner architecture so CI verifies the SHA-256 of the downloaded `kat0-pipeline` binary before running any workflow.

---

## 3. Generating and Drift-Checking CI Wrappers

Generate thin CI wrappers directly from `release.toml` and enforce zero drift in CI:

```bash
# GitHub Actions (.github/workflows/release.yml)
kat0-pipeline export-release --github
kat0-pipeline export-release --github --check

# GitLab CI (.gitlab-ci.release.yml)
kat0-pipeline export-release --gitlab
kat0-pipeline export-release --gitlab --check
```

Pass `--force` when regenerating an existing file cleanly, and wire `--check` into your main CI pipeline (`kat0-pipeline.toml` / `.github/workflows/ci.yml` / `.gitlab-ci.yml`) so `release.toml` and the exported CI file never diverge.

### Required CI Secrets & Environments

- **GitHub Actions:**
  - Protect the `release` environment with deployment branch/tag rules (`v*`).
  - `publish-draft` and `promote` use short-lived `GITHUB_TOKEN` (`contents: write`).
  - `publish-crates` uses either OIDC Trusted Publishing (`id-token: write`, configure the repository/workflow/environment on crates.io) or `secrets.CARGO_REGISTRY_TOKEN` when `crates_auth = "token"`.
- **GitLab CI:**
  - Protect `v*` tags and configure a protected `GITLAB_TOKEN` (with `api` scope, or `CI_JOB_TOKEN` with package/release permissions) in your `release` environment.
  - Ensure `CI_API_V4_URL` (must be `https://`) and `CI_PROJECT_ID` are available (set automatically by GitLab CI).
  - If `publish_crates = true`, provide a masked, protected `CARGO_REGISTRY_TOKEN` only to the `publish-crates` job.

---

## 4. Pinning Sub-Workflows and Managing Local Artifacts

### Sub-Workflow SHA-256 Lockfile (`xtask release lock`)

To pin every reusable release sub-workflow in `.kat0/workflows.lock`:

```bash
# Generate or refresh .kat0/workflows.lock
cargo run --locked -p xtask -- release lock

# Verify zero drift in CI (exits non-zero if any sub-workflow changed)
cargo run --locked -p xtask -- release lock --check
```

`kat0-pipeline exec` and `kat0-pipeline check` automatically verify SHA-256 digests against `.kat0/workflows.lock` whenever the lockfile is present at the workspace root.

### Cleaning Derived Release Artifacts (`xtask release clean`)

```bash
# Remove derived dist/, reports/, and staging files (preserves local-runs/ history)
cargo run --locked -p xtask -- release clean

# Also purge target/kat0-release/local-runs/
cargo run --locked -p xtask -- release clean --runs
```

---

## 5. Workspace-Pinned External Release Adapters (`[adapters.<name>]`)

Projects that want to decouple publication from `xtask` (or integrate a custom publisher for `gh`, `glab`, `cargo`, or internal artifact registries) can register an external Release Adapter in TOML.

`kat0-pipeline` enforces all four security controls before invoking an external adapter:

1. **Workspace confinement:** `path` must be a relative POSIX path inside the workspace with zero `..` segments and zero symlinks.
2. **SHA-256 binary pinning:** The exact on-disk SHA-256 digest of the executable is verified before every spawn (fail-closed on mismatch).
3. **Least-privilege capability allowlist:** Release adapters are restricted to `["exec_process", "network_http", "read_workspace"]` (validated by `validate_release_adapter_capabilities` in `kat0-pipeline-engine`).
4. **Bounded JSON-line RPC (`<= 64 KiB`):** One `AdapterRequest` JSON line on `stdin` and one `AdapterResponse` JSON line on `stdout`.

### Declaring a Release Adapter in a Workflow

```toml
schema_version = 1
title = "Publish via External Release Adapter"

[adapters.release]
path = "tools/kat0-release-adapter"
sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
capabilities = ["exec_process", "network_http", "read_workspace"]

[jobs.publish]
title = "Publish GitLab Release"
stage = "Publish"
timeout_ms = 900000
secrets = ["GITLAB_TOKEN"]
steps = [
  { id = "publish-gitlab", title = "Upload packages and create release", adapter = "release", with = { action = "publish-gitlab", provider = "gitlab" } },
]
```

### Wire Contract (`schema_version = 1`)

- **Request (`stdin`, single JSON line `<= 65536` bytes):**
  ```json
  {"schema_version":1,"adapter":"release","job_id":"publish","step_id":"publish-gitlab","inputs":{"action":"publish-gitlab","provider":"gitlab"},"capabilities":["exec_process","network_http","read_workspace"]}
  ```
- **Response (`stdout`, single JSON line `<= 65536` bytes):**
  ```json
  {"schema_version":1,"status":"passed","outputs":{"action":"publish-gitlab","provider":"gitlab"}}
  ```
- **Built-in reference implementation:** `xtask release adapter-rpc` implements this exact contract for `action` in `["publish-draft", "promote", "publish-crates", "publish-gitlab"]` with automatic token redaction and capability validation (`kat0_pipeline_engine::release_publisher_adapter_manifest()`).

---

## 6. Supply-Chain Traceability: Provenance, SBOM, Cosign & `gh attestation verify`

Enable verifiable supply-chain controls under `[ci.release]` and `[ci.release.supply_chain]`:

```toml
[ci.release]
kat0_from = "release"
kat0_verify = "both"             # "sha256" (default), "attestation" (gh attestation verify), or "both"

[ci.release.supply_chain]
sbom = true                      # Deterministic CycloneDX 1.5 JSON (dist/sbom.cdx.json) via xtask release sbom
attest_provenance = true         # Token-isolated `attest` job running SHA-pinned actions/attest-build-provenance
cosign = true                    # Keyless Sigstore bundle (dist/SHA256SUMS.txt.sigstore.json)
```

- **Token-isolated `attest` job (GitHub Actions):** Runs only on release tags (`push` to `refs/tags/<prefix>*`), holds `contents: read` + `id-token: write` (+ `attestations: write`), executes **zero `cargo` commands**, verifies `SHA256SUMS.txt` on disk, attests all archives + `SHA256SUMS.txt` (+ `sbom.cdx.json`), and optionally signs `SHA256SUMS.txt` with keyless Cosign (`sigstore/cosign-installer`, SHA-pinned).
- **Deterministic CycloneDX 1.5 SBOM:** `xtask release sbom` generates `target/kat0-release/dist/sbom.cdx.json` and `sbom.cdx.json.sha256` directly from `Cargo.toml`, `Cargo.lock`, and staged `dist/` archives (zero external tools, zero network, byte-reproducible), verified and included in `SHA256SUMS.txt` by `xtask release checksums`.
- **Verifying downloaded `kat0-pipeline` binaries:** Set `kat0_verify = "attestation"` or `kat0_verify = "both"` to verify release archives via `gh attestation verify "${archive}" --repo "${KAT0_REPO}"` alongside or instead of `[ci.release.kat0_digests]`.
- **End-user verification:**
  ```bash
  # 1. Verify archive & SBOM checksums
  sha256sum -c SHA256SUMS.txt

  # 2. Verify GitHub SLSA build provenance attestation
  gh attestation verify kat0-pipeline-v0.21.0-x86_64-unknown-linux-gnu.tar.gz --repo luapenguin/kat0-pipeline

  # 3. Verify keyless Cosign/Sigstore signature bundle on SHA256SUMS.txt
  cosign verify-blob --bundle SHA256SUMS.txt.sigstore.json \
    --certificate-identity-regexp '^https://github\.com/luapenguin/kat0-pipeline/' \
    --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
    SHA256SUMS.txt
  ```

---

## 7. Cross-Platform & Security Checklist

Before enabling automated publishing on a new repository, verify:

- [ ] **Zero PowerShell on Windows:** Packaging and verification steps use native `tar -a` / `shell: cmd` (or precompiled Rust binaries), never `pwsh` or `Compress-Archive`.
- [ ] **No build tools under secrets:** Precompile `xtask` (`cargo build --locked -p xtask`) in a tokenless step before granting `GH_TOKEN`, `GITLAB_TOKEN`, or `CARGO_REGISTRY_TOKEN`.
- [ ] **No shared `rust-cache` in release builds:** Keep release build jobs hermetic and free of shared PR cache poisoning.
- [ ] **Token confinement:** Declare `secrets = [...]` per job; never echo tokens in `argv` (use `curl --config` with `0600` tempfiles or environment variables).
- [ ] **SHA-pinned GitHub Actions:** Every `uses:` reference in `.github/workflows/release.yml` is pinned to a full 40-hex commit SHA.
- [ ] **Integrity round-trip:** Every uploaded archive (GitHub Draft or GitLab Generic Package Registry) is verified by SHA-256 against `SHA256SUMS.txt` before public promotion.
- [ ] **Drift checks active in CI:** Run `kat0-pipeline check release.toml`, `kat0-pipeline export-release --github --check` (or `--gitlab --check`), and optionally `xtask release lock --check` on every pull request.
