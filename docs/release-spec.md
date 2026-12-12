# Especificación Técnica: Releases Orquestados por `kat0-pipeline`

**Estado:** especificación viva (evoluciona con el código)
**Versión base:** `0.17.2`
**Documentos relacionados:**
- Decisiones estables y modelo de amenazas: [`docs/release-design.md`](./release-design.md)
- Plan de trabajo por etapas: [`docs/plan-kat0-pilepile-releases.md`](./plan-kat0-pilepile-releases.md)
- Borrador histórico de referencia: [`docs/archive/mejoras-kat0-pipeline-release-v7.md`](./archive/mejoras-kat0-pipeline-release-v7.md)

---

## 1. Arquitectura de sub-workflows y flujo de ejecución

```text
                       workflows/release-*.toml  (definición única de pasos)
                                          │
              ┌───────────────────────────┴───────────────────────────┐
              ▼                                                       ▼
  LOCAL: release.toml (cero secrets)                CI: release.yml (generado, --workspace-root .)
  kat0-pipeline exec \                              ├─ job verify         → exec --workspace-root . workflows/release-verify.toml
    --report-dir target/kat0-release/local-runs \   ├─ job build [5×OS]   → exec --workspace-root . workflows/release-build.toml
    release.toml                                    ├─ job gate           → exec --workspace-root . workflows/release-gate.toml + merge
    ├─ verify (uses: release-verify.toml)           ├─ job publish-draft  → build xtask (sin token) → exec --workspace-root . release-publish-draft.toml
    ├─ build  (uses: release-build.toml)            │                       [environment: release · contents: write · draft --verify-tag]
    │    needs = ["verify"]                         ├─ job publish-crates → build xtask (sin token) → OIDC auth → exec --workspace-root . release-publish-crates.toml
    └─ gate   (uses: release-gate.toml)             │                       [environment: release · id-token: write · --no-verify]
         needs = ["verify", "build"]                └─ job promote        → build xtask (sin token) → exec --workspace-root . release-promote.toml
                                                                            [environment: release · contents: write · 6 crates no-yanked → público]
```

---

## 2. Especificación de `--workspace-root <DIR>` (PR 1A)

- **CLI (`server/src/cli/exec.rs` y simétrico en `server/src/cli/check.rs`):** nueva opción `--workspace-root <DIR>`. Cuando se omite, el candidato por defecto sigue siendo `workflow_path.parent()` (o `"."`), manteniendo retrocompatibilidad.
- **Validación y resolución de rutas (en ambos modos, con y sin `--workspace-root`):**
  1. Verificar que `candidate_root` existe y es un directorio.
  2. Ejecutar `std::fs::canonicalize` sobre `candidate_root` (`canonical_root`) y sobre `workflow_path` (`canonical_workflow`); exigir `canonical_workflow.starts_with(&canonical_root)` (anti-symlink y anti-traversal).
  3. Extraer `root_rel_path` con `canonical_workflow.strip_prefix(&canonical_root)` normalizado a POSIX (p. ej. `"workflows/release-verify.toml"` con `--workspace-root .`, o `"release.toml"` sin el flag) y pasarlo a `resolve_workflow(&doc, &root_rel_path, &source, lockfile.as_ref())` en lugar de `""`.
  4. Almacenar **`std::path::absolute(&candidate_root)`** en `runtime.workspace_root` (no el resultado de `canonicalize`), garantizando rutas siempre absolutas en Unix y Windows **sin prefijo UNC `\\?\`** que rompería `cmd /C`. *(En `run_sandboxed_step`, `step.rs:314`, se conserva `canonicalize` para bind mounts de contenedores.)*
- **Alcance exacto de `workspace_root`:**
  - **Se resuelven desde `workspace_root`:** `cwd` de pasos (`workspace_root[/working_dir]`), confinamiento de `uses`, ruta por defecto de `.kat0/workflows.lock`, rutas de subida/descarga de artefactos dentro del workspace (`step.rs:314`), `--changed-since` (`workflow.rs:254`), metadatos git (`report.rs:201`) y `workspace_root` pasado a adaptadores (`step.rs:162`).
  - **No cambia:** la ubicación del almacén CAS (`--artifact-store` o tempdir efímero, relativa al `cwd` del proceso en `artifacts.rs:36`).
- **Resolución de programas relativos (`server/src/exec/step.rs`):** cuando `StepCommand::Argv { program, .. }` es una ruta relativa con separador (`'/'` o `'\\'`, como `"target/debug/xtask"`), resolver `cwd.join(program)` (siempre absoluto) antes de `Command::new(...)`; los nombres simples (`"cargo"`, `"gh"`, `"git"`) mantienen la búsqueda normal en `PATH`.
- **Cambio de comportamiento en Windows:** un paso en Windows con `program` relativo y `working_dir` resuelve ahora el ejecutable respecto a `<workspace_root>/<working_dir>` (igual que Unix) en lugar de respecto al `cwd` del proceso padre. Documentar en `CHANGELOG.md` y cubrir con test unitario dedicado.

---

## 3. Contrato único de artefactos (`engine/src/ci_export/release_layout.rs`)

Definido en una única fuente en Capa 1 e importado directamente por `engine/src/ci_export/release.rs` y `xtask/src/release/` (cuyas rutas parten siempre de `panel::workspace_root()`, nunca de `current_dir()`):

```text
target/kat0-release/
├── dist/
│   ├── kat0-pipeline-<tag>-<target>.(tar.gz|zip)        # escrito atómicamente por `build`
│   ├── kat0-pipeline-<tag>-<target>.<ext>.sha256        # formato: `<64-hex>  <basename>\n` (dos espacios, LF)
│   └── SHA256SUMS.txt                                   # generado por `gate` tras verificar cada `.sha256`
├── release-notes.md                                     # escrito atómicamente por `verify` (`notes`)
├── local-runs/                                          # `--report-dir` en local (`run-*/` por ensayo; crece con el historial; nunca borrado por `clean`)
└── reports/
    ├── tool-versions.json                               # escrito atómicamente por `verify` (`tool-versions`)
    ├── verify/                                          # `--output-dir` del job `verify` en CI
    ├── build-<target>/                                  # `--output-dir` de cada job `build` en CI
    ├── gate-exec/                                       # `--output-dir` del job `gate` en CI
    └── merged/                                          # `kat0-pipeline merge` (index.html, snapshot.json, junit.xml)
```

### Reglas del contrato

1. **`xtask release clean [--runs]`** (primer paso de `jobs.version`): elimina únicamente `dist/`, `release-notes.md` y `reports/tool-versions.json`; **nunca** toca `local-runs/` ni subdirectorios de reportes de `exec` salvo que se invoque explícitamente `xtask release clean --runs`.
2. **Pinning de sub-workflows (`xtask release lock [--check]`):** sincroniza y verifica `.kat0/workflows.lock` con los SHA-256 de todos los sub-workflows bajo `workflows/release-*.toml`, `workflows/github/*.toml` y `workflows/gitlab/*.toml`.
3. **Backend GitLab CI (`xtask release publish-gitlab` + `workflows/gitlab/release-publish.toml`):** sube `dist/*` y `SHA256SUMS.txt` al GitLab Generic Package Registry (pasando el token por archivo `--config` `0600`, nunca en `argv`), verifica cada archivo subido por SHA-256 round-trip, respeta `[ci.release].publish_crates` consultando el sparse index y crea el GitLab Release con enlaces permanentes mediante `glab release create`.
4. **Release Adapters externos (`[adapters.<name>]` + `xtask release adapter-rpc`):** manifiesto de dominio `release_publisher_adapter_manifest()` y `validate_release_adapter_capabilities()` (`ExecProcess`, `NetworkHttp`, `ReadWorkspace`) con verificación SHA-256 y RPC JSON-line acotado (`<= 64 KiB`); ver guía en [`docs/RELEASE-ADOPTION.md`](./RELEASE-ADOPTION.md).
5. **Trazabilidad avanzada de cadena de suministro (`[ci.release.supply_chain]` + `kat0_verify`):**
   - `xtask release sbom`: genera un SBOM CycloneDX 1.5 determinista (`dist/sbom.cdx.json` + `.sha256`) desde `Cargo.toml`, `Cargo.lock` y los archivos empaquetados en `dist/` (cero red, cero herramientas externas); `xtask release checksums` lo valida y lo incluye en `SHA256SUMS.txt`.
   - Job `attest` aislado de `cargo` en GitHub Actions (`id-token: write`, `attestations: write`, `contents: read`, guardado por tag): ejecuta `actions/attest-build-provenance` (fijada por SHA en `actions_pins.rs`) y opcionalmente firma `SHA256SUMS.txt` con Cosign keyless (`sigstore/cosign-installer`, generando `dist/SHA256SUMS.txt.sigstore.json`, publicado y verificado por SHA-256 en GitHub y GitLab).
   - `kat0_verify = "sha256" | "attestation" | "both"`: soporta verificación vía `gh attestation verify` como complemento o sucesor de `[ci.release.kat0_digests]` en modo `kat0_from = "release"`.
6. **Integridad entre jobs:** `build` escribe cada archive y su `.sha256` (`<64-hex>  <basename>\n`, compatible con `sha256sum -c` y `shasum -a 256 -c`) con `sync_all()` + `persist_noclobber`. `gate` comprueba cada `.sha256` contra su archive antes de escribir `SHA256SUMS.txt` y falla ante archivos huérfanos o de otra versión en `dist/`.
7. **Aislamiento de `--output-dir`:** en local se usa `--report-dir target/kat0-release/local-runs`; en CI cada job escribe en su propio subdirectorio vacío `target/kat0-release/reports/<fase>`.
8. **Transporte puro en CI:** `upload-artifact` / `download-artifact` preservan exactamente estas rutas; los jobs de publicación solo leen `dist/` y `release-notes.md` desde artifacts del mismo run (sin cachés).

---

## 4. Esquema `[ci.release]`, `push.tags` y cuotas en `protocol/src/limits.rs`

Todo `struct` deserializable nuevo lleva `#[serde(deny_unknown_fields)]`:

- **`GithubPushTrigger` (`engine/src/ci_export/config.rs`):** añadir `tags: Vec<String>`, validado y emitido inmediatamente en `render_github_triggers` para `export-ci` y `export-release`.
- **`WorkflowCiConfig`:** añadir `release: Option<ReleaseCiConfig>` y `action_pins: Option<ActionPinsConfig>` bajo `[ci.github]`.
- **Validaciones obligatorias:**
  - `publish_github` / `publish_gitlab` / `publish_crates`: booleanos ortogonales e independientes (todos `true` por defecto para 100 % retrocompatibilidad), permitiendo habilitar por proveedor **solo GitHub Releases**, **solo GitLab Releases**, **solo crates.io**, **ambos canales** o solo pre-release (`false`).
  - `cross_apt`: Debian Policy §5.6.1 (`^[a-z0-9][a-z0-9+.-]+$`, longitud `2..=64` bytes).
  - `kat0_digests`: 64 hex minúsculas (`validate_sha256_hex`).
  - `workflows`: rutas POSIX relativas seguras (`validate_safe_rel_path`); `publish_draft` y `promote` (`workflows/github/...`) son obligatorios solo cuando `publish_github = true`, `publish_gitlab` (`workflows/gitlab/release-publish.toml`) solo cuando `publish_gitlab = true`, y `publish_crates` solo cuando `publish_crates = true`.
  - `targets`: no vacío, triples únicos y válidos, `archive` en `tar.gz | zip`, `os` en `linux | macos | windows`.
  - `action_pins`: SHA-1 completo de 40 hex minúsculas.

### Cuotas nuevas en `protocol/src/limits.rs`

| Constante | Valor | Propósito |
|---|---:|---|
| `MAX_CI_TRIGGER_TAGS` | `32` | Máximo de patrones `tags` en `[ci.github.triggers.push]` |
| `MAX_CI_TAG_BYTES` | `128` | Longitud máxima UTF-8 de un patrón de tag |
| `MAX_RELEASE_TARGETS` | `16` | Máximo de targets en `[[ci.release.targets]]` |
| `MAX_RELEASE_ENV_NAME_BYTES` | `64` | Longitud máxima de `provider_environment` |
| `MAX_RELEASE_CROSS_APT_PACKAGES` | `8` | Máximo de paquetes en `cross_apt` por target |
| `MAX_RELEASE_APT_PACKAGE_BYTES` | `64` | Longitud máxima de un paquete Debian en `cross_apt` |
| `MAX_RELEASE_KAT0_DIGESTS` | `16` | Máximo de digests en `[ci.release.kat0_digests]` |
| `MAX_CI_ACTION_PIN_OVERRIDES` | `16` | Máximo de overrides en `[ci.github.action_pins]` |

---

## 5. Workflows declarativos (`release.toml` + 6 sub-workflows)

### 5.1 Raíz local + configuración de exportación: `release.toml`

```toml
schema_version = 1
title = "kat0-pipeline Release (Pre-Release Verification)"
description = "Local-first release verification, host build, packaging, and checksum gate"
workers = 4
fail_fast = true
default_timeout_ms = 1800000

[ci.github.triggers]
push = { tags = ["v*.*.*"] }
workflow_dispatch = true              # en CI ejecuta verify + build + gate sin publicar

[ci.github.concurrency]
enabled = true
group = "release-${{ github.ref }}"
cancel_in_progress = false            # nunca cancelar un release en curso

[ci.release]
provider_environment = "release"
kat0_from = "source"                  # "release" (default general) | "source" (dogfooding)
publish_github = true                 # true (default) | false — habilita publish-draft + promote en GitHub
publish_gitlab = false                # true (default) | false — habilita release_publish_gitlab en GitLab
publish_crates = true                 # true (default) | false — habilita publish-crates en crates.io
crates_auth = "oidc"                  # "oidc" (recomendado) | "token" (fallback; usado si publish_crates = true)
publish_on_tag_prefix = "v"

# Recomendado/exigible fuera del dogfooding cuando `kat0_from = "release"`
# (sin `kat0_digests`, verificar contra `SHA256SUMS.txt` del mismo release solo detecta
# corrupción en descarga, NO manipulación del release remoto):
# [ci.release.kat0_digests]
# x86_64-unknown-linux-gnu = "<64-hex>"
# aarch64-apple-darwin = "<64-hex>"
# x86_64-pc-windows-msvc = "<64-hex>"

[ci.release.workflows]
verify = "workflows/release-verify.toml"
build = "workflows/release-build.toml"
gate = "workflows/release-gate.toml"
publish_draft = "workflows/github/release-publish-draft.toml"
promote = "workflows/github/release-promote.toml"
publish_crates = "workflows/release-publish-crates.toml"
# publish_gitlab = "workflows/gitlab/release-publish.toml"   # cuando publish_gitlab = true

[[ci.release.targets]]
triple = "x86_64-unknown-linux-gnu"
os = "linux"
archive = "tar.gz"
native_smoke = true

[[ci.release.targets]]
triple = "aarch64-unknown-linux-gnu"
os = "linux"
archive = "tar.gz"
native_smoke = false
cross_apt = ["gcc-aarch64-linux-gnu", "libc6-dev-arm64-cross"]

[[ci.release.targets]]
triple = "aarch64-apple-darwin"
os = "macos"
archive = "tar.gz"
native_smoke = true

[[ci.release.targets]]
triple = "x86_64-apple-darwin"
os = "macos"
archive = "tar.gz"
native_smoke = false

[[ci.release.targets]]
triple = "x86_64-pc-windows-msvc"
os = "windows"
archive = "zip"
native_smoke = true

[jobs.verify]
title = "Verify workspace, audit, notes, and crates dry-run"
stage = "Verify"
uses = "./workflows/release-verify.toml"

[jobs.build]
title = "Build, smoke-test, and package host release archive"
stage = "Build"
needs = ["verify"]
uses = "./workflows/release-build.toml"

[jobs.gate]
title = "Verify archive digests and generate SHA256SUMS.txt"
stage = "Gate"
needs = ["verify", "build"]
uses = "./workflows/release-gate.toml"
```

### 5.2 Los 6 sub-workflows (`workflows/release-*.toml`)

> **Semántica bajo `uses` (`engine/src/reusable.rs:528-530`):** cuando un sub-workflow se expande vía `uses` desde `release.toml`, sus campos globales `workers`, `fail_fast` y `default_timeout_ms` **no** se propagan al documento raíz; rigen los de `release.toml`. Por ello **todos los jobs declaran `timeout_ms` explícitamente**.

#### `workflows/release-verify.toml`
```toml
schema_version = 1
title = "Release Verify"
workers = 4
fail_fast = true

[jobs.version]
title = "Clean derived release outputs, validate version, and record tools"
stage = "Validate"
is_test = false
timeout_ms = 300000
steps = [
  { id = "clean", title = "Clean prior dist/, release-notes.md, and tool-versions.json", command = ["cargo", "run", "--locked", "-p", "xtask", "--", "release", "clean"] },
  { id = "validate-version", title = "Validate Cargo.toml version and git tag", command = ["cargo", "run", "--locked", "-p", "xtask", "--", "release", "validate-version"] },
  { id = "tool-versions", title = "Write target/kat0-release/reports/tool-versions.json", command = ["cargo", "run", "--locked", "-p", "xtask", "--", "release", "tool-versions"] },
]

[jobs.audit]
title = "Supply-chain and license audit"
stage = "Verify"
needs = ["version"]
timeout_ms = 600000
steps = [
  { id = "cargo-deny", title = "Run cargo deny check", command = ["cargo", "deny", "--locked", "check"] },
]

[jobs.tests]
title = "Lint, unit tests, packaging, and clean install"
stage = "Verify"
needs = ["version"]
timeout_ms = 1800000
steps = [
  { id = "xtask-ci", title = "Run xtask ci lint-and-unit and package-and-install", command = ["cargo", "run", "--locked", "-p", "xtask", "--", "ci", "--only", "lint-and-unit,package-and-install"] },
]

[jobs.notes]
title = "Extract and validate release notes"
stage = "Verify"
needs = ["version"]
is_test = false
timeout_ms = 300000
steps = [
  { id = "release-notes", title = "Write target/kat0-release/release-notes.md from CHANGELOG.md", command = ["cargo", "run", "--locked", "-p", "xtask", "--", "release", "notes"] },
]

[jobs.crates-dry-run]
title = "Verify workspace crates.io dry-run"
stage = "Verify"
needs = ["tests"]
is_test = false
timeout_ms = 1200000
steps = [
  { id = "publish-dry-run", title = "Run cargo publish --workspace --dry-run", command = ["cargo", "publish", "--locked", "--workspace", "--dry-run"] },
]
```

#### `workflows/release-build.toml`
```toml
schema_version = 1
title = "Release Build"
workers = 1
fail_fast = true

# Configurado vía entorno opcional (validado en xtask):
#   KAT0_RELEASE_TARGET        (default: target host)
#   KAT0_RELEASE_ARCHIVE       (default: tar.gz en Unix, zip en Windows)
#   KAT0_RELEASE_NATIVE_SMOKE  (default: true)
[jobs.build]
title = "Build, smoke-test, and package release archive with .sha256"
stage = "Build"
is_test = false
timeout_ms = 1800000
steps = [
  { id = "compile-and-smoke", title = "Compile release binary and run native smoke test", command = ["cargo", "run", "--locked", "-p", "xtask", "--", "release", "build"] },
  { id = "package-archive", title = "Package archive (tar -a) and write atomic .sha256 digest", command = ["cargo", "run", "--locked", "-p", "xtask", "--", "release", "package"] },
]
```

#### `workflows/release-gate.toml`
```toml
schema_version = 1
title = "Release Gate"
workers = 1
fail_fast = true

[jobs.checksums]
title = "Verify per-archive .sha256 digests and generate SHA256SUMS.txt"
stage = "Gate"
is_test = false
timeout_ms = 300000
steps = [
  { id = "checksums", title = "Verify dist/*.sha256 and write deterministic SHA256SUMS.txt", command = ["cargo", "run", "--locked", "-p", "xtask", "--", "release", "checksums"] },
]
```

#### `workflows/release-publish-draft.toml` *(solo CI Ubuntu — `--workspace-root .`, `xtask` precompilado sin tokens)*
```toml
schema_version = 1
title = "Release Publish Draft (GitHub)"
workers = 1
fail_fast = true

[jobs.publish-draft]
title = "Create/reuse draft release (--verify-tag), upload missing assets, and verify SHA-256 (no promote)"
stage = "Publish"
is_test = false
timeout_ms = 900000
secrets = ["GH_TOKEN"]
steps = [
  { id = "publish-draft", title = "Stage verified draft GitHub release", command = ["target/debug/xtask", "release", "publish-draft"] },
]
```

#### `workflows/release-publish-crates.toml` *(solo CI Ubuntu — `--workspace-root .`, `xtask` precompilado sin tokens)*
```toml
schema_version = 1
title = "Release Publish (crates.io)"
workers = 1
fail_fast = true

# `CARGO_REGISTRY_TOKEN` se declara SIEMPRE en `secrets` (OIDC o token estático)
# para registrar el token en `SecretRedactor` y activar `scrub_stdio`.
# `target/debug/xtask` se compila en un paso previo sin tokens y ejecuta
# `cargo publish --locked --no-verify --workspace --exclude ...` (cero build.rs bajo token).
[jobs.publish-crates]
title = "Publish 6 workspace crates to crates.io in dependency order (idempotent)"
stage = "Publish"
is_test = false
timeout_ms = 1200000
secrets = ["CARGO_REGISTRY_TOKEN"]
steps = [
  { id = "publish-crates", title = "Publish unindexed crates with --no-verify", command = ["target/debug/xtask", "release", "publish-crates"] },
]
```

#### `workflows/release-promote.toml` *(solo CI Ubuntu — `--workspace-root .`, `xtask` precompilado sin tokens)*
```toml
schema_version = 1
title = "Release Promote (GitHub)"
workers = 1
fail_fast = true

[jobs.promote]
title = "Verify 6 crates indexed (non-yanked) and draft hashes, then promote release to public"
stage = "Publish"
is_test = false
timeout_ms = 600000
secrets = ["GH_TOKEN"]
steps = [
  { id = "promote", title = "Verify crates.io index and promote verified draft release", command = ["target/debug/xtask", "release", "promote"] },
]
```

---

## 6. Comando `export-release` y `.github/workflows/release.yml` generado

### 6.1 Interfaz CLI

```text
kat0-pipeline export-release (--github | --gitlab) [OPTIONS]

    --github                    Generar/verificar .github/workflows/release.yml
    --gitlab                    Generar/verificar .gitlab/release.yml (include dedicado)
    --workflow <PATH>           Workflow raíz de release (default: release.toml)
    --out <PATH>                Ruta de salida alternativa
    --kat0-from <release|source>
                                Override opcional sobre [ci.release].kat0_from
    --version <SEMVER>          Versión fijada de kat0-pipeline (modo release)
    --check                     Fallar si el YAML falta o está desincronizado
    --force                     Permitir reemplazar un YAML no generado
```

Antes de emitir o comprobar el YAML, `export-release` valida `release.toml` y verifica que los 6 sub-workflows declarados en `[ci.release.workflows]` existan (sin symlinks ni traversal), parsen y compilen.

En CI normal (`.github/workflows/ci.yml` y `kat0-pipeline.toml`):

```sh
kat0-pipeline export-release --github --check
```

### 6.2 Estructura del `.github/workflows/release.yml` generado

```yaml
# Generated by kat0-pipeline export-release — do not edit by hand.
# Source: release.toml | Verify sync: kat0-pipeline export-release --github --check
name: Release

on:
  push:
    tags: ["v*.*.*"]
  workflow_dispatch:

permissions: {}

concurrency:
  group: "release-${{ github.ref }}"
  cancel-in-progress: false

env:
  CARGO_TERM_COLOR: always

jobs:
  verify:
    # runs-on: ubuntu-latest | permissions: { contents: read }
    # Si kat0_from == "source": compila kat0-pipeline (host Linux) una vez y lo sube con SHA-256
    # Ejecuta: kat0-pipeline exec --workspace-root . --ui terminal --output-dir target/kat0-release/reports/verify workflows/release-verify.toml
    # Sube artifacts: release-notes.md, reports/tool-versions.json, reports/verify/snapshot.json

  build:
    # needs: [verify] | strategy.fail-fast: false
    # Matriz derivada de [[ci.release.targets]] (5 targets en ubuntu/macos/windows)
    # Instala cross_apt (validado por Debian Policy) solo donde está declarado
    # Orquestador en modo `source`:
    #   - Linux: descarga binario de `verify` y verifica su SHA-256
    #   - macOS / Windows: compila `cargo build --locked -p kat0-pipeline` (debug, rápido)
    # Ejecuta en TODOS los targets (incluidos cross):
    #   KAT0_RELEASE_TARGET=... KAT0_RELEASE_ARCHIVE=... KAT0_RELEASE_NATIVE_SMOKE=... \
    #   kat0-pipeline exec --workspace-root . --ui terminal --output-dir target/kat0-release/reports/build-<target> workflows/release-build.toml
    # Sube artifacts: dist/kat0-pipeline-*-<target>.* (+ .sha256) y reports/build-<target>/snapshot.json

  gate:
    # needs: [verify, build] | runs-on: ubuntu-latest | permissions: { contents: read }
    # Descarga dist/* (+ .sha256), release-notes.md, tool-versions.json y todos los snapshot.json
    # Reutiliza binario de `verify` (verificado por SHA-256)
    # Ejecuta: kat0-pipeline exec --workspace-root . --ui terminal --output-dir target/kat0-release/reports/gate-exec workflows/release-gate.toml
    # Ejecuta: kat0-pipeline merge --output-dir target/kat0-release/reports/merged --junit target/kat0-release/reports/merged/junit.xml target/kat0-release/reports/build-*/snapshot.json
    #   (solo los 5 build-*/snapshot.json comparten topología compatible para merge_snapshots; verify y gate-exec se conservan íntegros bajo reports/)
    # Sube artifacts: release-bundle (dist/* + SHA256SUMS.txt + release-notes.md) y kat0-report (reports/* incluyendo merged/, verify/, gate-exec/ y tool-versions.json)

  publish-draft:
    # needs: [verify, build, gate]
    # if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')
    # runs-on: ubuntu-latest | environment: release | permissions: { contents: write }
    # Paso 1 (SIN tokens): checkout, descargar kat0-pipeline (SHA-256) y release-bundle de `gate` (sin cachés), `cargo build --locked -p xtask`
    # Paso 2 (token confinado exclusivamente a este step):
    #   env: { GH_TOKEN: ${{ github.token }} }
    #   run: kat0-pipeline exec --workspace-root . --ui terminal --shutdown-grace-ms 60000 --output-dir target/kat0-release/reports/publish-draft workflows/release-publish-draft.toml

  publish-crates:
    # needs: [publish-draft]
    # if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')
    # runs-on: ubuntu-latest | environment: release
    # permissions: { contents: read, id-token: write }
    # Paso 1 (SIN tokens): checkout, descargar kat0-pipeline (SHA-256), `cargo build --locked -p xtask`
    # Paso 2 (EN EL MISMO JOB, modo OIDC): rust-lang/crates-io-auth-action@<sha> (id: crates-auth)
    # Paso 3 (token confinado exclusivamente a este step; xtask ya compilado; cargo publish --no-verify):
    #   env: { CARGO_REGISTRY_TOKEN: ${{ steps.crates-auth.outputs.token }} }
    #   run: kat0-pipeline exec --workspace-root . --ui terminal --shutdown-grace-ms 60000 --output-dir target/kat0-release/reports/publish-crates workflows/release-publish-crates.toml

  promote:
    # needs: [publish-draft, publish-crates]
    # if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')
    # runs-on: ubuntu-latest | environment: release | permissions: { contents: write }
    # Paso 1 (SIN tokens): checkout, descargar kat0-pipeline (SHA-256) y release-bundle de `gate` (sin cachés), `cargo build --locked -p xtask`
    # Paso 2 (token confinado exclusivamente a este step):
    #   env: { GH_TOKEN: ${{ github.token }} }
    #   run: kat0-pipeline exec --workspace-root . --ui terminal --shutdown-grace-ms 60000 --output-dir target/kat0-release/reports/promote workflows/release-promote.toml
```

### 6.3 Reglas del generador

- **Modularidad por proveedor (`engine/src/ci_export/{github,gitlab}/`):** cada proveedor mantiene aislados sus renderers de CI/release y pins (`github/actions_pins.rs`, `github/ci.rs`, `github/release.rs`, `gitlab/ci.rs`, `gitlab/release.rs`).
- **Canales de publicación independientes (`publish_github` / `publish_gitlab` / `publish_crates`):**
  - **GitHub (`--github`):** solo GitHub (`publish-draft → promote`), solo crates.io (`publish-crates`), ambos (`publish-draft → publish-crates → promote`), o solo pre-release (`verify → build → gate`).
  - **GitLab (`--gitlab`):** solo GitLab (`release_publish_gitlab`), solo crates.io (`release_publish_crates`), ambos (`release_publish_crates → release_publish_gitlab`), o solo pre-release (`verify → build → gate`).
- **Actions fijadas por SHA-1 completo (40 hex)** con comentario de versión (`# v5`) en `engine/src/ci_export/github/actions_pins.rs` (incluyendo `taiki-e/install-action` para `cargo-deny`, compartidas con `export-ci`) + overrides validados bajo `[ci.github.action_pins]`.
- **`--workspace-root .`** en toda invocación a sub-workflows bajo `workflows/`.
- **Tokens confinados al `env:` del step `exec`** tras compilar `xtask` en un paso previo sin secretos.
- **Sin cachés compartidas con PRs** ni cachés en publicación; los re-runs consumen únicamente artifacts del mismo run.
- **`workflow_dispatch`** ejecuta `verify`, `build` y `gate` usando `v<version de Cargo.toml>` sin ejecutar publicación.

---

## 7. Máquina de estados de idempotencia y especificación operativa

### 7.1 Sparse index (`xtask/src/release/sparse_index.rs`)

- Ruta relativa conforme a RFC 2789 (`sparse_index_rel_path(crate_name)` en minúsculas: `1/<n>`, `2/<n>`, `3/<c>/<n>`, `<c1c2>/<c3c4>/<n>`; para los 6 crates resulta `ka/t0/<crate>`).
- Invocación `curl` con `argv` explícito, HTTPS estricto, timeout acotado y **sin `-f`**:
  ```text
  curl -sS --proto =https --max-time 30 -H "Cache-Control: no-cache" -w "\n%{http_code}" https://index.crates.io/<rel_path>
  ```
- Clasificación en `CrateIndexStatus`:
  - HTTP `404` → `Missing` (crate nuevo, aún no publicado; no es error).
  - HTTP `200` → parseo de cada línea JSON con `serde_json` buscando `vers == <versión>`:
    - ausente → `Missing`;
    - `yanked: false` → `Published`;
    - `yanked: true` → `Yanked`.
  - HTTP `5xx` o fallo de red/timeout → error transitorio (reintento interno acotado).

### 7.2 GitHub (`publish-draft` + `promote`) y GitLab

- **`xtask release publish-draft`:**
  1. Consultar `gh release view <tag> --json isDraft,assets` *(verificar comportamiento exacto con drafts en Fase 2; fallback `gh api` si aplica)*:
     - Publicado con digests idénticos a `SHA256SUMS.txt` → no-op idempotente.
     - Publicado con digests distintos → error inmediato.
     - Draft existente → reutilizarlo.
     - Inexistente → `gh release create <tag> --draft --verify-tag [--prerelease] --notes-file target/kat0-release/release-notes.md`.
  2. Subir únicamente los assets faltantes de `dist/` (`archives` + `SHA256SUMS.txt`).
  3. Verificar todos los assets del draft contra `SHA256SUMS.txt` usando el campo `digest` (`sha256:...`) si está disponible, o descargando a `tempfile::tempdir()` con `gh release download` + `engine::sha256`. **No** promover a público.
- **`xtask release promote`:**
  1. Cuando `publish_crates = true` en `release.toml` (comportamiento por defecto): verificar `sparse_index.rs` para los 6 crates de `PUBLISHABLE_CRATES` (error si alguno es `Missing`; error claro exigiendo decisión humana si alguno es `Yanked`; continuar solo si los 6 son `Published`). Cuando `publish_crates = false`: omitir la consulta al sparse index de crates.io.
  2. Si el release ya es público con digests idénticos → no-op idempotente.
  3. Re-verificar siempre todos los digests del draft contra `SHA256SUMS.txt`.
  4. Promover con `gh release edit <tag> --draft=false` (con *GitHub Immutable Releases* activo).
- **GitLab (Fase 4+ vía `glab`):** subir archives y `SHA256SUMS.txt` al **Generic Package Registry**, verificar SHA-256 y crear el release con enlaces permanentes solo tras verificar los 6 crates `Published`.

### 7.3 crates.io (`publish-crates`)

1. Consultar `sparse_index.rs` para los 6 crates: `Published` y `Yanked` se añaden a `already_published` (una versión yanked no se puede republicar).
2. Si los 6 ya existen → no-op idempotente.
3. Ejecutar `cargo publish --locked --no-verify --workspace [--exclude <crate> ...]` (verificando en Fase 2 `--workspace --exclude` con `path` + `version` deps locales; plan B: iteración sobre los crates restantes de `PUBLISHABLE_CRATES`).
4. `timeout_ms = 1_200_000` (20 min < ~30 min vida del token OIDC); `crates-io-auth-action` en el mismo job; ante error 401/403 devolver mensaje claro de *Re-run failed jobs*.

### 7.4 Dry-run local y política de Toolchains / MSRV

```sh
kat0-pipeline exec --report-dir target/kat0-release/local-runs release.toml
```

- Se preservan `edition = "2024"`, `resolver = "3"`, MSRV `1.89` (core) / `1.95` (`playwright`/`e2e`) y `Cargo.lock` versionado con `--locked`.
- El entorno de release usa toolchain fija `>= 1.95.0` (compatible con `playwright` y `cargo publish --workspace` >= 1.90); `msrv-core` y `msrv-playwright` siguen corriendo en CI.

---

## 8. Tests de contrato obligatorios y criterios de aceptación

### Suite de 7 Tests de contrato (`server/tests/release_workflows.rs` + unitarios en `server` y `xtask`)

1. Parsea y valida `release.toml` y los 6 `workflows/release-*.toml` reales con `WorkflowDoc`.
2. Expande `uses` de `release.toml`, compila `DagPlan` y comprueba el orden topológico `verify → build → gate`.
3. Comprueba que **ningún** job expandido de `release.toml` declara `secrets`.
4. Comprueba que **todos** los jobs de los 6 sub-workflows declaran `timeout_ms` explícitamente (`publish-crates` `<= 1_200_000`).
5. Comprueba que los 3 sub-workflows de publicación **no invocan `cargo`** (solo `target/debug/xtask`).
6. Test unitario en `xtask/src/release/publish_crates.rs`: el constructor de `argv` de `cargo publish` siempre incluye `--locked` y `--no-verify`.
7. **Paridad de `workspace_root` y programa absoluto (PR 1A):** ejecuta un sub-workflow bajo `workflows/` standalone con `--workspace-root .` y el mismo sub-workflow bajo `uses` desde raíz escribiendo `current_dir` en `KAT0_PIPELINE_OUTPUT`, comprobando igualdad exacta del directorio absoluto, resolución absoluta de programas relativos con separador y correcto funcionamiento con `working_dir`.

### Checklist de criterios de aceptación (`AGENTS.md`)

- [ ] **Fronteras de capas intactas:** `protocol` sin I/O; `engine/src/ci_export` sin I/O ni Tokio; `xtask` validado en `xtask/src/policy.rs` (`allowed: protocol, engine`, sin `tokio`/`axum`/`leptos`/`playwright-rs`); `server` sin clientes de proveedores; `cargo tree` verificado.
- [ ] **Higiene Rust estricta:** `// SPDX-License-Identifier: AGPL-3.0-only` en todo `.rs` nuevo; cero `unsafe`; cero `unwrap`/`expect`/`panic`/`exit`/`todo`/`unimplemented` fuera de `#[cfg(test)]`; `RUSTDOCFLAGS="-D warnings"` en los 5 crates de librería.
- [ ] **`--workspace-root <DIR>` y resolución absoluta (PR 1A):** `exec` y `check` validados con `canonicalize`, almacenados con `std::path::absolute`, `root_rel_path` real en ambos modos, `cwd.join(program)` absoluto en `step.rs` + test `working_dir`, Test 7, `README.md` y `CHANGELOG.md`.
- [ ] **Esquema, `export-ci` y cuotas (PR 1B):** `#[serde(deny_unknown_fields)]` en todo `struct` nuevo, `export-ci` emite `push.tags` con tests y `--check`, `cross_apt` Debian Policy §5.6.1 y cuotas en `protocol/src/limits.rs`.
- [ ] **Contrato de artefactos y repetibilidad local (PR 1B):** rutas desde `workspace_root()` + `release_layout`; dos ejecuciones locales seguidas en verde con `--report-dir target/kat0-release/local-runs`; `tar` Unix + `tar -a` Windows; `.sha256` (`<64-hex>  <basename>\n`); `SHA256SUMS.txt`, `release-notes.md` y `reports/tool-versions.json`.
- [ ] **Publicación atómica e idempotente (Fase 2–3):** `xtask` precompilado sin tokens; `publish-draft` (`--verify-tag`), `publish-crates` (`sparse_index.rs` + `Yanked` como ya existente + `--no-verify`) y `promote` (6 crates `Published`, fallo ante `Yanked`, verificación `digest` con fallback download); *GitHub Immutable Releases* en Fase 3.
- [ ] **Privacidad de secretos:** pruebas de no-fuga en NDJSON, `snapshot.json`, JUnit XML, HTML y errores; test en `engine/src/ci_export/tests.rs` verificando confinamiento de tokens al `env:` del step `exec` y precompilación de `xtask` sin tokens.
- [ ] **Exportador determinista, drift detection y fuzzing (Fase 4):** YAML byte a byte idéntico con `--workspace-root .`; escape/inyección YAML y `workflow_dispatch` probados; `export-release --check` probado positiva y negativamente; `fuzz/fuzz_targets/ingest_and_ci_export.rs` extendido; Actions por SHA y `permissions: {}` global.
- [ ] **Documentación viva y quality gates:** `README.md`, `SECURITY.md`, `docs/FEATURES-*.md` y `CHANGELOG.md` actualizados; `cargo run --locked -p xtask -- ci` (6/6) y `cargo deny --locked check` en verde.
