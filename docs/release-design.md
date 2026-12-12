# Diseño de Releases Orquestados por `kat0-pipeline`

**Estado:** diseño cerrado (estable)
**Versión base:** `0.17.2`
**Documentos relacionados:**
- Especificación técnica viva: [`docs/release-spec.md`](./release-spec.md)
- Plan de trabajo por etapas: [`docs/plan-kat0-pilepile-releases.md`](./plan-kat0-pilepile-releases.md)
- Borrador histórico de referencia: [`docs/archive/mejoras-kat0-pipeline-release-v7.md`](./archive/mejoras-kat0-pipeline-release-v7.md)

> Este documento recoge las **decisiones estables**, principios de ingeniería, modelo de amenazas y alternativas descartadas. Los esquemas, contratos de rutas, TOML de workflows y detalles que evolucionan con el código viven en [`docs/release-spec.md`](./release-spec.md).

---

## 1. Decisión arquitectónica central

> **El release es un workflow declarativo de `kat0-pipeline`, no un subsistema independiente.**

- `kat0-pipeline` **orquesta, valida y audita** el release (versión, política del workspace, auditoría de cadena de suministro, tests, compilación, empaquetado, verificación de integridad, notas y gate).
- `.github/workflows/release.yml` (y `.gitlab/release.yml` como include dedicado) es un **wrapper mínimo determinista generado** por `kat0-pipeline export-release`, simétrico a `export-ci`.
- La **publicación efectiva** en GitHub, GitLab y crates.io se delega en herramientas maduras (`gh`, `glab`, `cargo publish`) invocadas por `xtask release` (y posteriormente por *Release Adapters* externos `StepAdapter`). **No se añaden clientes HTTP de GitHub/GitLab ni nuevas dependencias de red en `server` ni en `engine`.**
- Primero *dogfooding* sobre este propio repositorio; después generalización.

### Lema y alcance exacto de la garantía

> **If it passes locally, it passes in CI.**
> *Define once. Run anywhere. Release with confidence.*

Garantía precisa para la documentación pública: *mismos sub-workflows declarativos, mismo directorio de trabajo (`--workspace-root .`), mismo contrato de artefactos y mismos comandos reales de verificación, compilación, smoke test, empaquetado y verificación de integridad; en local `release.toml` ejecuta el flujo completo de pre-release para el target host, mientras que la publicación efectiva vive en sub-workflows dedicados reservados a jobs autorizados de CI.*

---

## 2. Principios no negociables

| Principio | Implementación concreta en `kat0-pipeline` |
|---|---|
| **Cero `unsafe` y cero panics recuperables** | `#![forbid(unsafe_code)]` y `[workspace.lints.clippy]` activos (`unwrap_used`, `expect_used`, `panic`, `exit`, `dbg_macro`, `todo`, `unimplemented`, `unreachable` = `deny`). Todo error retorna `Result` tipado. |
| **Fronteras estrictas de capas** | Capa 0 (`protocol`): cuotas y tipos wire puros sin I/O. Capa 1 (`engine`): dominio, `release_layout` y exportadores YAML 100 % puros (sin `std::fs`, red ni Tokio). Capa 2 (`reporter`, `store`): runtime/CAS sin CLI ni proveedores. Capa 3 (`server`, `xtask`): adaptadores CLI e I/O que dependen solo hacia abajo (`Capa 3 → Capa 1/0`), sin ciclos. Verificado por `xtask check-policy`, `cargo metadata` y `cargo tree`. |
| **Sin crates innecesarios ni dependencias externas nuevas** | Siguiendo `rust-crate-architecture`, todo vive en módulos de `protocol`, `engine`, `server` y `xtask`. `xtask` reutiliza `kat0-pipeline-engine` y `toml` ya presentes en `Cargo.lock`: cero dependencias externas nuevas. |
| **Contratos cerrados en los bordes** | `#[serde(deny_unknown_fields)]` en todo `struct` deserializable nuevo, cuotas explícitas en `protocol/src/limits.rs`, validación Debian Policy §5.6.1 para `cross_apt`, rutas POSIX relativas sin `..` ni symlinks, validación canónica de `--workspace-root` y escape YAML estricto. |
| **Paridad real de entorno de ejecución** | Tanto en local (`exec release.toml`) como en CI (`exec --workspace-root . workflows/release-*.toml`), los pasos corren sobre un `workspace_root` absoluto (`std::path::absolute`) en la raíz del repositorio; `xtask/src/release/` construye todas sus rutas desde `workspace_root()` (nunca `current_dir()`). |
| **Single Source of Truth + Drift Detection** | `engine::ci_export::release_layout` define las rutas; `release.toml` define la composición local y `[ci.release]`; `workflows/release-*.toml` definen los pasos reales. El YAML generado se verifica con `export-release --github --check` sin repetir flags CLI. |
| **Fail-closed y aislamiento de tokens** | `release.toml` no incluye publicación ni `secrets`. En CI, los tokens solo existen en el `env:` del step `exec` de publicación, con `xtask` precompilado previamente sin tokens y `cargo publish --no-verify` (cero `build.rs`/proc-macros bajo tokens). |
| **Subprocesos seguros y cero shell inline** | En `xtask/src/release/`, invocar `cargo`, `gh`, `glab`, `git`, `curl` y `tar` únicamente vía `std::process::Command` con `argv` explícito (`tar.exe -a -c -f` en Windows; nunca `sh -c` ni `powershell -Command`). Secretos únicamente por entorno, nunca en `argv`. |
| **Escritura atómica sin clobber** | Todo archivo generado (archives, `.sha256`, `SHA256SUMS.txt`, `release-notes.md`, `tool-versions.json`, YAML exportado) se escribe en temporal en el directorio destino + `sync_all()` + `persist_noclobber` (limpieza previa explícita vía `xtask release clean`). |
| **Idempotencia desde el día uno** | `publish-draft` (`--verify-tag`) → `publish-crates` (sparse index, incluyendo `yanked` como ya existente) → `promote` (falla ante `yanked`, verifica digests y promueve). Ningún job de publicación depende de cachés. |

---

## 3. Fronteras de capas y decisión de modularidad

No se crea ningún crate nuevo porque ninguna pieza requiere una política `unsafe` distinta, un target diferente ni publicación independiente en crates.io:

```text
Capa 0: kat0-pipeline-protocol    (cuotas en limits.rs; cero I/O)
             ▲
Capa 1: kat0-pipeline-engine      (ci_export/* + release_layout + sha256; cero I/O, cero Tokio)
             ▲
Capa 2: kat0-pipeline-reporter / store  (intactos en Fases 1–4)
             ▲
Capa 3: kat0-pipeline (server)    (cli/{check,exec,export_common,export_release}.rs + exec/{mod,workflow,step}.rs + tests/release_workflows.rs)
        xtask                     (depende de engine; policy.rs verifica fronteras de xtask)
```

---

## 4. Modelo de amenazas y defensas en profundidad

| Amenaza / vector | Defensa estructural adoptada |
|---|---|
| **Publicación accidental desde un entorno local** | `release.toml` solo compone `verify → build → gate` y declara cero `secrets` (verificado por Test de contrato 3). Los sub-workflows de publicación solo se invocan desde jobs de CI protegidos por `refs/tags/v*` y `environment: release`. |
| **Exfiltración de tokens por `build.rs` o proc-macros** | En los jobs de publicación (`publish-draft`, `publish-crates`, `promote`), `xtask` se compila en un paso previo **sin tokens** (`cargo build --locked -p xtask`); los sub-workflows invocan `target/debug/xtask` directamente (Test de contrato 5) y `cargo publish` corre con `--no-verify` (Test de contrato 6), ya que `verify` validó `--dry-run` y `package-and-install` sobre el mismo commit. |
| **Fuga de tokens por herencia de entorno o logs** | Dado que `server/src/exec/step.rs` hereda el entorno del proceso padre intencionalmente sin `env_clear()`, los tokens se confinan **exclusivamente** al `env:` del step `exec` (nunca a nivel de workflow ni de job). Además, `secrets = ["GH_TOKEN"]` y `secrets = ["CARGO_REGISTRY_TOKEN"]` se declaran siempre (también en modo OIDC) para activar `SecretRedactor` y `scrub_stdio`. |
| **Token estático de crates.io de larga duración** | Se adopta **crates.io Trusted Publishing (OIDC)** con `id-token: write` y `rust-lang/crates-io-auth-action` dentro del mismo job `publish-crates` (token efímero de ~30 min renovable con *Re-run failed jobs*), configurado en los 6 crates con `environment: release`. |
| **Release público incompleto o inconsistente** | Publicación en 3 fases: `publish-draft` (`--draft --verify-tag`, sin promover) → `publish-crates` (6 crates) → `promote` (exige los 6 crates en estado `Published`, falla ante `Missing` o `Yanked`, re-verifica digests y promueve). En Fase 3 se activa **GitHub Immutable Releases** para bloquear tag y assets al promover. |
| **Corrupción o alteración de artefactos entre jobs** | `build` genera cada archive y su `.sha256` atómicamente en el mismo job; `gate` valida cada `.sha256`, rechaza huérfanos/versiones previas y emite `SHA256SUMS.txt`. Los jobs de publicación consumen solo artifacts del mismo run (cero cachés compartidas con PRs). |
| **Compromiso del binario orquestador (`kat0_from = "release"`)** | Omitir `[ci.release.kat0_digests]` y verificar contra `SHA256SUMS.txt` del mismo release detecta corrupción en descarga, pero **no** manipulación del release remoto. Fuera del *dogfooding*, se recomienda fijar `[ci.release.kat0_digests]` por plataforma (o verificar con `gh attestation verify` en Fase 6). |
| **Inyección en YAML generado o comandos externos** | Escape YAML estricto, validación Debian Policy §5.6.1 de `cross_apt`, Actions fijadas por SHA-1 completo (40 hex), `curl --proto =https --max-time 30`, `gh release create --verify-tag`, subprocesos sin shell y fuzzing continuo en `ingest_and_ci_export`. |
| **Exposición de metadatos internos en assets públicos** | El *Unified Release Report* (`reports/merged/*` + `tool-versions.json`) se sube siempre como artifact de CI; el HTML offline no se adjunta al GitHub Release público por defecto. |

### Política de `environment: release` y OIDC

- **Configuración recomendada (mantenedor único / equipo pequeño):** `environment: release` en los 3 jobs de publicación con regla estricta de *deployment tags* (`v*.*.*`) y **sin** *required reviewers* (cero aprobaciones repetidas y claim `environment: release` válido en el JWT OIDC para crates.io).
- **Variante para equipos con aprobación humana única:** `environment: release-approval` (con *required reviewers*) solo en `publish-draft`, y `environment: release` (protegido por tag, sin *required reviewers*, vinculado a OIDC) en `publish-crates` y `promote`. Nunca retirar `environment: release` de `publish-crates` mientras crates.io Trusted Publishing lo exija en el JWT.

---

## 5. Alternativas consideradas y descartadas

| Alternativa descartada | Por qué se descartó | Solución elegida |
|---|---|---|
| **Clientes HTTP de GitHub/GitLab dentro de `server` o `engine`** | Rompe las fronteras de capas, introduce TLS/red/tokens y mantenimiento de dos APIs externas en el binario core. | Delegar publicación en `gh`, `glab` y `cargo` vía `xtask release` (y Release Adapters en Fase 5). |
| **`vars.phase` en un único `release.toml`** | En CI (`--var phase=publish`), las dependencias de `publish` quedan `Skipped`, haciendo que `success()` omita siempre la publicación; además abría la puerta a publicar desde local. | 6 sub-workflows reutilizables (`workflows/release-*.toml`) + `release.toml` local sin publicación. |
| **Mover los 6 sub-workflows a la raíz del repositorio** | Contamina la raíz del repo y deja sin resolver el problema de `cwd` para proyectos externos que usen `export-release`. | Añadir `--workspace-root <DIR>` a `exec` y `check`, y emitir `--workspace-root .` en el YAML generado. |
| **Guardar `std::fs::canonicalize` en `runtime.workspace_root`** | En Windows devuelve rutas UNC *verbatim* (`\\?\C:\...`) que rompen `cmd /C` (`StepCommand::Shell`) y herramientas CLI. | `canonicalize` para validación anti-symlink/contención y `root_rel_path`; `std::path::absolute` para `runtime.workspace_root`. |
| **Duplicar constantes del layout en `xtask` + test de paridad** | `xtask` es un binario sin `lib`; otro crate no puede importar sus símbolos sin parseo frágil de texto. | `xtask` depende de `kat0-pipeline-engine` (Capa 3 → Capa 1) e importa `release_layout` directamente. |
| **Empaquetar `.zip` en Windows con `Compress-Archive`** | Es un cmdlet de PowerShell que requiere `powershell -Command`, rompiendo la regla de cero shell inline. | `tar -a -c -f <archivo>.zip` (`tar.exe` / bsdtar incluido en Windows 10+/Server) con `argv` directo. |
| **Publicar GitHub Release antes de crates.io (o crates antes sin draft)** | Deja visible un release público incompleto si crates.io falla a mitad de la cadena (y crates.io no permite rollback). | Orden atómico en 3 pasos: `publish-draft → publish-crates → promote`. |
| **Job artifacts de GitLab para los assets del release** | Los job artifacts expiran y dejan releases con enlaces rotos. | **GitLab Generic Package Registry** (persistente y verificable por SHA-256). |
| **Pasar `targets`/`environment`/`kat0_from` solo por CLI a `export-release`** | Obligaría a duplicar flags largos en `export-release --github --check` en CI, propenso a drift. | Declarar la configuración estable en `[ci.release]` dentro de `release.toml`. |
| **Mezclar el endurecimiento *fail-closed* de `DagScheduler::skip_reason_for` en este flujo** | Altera la semántica de workflows existentes de usuarios; mezclarlo con el release complica revisión y rollback. | PR independiente con tests de regresión y entrada explícita en `CHANGELOG.md`. |
| **Crear un crate nuevo para releases** | Añade manifiesto, lockfile y API pública sin una frontera real de `unsafe`, target o publicación separada. | Módulos cohesivos en `protocol`, `engine`, `server` y `xtask`. |

---

## 6. Qué evitar

- Clientes nativos de las APIs de GitHub/GitLab dentro de `server` o `engine`.
- Guardar el resultado de `std::fs::canonicalize` como `cwd` en Windows (prefijos UNC `\\?\`).
- Invocar sub-workflows bajo `workflows/` en CI sin `--workspace-root .`, o usar rutas relativas a `current_dir()` dentro de `xtask/src/release/`.
- Lógica de negocio en el YAML o scripts Python/Bash/PowerShell inline (`Compress-Archive`, `sh -c`, `powershell -Command`).
- Ejecutar `cargo run` o `cargo publish` (sin `--no-verify`) con `GH_TOKEN` o `CARGO_REGISTRY_TOKEN` presentes en el entorno.
- Definir `GH_TOKEN` o `CARGO_REGISTRY_TOKEN` a nivel de workflow o de job en el YAML generado, u omitir `secrets = ["CARGO_REGISTRY_TOKEN"]` en modo OIDC.
- Quitar `environment: release` de `publish-crates` mientras crates.io Trusted Publishing valide ese claim en el JWT OIDC.
- Duplicar constantes del layout entre `engine` y `xtask` en lugar de importarlas desde `engine::ci_export::release_layout`.
- Usar `curl -f` o sin `--proto =https --max-time 30` contra el sparse index.
- Crear releases sin `--verify-tag` o promover un release si alguno de los 6 crates está `Missing` o `Yanked`.
- Depender de cachés en jobs de publicación o crear crates nuevos antes de justificar una frontera real.
