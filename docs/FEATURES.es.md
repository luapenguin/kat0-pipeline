# Capacidades y Funcionalidades de `kat0-pipeline`

> Documento generado directamente a partir del código fuente del workspace (`protocol`, `engine`, `reporter`, `store`, `playwright`, `client`, `server`, `xtask`, `e2e` y `fuzz`).

---

## ¿Qué se puede hacer con `kat0-pipeline`?

`kat0-pipeline` es un orquestador CLI local-first, motor de workflows DAG, visor interactivo en vivo/offline y conjunto de librerías Rust componibles. En la práctica permite:

1. **Ejecutar pipelines declarativos locales o en CI (estilo GitHub Actions / GitLab CI local):** definir workflows DAG en TOML o JSON con matrices estáticas o dinámicas, condiciones `if`, reintentos con backoff, sharding, artefactos entre jobs, secretos cifrados y sandboxes/contenedores efímeros + servicios por job (ej. bases de datos o cachés).
2. **Orquestar y visualizar en vivo cualquier runner o suite de pruebas externa:** lanzar comandos vía `run` sobre IPC local privado (NDJSON v3) o integrar las librerías `kat0-pipeline-reporter` / `kat0-pipeline-playwright` para seguir el progreso en tiempo real en terminal y navegador (SSE).
3. **Generar reportes HTML interactivos 100 % offline y JUnit XML:** producir un `index.html` autocontenido (con el panel WASM Leptos embebido mediante `data:` URLs, sin ninguna petición de red externa) junto con snapshots JSON v2 y reportes JUnit XML 1.0 listos para CI.
4. **Ingestar reportes de otros test runners:** traducir salidas de `cargo-nextest` / `libtest`, JUnit XML, `pytest` JSON y `vitest` / `jest` JSON a NDJSON v3, reportes HTML interactivos, JUnit XML y diagnósticos automáticos.
5. **Acelerar ciclos de desarrollo y CI:** ejecutar solo los jobs impactados por `git diff` (`--changed-since`), re-ejecutar únicamente fallos previos (`--rerun-failed`), usar modo `watch` con debounce, repartir suites en shards balanceados por duración histórica (`--shard` + `merge`) y detectar tests flaky sobre historial SQLite.
6. **Mantener CI y releases portables y sincronizados:** auditar portabilidad multiplataforma (`check --strict-portable`), generar o verificar drift de workflows finos fijados por SHA para GitHub Actions y GitLab CI (`export-ci`), y generar workflows endurecidos de release (`export-release`) con canales componibles de GitHub Releases y/o crates.io.

---

## 1. CLI: 16 subcomandos

El binario `kat0-pipeline` ([`server/src/cli/mod.rs`](../server/src/cli/mod.rs)) soporta `-h`/`--help`, `help <subcomando>`, `-V`/`--version` y los siguientes 16 subcomandos:

| Subcomando | Descripción | Opciones clave | Implementación |
|---|---|---|---|
| `init` | Genera un `kat0-pipeline.toml` inicial desde plantillas integradas. | `--template <rust\|playwright-e2e\|monorepo-shard-merge\|ephemeral-sandbox>`, `--out <FILE>`, `--force` | [`server/src/cli/init.rs`](../server/src/cli/init.rs) |
| `check` | Valida un workflow (DAG, lockfile SHA-256, digests fijados) y ejecuta el linter de portabilidad. | `--lockfile <FILE>`, `--strict-digests`, `--strict-portable`, `--json` | [`server/src/cli/check.rs`](../server/src/cli/check.rs) |
| `exec` | Ejecuta un workflow declarativo TOML o JSON completo con DAG, matrices, sharding, impacto, sandboxes, servicios, CAS, vault e historial. | `--ui <terminal\|browser\|both>`, `--workers`, `--fail-fast`, `--shard`, `--shard-strategy`, `--shard-timings`, `--rerun-failed`, `--changed-since`, `--strict-digests`, `--json`, `--artifact-store`, `--lockfile`, `--history-db`, `--vault`, `--var`, `--event`, `--event-file`, `--trigger`, `--junit`, `--report-dir`/`--output-dir`, `--no-html`, `--no-open`, `--verbose`, `--grace-ms`, `--shutdown-grace-ms` | [`server/src/cli/exec.rs`](../server/src/cli/exec.rs), [`server/src/exec/mod.rs`](../server/src/exec/mod.rs) |
| `run` | Orquesta un comando arbitrario conectado por IPC privado (NDJSON v3) con progreso en vivo y reporte final. | `--ui`, `--fail-fast`, `--shard`, `--rerun-failed`, `--history-db`, `--junit`, `--report-dir`/`--output-dir`, `--no-html`, `--no-open`, `--verbose`, `--grace-ms`, `--shutdown-grace-ms` | [`server/src/cli/run.rs`](../server/src/cli/run.rs), [`server/src/runner.rs`](../server/src/runner.rs) |
| `watch` | Observa rutas locales con polling (sin red) y debounce; cancela ordenadamente la ejecución activa al detectar cambios y relanza el workflow. | `--paths`/`--path`, `--debounce-ms` (`50..=30000`), `--poll-ms` (`50..=5000`), `--max-runs`, `--ui`, `--workers`, `--fail-fast`, `--history-db`, `--vault`, `--var`, `--report-dir`, `--no-html`, `--no-open`, `--verbose` | [`server/src/cli/watch.rs`](../server/src/cli/watch.rs), [`server/src/watch.rs`](../server/src/watch.rs) |
| `output` | Escribe pares validados `KEY=VALUE` en `KAT0_PIPELINE_OUTPUT` (`output set`) sin depender de redirecciones de shell. | `set [--file <PATH>] <KEY> <VALUE>` | [`server/src/cli/output.rs`](../server/src/cli/output.rs) |
| `ingest` | Traduce reportes externos (`nextest`/`libtest`, `junit`, `pytest`, `vitest`/`jest`) a NDJSON v3 o a snapshot + HTML + JUnit con diagnósticos. | `--format`, `--title`, `--job-id`, `--job-title`, `--stdout`, `--ndjson`, `--report-dir`/`--output-dir`, `--no-html`, `--junit` | [`server/src/cli/ingest.rs`](../server/src/cli/ingest.rs) |
| `export-ci` | Genera o verifica drift (`--check`) de wrappers finos fijados por SHA para GitHub Actions o GitLab CI sincronizados con `kat0-pipeline.toml`. | `--github` / `--gitlab`, `--workflow`, `--out`, `--os <linux,macos,windows>`, `--shards`, `--shard-strategy`, `--strict-digests`, `--check-portable`/`--no-check-portable`, `--version`, `--sha256`, `--repo`, `--check`, `--force` | [`server/src/cli/export_ci.rs`](../server/src/cli/export_ci.rs) |
| `export-release` | Genera o verifica drift (`--check`) de workflows endurecidos de release para GitHub Actions o GitLab CI sincronizados con `release.toml` y `[ci.release]` (`publish_github` / `publish_crates`). | `--github` / `--gitlab`, `--workflow`, `--out`, `--kat0-from <release\|source>`, `--version`, `--repo`, `--check`, `--force` | [`server/src/cli/export_release.rs`](../server/src/cli/export_release.rs) |
| `merge` | Fusiona entre 1 y 256 snapshots v2 shardados en un único snapshot, reporte HTML offline y JUnit XML. | `--report-dir`/`--output-dir`, `--junit`, `--no-html` | [`server/src/cli/merge.rs`](../server/src/cli/merge.rs) |
| `export` | Exporta un snapshot JSON v2 validado a JUnit XML 1.0. | `--junit <OUTPUT_XML> <SNAPSHOT_JSON>` | [`server/src/cli/export.rs`](../server/src/cli/export.rs) |
| `history` | Consulta, inspecciona, compara y poda el historial SQLite (`.kat0/history.db`). | `list [--limit --status --json]`, `show <RUN_ID> [--json]`, `diff <RUN_A> <RUN_B> [--json]`, `prune [--keep-last --max-age --artifact-store --json]` | [`server/src/cli/history.rs`](../server/src/cli/history.rs) |
| `stats` | Calcula puntuaciones históricas de tests flaky en ejecuciones recientes. | `--flaky`, `--history-db`, `--window`, `--threshold`, `--quarantine-file`, `--json` | [`server/src/cli/stats.rs`](../server/src/cli/stats.rs) |
| `vault` | Gestiona secretos locales cifrados (`.kat0/vault.enc`) usando ChaCha20-Poly1305. | `set <NAME> [--vault --from-env\|--value]`, `list [--vault]`, `remove <NAME> [--vault]` | [`server/src/cli/vault.rs`](../server/src/cli/vault.rs) |
| `sample` | Genera un reporte HTML offline de ejemplo desde el fixture embebido sin ejecutar comandos ni abrir red. | — | [`server/src/cli/preview.rs`](../server/src/cli/preview.rs) |
| `import` | Valida un snapshot JSON v2 finalizado y genera un reporte HTML offline autocontenido. | `<FILE>` | [`server/src/cli/publication.rs`](../server/src/cli/publication.rs), [`server/src/import.rs`](../server/src/import.rs) |
| `serve` | Sirve un archivo snapshot JSON v2 en `127.0.0.1` con actualizaciones en vivo por SSE hasta EOF en `stdin`. | `<FILE>` | [`server/src/cli/live.rs`](../server/src/cli/live.rs) |

---

## 2. Motor DAG, Workflows Declarativos y Automatización (`kat0-pipeline-engine`)

El crate [`engine/`](../engine/src/lib.rs) es un motor de dominio 100 % puro (cero I/O, cero async/Tokio, `#![forbid(unsafe_code)]`) que proporciona:

### 2.1 Planificación y ejecución DAG ([`engine/src/dag/mod.rs`](../engine/src/dag/mod.rs), [`engine/src/workflow/mod.rs`](../engine/src/workflow/mod.rs))
- **Validación y orden topológico:** detección de ciclos y dependencias duplicadas o inexistentes mediante el algoritmo de Kahn preservando el orden de declaración en empates.
- **Agrupación automática en etapas/columnas:** programación dinámica de profundidad máxima (`layer[j] = max(layer[dep] + 1)`) garantizando que toda dependencia quede en una columna estrictamente anterior.
- **Planificador (`DagScheduler`):** maneja concurrencia global (`workers`), concurrencia por grupo de matriz (`matrix.max_parallel`), cascada de skips en punto fijo, `fail_fast` global y por grupo de matriz, cancelación y reintentos sin perder consistencia de estados.
- **Formatos:** workflows declarativos en **TOML** y **JSON** (`schema_version = 1`, `#[serde(deny_unknown_fields)]`, límite `256 KiB`).

### 2.2 Lenguaje de expresiones condicionales (`if`) ([`engine/src/expr.rs`](../engine/src/expr.rs))
- Evaluador booleano total (sin panics), acotado en tamaño (`MAX_EXPR_BYTES = 1024`), profundidad de AST (`MAX_EXPR_AST_DEPTH = 16`) y tokens (`256`).
- **Predicados integrados:** `success()`, `failure()`, `always()`, `cancelled()`.
- **Referencias con ámbito:**
  - `needs.<job_id>.result`
  - `needs.<job_id>.outputs.<key>`
  - `env.<KEY>`, `vars.<KEY>`, `matrix.<KEY>`, `event.<KEY>`
- **Operadores:** `||`, `&&`, `!`, `==`, `!=`, paréntesis `(...)`, literales booleanos y strings con comillas simples o dobles.
- **Salidas de jobs portables:** `KAT0_PIPELINE_OUTPUT` + comando `kat0-pipeline output set KEY VALUE` (con fast-path nativo en `exec` sin invocar subproceso externo cuando el argv es `["kat0-pipeline", "output", "set", ...]`).

### 2.3 Matrices estáticas y expansión dinámica en tiempo de ejecución ([`engine/src/matrix.rs`](../engine/src/matrix.rs), [`protocol/src/v3/reducer/expand.rs`](../protocol/src/v3/reducer/expand.rs))
- **Matrices estáticas:** producto cartesiano determinista por ejes (`axes`), filtros parciales (`exclude`), adiciones/enriquecimiento (`include`), límites de concurrencia (`max_parallel`), `fail_fast`, interpolación `${{ matrix.<key> }}` / `${matrix.<key>}` y fan-in automático en los `needs` de jobs posteriores.
- **Expansión dinámica de grafos (`matrix.from_output`):** un job plantilla puede declarar `matrix.from_output = "needs.<parent>.outputs.<key>"`. Cuando el job padre termina con éxito y produce un JSON de entradas (`{"include": [...]}` o `[...]`), `exec` expande el grafo en vivo emitiendo `Event::GraphExpanded` con proveniencia verificable (`JobOrigin::Dynamic { parent_job_id, payload_sha256 }`), profundidad acotada (`<= 1`) y validación `--strict-digests` sobre los nuevos jobs.

### 2.4 Workflows reutilizables (`uses`) y lockfile SHA-256 ([`engine/src/reusable.rs`](../engine/src/reusable.rs))
- Permite modularizar pipelines invocando otros archivos locales (`uses = "./ci/build.toml"`), con límite de profundidad (`<= 8`) y detección de ciclos.
- **Lockfile criptográfico (`.kat0/workflows.lock`):** verifica el SHA-256 de cada workflow reutilizado antes de compilarlo.
- **Inputs tipados:** validación estricta de `string`, `bool`, `int` y `enum` con valores por defecto e interpolación `${{ inputs.<key> }}`.
- **Cero herencia implícita de secretos:** el llamador debe declarar y pasar explícitamente exactamente los secretos requeridos por el workflow invocado.

### 2.5 Reintentos, sharding, impacto Git y rerun
- **Políticas y presupuestos de reintentos ([`engine/src/retry.rs`](../engine/src/retry.rs)):** backoff fijo o exponencial (con jitter determinista vía `splitmix64`, tope de 10 min), filtrado por `FailureKind` (`startup`, `assertion`, `timeout`, `execution`) y `RetryBudget` global por ejecución.
- **Sharding determinista ([`engine/src/shard.rs`](../engine/src/shard.rs)):** hasta 256 shards (`--shard K/N`) con 3 estrategias:
  - `hash` (hash consistente sobre SHA-256, por defecto)
  - `round-robin`
  - `duration` (bin-packing LPT usando tiempos de un snapshot previo `--shard-timings` o promedios del historial SQLite)
- **Merge de snapshots ([`engine/src/merge.rs`](../engine/src/merge.rs)):** combina hasta 256 snapshots v2 shardados verificando identidad topológica, prioridad determinista de estados (`Failed > Cancelled > Running > Passed > Skipped > ShardExcluded > Pending`), unión de casos/pasos/adjuntos y revalidación completa.
- **Análisis de impacto por rutas ([`engine/src/impact.rs`](../engine/src/impact.rs)):** `--changed-since <git-ref>` filtra jobs mediante globs `paths` / `paths_ignore` usando DP en tiempo lineal (inmune a ReDoS/backtracking catastrófico) y expande la clausura transitiva de `needs`.
- **Rerun de fallos ([`engine/src/rerun.rs`](../engine/src/rerun.rs)):** `--rerun-failed <snapshot|latest>` selecciona solo jobs/cases fallidos, cancelados o recién añadidos, sus `needs` transitivos y jobs `always()` afectados.

### 2.6 Linter estático de portabilidad ([`engine/src/workflow/mod.rs`](../engine/src/workflow/mod.rs))
Audita automáticamente jobs nativos (omitiendo los herméticos en sandbox) y reporta problemas accionables:
- `output_shell_redirection`: redirecciones de shell hacia `$KAT0_PIPELINE_OUTPUT` / `%KAT0_PIPELINE_OUTPUT%`.
- `posix_shell_construct`: sintaxis POSIX no portable (`if [`, `[[ `, `export `, `$(`, `set -e`, `rm -rf`, `chmod`, `sh -c`, etc.).
- `windows_shell_construct`: sintaxis Windows no portable (`cmd /c`, `powershell`, `pwsh`, `if exist`, `%errorlevel%`, etc.).
- `shell_binary_invocation`: comandos `command = [...]` que invocan directamente `sh`, `bash`, `zsh`, `dash`, `cmd.exe`, `powershell` o `pwsh`.

### 2.7 Ingesta de reportes externos y exportación a CI
- **Ingesta ([`engine/src/ingest/mod.rs`](../engine/src/ingest/mod.rs)):** convierte hasta `4 MiB` de reportes de `cargo-nextest`/`libtest`, **JUnit XML** (scanner XML 1.0 sin dependencias con defensa anti-XXE rechazando `<!DOCTYPE` y `<!ENTITY`), `pytest` JSON y `vitest`/`jest` JSON en eventos NDJSON v3 monotónicos con clasificación de `FailureKind` y metadatos de ubicación para diagnóstico.
- **Exportación a CI ([`engine/src/ci_export/`](../engine/src/ci_export/mod.rs)):** genera workflows finos para **GitHub Actions** y **GitLab CI**, con configuración declarativa de triggers de GitHub Actions (`[ci.github.triggers]` para `push`, `pull_request` con `branches`/`types` y `workflow_dispatch`) y concurrencia (`[ci.github.concurrency]` con `enabled`, `group` opcional con valor por defecto `${{ github.workflow }}-${{ github.ref }}` y `cancel_in_progress`), soporte multi-OS (`linux`, `macos`, `windows`), descarga verificada por SHA-256 (`sha256sum`, `shasum -a 256`, `Get-FileHash`), propagación automática de `--strict-digests`, verificación opcional de portabilidad, sharding + merge de artefactos y detección de drift (`--check`).
- **Plantillas `init`:** `rust`, `playwright-e2e`, `monorepo-shard-merge` y `ephemeral-sandbox`.

---

## 3. Sandboxes Efímeros, Contenedores de Servicio y Adaptadores

### 3.1 Sandboxes efímeros ([`engine/src/sandbox/`](../engine/src/sandbox/mod.rs), [`server/src/sandbox/`](../server/src/sandbox/mod.rs))
- **Backends integrados:**
  - `native` (por defecto)
  - `podman`, `docker`, `oci` (cualquier CLI OCI compatible: `podman`, `docker`, `nerdctl`, `finch`, `lima-nerdctl`, con soporte de `oci_runtime` como `krun`)
  - `microsandbox` (`msb`)
  - `apptainer` (con verificación SHA-256 en streaming y tiempo constante del archivo `.sif` antes de ejecutar)
  - `external`: drivers personalizados declarados en `[sandbox_drivers.<name>]`, confinados al workspace, verificados por SHA-256 y `SandboxDriverManifest`, y comunicados por RPC JSON-line (`Run` / `Cleanup`) sin pasar valores de secretos en `argv` ni en JSON ([`server/src/sandbox/external.rs`](../server/src/sandbox/external.rs)).
- **Hardening automático en contenedores:** `--rm`, `--init`, `--read-only`, `--tmpfs /tmp:rw,noexec,nosuid,size=256m`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `network = "none"` por defecto, límites `cpu` / `memory_mb`, montaje del workspace en solo lectura (`read_only_workspace = true` por defecto), directorios privados de intercambio (`/kat0-out`, `/kat0-artifacts`), verificación `--strict-digests` y limpieza forzada (`kill` + `rm -f`) ante fallo, timeout o cancelación.

### 3.2 Contenedores de servicio efímeros por job ([`engine/src/sandbox/services.rs`](../engine/src/sandbox/services.rs), [`server/src/sandbox/services.rs`](../server/src/sandbox/services.rs))
- Declarables en `[jobs.<id>.services.<name>]` (hasta 8 servicios por job).
- Crea una red bridge efímera aislada por job, arranca cada servicio endurecido (`--cap-drop=ALL`, `--security-opt=no-new-privileges`) con puertos publicados en `127.0.0.1::<port>`, espera readiness probes (`tcp_port` o `command` vía `exec`), inyecta `KAT0_SERVICE_<NAME>_HOST` y `KAT0_SERVICE_<NAME>_PORT_<P>` (usando `127.0.0.1` en jobs nativos o el alias DNS en jobs con sandbox OCI), y garantiza teardown en orden inverso tanto de forma asíncrona como en `Drop`.

### 3.3 Adaptadores de steps (`StepAdapter`) ([`engine/src/adapter.rs`](../engine/src/adapter.rs), [`server/src/adapters.rs`](../server/src/adapters.rs))
- **Integrados:**
  - `exec`: ejecución de comando shell con `KAT0_PIPELINE_OUTPUT`, timeout y cancelación.
  - `ndjson`: lanza un subproceso conectado a un socket IPC privado NDJSON v3 y propaga fallos o errores de protocolo.
  - `http`: sonda HTTP en Tokio puro sin dependencias externas (`GET`/`HEAD`/`POST`, validación de `expect_status` y `expect_body_contains`, límite de respuesta `64 KiB`).
- **Externos (`[adapters.<name>]`):** binarios locales confinados al workspace, verificados por SHA-256 antes de ejecutarse, con lista blanca de capacidades (`ExecProcess`, `NetworkHttp`, `ReadWorkspace`, `WriteArtifacts`, `EmitNdjson`, `BrowserAutomation`), protocolo JSON-line acotado (`64 KiB`) y recolección segura de `outputs`.

---

## 4. Almacenamiento Local, Secretos, Historial, Flakiness y Diagnóstico

### 4.1 Almacén CAS de artefactos (`kat0-pipeline-store`) ([`store/src/cas.rs`](../store/src/cas.rs))
- Almacén direccionado por contenido SHA-256 (`blobs/<2-hex>/<sha256>` + manifiesto `runs/<run_id>/index.json`) con permisos privados `0700`.
- Carga y descarga entre jobs (`artifacts.upload` / `artifacts.download`) con TTL (`retention_days`), verificación SHA-256 en cada lectura, idempotencia en reintentos, protección contra symlinks/escape de workspace/clobber, cuotas estrictas (`64 MiB`/artefacto, `256 MiB`/run) y recolección de basura (`prune_expired`).
- En modo live HTTP, los artefactos se descargan de forma segura en `GET /artifacts/{sha256}/{filename}` con `Content-Type: application/octet-stream` y `Content-Disposition: attachment`.

### 4.2 Historial SQLite WAL embebido ([`store/src/history/mod.rs`](../store/src/history/mod.rs), [`engine/src/history.rs`](../engine/src/history.rs))
- Base de datos embebida (`rusqlite` en modo `WAL`, `foreign_keys = ON`, permisos `0600`) con migraciones versionadas (esquema v3).
- Registra ejecuciones, jobs (incluyendo proveniencia `static`/`dynamic` + `parent_job_id` + `payload_sha256`), casos, artefactos y auditoría de secretos (solo nombres y proveedor, jamás valores).
- Permite listar, inspeccionar, calcular `diff` (regresiones, arreglos y deltas de duración), podar historial + snapshots + CAS, alimentar duraciones al sharding LPT, aportar contexto histórico al diagnóstico y resolver `--rerun-failed latest`.

### 4.3 Análisis de tests flaky y cuarentena ([`engine/src/flaky.rs`](../engine/src/flaky.rs))
- Analiza hasta `200` ejecuciones recientes por caso (`stats --flaky`) y calcula un `flake_score` en `[0.0, 1.0]`:
  - `50 %` tasa de oscilación (flips paso↔fallo)
  - `20 %` fallos/pasos contradictorios sobre el mismo commit SHA
  - `25 %` tasa de éxito en reintentos
  - `5 %` varianza `4 * p * (1 - p)`
- Soporta archivos `QuarantinePolicy` (TOML/JSON) para anotar casos conocidos como en cuarentena de forma estrictamente informativa (nunca oculta ni silencia un fallo).

### 4.4 Vault cifrado local y redacción de secretos ([`store/src/vault.rs`](../store/src/vault.rs), [`engine/src/secret.rs`](../engine/src/secret.rs), [`reporter/src/redact.rs`](../reporter/src/redact.rs))
- **Vault cifrado:** `EncryptedVaultProvider` cifra secretos locales con **ChaCha20-Poly1305**, derivación de clave **PBKDF2-HMAC-SHA256** (100 000 iteraciones, salt aleatorio de 16 B y nonce aleatorio de 12 B vía CSPRNG del SO), AAD (`kat0-pipeline-vault-v1`), borrado de memoria con `zeroize` y escritura atómica con permisos `0600`.
- **Resolución con mínimo privilegio:** `ChainedSecretProvider` encadena `EncryptedVaultProvider` y `EnvAllowlistProvider`, resolviendo únicamente los secretos declarados por cada job y generando auditoría por nombre.
- **Redacción automática:** `SecretRedactor` / `Redactor` enmascara secretos registrados ordenados *longest-first* (evitando fugas parciales de subcadenas), y `redact_common_credentials` enmascara credenciales en URLs (`scheme://user:pass@host`) y cabeceras `Bearer <token>`. Se aplica a stdout/stderr en tiempo real, errores, outputs de jobs, JUnit XML, diagnósticos y resúmenes JSON.

### 4.5 Motor de diagnóstico accionable ([`engine/src/diagnostics/mod.rs`](../engine/src/diagnostics/mod.rs))
- Correlaciona fallos tipados, extractos redactados de `stderr`, historial SQLite, metadata de sandboxes y resultados del linter de portabilidad.
- **9 reglas deterministas ordenadas:** `port_in_use`, `digest_mismatch`, `sandbox_runtime_error`, `non_portable_shell`, `missing_binary`, `step_timeout`, `startup_failure`, `assertion_failed` y `execution_failed`.
- **Clasificación de origen (`FailureOrigin`):** `NewRegression`, `KnownFlaky`, `PersistentFailure`, `EnvironmentIssue`.
- Extrae ubicaciones `archivo:línea` (Rust, Python, Jest/Vitest, JUnit), adjunta el último commit verde (`last_passed_git_sha`), explica la causa probable, sugiere hasta 5 correcciones y genera el comando exacto de `rerun`.

---

## 5. Visualización: Panel WASM, Reportes Offline, Terminal, JSON y JUnit

### 5.1 Panel interactivo WASM Leptos CSR ([`client/src/`](../client/src/lib.rs))
Compilado a `wasm32-unknown-unknown` (CSR puro, `opt-level = "z"`, LTO) y embebido directamente en el binario `server`:
- **4 pestañas:**
  - `Pipeline`: grafo DAG SVG interactivo por columnas con conectores ortogonales/curvos, **grupos de matriz colapsables** que reenrutan las aristas dinámicamente al colapsarse, y redibujo reactivo en vivo ante `GraphExpanded` sin recargar la página ([`client/src/graph.rs`](../client/src/graph.rs)).
  - `Jobs`: listado de todos los jobs de test.
  - `Failed`: vista filtrada reactivamente a jobs fallidos + sección completa de tarjetas de diagnóstico accionable ([`client/src/components/diagnostics.rs`](../client/src/components/diagnostics.rs)).
  - `Tests`: vista expandida en línea con los pasos y casos de cada test job.
- **Drawer lateral `#timeline`:** muestra métricas, badges `Flaky (attempt N)` / `Attempt N` / `Dynamic`, proveniencia dinámica (job padre + SHA-256), etiquetas de matriz (`key=value`), historial de intentos fallidos, adjuntos, pasos/casos anidados y diagnósticos.
- **Modo Live (SSE `/events` + `/snapshot`):** recibe actualizaciones en vivo por `EventSource`, maneja desconexiones transitorias con resincronización vía `GET /snapshot` y cierra el stream limpiamente al llegar a un estado terminal ([`client/src/stream.rs`](../client/src/stream.rs)).
- **Modo 100 % Offline:** `Bundle` incrusta CSS, JS y WASM como `data:` URLs en un único `index.html` sin peticiones externas ([`server/src/bundle.rs`](../server/src/bundle.rs)).
- **Accesibilidad y diseño responsive:** modo claro/oscuro automático (`prefers-color-scheme`), soporte `prefers-reduced-motion`, foco visible (`:focus-visible`), navegación por teclado (`ArrowLeft`, `ArrowRight`, `Home`, `End`, `Escape` restaurando el foco al botón origen) y scroll horizontal contenido ([`client/src/components/tabbar.rs`](../client/src/components/tabbar.rs), [`client/report.css`](../client/report.css)).

### 5.2 Terminal, JSON Pre-flight y JUnit XML
- **Presentador de terminal ([`server/src/ui/terminal.rs`](../server/src/ui/terminal.rs)):** detecta TTY, `TERM=dumb`, variable `CI` y ancho de terminal (`COLUMNS` / `stty size`); usa colores ANSI y redibujo in-place en TTY, o salida limpia sin truncar en CI; muestra expansión dinámica, pasos `--verbose`, badges flaky/retry/skip y bloque de diagnósticos.
- **Pre-flight JSON (`exec --json`):** emite un `PreflightSummary` compacto y redactado a `stdout` (desviando `stdout` de los hijos a `stderr`) ideal para integración con scripts o agentes ([`protocol/src/v3/reducer/summary.rs`](../protocol/src/v3/reducer/summary.rs)).
- **JUnit XML 1.0 ([`server/src/junit.rs`](../server/src/junit.rs)):** genera `<testsuite>`, `<testcase>`, `<flakyFailure>`, `<rerunFailure>`, `<failure type="...">` y `<skipped message="..."/>`, escapando entidades y eliminando caracteres de control XML ilegales.

---

## 6. SDK Rust para Productores Personalizados y Playwright E2E

### 6.1 `kat0-pipeline-protocol` ([`protocol/src/`](../protocol/src/lib.rs))
- Modelo de dominio tipado (`Definition`, `Column`, `Job`, `Case`, `Step`, `Status`, `FailureKind`, `SkipReason`, `JobOrigin`, `AttemptRecord`, `Attachment`, `DiagnosticHint`, `Snapshot`, `PreflightSummary`), `PipelineBuilder` fluido, codecs v2 y NDJSON v3 (11 eventos), máquina de estados `RunState` y límites centralizados en [`protocol/src/limits.rs`](../protocol/src/limits.rs).

### 6.2 `kat0-pipeline-reporter` ([`reporter/src/`](../reporter/src/lib.rs))
- **`Reporter`, `JobReporter` y `CaseReporter`:** emiten eventos NDJSON v3 por IPC local privado (Unix socket / Windows Named Pipe) con backpressure acotado, degradación automática a modo standalone si no hay orquestador, RAII `ScopeGuard` ante cancelación, `TickGuard`, combinadores asíncronos (`join`, `within`, `retry`, `with_cleanup`) y persistencia atómica `SnapshotFile`.
- **`FixtureRegistry` ([`reporter/src/fixtures.rs`](../reporter/src/fixtures.rs)):** inyección de dependencias asíncrona con 4 scopes jerárquicos (`Run -> Worker -> Job -> Case`), ordenación topológica, teardown estricto en orden LIFO y rollback automático ante fallos de inicialización.
- **`PipelineHarness` ([`reporter/src/harness/mod.rs`](../reporter/src/harness/mod.rs)):** framework completo para construir binarios de pruebas en Rust (`Prepare -> DAG Test Jobs/Cases -> Checks -> Cleanup garantizado`), con CLI integrado (`--filter`, `--list`, `--fail-fast`, `--workers`, `--retries`, `--shard`, `--shard-strategy`, `--shard-timings`, `--rerun-failed`, `--report-dir`) y soporte de matrices.

### 6.3 `kat0-pipeline-playwright` ([`playwright/src/`](../playwright/src/lib.rs))
- **`PlaywrightAdapter`:** implementación de `StepAdapter` para Firefox, Chromium y WebKit con validación estricta de URL (`http://`/`https://`) y timeouts.
- **`FirefoxSession`:** gestión del ciclo de vida del navegador con soporte para ejecutables fijados (`pinned_executable`) y clasificación automática de errores (`Assertion`, `Timeout`, `Startup`).
- **Fixtures componibles:** `BrowserFixture` (`Worker`), `StorageStateFixture` (`Run`), `ContextFixture` (`Case`, hereda `StorageState` automáticamente) y `PageFixture` (`Case`).
- **`with_trace_on_failure`:** inicia tracing con capturas de pantalla; si el test pasa lo descarta sin I/O, y si falla guarda `trace.zip` y adjunta automáticamente un screenshot PNG (`image/png`) al `CaseReporter`.

---

## 7. Seguridad, Integridad y Variables de Entorno

### Controles de seguridad implementados en código
- **Cero `unsafe` y cero panics recuperables:** `#![forbid(unsafe_code)]` en todo el workspace (manejo de señales y grupos de procesos Unix vía `rustix::process`); `unwrap`/`expect`/`dbg!`/`todo!`/`unimplemented!` prohibidos por lints del workspace.
- **IPC local privado ([`server/src/transport/ipc.rs`](../server/src/transport/ipc.rs)):** Unix socket dentro de directorio `0700` con verificación de UID (`peer_cred()`); Windows Named Pipe con `first_pipe_instance(true)` y `reject_remote_clients(true)`; tope de 32 conexiones concurrentes y lectura acotada por línea.
- **HTTP/SSE endurecido solo en loopback ([`server/src/transport/http/mod.rs`](../server/src/transport/http/mod.rs), [`server/src/transport/sse.rs`](../server/src/transport/sse.rs)):** enlace exclusivo a `127.0.0.1` en puerto efímero; validación exacta de cabecera `Host` (`421` contra DNS rebinding); rechazo `403` si `Sec-Fetch-Site` no es `same-origin`/`none` en `/events`, `/snapshot` y `/artifacts/`; cabeceras `CSP` (con hash SHA-256 del loader, sin `script-src 'unsafe-inline'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`; límite de 8 clientes SSE concurrentes.
- **Escape y publicación atómica:** escape de `<` como `\u003c` en `<script id="run-data">`; allowlist estricta MIME en adjuntos (`image/png`, `image/webp`, `image/jpeg`, `text/plain`, `application/json`; nunca HTML/SVG/JS); escritura atómica con archivo temporal + `sync_all()` + `persist_noclobber` para HTML, snapshots, JUnit, blobs CAS y workflows; verificación SHA-256 en lockfiles, adaptadores externos, drivers de sandbox, imágenes `.sif` y lecturas CAS.

### Variables de entorno soportadas
| Variable | Función |
|---|---|
| `KAT0_PIPELINE_EVENTS_SOCK` | Ruta del socket Unix o Named Pipe para streaming NDJSON v3. |
| `KAT0_PIPELINE_FAIL_FAST` | Propaga `--fail-fast` (`1`) al proceso hijo en `run`. |
| `KAT0_PIPELINE_SHARD` | Propaga `<K/N>` al proceso hijo en `run` / `PipelineHarness`. |
| `KAT0_PIPELINE_SELECTION_FILE` | Ruta al `selection.json` temporal generado por `--rerun-failed`. |
| `KAT0_PIPELINE_OUTPUT` | Archivo `KEY=VALUE` para salidas de jobs en `exec`, `output set`, adaptadores y sandboxes. |
| `KAT0_PIPELINE_ARTIFACTS_DIR` | Directorio de intercambio de artefactos dentro de sandboxes (`/kat0-artifacts`). |
| `KAT0_PIPELINE_VAULT_KEY` | Clave maestra del vault cifrado ChaCha20-Poly1305. |
| `KAT0_SERVICE_<NAME>_HOST` / `_PORT_<P>` | Coordenadas inyectadas automáticamente por servicios efímeros de un job. |
| `PIPELINE_REPORT_ROOT` | Sobrescribe el directorio raíz de reportes (`target/pipeline` por defecto). |
| `PIPELINE_NO_OPEN` | Si vale `1`, desactiva la apertura automática del navegador. |
| `PLAYWRIGHT_BROWSERS_PATH` | Ruta personalizada de navegadores para `FirefoxSession::pinned_executable`. |

---

## 8. Tooling del Workspace, Pruebas E2E y Fuzzing

- **`xtask` ([`xtask/src/`](../xtask/src/main.rs)):**
  - `build-panel` / `verify-panel`: construye el panel WASM Leptos de forma reproducible bit-a-bit (`--remap-path-prefix` + normalización de `WASM_SPLIT_MARKER_`), verifica el presupuesto `<= 5 MiB` y valida hashes en `server/assets/manifest.json`.
  - `check-policy`: valida cabeceras `SPDX` en todos los `.rs` y verifica automáticamente las fronteras de dependencias entre los 9 crates usando `cargo metadata`.
  - `ci`: espejo local de las 6 etapas de CI (`lint-and-unit`, `msrv-core` 1.89, `msrv-playwright` 1.95, `package-and-install` con límite `< 10 MiB` por `.crate`, `assets-reproducibility`, `e2e-firefox`).
- **Suite E2E en navegador real ([`e2e/tests/pipeline_viewer.rs`](../e2e/tests/pipeline_viewer.rs)):** pruebas Playwright con Firefox verificando reportes offline (con red bloqueada), streaming SSE en vivo, expansión dinámica `GraphExpanded`, `run` sobre socket Unix, `exec` con matrices/retries/sharding/merge/rerun, tarjetas de diagnóstico, accesibilidad por teclado, modo oscuro y responsive (`390px`).
- **Fuzzing ([`fuzz/fuzz_targets/`](../fuzz/fuzz_targets/)):** 9 targets `libfuzzer` cubriendo `v2_decode`, `v3_stream`, `attachment_validator`, `expr_and_workflow`, `reusable_and_artifacts`, `flaky_and_vault`, `ingest_and_ci_export`, `sandbox_spec` y `diagnostics_and_portability` (incluyendo invariantes de no-fuga de secretos).
