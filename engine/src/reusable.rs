// SPDX-License-Identifier: AGPL-3.0-only

//! Static resolution of reusable workflows (`uses = "./workflows/build.toml"`), typed inputs,
//! explicit secret passing (zero implicit inheritance), cycle/depth checks, and SHA-256 lockfile
//! verification (`.kat0/workflows.lock`).

use std::collections::{BTreeMap, BTreeSet};

use kat0_pipeline_protocol::limits::{
    MAX_ID_BYTES, MAX_JOBS, MAX_WORKFLOW_BYTES, MAX_WORKFLOW_INCLUDE_DEPTH, MAX_WORKFLOW_INPUTS,
    MAX_WORKFLOW_SECRETS,
};
use serde::{Deserialize, Serialize};

use crate::{
    EngineError,
    adapter::AdapterInputType,
    artifact::{ArtifactDownloadSpec, ArtifactUploadSpec, JobArtifactsSpec, validate_sha256_hex},
    matrix::MatrixSpec,
    sha256,
    workflow::{WorkflowDoc, WorkflowJob, WorkflowStep},
};

/// Current schema version for `.kat0/workflows.lock` lockfiles.
pub const WORKFLOW_LOCKFILE_SCHEMA_VERSION: u32 = 1;

/// Typed input declaration on a reusable [`WorkflowDoc`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowInputSpec {
    /// Input type constraint (`string`, `bool`, `int`, or `enum`).
    #[serde(rename = "type", default)]
    pub kind: AdapterInputType,
    /// Allowed enum values when `kind == AdapterInputType::Enum`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
    /// Whether callers must explicitly supply this input when no default is defined.
    #[serde(default)]
    pub required: bool,
    /// Optional default value used when omitted by the caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    /// Short human-readable description.
    #[serde(default)]
    pub description: String,
}

/// Explicit output export mapping a callee job's output to the reusable workflow interface.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowOutputSpec {
    /// Callee job ID that emits the output.
    pub from_job: String,
    /// Output key emitted by `from_job`.
    pub output: String,
}

/// Pinned SHA-256 entry for one reusable workflow inside [`WorkflowLockfile`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowLockEntry {
    /// Expected 64-character lowercase hex SHA-256 digest of the reusable workflow file bytes.
    pub sha256: String,
}

/// Versioned lockfile (`.kat0/workflows.lock`) pinning reusable workflow files by SHA-256.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowLockfile {
    /// Lockfile format version; must equal [`WORKFLOW_LOCKFILE_SCHEMA_VERSION`] (`1`).
    pub schema_version: u32,
    /// Map from canonical relative POSIX workflow path -> pinned SHA-256 entry.
    #[serde(default)]
    pub workflows: BTreeMap<String, WorkflowLockEntry>,
}

impl WorkflowLockfile {
    /// Creates an empty lockfile at the current schema version.
    pub fn new() -> Self {
        Self {
            schema_version: WORKFLOW_LOCKFILE_SCHEMA_VERSION,
            workflows: BTreeMap::new(),
        }
    }

    /// Parses and validates a TOML workflow lockfile.
    pub fn parse_toml(input: &str) -> Result<Self, EngineError> {
        if input.len() > MAX_WORKFLOW_BYTES {
            return Err(EngineError::new(format!(
                "Workflow lockfile exceeds maximum of {} KiB",
                MAX_WORKFLOW_BYTES / 1024
            )));
        }
        let parsed: Self = toml::from_str(input).map_err(|error| {
            EngineError::new(format!("Invalid TOML workflow lockfile: {error}"))
        })?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Parses and validates a JSON workflow lockfile.
    pub fn parse_json(input: &str) -> Result<Self, EngineError> {
        if input.len() > MAX_WORKFLOW_BYTES {
            return Err(EngineError::new(format!(
                "Workflow lockfile exceeds maximum of {} KiB",
                MAX_WORKFLOW_BYTES / 1024
            )));
        }
        let parsed: Self = serde_json::from_str(input).map_err(|error| {
            EngineError::new(format!("Invalid JSON workflow lockfile: {error}"))
        })?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Validates schema version, canonical paths, and 64-hex SHA-256 entries.
    pub fn validate(&self) -> Result<(), EngineError> {
        if self.schema_version != WORKFLOW_LOCKFILE_SCHEMA_VERSION {
            return Err(EngineError::new(format!(
                "Unsupported workflow lockfile schema_version {}; expected {WORKFLOW_LOCKFILE_SCHEMA_VERSION}",
                self.schema_version
            )));
        }
        for (path, entry) in &self.workflows {
            let normalized = normalize_workflow_ref("", path)?;
            if normalized != *path {
                return Err(EngineError::new(format!(
                    "Workflow lockfile key {path:?} must be canonical relative path {normalized:?}"
                )));
            }
            validate_sha256_hex(&entry.sha256)?;
        }
        Ok(())
    }

    /// Verifies that `content` for `canonical_path` matches its pinned SHA-256 entry.
    pub fn verify(&self, canonical_path: &str, content: &str) -> Result<(), EngineError> {
        let Some(entry) = self.workflows.get(canonical_path) else {
            return Err(EngineError::new(format!(
                "Reusable workflow {canonical_path:?} is not pinned in workflows.lock"
            )));
        };
        let actual = sha256::hex_prefix(content.as_bytes(), 32);
        if actual != entry.sha256 {
            return Err(EngineError::new(format!(
                "SHA-256 mismatch for reusable workflow {canonical_path:?}: expected {}, got {actual}",
                entry.sha256
            )));
        }
        Ok(())
    }
}

impl Default for WorkflowLockfile {
    fn default() -> Self {
        Self::new()
    }
}

/// I/O-free loader abstraction allowing static reusable-workflow resolution in Layer 1.
pub trait WorkflowSource {
    /// Loads the UTF-8 source text for a validated canonical repository-relative path.
    fn load(&self, canonical_rel_path: &str) -> Result<String, EngineError>;
}

/// In-memory [`WorkflowSource`] useful for unit tests, fuzzing, and embedded workflows.
#[derive(Clone, Debug, Default)]
pub struct MemoryWorkflowSource {
    files: BTreeMap<String, String>,
}

impl MemoryWorkflowSource {
    /// Inserts a canonical relative workflow file into the in-memory map.
    pub fn insert(&mut self, path: impl Into<String>, content: impl Into<String>) -> &mut Self {
        self.files.insert(path.into(), content.into());
        self
    }
}

impl WorkflowSource for MemoryWorkflowSource {
    fn load(&self, canonical_rel_path: &str) -> Result<String, EngineError> {
        self.files.get(canonical_rel_path).cloned().ok_or_else(|| {
            EngineError::new(format!(
                "Reusable workflow {canonical_rel_path:?} not found"
            ))
        })
    }
}

/// Resolves a relative POSIX `uses` reference against `caller_dir` while strictly preventing
/// path traversal outside the repository root, absolute paths, Windows drives, and URL schemes.
pub fn normalize_workflow_ref(caller_dir: &str, uses_ref: &str) -> Result<String, EngineError> {
    let trimmed = uses_ref.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed.chars().any(char::is_control)
    {
        return Err(EngineError::new(format!(
            "Invalid reusable workflow reference {uses_ref:?}: expected a safe repository-relative POSIX path"
        )));
    }

    let mut segments: Vec<&str> = Vec::new();
    if !caller_dir.is_empty() {
        for seg in caller_dir.split('/') {
            if !seg.is_empty() && seg != "." {
                if seg == ".." {
                    return Err(EngineError::new(format!(
                        "Caller directory {caller_dir:?} escapes repository root"
                    )));
                }
                segments.push(seg);
            }
        }
    }

    for seg in trimmed.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if segments.pop().is_none() {
                    return Err(EngineError::new(format!(
                        "Reusable workflow reference {uses_ref:?} traverses outside repository root"
                    )));
                }
            }
            normal => segments.push(normal),
        }
    }

    if segments.is_empty() {
        return Err(EngineError::new(format!(
            "Reusable workflow reference {uses_ref:?} resolves to an empty path"
        )));
    }
    Ok(segments.join("/"))
}

/// Statically resolves all `uses` reusable workflow references inside `root_doc`, enforcing
/// anti-traversal, lockfile SHA-256 pinning (when provided), cycle detection, include depth
/// (`<= MAX_WORKFLOW_INCLUDE_DEPTH`), typed input validation, and explicit secret passing.
///
/// Returns a self-contained [`WorkflowDoc`] whose jobs all have concrete `steps` ready for
/// [`WorkflowDoc::compile`].
pub fn resolve_workflow(
    root_doc: &WorkflowDoc,
    root_rel_path: &str,
    source: &dyn WorkflowSource,
    lockfile: Option<&WorkflowLockfile>,
) -> Result<WorkflowDoc, EngineError> {
    if let Some(lock) = lockfile {
        lock.validate()?;
    }
    let normalized_root = if root_rel_path.trim().is_empty() {
        "kat0-pipeline.toml".to_owned()
    } else {
        normalize_workflow_ref("", root_rel_path)?
    };
    let mut stack = vec![normalized_root.clone()];
    resolve_recursive(root_doc, &normalized_root, source, lockfile, &mut stack, 0)
}

fn resolve_recursive(
    doc: &WorkflowDoc,
    current_path: &str,
    source: &dyn WorkflowSource,
    lockfile: Option<&WorkflowLockfile>,
    include_stack: &mut Vec<String>,
    depth: usize,
) -> Result<WorkflowDoc, EngineError> {
    if depth > MAX_WORKFLOW_INCLUDE_DEPTH {
        return Err(EngineError::new(format!(
            "Reusable workflow inclusion depth exceeds maximum of {MAX_WORKFLOW_INCLUDE_DEPTH} at {current_path:?}"
        )));
    }
    validate_workflow_interface(doc, current_path)?;

    let caller_dir = current_path.rsplit_once('/').map_or("", |(dir, _)| dir);

    // Track caller_job_id -> terminal leaf job IDs of the expanded callee so downstream `needs`
    // referencing the caller's `uses` job automatically wait for all callee leaves.
    let mut expanded_leaves: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut expanded_jobs: BTreeMap<String, WorkflowJob> = BTreeMap::new();
    let mut merged_adapters = doc.adapters.clone();
    let mut merged_sandbox_drivers = doc.sandbox_drivers.clone();
    let mut used_ids: BTreeSet<String> = doc
        .jobs
        .iter()
        .filter(|(_, job)| job.uses.is_none())
        .map(|(id, _)| id.clone())
        .collect();

    for (caller_job_id, job) in &doc.jobs {
        let Some(uses_ref) = &job.uses else {
            if !job.with.is_empty() {
                return Err(EngineError::new(format!(
                    "Job {caller_job_id:?} specifies `with` inputs without `uses`"
                )));
            }
            expanded_jobs.insert(caller_job_id.clone(), job.clone());
            continue;
        };

        if !job.steps.is_empty() {
            return Err(EngineError::new(format!(
                "Job {caller_job_id:?} cannot specify both `uses` and inline `steps`"
            )));
        }
        if let Some(matrix) = &job.matrix
            && (!matrix.is_dynamic() || !matrix.axes.is_empty() || !matrix.include.is_empty())
        {
            return Err(EngineError::new(format!(
                "Job {caller_job_id:?} cannot combine `uses` with static `matrix`; use `matrix.from_output` or declare matrix inside the reusable workflow"
            )));
        }
        if job.secrets.len() > MAX_WORKFLOW_SECRETS {
            return Err(EngineError::new(format!(
                "Job {caller_job_id:?} exceeds maximum of {MAX_WORKFLOW_SECRETS} passed secrets"
            )));
        }

        let target_path = normalize_workflow_ref(caller_dir, uses_ref)?;
        if include_stack.iter().any(|visited| visited == &target_path) {
            let mut cycle = include_stack.clone();
            cycle.push(target_path);
            return Err(EngineError::new(format!(
                "Reusable workflow inclusion cycle detected: {}",
                cycle.join(" -> ")
            )));
        }
        if depth + 1 > MAX_WORKFLOW_INCLUDE_DEPTH {
            return Err(EngineError::new(format!(
                "Reusable workflow inclusion depth exceeds maximum of {MAX_WORKFLOW_INCLUDE_DEPTH} while including {target_path:?}"
            )));
        }

        let raw = source.load(&target_path)?;
        if let Some(lock) = lockfile {
            lock.verify(&target_path, &raw)?;
        }
        let ext = target_path.rsplit_once('.').map(|(_, ext)| ext);
        let format = WorkflowDoc::format_from_extension(ext)?;
        let callee_raw = WorkflowDoc::parse(format, &raw)?;

        include_stack.push(target_path.clone());
        let callee_resolved = resolve_recursive(
            &callee_raw,
            &target_path,
            source,
            lockfile,
            include_stack,
            depth + 1,
        )?;
        include_stack.pop();

        // Validate typed inputs and explicit secret contract (zero implicit secret inheritance!).
        let resolved_inputs = resolve_callee_inputs(&callee_resolved, caller_job_id, &job.with)?;
        validate_explicit_secrets(&callee_resolved, caller_job_id, &job.secrets)?;

        // Merge any external adapters declared by the callee without silent SHA-256 overwrite.
        for (adapter_name, adapter_cfg) in &callee_resolved.adapters {
            if let Some(existing) = merged_adapters.get(adapter_name) {
                if existing != adapter_cfg {
                    return Err(EngineError::new(format!(
                        "Conflicting external adapter definition {adapter_name:?} imported from {target_path:?}"
                    )));
                }
            } else {
                merged_adapters.insert(adapter_name.clone(), adapter_cfg.clone());
            }
        }

        // Merge any external sandbox drivers declared by the callee without silent SHA-256 overwrite.
        for (driver_name, driver_cfg) in &callee_resolved.sandbox_drivers {
            if let Some(existing) = merged_sandbox_drivers.get(driver_name) {
                if existing != driver_cfg {
                    return Err(EngineError::new(format!(
                        "Conflicting external sandbox driver definition {driver_name:?} imported from {target_path:?}"
                    )));
                }
            } else {
                merged_sandbox_drivers.insert(driver_name.clone(), driver_cfg.clone());
            }
        }

        // Map callee local job IDs -> deterministic unique prefixed IDs.
        let mut id_map: BTreeMap<String, String> = BTreeMap::new();
        let mut mapped_jobs: Vec<(String, &WorkflowJob)> =
            Vec::with_capacity(callee_resolved.jobs.len());
        for (local_id, callee_job) in &callee_resolved.jobs {
            let prefixed = build_prefixed_job_id(caller_job_id, local_id, &mut used_ids);
            id_map.insert(local_id.clone(), prefixed.clone());
            mapped_jobs.push((prefixed, callee_job));
        }

        // Determine callee terminal leaf jobs (jobs not depended on by another callee job).
        let mut depended_internally: BTreeSet<&str> = BTreeSet::new();
        for callee_job in callee_resolved.jobs.values() {
            for dep in &callee_job.needs {
                depended_internally.insert(dep.as_str());
            }
        }
        let mut leaves = Vec::new();
        for local_id in callee_resolved.jobs.keys() {
            if !depended_internally.contains(local_id.as_str())
                && let Some(mapped) = id_map.get(local_id)
            {
                leaves.push(mapped.clone());
            }
        }
        if leaves.is_empty() {
            leaves.extend(id_map.values().cloned());
        }
        expanded_leaves.insert(caller_job_id.clone(), leaves);

        // Materialize each callee job into the parent workflow.
        for (mapped_id, callee_job) in mapped_jobs {
            let mut materialized =
                interpolate_job_inputs(callee_job, &resolved_inputs, &callee_resolved.env);

            // Rewrite internal `needs` to prefixed IDs; root callee jobs inherit caller's `needs`.
            if materialized.needs.is_empty() {
                materialized.needs = job.needs.clone();
            } else {
                materialized.needs = materialized
                    .needs
                    .iter()
                    .map(|dep| id_map.get(dep).cloned().unwrap_or_else(|| dep.clone()))
                    .collect();
            }

            // Rewrite internal `artifacts.download.from_job` references to prefixed IDs.
            for dl in &mut materialized.artifacts.download {
                if let Some(mapped_from) = id_map.get(&dl.from_job) {
                    dl.from_job = mapped_from.clone();
                }
            }

            // Combine caller's outer condition with callee's job condition if present.
            if let Some(caller_if) = &job.if_expr {
                materialized.if_expr = match &materialized.if_expr {
                    Some(callee_if) => Some(format!("({caller_if}) && ({callee_if})")),
                    None => Some(caller_if.clone()),
                };
            }

            // Merge caller's env (lower precedence than callee step-specific env, higher than callee workflow env).
            for (k, v) in &job.env {
                materialized
                    .env
                    .entry(k.clone())
                    .or_insert_with(|| v.clone());
            }

            // Restrict secrets strictly to the intersection of explicitly passed secrets and callee job secrets.
            let passed: BTreeSet<&str> = job.secrets.iter().map(String::as_str).collect();
            if materialized.secrets.is_empty() {
                materialized.secrets = job.secrets.clone();
            } else {
                materialized.secrets.retain(|s| passed.contains(s.as_str()));
            }

            if materialized.stage.is_none() {
                materialized.stage = job.stage.clone();
            }
            if materialized.paths.is_empty() && !job.paths.is_empty() {
                materialized.paths = job.paths.clone();
            }
            if !job.paths_ignore.is_empty() {
                materialized
                    .paths_ignore
                    .extend(job.paths_ignore.iter().cloned());
            }
            if materialized.sandbox.is_none() {
                materialized.sandbox = job
                    .sandbox
                    .clone()
                    .or_else(|| callee_resolved.sandbox.clone());
            }

            // Propagate dynamic `matrix.from_output` from caller `uses` job onto root callee jobs
            // (enforcing depth = 1: callee cannot already declare its own matrix).
            if let Some(caller_matrix) = &job.matrix {
                if materialized.matrix.is_some() {
                    return Err(EngineError::new(format!(
                        "Dynamic child workflow job {mapped_id:?} cannot nest a second `matrix` (maximum expansion depth is 1)"
                    )));
                }
                if callee_job.needs.is_empty() {
                    materialized.matrix = Some(caller_matrix.clone());
                } else {
                    return Err(EngineError::new(format!(
                        "Dynamic child workflow job {caller_job_id:?} with `matrix.from_output` supports single-stage root callee jobs only (found internal `needs` on {mapped_id:?})"
                    )));
                }
            }

            expanded_jobs.insert(mapped_id, materialized);
            if expanded_jobs.len() > MAX_JOBS {
                return Err(EngineError::new(format!(
                    "Expanded workflow exceeds maximum of {MAX_JOBS} jobs"
                )));
            }
        }
    }

    // Rewrite any remaining `needs` and `artifacts.download.from_job` referencing expanded `uses` jobs.
    if !expanded_leaves.is_empty() {
        for job in expanded_jobs.values_mut() {
            let mut new_needs = Vec::with_capacity(job.needs.len());
            for dep in &job.needs {
                if let Some(leaves) = expanded_leaves.get(dep) {
                    new_needs.extend(leaves.iter().cloned());
                } else {
                    new_needs.push(dep.clone());
                }
            }
            job.needs = new_needs;
        }
    }

    Ok(WorkflowDoc {
        schema_version: doc.schema_version,
        title: doc.title.clone(),
        description: doc.description.clone(),
        workers: doc.workers,
        fail_fast: doc.fail_fast,
        default_timeout_ms: doc.default_timeout_ms,
        retry_budget: doc.retry_budget,
        inputs: doc.inputs.clone(),
        outputs: doc.outputs.clone(),
        secrets: doc.secrets.clone(),
        vars: doc.vars.clone(),
        env: doc.env.clone(),
        adapters: merged_adapters,
        sandbox_drivers: merged_sandbox_drivers,
        sandbox: doc.sandbox.clone(),
        ci: doc.ci.clone(),
        jobs: expanded_jobs,
    })
}

fn validate_workflow_interface(doc: &WorkflowDoc, path: &str) -> Result<(), EngineError> {
    if doc.inputs.len() > MAX_WORKFLOW_INPUTS {
        return Err(EngineError::new(format!(
            "Workflow {path:?} exceeds maximum of {MAX_WORKFLOW_INPUTS} declared inputs"
        )));
    }
    for (name, spec) in &doc.inputs {
        if name.is_empty()
            || name.len() > MAX_ID_BYTES
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(EngineError::new(format!(
                "Invalid input name {name:?} in workflow {path:?}"
            )));
        }
        spec.kind.validate_schema(name, &spec.values)?;
        if let Some(default_val) = &spec.default {
            spec.kind.validate_value(name, &spec.values, default_val)?;
        }
    }
    if doc.secrets.len() > MAX_WORKFLOW_SECRETS {
        return Err(EngineError::new(format!(
            "Workflow {path:?} exceeds maximum of {MAX_WORKFLOW_SECRETS} declared secrets"
        )));
    }
    for secret_name in &doc.secrets {
        if secret_name.is_empty()
            || secret_name.len() > MAX_ID_BYTES
            || !secret_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(EngineError::new(format!(
                "Invalid secret name {secret_name:?} in workflow {path:?}"
            )));
        }
    }
    Ok(())
}

fn resolve_callee_inputs(
    callee: &WorkflowDoc,
    caller_job_id: &str,
    provided: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, EngineError> {
    for key in provided.keys() {
        if !callee.inputs.contains_key(key) {
            return Err(EngineError::new(format!(
                "Job {caller_job_id:?} passes unknown input {key:?} to reusable workflow {:?}",
                callee.title
            )));
        }
    }
    let mut resolved = BTreeMap::new();
    for (name, spec) in &callee.inputs {
        match provided.get(name) {
            Some(val) => {
                spec.kind.validate_value(name, &spec.values, val)?;
                resolved.insert(name.clone(), val.clone());
            }
            None => match &spec.default {
                Some(default_val) => {
                    resolved.insert(name.clone(), default_val.clone());
                }
                None if spec.required => {
                    return Err(EngineError::new(format!(
                        "Job {caller_job_id:?} is missing required input {name:?} for reusable workflow {:?}",
                        callee.title
                    )));
                }
                None => {}
            },
        }
    }
    Ok(resolved)
}

fn validate_explicit_secrets(
    callee: &WorkflowDoc,
    caller_job_id: &str,
    passed: &[String],
) -> Result<(), EngineError> {
    let declared: BTreeSet<&str> = callee.secrets.iter().map(String::as_str).collect();
    let passed_set: BTreeSet<&str> = passed.iter().map(String::as_str).collect();

    for secret in &passed_set {
        if !declared.contains(secret) {
            return Err(EngineError::new(format!(
                "Job {caller_job_id:?} passes undeclared secret {secret:?} to reusable workflow {:?}",
                callee.title
            )));
        }
    }
    for required_secret in &declared {
        if !passed_set.contains(required_secret) {
            return Err(EngineError::new(format!(
                "Job {caller_job_id:?} must explicitly pass declared secret {required_secret:?} to reusable workflow {:?} (implicit secret inheritance is disallowed)",
                callee.title
            )));
        }
    }
    Ok(())
}

fn build_prefixed_job_id(
    caller_job_id: &str,
    callee_job_id: &str,
    used_ids: &mut BTreeSet<String>,
) -> String {
    let candidate = format!("{caller_job_id}__{callee_job_id}");
    if candidate.len() <= MAX_ID_BYTES && used_ids.insert(candidate.clone()) {
        return candidate;
    }
    let sig = format!("{caller_job_id}\0{callee_job_id}");
    let hash = sha256::hex_prefix(sig.as_bytes(), 4);
    let max_prefix = MAX_ID_BYTES.saturating_sub(hash.len() + 1);
    let mut prefix: String = candidate.chars().take(max_prefix).collect();
    while prefix.ends_with('-') || prefix.ends_with('_') {
        prefix.pop();
    }
    if prefix.is_empty() {
        prefix.push('w');
    }
    let hashed = format!("{prefix}-{hash}");
    used_ids.insert(hashed.clone());
    hashed
}

/// Replaces `${{ inputs.<key> }}` and `${inputs.<key>}` placeholders with validated values.
pub fn interpolate_inputs(template: &str, inputs: &BTreeMap<String, String>) -> String {
    if !template.contains("${") || inputs.is_empty() {
        return template.to_owned();
    }
    let bytes = template.as_bytes();
    let mut out = String::with_capacity(template.len());
    let mut index = 0usize;

    while index < bytes.len() {
        if template[index..].starts_with("${{")
            && let Some(end_rel) = template[index + 3..].find("}}")
        {
            let inner = template[index + 3..index + 3 + end_rel].trim();
            if let Some(key) = inner.strip_prefix("inputs.")
                && let Some(value) = inputs.get(key.trim())
            {
                out.push_str(value);
                index += 3 + end_rel + 2;
                continue;
            }
        }
        if template[index..].starts_with("${inputs.")
            && let Some(end_rel) = template[index + 9..].find('}')
        {
            let key = template[index + 9..index + 9 + end_rel].trim();
            if let Some(value) = inputs.get(key) {
                out.push_str(value);
                index += 9 + end_rel + 1;
                continue;
            }
        }
        let ch = template[index..].chars().next().unwrap_or_default();
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}

fn interpolate_job_inputs(
    job: &WorkflowJob,
    inputs: &BTreeMap<String, String>,
    callee_workflow_env: &BTreeMap<String, String>,
) -> WorkflowJob {
    let mut env = BTreeMap::new();
    for (k, v) in callee_workflow_env {
        env.insert(k.clone(), interpolate_inputs(v, inputs));
    }
    for (k, v) in &job.env {
        env.insert(k.clone(), interpolate_inputs(v, inputs));
    }

    let steps = job
        .steps
        .iter()
        .map(|step| WorkflowStep {
            id: step.id.clone(),
            title: interpolate_inputs(&step.title, inputs),
            run: step.run.as_ref().map(|s| interpolate_inputs(s, inputs)),
            command: step.command.as_ref().map(|argv| {
                argv.iter()
                    .map(|arg| interpolate_inputs(arg, inputs))
                    .collect()
            }),
            adapter: step.adapter.clone(),
            with: step
                .with
                .iter()
                .map(|(k, v)| (k.clone(), interpolate_inputs(v, inputs)))
                .collect(),
            if_expr: step.if_expr.as_ref().map(|s| interpolate_inputs(s, inputs)),
            retries: step.retries.clone(),
            timeout_ms: step.timeout_ms,
            env: step
                .env
                .iter()
                .map(|(k, v)| (k.clone(), interpolate_inputs(v, inputs)))
                .collect(),
        })
        .collect();

    let matrix = job.matrix.as_ref().map(|m| MatrixSpec {
        axes: m
            .axes
            .iter()
            .map(|(k, vals)| {
                (
                    k.clone(),
                    vals.iter().map(|v| interpolate_inputs(v, inputs)).collect(),
                )
            })
            .collect(),
        include: m
            .include
            .iter()
            .map(|entry| {
                entry
                    .iter()
                    .map(|(k, v)| (k.clone(), interpolate_inputs(v, inputs)))
                    .collect()
            })
            .collect(),
        exclude: m
            .exclude
            .iter()
            .map(|entry| {
                entry
                    .iter()
                    .map(|(k, v)| (k.clone(), interpolate_inputs(v, inputs)))
                    .collect()
            })
            .collect(),
        from_output: m
            .from_output
            .as_ref()
            .map(|raw| interpolate_inputs(raw, inputs)),
        max_parallel: m.max_parallel,
        fail_fast: m.fail_fast,
    });

    let artifacts = JobArtifactsSpec {
        upload: job
            .artifacts
            .upload
            .iter()
            .map(|up| ArtifactUploadSpec {
                name: interpolate_inputs(&up.name, inputs),
                path: interpolate_inputs(&up.path, inputs),
                retention_days: up.retention_days,
            })
            .collect(),
        download: job
            .artifacts
            .download
            .iter()
            .map(|dl| ArtifactDownloadSpec {
                from_job: dl.from_job.clone(),
                name: interpolate_inputs(&dl.name, inputs),
                into: interpolate_inputs(&dl.into, inputs),
            })
            .collect(),
    };

    WorkflowJob {
        title: interpolate_inputs(&job.title, inputs),
        stage: job.stage.as_ref().map(|s| interpolate_inputs(s, inputs)),
        is_test: job.is_test,
        needs: job.needs.clone(),
        if_expr: job.if_expr.as_ref().map(|s| interpolate_inputs(s, inputs)),
        retries: job.retries.clone(),
        timeout_ms: job.timeout_ms,
        working_dir: job
            .working_dir
            .as_ref()
            .map(|s| interpolate_inputs(s, inputs)),
        env,
        matrix,
        uses: None,
        with: BTreeMap::new(),
        secrets: job.secrets.clone(),
        paths: job
            .paths
            .iter()
            .map(|pattern| interpolate_inputs(pattern, inputs))
            .collect(),
        paths_ignore: job
            .paths_ignore
            .iter()
            .map(|pattern| interpolate_inputs(pattern, inputs))
            .collect(),
        sandbox: job.sandbox.as_ref().map(|spec| {
            let mut resolved = spec.clone();
            if let Some(image) = resolved.image.as_mut() {
                *image = interpolate_inputs(image, inputs);
            }
            if let Some(digest) = resolved.image_digest.as_mut() {
                *digest = interpolate_inputs(digest, inputs);
            }
            resolved
        }),
        services: job
            .services
            .iter()
            .map(|(svc_name, spec)| {
                let mut resolved = spec.clone();
                resolved.image = interpolate_inputs(&resolved.image, inputs);
                if let Some(digest) = resolved.image_digest.as_mut() {
                    *digest = interpolate_inputs(digest, inputs);
                }
                for val in resolved.env.values_mut() {
                    *val = interpolate_inputs(val, inputs);
                }
                if let Some(cmd) = resolved.command.as_mut() {
                    for arg in cmd.iter_mut() {
                        *arg = interpolate_inputs(arg, inputs);
                    }
                }
                (svc_name.clone(), resolved)
            })
            .collect(),
        artifacts,
        steps,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_reusable_workflow_with_typed_inputs_explicit_secrets_and_lockfile() {
        let callee_toml = r#"
schema_version = 1
title = "Reusable Build"
secrets = ["DEPLOY_TOKEN"]

[inputs.target]
type = "enum"
values = ["debug", "release"]
default = "debug"

[inputs.retries]
type = "int"
required = true

[jobs.compile]
title = "Compile ${{ inputs.target }}"
is_test = false
steps = [
  { id = "build", title = "Build (${{ inputs.target }})", run = "echo ${{ inputs.target }}-${{ inputs.retries }}" },
]

[jobs.verify]
title = "Verify ${{ inputs.target }}"
needs = ["compile"]
steps = [
  { id = "check", title = "Verify", run = "echo ok" },
]
"#;

        let root_toml = r#"
schema_version = 1
title = "Root Pipeline"

[jobs.build_rel]
title = "Build Release"
uses = "./workflows/build.toml"
secrets = ["DEPLOY_TOKEN"]
with = { target = "release", retries = "2" }

[jobs.publish]
title = "Publish"
needs = ["build_rel"]
steps = [
  { id = "pub", title = "Publish", run = "echo published" },
]
"#;

        let mut source = MemoryWorkflowSource::default();
        source.insert("workflows/build.toml", callee_toml);

        let digest = sha256::hex_prefix(callee_toml.as_bytes(), 32);
        let mut lockfile = WorkflowLockfile::new();
        lockfile.workflows.insert(
            "workflows/build.toml".into(),
            WorkflowLockEntry { sha256: digest },
        );

        let root = WorkflowDoc::parse_toml(root_toml).unwrap();
        let resolved =
            resolve_workflow(&root, "kat0-pipeline.toml", &source, Some(&lockfile)).unwrap();
        let compiled = resolved.compile().unwrap();

        assert_eq!(
            compiled.plan.topological_order(),
            &["build_rel__compile", "build_rel__verify", "publish"]
        );
        assert_eq!(
            compiled.plan.job("publish").unwrap().needs,
            vec!["build_rel__verify"]
        );
        assert_eq!(
            compiled.jobs["build_rel__compile"].steps[0].command,
            crate::StepCommand::Shell("echo release-2".into())
        );

        // Tampered lockfile SHA-256 must fail closed.
        let mut bad_lock = lockfile.clone();
        bad_lock
            .workflows
            .get_mut("workflows/build.toml")
            .unwrap()
            .sha256 = "0".repeat(64);
        assert!(resolve_workflow(&root, "kat0-pipeline.toml", &source, Some(&bad_lock)).is_err());

        // Missing explicit secret passing must be rejected (no implicit inheritance).
        let no_secret_root =
            WorkflowDoc::parse_toml(&root_toml.replace(r#"secrets = ["DEPLOY_TOKEN"]"#, ""))
                .unwrap();
        assert!(
            resolve_workflow(
                &no_secret_root,
                "kat0-pipeline.toml",
                &source,
                Some(&lockfile)
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_traversal_cycles_and_excessive_include_depth() {
        assert!(normalize_workflow_ref("", "../outside.toml").is_err());
        assert!(normalize_workflow_ref("workflows", "../../outside.toml").is_err());
        assert!(normalize_workflow_ref("", "/etc/passwd").is_err());
        assert!(normalize_workflow_ref("", "https://evil.example/wf.toml").is_err());
        assert_eq!(
            normalize_workflow_ref("workflows/sub", "../shared.toml").unwrap(),
            "workflows/shared.toml"
        );

        // Direct cycle: a.toml -> b.toml -> a.toml.
        let a_toml = r#"
schema_version = 1
title = "A"
[jobs.call_b]
title = "Call B"
uses = "./b.toml"
"#;
        let b_toml = r#"
schema_version = 1
title = "B"
[jobs.call_a]
title = "Call A"
uses = "./a.toml"
"#;
        let mut source = MemoryWorkflowSource::default();
        source.insert("a.toml", a_toml);
        source.insert("b.toml", b_toml);
        let root_a = WorkflowDoc::parse_toml(a_toml).unwrap();
        let err = resolve_workflow(&root_a, "a.toml", &source, None).unwrap_err();
        assert!(err.to_string().contains("cycle"));

        // Depth > MAX_WORKFLOW_INCLUDE_DEPTH must fail.
        let mut deep_src = MemoryWorkflowSource::default();
        for i in 0..=MAX_WORKFLOW_INCLUDE_DEPTH + 1 {
            let next = i + 1;
            let body = if i <= MAX_WORKFLOW_INCLUDE_DEPTH {
                format!(
                    "schema_version = 1\ntitle = \"L{i}\"\n[jobs.j]\ntitle = \"J\"\nuses = \"./l{next}.toml\"\n"
                )
            } else {
                "schema_version = 1\ntitle = \"Leaf\"\n[jobs.j]\ntitle = \"J\"\nsteps = [{ id = \"s\", title = \"S\", run = \"echo hi\" }]\n".to_owned()
            };
            deep_src.insert(format!("l{i}.toml"), body);
        }
        let deep_root = WorkflowDoc::parse_toml(&deep_src.load("l0.toml").unwrap()).unwrap();
        assert!(resolve_workflow(&deep_root, "l0.toml", &deep_src, None).is_err());
    }

    #[test]
    fn resolves_dynamic_reusable_child_workflow_with_sha256_lockfile_and_enforces_depth_1() {
        let root_toml = r#"
schema_version = 1
title = "Dynamic Reusable Root"

[jobs.plan]
title = "Plan"
stage = "Plan"
steps = [{ id = "p", title = "Plan", run = "echo plan" }]

[jobs.child_dyn]
title = "Child ${{ matrix.pkg }}"
stage = "Dynamic"
needs = ["plan"]
uses = "./workflows/pkg_check.toml"
[jobs.child_dyn.matrix]
from_output = "needs.plan.outputs.pkgs"
[jobs.child_dyn.with]
mode = "strict"
"#;

        let child_toml = r#"
schema_version = 1
title = "Package Check"

[inputs.mode]
type = "string"
required = true

[jobs.lint]
title = "Lint ${{ matrix.pkg }} (${{ inputs.mode }})"
stage = "Check"
steps = [{ id = "l", title = "Lint", run = "echo lint-${{ matrix.pkg }}-${{ inputs.mode }}" }]
"#;

        let mut source = MemoryWorkflowSource::default();
        source.insert("workflows/pkg_check.toml", child_toml);
        let digest = sha256::hex_prefix(child_toml.as_bytes(), 32);
        let mut lockfile = WorkflowLockfile::new();
        lockfile.workflows.insert(
            "workflows/pkg_check.toml".into(),
            WorkflowLockEntry { sha256: digest },
        );

        let root = WorkflowDoc::parse_toml(root_toml).unwrap();
        let resolved =
            resolve_workflow(&root, "kat0-pipeline.toml", &source, Some(&lockfile)).unwrap();
        let compiled = resolved.compile().unwrap();
        assert_eq!(compiled.jobs.len(), 1);
        let tpl = compiled.dynamic_templates.get("child_dyn__lint").unwrap();
        assert_eq!(tpl.source_job_id, "plan");
        assert_eq!(tpl.output_key, "pkgs");

        let batch = tpl
            .expand_payload(r#"[{"pkg":"core"},{"pkg":"cli"}]"#)
            .unwrap();
        assert_eq!(batch.compiled_jobs.len(), 2);
        assert!(batch.compiled_jobs.values().any(
            |j| j.steps[0].command == crate::StepCommand::Shell("echo lint-core-strict".into())
        ));

        // Tampered child workflow SHA-256 in lockfile must fail closed.
        let mut bad_lock = lockfile.clone();
        bad_lock
            .workflows
            .get_mut("workflows/pkg_check.toml")
            .unwrap()
            .sha256 = "f".repeat(64);
        assert!(resolve_workflow(&root, "kat0-pipeline.toml", &source, Some(&bad_lock)).is_err());

        // Nested matrix inside dynamic child workflow must be rejected (depth > 1).
        let nested_matrix_child = r#"
schema_version = 1
title = "Nested Matrix"
[inputs.mode]
type = "string"
required = true
[jobs.lint]
title = "Lint"
[jobs.lint.matrix]
os = ["linux"]
steps = [{ id = "l", title = "L", run = "echo x" }]
"#;
        let mut bad_source = MemoryWorkflowSource::default();
        bad_source.insert("workflows/pkg_check.toml", nested_matrix_child);
        let mut nested_lock = WorkflowLockfile::new();
        nested_lock.workflows.insert(
            "workflows/pkg_check.toml".into(),
            WorkflowLockEntry {
                sha256: sha256::hex_prefix(nested_matrix_child.as_bytes(), 32),
            },
        );
        assert!(
            resolve_workflow(&root, "kat0-pipeline.toml", &bad_source, Some(&nested_lock)).is_err()
        );
    }
}
