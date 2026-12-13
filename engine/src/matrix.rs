// SPDX-License-Identifier: AGPL-3.0-only

//! Deterministic matrix expansion (`axes`, `include`, `exclude`, `max_parallel`, `fail_fast`)
//! generating bounded, collision-safe ASCII job IDs and interpolated labels/commands.

use std::collections::{BTreeMap, BTreeSet};

use kat0_pipeline_protocol::limits::{
    MAX_ID_BYTES, MAX_MATRIX_AXES, MAX_MATRIX_COMBINATIONS, MAX_MATRIX_KEY_BYTES,
    MAX_MATRIX_VALUE_BYTES, MAX_MATRIX_VALUES_PER_AXIS, MAX_TITLE_BYTES, MAX_WORKFLOW_BYTES,
};
use serde::{Deserialize, Serialize};

use crate::{EngineError, sha256};

/// Domain-agnostic matrix execution specification attached to a template job.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatrixSpec {
    /// Named axes mapping axis key -> ordered candidate values.
    #[serde(default)]
    pub axes: BTreeMap<String, Vec<String>>,
    /// Extra combinations to merge into matching points or append as additional points.
    #[serde(default)]
    pub include: Vec<BTreeMap<String, String>>,
    /// Partial key/value filters removing any matching Cartesian product combination.
    #[serde(default)]
    pub exclude: Vec<BTreeMap<String, String>>,
    /// Optional dynamic matrix source expression (`"needs.<job_id>.outputs.<key>"`).
    ///
    /// When set, the job acts as a governed dynamic template expanded once `<job_id>` completes.
    /// Mutually exclusive with static [`Self::axes`] and [`Self::include`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_output: Option<String>,
    /// Optional concurrency limit scoped strictly to this matrix group (`>= 1`).
    #[serde(default)]
    pub max_parallel: Option<u16>,
    /// Optional group-scoped fail-fast override (`true` cancels remaining siblings on failure).
    #[serde(default)]
    pub fail_fast: Option<bool>,
}

/// Validated JSON payload emitted by a static generator job for `matrix.from_output`.
///
/// Strictly enforces `#[serde(deny_unknown_fields)]` so generator outputs can only supply flat
/// parameter maps (`String -> String`) and can never inject arbitrary commands or step overrides.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DynamicMatrixPayload {
    /// Concrete matrix parameter maps (`1..=MAX_MATRIX_COMBINATIONS`).
    pub include: Vec<BTreeMap<String, String>>,
}

impl DynamicMatrixPayload {
    /// Parses and validates a dynamic matrix JSON payload.
    ///
    /// Accepts either `{ "include": [ { "k": "v" }, ... ] }` (with `deny_unknown_fields`) or a
    /// top-level JSON array `[ { "k": "v" }, ... ]`. Rejects nested values, control characters,
    /// unknown fields, empty arrays, and quota violations.
    pub fn parse_json(raw: &str) -> Result<Self, EngineError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(EngineError::new("Dynamic matrix payload cannot be empty"));
        }
        if trimmed.len() > MAX_WORKFLOW_BYTES {
            return Err(EngineError::new(format!(
                "Dynamic matrix payload exceeds maximum of {MAX_WORKFLOW_BYTES} bytes"
            )));
        }

        let payload = if trimmed.starts_with('[') {
            let include: Vec<BTreeMap<String, String>> =
                serde_json::from_str(trimmed).map_err(|err| {
                    EngineError::new(format!("Invalid dynamic matrix JSON array: {err}"))
                })?;
            Self { include }
        } else {
            serde_json::from_str::<Self>(trimmed).map_err(|err| {
                EngineError::new(format!(
                    "Invalid dynamic matrix JSON object (expected `{{\"include\": [...]}}` with no unknown fields): {err}"
                ))
            })?
        };

        payload.validate()?;
        Ok(payload)
    }

    /// Validates all entries against matrix key/value/combination quotas.
    pub fn validate(&self) -> Result<(), EngineError> {
        if self.include.is_empty() {
            return Err(EngineError::new(
                "Dynamic matrix payload must contain at least one parameter map",
            ));
        }
        if self.include.len() > MAX_MATRIX_COMBINATIONS {
            return Err(EngineError::new(format!(
                "Dynamic matrix payload contains {} entries (maximum {MAX_MATRIX_COMBINATIONS})",
                self.include.len()
            )));
        }
        for entry in &self.include {
            if entry.is_empty() {
                return Err(EngineError::new(
                    "Dynamic matrix entry cannot be an empty object",
                ));
            }
            if entry.len() > MAX_MATRIX_AXES {
                return Err(EngineError::new(format!(
                    "Dynamic matrix entry exceeds maximum of {MAX_MATRIX_AXES} axes"
                )));
            }
            for (k, v) in entry {
                validate_ascii_id(k, MAX_MATRIX_KEY_BYTES, "dynamic matrix key")?;
                validate_matrix_value(k, v)?;
            }
        }
        Ok(())
    }

    /// Converts this validated dynamic payload into a static [`MatrixSpec`] inheriting `exclude`,
    /// `max_parallel`, and `fail_fast` from `template_matrix`.
    pub fn into_matrix_spec(self, template_matrix: &MatrixSpec) -> MatrixSpec {
        MatrixSpec {
            axes: BTreeMap::new(),
            include: self.include,
            exclude: template_matrix.exclude.clone(),
            from_output: None,
            max_parallel: template_matrix.max_parallel,
            fail_fast: template_matrix.fail_fast,
        }
    }
}

/// Parses `"needs.<job_id>.outputs.<output_key>"` and validates both identifiers.
pub fn parse_from_output_ref(raw: &str) -> Result<(String, String), EngineError> {
    let trimmed = raw.trim();
    let Some(rest) = trimmed.strip_prefix("needs.") else {
        return Err(EngineError::new(format!(
            "Invalid matrix.from_output {raw:?}; expected \"needs.<job_id>.outputs.<key>\""
        )));
    };
    let Some((job_id, output_key)) = rest.split_once(".outputs.") else {
        return Err(EngineError::new(format!(
            "Invalid matrix.from_output {raw:?}; expected \"needs.<job_id>.outputs.<key>\""
        )));
    };
    validate_ascii_id(job_id, MAX_ID_BYTES, "matrix.from_output parent job ID")?;
    validate_ascii_id(output_key, MAX_ID_BYTES, "matrix.from_output output key")?;
    Ok((job_id.to_owned(), output_key.to_owned()))
}

/// One deterministic concrete job instance produced by [`MatrixSpec::expand`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpandedMatrixEntry {
    /// Unique ASCII identifier (`<= MAX_ID_BYTES`), formatted as `<base_id>__<slug>`.
    pub job_id: String,
    /// Display title incorporating matrix axis values (`<= MAX_TITLE_BYTES`).
    pub title: String,
    /// Logical matrix group identifier (the original template job ID).
    pub matrix_group: String,
    /// Concrete axis key/value assignments for this matrix point.
    pub values: BTreeMap<String, String>,
}

impl MatrixSpec {
    /// Creates an empty matrix specification ready for builder chaining.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an axis with ordered values.
    pub fn axis<I, S>(mut self, key: impl Into<String>, values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.axes
            .insert(key.into(), values.into_iter().map(Into::into).collect());
        self
    }

    /// Appends an `include` entry.
    pub fn include(mut self, entry: BTreeMap<String, String>) -> Self {
        self.include.push(entry);
        self
    }

    /// Appends an `exclude` rule.
    pub fn exclude(mut self, rule: BTreeMap<String, String>) -> Self {
        self.exclude.push(rule);
        self
    }

    /// Sets the group-level maximum parallel jobs (`>= 1`).
    pub fn max_parallel(mut self, limit: u16) -> Self {
        self.max_parallel = Some(limit);
        self
    }

    /// Sets the group-level fail-fast behavior.
    pub fn fail_fast(mut self, enabled: bool) -> Self {
        self.fail_fast = Some(enabled);
        self
    }

    /// Returns `true` when this matrix is expanded dynamically via `from_output`.
    pub fn is_dynamic(&self) -> bool {
        self.from_output.is_some()
    }

    /// Validates all axes, bounds, and rules, then expands into deterministic concrete entries.
    pub fn expand(
        &self,
        base_job_id: &str,
        base_title: &str,
    ) -> Result<Vec<ExpandedMatrixEntry>, EngineError> {
        validate_ascii_id(base_job_id, MAX_ID_BYTES, "matrix base job ID")?;
        if self.from_output.is_some() {
            return Err(EngineError::new(format!(
                "Matrix on job {base_job_id:?} uses `from_output` and must be expanded dynamically at runtime"
            )));
        }
        if let Some(0) = self.max_parallel {
            return Err(EngineError::new(format!(
                "Matrix on job {base_job_id:?} requires max_parallel >= 1"
            )));
        }
        if self.axes.is_empty() && self.include.is_empty() {
            return Err(EngineError::new(format!(
                "Matrix on job {base_job_id:?} must declare at least one axis or include entry"
            )));
        }
        if self.axes.len() > MAX_MATRIX_AXES {
            return Err(EngineError::new(format!(
                "Matrix on job {base_job_id:?} exceeds maximum of {MAX_MATRIX_AXES} axes"
            )));
        }

        for (axis, values) in &self.axes {
            validate_ascii_id(axis, MAX_MATRIX_KEY_BYTES, "matrix axis key")?;
            if values.is_empty() {
                return Err(EngineError::new(format!(
                    "Matrix axis {axis:?} on job {base_job_id:?} must list at least one value"
                )));
            }
            if values.len() > MAX_MATRIX_VALUES_PER_AXIS {
                return Err(EngineError::new(format!(
                    "Matrix axis {axis:?} on job {base_job_id:?} exceeds maximum of {MAX_MATRIX_VALUES_PER_AXIS} values"
                )));
            }
            let mut seen = BTreeSet::new();
            for value in values {
                validate_matrix_value(axis, value)?;
                if !seen.insert(value.as_str()) {
                    return Err(EngineError::new(format!(
                        "Duplicate value {value:?} in matrix axis {axis:?} on job {base_job_id:?}"
                    )));
                }
            }
        }

        for rule in &self.exclude {
            if rule.is_empty() {
                return Err(EngineError::new(format!(
                    "Matrix exclude entry on job {base_job_id:?} cannot be empty"
                )));
            }
            for (k, v) in rule {
                validate_ascii_id(k, MAX_MATRIX_KEY_BYTES, "matrix exclude key")?;
                validate_matrix_value(k, v)?;
            }
        }

        for entry in &self.include {
            if entry.is_empty() {
                return Err(EngineError::new(format!(
                    "Matrix include entry on job {base_job_id:?} cannot be empty"
                )));
            }
            for (k, v) in entry {
                validate_ascii_id(k, MAX_MATRIX_KEY_BYTES, "matrix include key")?;
                validate_matrix_value(k, v)?;
            }
        }

        // 1. Build bounded Cartesian product in deterministic BTreeMap axis order.
        let mut combinations: Vec<BTreeMap<String, String>> = if self.axes.is_empty() {
            Vec::new()
        } else {
            let mut acc = vec![BTreeMap::new()];
            for (axis, values) in &self.axes {
                let next_cap = acc.len().saturating_mul(values.len());
                // Allow a generous intermediate cap before excludes, while still preventing DoS.
                if next_cap > MAX_MATRIX_COMBINATIONS.saturating_mul(4) {
                    return Err(EngineError::new(format!(
                        "Matrix expansion on job {base_job_id:?} exceeds maximum of {MAX_MATRIX_COMBINATIONS} combinations"
                    )));
                }
                let mut next = Vec::with_capacity(next_cap);
                for existing in &acc {
                    for value in values {
                        let mut point = existing.clone();
                        point.insert(axis.clone(), value.clone());
                        next.push(point);
                    }
                }
                acc = next;
            }
            acc
        };

        // 2. Filter out excluded combinations (partial match).
        combinations.retain(|point| {
            !self.exclude.iter().any(|rule| {
                rule.iter()
                    .all(|(k, v)| point.get(k).is_some_and(|existing| existing == v))
            })
        });

        // 3. Apply includes: merge extra keys into matching base-axis combinations, or append new point.
        for extra in &self.include {
            let mut merged_any = false;
            if !self.axes.is_empty() {
                for existing in &mut combinations {
                    let matches_base = self.axes.keys().all(|axis| match extra.get(axis) {
                        Some(val) => existing.get(axis) == Some(val),
                        None => false,
                    });
                    if matches_base {
                        for (k, v) in extra {
                            existing.insert(k.clone(), v.clone());
                        }
                        merged_any = true;
                    }
                }
            }
            if !merged_any && !combinations.iter().any(|existing| existing == extra) {
                combinations.push(extra.clone());
            }
        }

        if combinations.is_empty() {
            return Err(EngineError::new(format!(
                "Matrix on job {base_job_id:?} expanded to zero combinations after excludes"
            )));
        }
        if combinations.len() > MAX_MATRIX_COMBINATIONS {
            return Err(EngineError::new(format!(
                "Matrix on job {base_job_id:?} expanded to {} combinations, exceeding maximum of {MAX_MATRIX_COMBINATIONS}",
                combinations.len()
            )));
        }

        for point in &combinations {
            if point.len() > MAX_MATRIX_AXES {
                return Err(EngineError::new(format!(
                    "Expanded matrix combination on job {base_job_id:?} exceeds maximum of {MAX_MATRIX_AXES} axes"
                )));
            }
        }

        // 4. Generate deterministic, bounded, collision-safe IDs and titles.
        let mut used_ids = BTreeSet::new();
        let mut entries = Vec::with_capacity(combinations.len());
        for values in combinations {
            let job_id = build_unique_job_id(base_job_id, &values, &mut used_ids);
            let title = build_entry_title(base_title, &values);
            entries.push(ExpandedMatrixEntry {
                job_id,
                title,
                matrix_group: base_job_id.to_owned(),
                values,
            });
        }

        Ok(entries)
    }
}

/// Replaces `${{ matrix.<key> }}` and `${matrix.<key>}` placeholders with values from `matrix`.
pub(crate) fn interpolate_matrix(template: &str, matrix: &BTreeMap<String, String>) -> String {
    if !template.contains("${") || matrix.is_empty() {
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
            if let Some(key) = inner.strip_prefix("matrix.")
                && let Some(value) = matrix.get(key.trim())
            {
                out.push_str(value);
                index += 3 + end_rel + 2;
                continue;
            }
        }
        if template[index..].starts_with("${matrix.")
            && let Some(end_rel) = template[index + 9..].find('}')
        {
            let key = template[index + 9..index + 9 + end_rel].trim();
            if let Some(value) = matrix.get(key) {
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

fn validate_ascii_id(value: &str, max_bytes: usize, label: &str) -> Result<(), EngineError> {
    if value.is_empty()
        || value.len() > max_bytes
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(EngineError::new(format!(
            "Invalid {label} {value:?}: must be 1..={max_bytes} ASCII [A-Za-z0-9_-] bytes"
        )));
    }
    Ok(())
}

fn validate_matrix_value(axis: &str, value: &str) -> Result<(), EngineError> {
    if value.trim().is_empty()
        || value.len() > MAX_MATRIX_VALUE_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(EngineError::new(format!(
            "Invalid value {value:?} for matrix axis {axis:?}: must be non-empty, <= {MAX_MATRIX_VALUE_BYTES} bytes, and free of control characters"
        )));
    }
    Ok(())
}

fn canonical_signature(base_job_id: &str, values: &BTreeMap<String, String>) -> String {
    let mut sig = String::from(base_job_id);
    for (k, v) in values {
        sig.push('\0');
        sig.push_str(k);
        sig.push('=');
        sig.push_str(v);
    }
    sig
}

fn slugify(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_dash = false;
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() {
            out.push(char::from(byte.to_ascii_lowercase()));
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        out.push('v');
    }
    out
}

fn build_unique_job_id(
    base_job_id: &str,
    values: &BTreeMap<String, String>,
    used_ids: &mut BTreeSet<String>,
) -> String {
    let suffix = values
        .values()
        .map(|val| slugify(val))
        .collect::<Vec<_>>()
        .join("_");
    let raw_candidate = format!("{base_job_id}__{suffix}");
    if raw_candidate.len() <= MAX_ID_BYTES && used_ids.insert(raw_candidate.clone()) {
        return raw_candidate;
    }

    let sig = canonical_signature(base_job_id, values);
    let hash = sha256::hex_prefix(sig.as_bytes(), 4); // 8 lowercase hex chars
    let max_prefix = MAX_ID_BYTES.saturating_sub(hash.len() + 1);
    let mut prefix: String = raw_candidate.chars().take(max_prefix).collect();
    while prefix.ends_with('-') || prefix.ends_with('_') {
        prefix.pop();
    }
    if prefix.is_empty() {
        prefix.push('m');
    }
    let hashed = format!("{prefix}-{hash}");
    if used_ids.insert(hashed.clone()) {
        return hashed;
    }
    // Extreme fallback: 12-char hash guarantees uniqueness within MAX_MATRIX_COMBINATIONS.
    let full_hash = sha256::hex_prefix(sig.as_bytes(), 6);
    let fallback_prefix: String = base_job_id
        .chars()
        .take(MAX_ID_BYTES.saturating_sub(full_hash.len() + 1))
        .collect();
    let fallback = format!("{fallback_prefix}-{full_hash}");
    used_ids.insert(fallback.clone());
    fallback
}

fn build_entry_title(base_title: &str, values: &BTreeMap<String, String>) -> String {
    let interpolated = interpolate_matrix(base_title, values);
    let candidate = if interpolated != base_title {
        interpolated
    } else {
        let pairs = values
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!("{base_title} ({pairs})")
    };
    if candidate.len() <= MAX_TITLE_BYTES {
        return candidate;
    }
    let mut out = String::new();
    for ch in candidate.chars() {
        if out.len() + ch.len_utf8() > MAX_TITLE_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_cartesian_product_with_exclude_include_and_interpolation() {
        let matrix = MatrixSpec::new()
            .axis("os", ["linux", "macos"])
            .axis("rust", ["1.88", "stable"])
            .exclude(BTreeMap::from([
                ("os".into(), "macos".into()),
                ("rust".into(), "1.88".into()),
            ]))
            .include(BTreeMap::from([
                ("os".into(), "linux".into()),
                ("rust".into(), "stable".into()),
                ("profile".into(), "release".into()),
            ]))
            .include(BTreeMap::from([
                ("os".into(), "windows".into()),
                ("rust".into(), "stable".into()),
            ]))
            .max_parallel(2)
            .fail_fast(true);

        let entries = matrix.expand("test", "Unit tests").unwrap();
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].job_id, "test__linux_1-88");
        assert_eq!(entries[0].matrix_group, "test");
        assert_eq!(
            entries[1].values.get("profile").map(String::as_str),
            Some("release")
        );
        assert_eq!(entries[2].job_id, "test__macos_stable");
        assert_eq!(entries[3].job_id, "test__windows_stable");

        let rendered = interpolate_matrix(
            "cargo test --target ${{ matrix.os }} --toolchain ${matrix.rust}",
            &entries[0].values,
        );
        assert_eq!(rendered, "cargo test --target linux --toolchain 1.88");
    }

    #[test]
    fn resolves_slug_collisions_and_long_ids_deterministically_within_bounds() {
        let matrix = MatrixSpec::new().axis("ver", ["1.0", "1-0", "a".repeat(80).as_str()]);
        let entries = matrix.expand("build_matrix_job", "Build").unwrap();
        assert_eq!(entries.len(), 3);
        let ids: BTreeSet<&str> = entries.iter().map(|e| e.job_id.as_str()).collect();
        assert_eq!(ids.len(), 3);
        for entry in &entries {
            assert!(entry.job_id.len() <= MAX_ID_BYTES);
            assert!(
                entry
                    .job_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            );
        }
        // Determinism check: identical inputs yield byte-for-byte identical outputs.
        assert_eq!(matrix.expand("build_matrix_job", "Build").unwrap(), entries);
    }

    #[test]
    fn rejects_invalid_bounds_empty_results_and_control_chars() {
        assert!(MatrixSpec::new().expand("job", "Job").is_err());
        assert!(
            MatrixSpec::new()
                .axis("os", ["linux"])
                .max_parallel(0)
                .expand("job", "Job")
                .is_err()
        );
        assert!(
            MatrixSpec::new()
                .axis("os", ["linux"])
                .exclude(BTreeMap::from([("os".into(), "linux".into())]))
                .expand("job", "Job")
                .is_err()
        );
        assert!(
            MatrixSpec::new()
                .axis("os", ["bad\nval"])
                .expand("job", "Job")
                .is_err()
        );
        let huge = MatrixSpec::new()
            .axis("a", (0..10).map(|i| format!("a{i}")))
            .axis("b", (0..10).map(|i| format!("b{i}")));
        assert!(huge.expand("job", "Job").is_err());
    }
}
