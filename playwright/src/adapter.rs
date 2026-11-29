// SPDX-License-Identifier: AGPL-3.0-only

//! [`kat0_pipeline_engine::StepAdapter`] implementation for optional `playwright-rs` browser steps.
//!
//! Keeps browser automation strictly isolated inside `kat0-pipeline-playwright` (Layer 3) while
//! conforming to the Layer 1 [`StepAdapter`] contract and manifest validation rules.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use kat0_pipeline_engine::{
    ADAPTER_MANIFEST_SCHEMA_VERSION, AdapterCapability, AdapterInputSchema, AdapterInputType,
    AdapterManifest, EngineError, StepAdapter,
};

use crate::fixtures::BrowserKind;

/// Validated typed configuration resolved by [`PlaywrightAdapter::parse_config`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaywrightStepConfig {
    /// Browser engine to launch (`firefox`, `chromium`, or `webkit`).
    pub browser: BrowserKind,
    /// Target URL to navigate to (`http://` or `https://`).
    pub url: String,
    /// Whether the browser runs headless (defaults to `true`).
    pub headless: bool,
    /// Optional expected substring inside the page title.
    pub expect_title_contains: Option<String>,
    /// Per-step timeout duration.
    pub timeout: Duration,
}

/// Optional Playwright browser step adapter implementing [`StepAdapter`].
#[derive(Clone, Debug)]
pub struct PlaywrightAdapter {
    manifest: AdapterManifest,
}

impl Default for PlaywrightAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl PlaywrightAdapter {
    /// Constructs a [`PlaywrightAdapter`] with its validated static [`AdapterManifest`].
    pub fn new() -> Self {
        Self {
            manifest: AdapterManifest {
                schema_version: ADAPTER_MANIFEST_SCHEMA_VERSION,
                name: "playwright".to_owned(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
                description: "Browser automation step adapter backed by playwright-rs".to_owned(),
                capabilities: BTreeSet::from([
                    AdapterCapability::BrowserAutomation,
                    AdapterCapability::NetworkHttp,
                    AdapterCapability::WriteArtifacts,
                ]),
                inputs: vec![
                    AdapterInputSchema {
                        name: "browser".to_owned(),
                        kind: AdapterInputType::Enum,
                        values: vec![
                            "firefox".to_owned(),
                            "chromium".to_owned(),
                            "webkit".to_owned(),
                        ],
                        required: false,
                        default: Some("firefox".to_owned()),
                        description: "Playwright browser engine (firefox, chromium, webkit)"
                            .to_owned(),
                    },
                    AdapterInputSchema {
                        name: "url".to_owned(),
                        kind: AdapterInputType::String,
                        values: Vec::new(),
                        required: true,
                        default: None,
                        description: "Target http:// or https:// URL to open".to_owned(),
                    },
                    AdapterInputSchema {
                        name: "headless".to_owned(),
                        kind: AdapterInputType::Bool,
                        values: Vec::new(),
                        required: false,
                        default: Some("true".to_owned()),
                        description: "Launch browser in headless mode".to_owned(),
                    },
                    AdapterInputSchema {
                        name: "expect_title_contains".to_owned(),
                        kind: AdapterInputType::String,
                        values: Vec::new(),
                        required: false,
                        default: None,
                        description: "Optional substring expected in the document title".to_owned(),
                    },
                    AdapterInputSchema {
                        name: "timeout_ms".to_owned(),
                        kind: AdapterInputType::Int,
                        values: Vec::new(),
                        required: false,
                        default: Some("15000".to_owned()),
                        description: "Navigation/assertion timeout in milliseconds (1..=300000)"
                            .to_owned(),
                    },
                ],
                sha256: None,
            },
        }
    }

    /// Validates raw key/value `inputs` against [`Self::manifest`] and parses a typed
    /// [`PlaywrightStepConfig`].
    pub fn parse_config(
        &self,
        inputs: &BTreeMap<String, String>,
    ) -> Result<PlaywrightStepConfig, EngineError> {
        let resolved = self.validate_inputs(inputs)?;
        let browser = match resolved.get("browser").map(String::as_str) {
            Some("firefox") | None => BrowserKind::Firefox,
            Some("chromium") => BrowserKind::Chromium,
            Some("webkit") => BrowserKind::WebKit,
            Some(other) => {
                return Err(EngineError::new(format!(
                    "Unsupported Playwright browser {other:?}"
                )));
            }
        };
        let url = resolved
            .get("url")
            .cloned()
            .ok_or_else(|| EngineError::new("Missing required `url` input"))?;
        if !(url.starts_with("http://") || url.starts_with("https://"))
            || url.chars().any(char::is_control)
        {
            return Err(EngineError::new(format!(
                "Playwright adapter `url` must start with http:// or https:// without control characters: {url:?}"
            )));
        }
        let headless = resolved
            .get("headless")
            .map(String::as_str)
            .unwrap_or("true")
            == "true";
        let timeout_ms: u64 = resolved
            .get("timeout_ms")
            .map(String::as_str)
            .unwrap_or("15000")
            .parse()
            .map_err(|_| EngineError::new("Invalid `timeout_ms` integer"))?;
        if !(1..=300_000).contains(&timeout_ms) {
            return Err(EngineError::new(format!(
                "Playwright adapter `timeout_ms` must be within 1..=300000 (got {timeout_ms})"
            )));
        }

        Ok(PlaywrightStepConfig {
            browser,
            url,
            headless,
            expect_title_contains: resolved.get("expect_title_contains").cloned(),
            timeout: Duration::from_millis(timeout_ms),
        })
    }
}

impl StepAdapter for PlaywrightAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_playwright_adapter_manifest_and_parses_typed_config() {
        let adapter = PlaywrightAdapter::new();
        adapter.manifest().validate().unwrap();
        assert_eq!(adapter.manifest().name, "playwright");
        assert!(
            adapter
                .manifest()
                .capabilities
                .contains(&AdapterCapability::BrowserAutomation)
        );

        let cfg = adapter
            .parse_config(&BTreeMap::from([
                ("url".into(), "http://127.0.0.1:8080/".into()),
                ("browser".into(), "chromium".into()),
                ("headless".into(), "false".into()),
                ("expect_title_contains".into(), "Dashboard".into()),
                ("timeout_ms".into(), "5000".into()),
            ]))
            .unwrap();
        assert_eq!(cfg.browser, BrowserKind::Chromium);
        assert!(!cfg.headless);
        assert_eq!(cfg.expect_title_contains.as_deref(), Some("Dashboard"));
        assert_eq!(cfg.timeout, Duration::from_secs(5));

        // Rejects non-HTTP schemes, bad browsers, and out-of-range timeouts.
        assert!(
            adapter
                .parse_config(&BTreeMap::from([(
                    "url".into(),
                    "file:///etc/passwd".into()
                )]))
                .is_err()
        );
        assert!(
            adapter
                .parse_config(&BTreeMap::from([
                    ("url".into(), "http://127.0.0.1:8080/".into()),
                    ("browser".into(), "opera".into()),
                ]))
                .is_err()
        );
        assert!(
            adapter
                .parse_config(&BTreeMap::from([
                    ("url".into(), "http://127.0.0.1:8080/".into()),
                    ("timeout_ms".into(), "0".into()),
                ]))
                .is_err()
        );
    }
}
