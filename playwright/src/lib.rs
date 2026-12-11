// SPDX-License-Identifier: AGPL-3.0-only

//! Optional `playwright-rs` adapter for [`kat0_pipeline_reporter`].
//!
//! Isolates `playwright-rs` error classification and safe browser/context lifecycle helpers
//! in a dedicated adapter crate so core protocol and reporter crates stay free of browser
//! driver dependencies.
//!
//! - [`with_context`] and [`with_page`] accept any [`playwright_rs::Browser`] (Firefox,
//!   Chromium, or WebKit).
//! - [`FirefoxSession`] and [`FirefoxSession::pinned_executable`] specifically cover Firefox
//!   driver startup, pinned revision validation, and guaranteed teardown.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::{
    env,
    error::Error,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use kat0_pipeline_reporter::{
    BoxError, RunResult, TypedFailure, execute, protocol::model::FailureKind,
};
use playwright_rs::{
    Browser, BrowserContext, BrowserContextOptions, Error as PlaywrightError, LaunchOptions, Page,
    Playwright,
};

pub mod adapter;
pub mod fixtures;

pub use adapter::{PlaywrightAdapter, PlaywrightStepConfig};
pub use fixtures::{
    BrowserFixture, BrowserHandle, BrowserKind, ContextFixture, PageFixture, StorageStateFixture,
    TraceOnFailureConfig, with_trace_on_failure,
};
pub use kat0_pipeline_reporter as reporter;
pub use playwright_rs;

/// Classifies a [`PlaywrightError`] into a protocol [`TypedFailure`] where applicable:
///
/// - [`PlaywrightError::AssertionFailed`] / [`PlaywrightError::AssertionTimeout`] -> [`FailureKind::Assertion`]
/// - [`PlaywrightError::Timeout`] -> [`FailureKind::Timeout`]
/// - [`PlaywrightError::LaunchFailed`] -> [`FailureKind::Startup`]
/// - All other variants remain unwrapped operational errors.
pub fn classify_error(error: PlaywrightError) -> BoxError {
    match error {
        PlaywrightError::AssertionFailed(_) | PlaywrightError::AssertionTimeout(_) => {
            TypedFailure::new(FailureKind::Assertion, error).into()
        }
        PlaywrightError::Timeout(_) => TypedFailure::new(FailureKind::Timeout, error).into(),
        PlaywrightError::LaunchFailed(_) => TypedFailure::new(FailureKind::Startup, error).into(),
        other => other.into(),
    }
}

/// Maps only expectation/assertion failures to [`FailureKind::Assertion`], keeping timeout
/// and protocol errors unwrapped.
pub fn assertion_error(error: PlaywrightError) -> BoxError {
    match error {
        PlaywrightError::AssertionFailed(_) | PlaywrightError::AssertionTimeout(_) => {
            TypedFailure::new(FailureKind::Assertion, error).into()
        }
        other => other.into(),
    }
}

/// Wraps any driver or browser startup error as [`FailureKind::Startup`].
pub fn startup_error(error: impl Error + Send + Sync + 'static) -> BoxError {
    TypedFailure::new(FailureKind::Startup, error).into()
}

/// Owns a Playwright driver and launched Firefox [`Browser`], guaranteeing both are closed.
pub struct FirefoxSession {
    driver: Playwright,
    browser: Browser,
}

impl std::fmt::Debug for FirefoxSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirefoxSession").finish_non_exhaustive()
    }
}

impl FirefoxSession {
    /// Starts the Playwright driver and launches Firefox within `launch_timeout`.
    pub async fn launch(options: LaunchOptions, launch_timeout: Duration) -> RunResult<Self> {
        let driver = execute::within(launch_timeout, Playwright::launch())
            .await
            .map_err(|error| TypedFailure::new(FailureKind::Startup, error))?;
        let browser = execute::within(
            launch_timeout,
            Box::pin(driver.firefox().launch_with_options(options)),
        )
        .await;
        match browser {
            Ok(browser) => Ok(Self { driver, browser }),
            Err(error) => {
                let _ = execute::within(launch_timeout, driver.shutdown()).await;
                Err(TypedFailure::new(FailureKind::Startup, error).into())
            }
        }
    }

    /// Locates and validates a pinned Playwright Firefox executable for `revision`
    /// (for example `"1495"` or `"firefox-1495"`), respecting `PLAYWRIGHT_BROWSERS_PATH`
    /// when set and returning [`FailureKind::Startup`] if missing or non-executable.
    pub fn pinned_executable(revision: &str) -> RunResult<PathBuf> {
        let env_root = env::var_os("PLAYWRIGHT_BROWSERS_PATH")
            .map(PathBuf::from)
            .filter(|path| !path.as_os_str().is_empty() && path != Path::new("0"));
        resolve_pinned_executable(
            revision,
            env_root.as_deref(),
            default_browsers_root().as_deref(),
        )
    }

    /// Returns a reference to the running Firefox [`Browser`].
    pub fn browser(&self) -> &Browser {
        &self.browser
    }

    /// Closes the browser and shuts down the Playwright driver, preserving both errors if any.
    pub async fn close(self, close_timeout: Duration) -> RunResult {
        let closed_browser = execute::within(close_timeout, self.browser.close()).await;
        let stopped_driver = execute::within(close_timeout, self.driver.shutdown()).await;
        execute::combine(closed_browser, stopped_driver)
    }
}

fn default_browsers_root() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        env::var_os("HOME").map(|home| PathBuf::from(home).join("Library/Caches/ms-playwright"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        env::var_os("XDG_CACHE_HOME")
            .filter(|value| !value.is_empty())
            .map(|cache| PathBuf::from(cache).join("ms-playwright"))
            .or_else(|| {
                env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache/ms-playwright"))
            })
    }
    #[cfg(windows)]
    {
        env::var_os("LOCALAPPDATA")
            .filter(|value| !value.is_empty())
            .map(|dir| PathBuf::from(dir).join("ms-playwright"))
            .or_else(|| {
                env::var_os("USERPROFILE")
                    .map(|home| PathBuf::from(home).join(r"AppData\Local\ms-playwright"))
            })
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

fn resolve_pinned_executable(
    revision: &str,
    env_browsers_root: Option<&Path>,
    default_root: Option<&Path>,
) -> RunResult<PathBuf> {
    let normalized = revision.strip_prefix("firefox-").unwrap_or(revision);
    if normalized.is_empty()
        || normalized.len() > 64
        || !normalized
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(TypedFailure::startup(format!(
            "Invalid Playwright Firefox revision {revision:?}: expected ASCII [A-Za-z0-9_-]"
        ))
        .boxed());
    }
    let root = env_browsers_root.or(default_root).ok_or_else(|| {
        TypedFailure::startup(
            "Unable to determine Playwright browser cache directory (set PLAYWRIGHT_BROWSERS_PATH)",
        )
        .boxed()
    })?;

    let relative = if cfg!(target_os = "macos") {
        Path::new("firefox/Nightly.app/Contents/MacOS/firefox")
    } else if cfg!(windows) {
        Path::new("firefox/firefox.exe")
    } else {
        Path::new("firefox/firefox")
    };
    let executable = root.join(format!("firefox-{normalized}")).join(relative);

    let metadata = fs::metadata(&executable).map_err(|error| {
        TypedFailure::startup(format!(
            "Pinned Playwright Firefox revision {normalized:?} not found at {}: {error}. \
             Install browsers via playwright_rs::install_browsers.",
            executable.display()
        ))
        .boxed()
    })?;
    if !metadata.is_file() {
        return Err(TypedFailure::startup(format!(
            "Pinned Playwright Firefox path is not a regular file: {}",
            executable.display()
        ))
        .boxed());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(TypedFailure::startup(format!(
                "Pinned Playwright Firefox binary is not executable: {}",
                executable.display()
            ))
            .boxed());
        }
    }
    Ok(executable)
}

/// Opens an isolated [`BrowserContext`], executes `work`, and guarantees `context.close()`.
pub async fn with_context<T>(
    browser: &Browser,
    options: Option<BrowserContextOptions>,
    open_timeout: Duration,
    close_timeout: Duration,
    work: impl AsyncFnOnce(&BrowserContext) -> RunResult<T>,
) -> RunResult<T> {
    let context = match options {
        Some(options) => {
            execute::within(
                open_timeout,
                Box::pin(browser.new_context_with_options(options)),
            )
            .await?
        }
        None => execute::within(open_timeout, browser.new_context()).await?,
    };
    execute::with_cleanup(
        context,
        async |context| work(context).await,
        async |context| execute::within(close_timeout, context.close()).await,
    )
    .await
}

/// Opens an isolated [`BrowserContext`] and a fresh [`Page`], executes `work`, and guarantees
/// `context.close()`.
pub async fn with_page<T>(
    browser: &Browser,
    options: Option<BrowserContextOptions>,
    open_timeout: Duration,
    close_timeout: Duration,
    work: impl AsyncFnOnce(Page) -> RunResult<T>,
) -> RunResult<T> {
    with_context(
        browser,
        options,
        open_timeout,
        close_timeout,
        async |context| {
            let page = execute::within(open_timeout, context.new_page()).await?;
            work(page).await
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use kat0_pipeline_reporter::error::classify_error as reporter_classify;

    use super::*;

    #[test]
    fn classify_error_maps_assertions_timeouts_and_startup() {
        assert_eq!(
            reporter_classify(
                classify_error(PlaywrightError::AssertionFailed("mismatch".into())).as_ref()
            ),
            FailureKind::Assertion
        );
        assert_eq!(
            reporter_classify(
                classify_error(PlaywrightError::AssertionTimeout("timed out".into())).as_ref()
            ),
            FailureKind::Assertion
        );
        assert_eq!(
            reporter_classify(
                classify_error(PlaywrightError::Timeout("nav timeout".into())).as_ref()
            ),
            FailureKind::Timeout
        );
        assert_eq!(
            reporter_classify(
                classify_error(PlaywrightError::LaunchFailed("no binary".into())).as_ref()
            ),
            FailureKind::Startup
        );
        assert_eq!(
            reporter_classify(
                classify_error(PlaywrightError::ProtocolError("rpc".into())).as_ref()
            ),
            FailureKind::Execution
        );
    }

    #[test]
    fn assertion_error_leaves_non_assertion_errors_unwrapped() {
        let timeout = assertion_error(PlaywrightError::Timeout("timeout".into()));
        assert!(matches!(
            timeout.downcast_ref::<PlaywrightError>(),
            Some(PlaywrightError::Timeout(_))
        ));
        let assertion = assertion_error(PlaywrightError::AssertionFailed("boom".into()));
        assert_eq!(
            reporter_classify(assertion.as_ref()),
            FailureKind::Assertion
        );
    }

    #[test]
    fn pinned_executable_validates_revision_existence_and_permissions() {
        let dir = tempfile::tempdir().unwrap();

        // Reject path traversal and empty revisions as Startup failures.
        for bad in ["", "../etc", "1495/../../bin/sh", "rev with spaces"] {
            let err = resolve_pinned_executable(bad, Some(dir.path()), None).unwrap_err();
            assert_eq!(reporter_classify(err.as_ref()), FailureKind::Startup);
        }

        // Missing binary returns Startup failure.
        let missing = resolve_pinned_executable("1495", Some(dir.path()), None).unwrap_err();
        assert_eq!(reporter_classify(missing.as_ref()), FailureKind::Startup);

        let rel = if cfg!(target_os = "macos") {
            "firefox-1495/firefox/Nightly.app/Contents/MacOS/firefox"
        } else if cfg!(windows) {
            "firefox-1495/firefox/firefox.exe"
        } else {
            "firefox-1495/firefox/firefox"
        };
        let bin = dir.path().join(rel);
        fs::create_dir_all(bin.parent().unwrap()).unwrap();
        fs::write(&bin, b"#!/bin/sh\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o644)).unwrap();
            let non_exec = resolve_pinned_executable("1495", Some(dir.path()), None).unwrap_err();
            assert_eq!(reporter_classify(non_exec.as_ref()), FailureKind::Startup);
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        }

        assert_eq!(
            resolve_pinned_executable("1495", Some(dir.path()), None).unwrap(),
            bin
        );
        assert_eq!(
            resolve_pinned_executable("firefox-1495", None, Some(dir.path())).unwrap(),
            bin
        );
    }
}
