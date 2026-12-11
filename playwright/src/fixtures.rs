// SPDX-License-Identifier: AGPL-3.0-only

//! Optional composable [`kat0_pipeline_reporter::fixtures::Fixture`] wrappers over native
//! `playwright-rs` primitives (`Browser`, `BrowserContext`, `Page`, `StorageState`, and
//! trace/screenshot-on-failure capture).
//!
//! These wrappers keep `kat0-pipeline-reporter` 100% browser-agnostic while letting Playwright
//! suites plug directly into [`kat0_pipeline_reporter::FixtureRegistry`].

use std::{
    any::TypeId,
    path::{Path, PathBuf},
    time::Duration,
};

use kat0_pipeline_reporter::{
    BoxFuture, CaseReporter, Fixture, FixtureContext, FixtureScope, RunResult, TypedFailure,
    execute, protocol::model::FailureKind,
};
use playwright_rs::{
    Browser, BrowserContext, BrowserContextOptions, LaunchOptions, Page, Playwright, StorageState,
    TracingStartOptions, TracingStopOptions,
};

use crate::classify_error;

const DEFAULT_LAUNCH_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_ACTION_TIMEOUT: Duration = Duration::from_secs(10);

/// Browser engine selected for [`BrowserFixture`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum BrowserKind {
    /// Mozilla Firefox.
    #[default]
    Firefox,
    /// Chromium / Chrome.
    Chromium,
    /// WebKit.
    WebKit,
}

/// Worker-scoped handle owning both the Playwright driver and launched [`Browser`].
pub struct BrowserHandle {
    kind: BrowserKind,
    driver: Playwright,
    browser: Browser,
}

impl std::fmt::Debug for BrowserHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserHandle")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl BrowserHandle {
    /// Returns the launched [`Browser`] reference.
    pub fn browser(&self) -> &Browser {
        &self.browser
    }

    /// Returns the [`BrowserKind`] launched by this handle.
    pub fn kind(&self) -> BrowserKind {
        self.kind
    }

    async fn close(self, close_timeout: Duration) -> RunResult {
        let closed_browser = execute::within(close_timeout, self.browser.close()).await;
        let stopped_driver = execute::within(close_timeout, self.driver.shutdown()).await;
        execute::combine(closed_browser, stopped_driver)
    }
}

/// [`FixtureScope::Worker`] fixture launching a `playwright-rs` browser and guaranteeing clean
/// async teardown (`browser.close()` followed by `driver.shutdown()`).
#[derive(Clone, Debug)]
pub struct BrowserFixture {
    kind: BrowserKind,
    options: LaunchOptions,
    launch_timeout: Duration,
    close_timeout: Duration,
}

impl Default for BrowserFixture {
    fn default() -> Self {
        Self::new(BrowserKind::Firefox)
    }
}

impl BrowserFixture {
    /// Creates a worker-scoped browser fixture for `kind` with headless defaults.
    pub fn new(kind: BrowserKind) -> Self {
        Self {
            kind,
            options: LaunchOptions::new().headless(true),
            launch_timeout: DEFAULT_LAUNCH_TIMEOUT,
            close_timeout: DEFAULT_ACTION_TIMEOUT,
        }
    }

    /// Overrides the [`LaunchOptions`] passed to Playwright.
    pub fn with_options(mut self, options: LaunchOptions) -> Self {
        self.options = options;
        self
    }

    /// Sets the timeout for driver startup and browser launch.
    pub fn with_launch_timeout(mut self, timeout: Duration) -> Self {
        self.launch_timeout = timeout;
        self
    }

    /// Sets the timeout for browser close and driver shutdown during teardown.
    pub fn with_close_timeout(mut self, timeout: Duration) -> Self {
        self.close_timeout = timeout;
        self
    }
}

impl Fixture for BrowserFixture {
    const SCOPE: FixtureScope = FixtureScope::Worker;
    type Output = BrowserHandle;

    fn setup<'a>(&'a self, _ctx: &'a FixtureContext) -> BoxFuture<'a, RunResult<Self::Output>> {
        Box::pin(async move {
            let driver = execute::within(self.launch_timeout, Playwright::launch())
                .await
                .map_err(|error| TypedFailure::new(FailureKind::Startup, error))?;
            let browser_type = match self.kind {
                BrowserKind::Firefox => driver.firefox(),
                BrowserKind::Chromium => driver.chromium(),
                BrowserKind::WebKit => driver.webkit(),
            };
            let launched = execute::within(
                self.launch_timeout,
                Box::pin(browser_type.launch_with_options(self.options.clone())),
            )
            .await;
            match launched {
                Ok(browser) => Ok(BrowserHandle {
                    kind: self.kind,
                    driver,
                    browser,
                }),
                Err(error) => {
                    let _ = execute::within(self.close_timeout, driver.shutdown()).await;
                    Err(TypedFailure::new(FailureKind::Startup, error).into())
                }
            }
        })
    }

    fn teardown<'a>(&'a self, value: Self::Output) -> BoxFuture<'a, RunResult> {
        Box::pin(async move { value.close(self.close_timeout).await })
    }
}

/// [`FixtureScope::Run`] fixture supplying a reusable [`StorageState`] (cookies and per-origin
/// browser storage) for downstream [`ContextFixture`] instances.
#[derive(Clone, Debug)]
pub struct StorageStateFixture {
    state: StorageState,
}

impl StorageStateFixture {
    /// Wraps an already captured [`StorageState`] for reuse across contexts.
    pub fn from_state(state: StorageState) -> Self {
        Self { state }
    }
}

impl Fixture for StorageStateFixture {
    const SCOPE: FixtureScope = FixtureScope::Run;
    type Output = StorageState;

    fn setup<'a>(&'a self, _ctx: &'a FixtureContext) -> BoxFuture<'a, RunResult<Self::Output>> {
        Box::pin(async move { Ok(self.state.clone()) })
    }

    fn teardown<'a>(&'a self, _value: Self::Output) -> BoxFuture<'a, RunResult> {
        Box::pin(async { Ok(()) })
    }
}

/// [`FixtureScope::Case`] fixture creating an isolated [`BrowserContext`] from the worker's
/// [`BrowserHandle`], automatically applying a registered [`StorageState`] if present, and
/// guaranteeing `context.close()` during LIFO teardown.
#[derive(Clone, Debug)]
pub struct ContextFixture {
    options: Option<BrowserContextOptions>,
    apply_storage_state: bool,
    open_timeout: Duration,
    close_timeout: Duration,
}

impl Default for ContextFixture {
    fn default() -> Self {
        Self::new()
    }
}

impl ContextFixture {
    /// Creates a case-scoped context fixture with default options.
    pub fn new() -> Self {
        Self {
            options: None,
            apply_storage_state: true,
            open_timeout: DEFAULT_ACTION_TIMEOUT,
            close_timeout: DEFAULT_ACTION_TIMEOUT,
        }
    }

    /// Configures [`BrowserContextOptions`] applied to every newly created context.
    pub fn with_options(mut self, options: BrowserContextOptions) -> Self {
        self.options = Some(options);
        self
    }

    /// Controls whether an ancestor [`StorageState`] fixture is automatically restored into
    /// each created context (defaults to `true`).
    pub fn inherit_storage_state(mut self, inherit: bool) -> Self {
        self.apply_storage_state = inherit;
        self
    }

    /// Sets the timeout for creating a context.
    pub fn with_open_timeout(mut self, timeout: Duration) -> Self {
        self.open_timeout = timeout;
        self
    }

    /// Sets the timeout for closing a context during teardown.
    pub fn with_close_timeout(mut self, timeout: Duration) -> Self {
        self.close_timeout = timeout;
        self
    }
}

impl Fixture for ContextFixture {
    const SCOPE: FixtureScope = FixtureScope::Case;
    type Output = BrowserContext;

    fn dependencies(&self) -> Vec<TypeId> {
        vec![TypeId::of::<BrowserHandle>()]
    }

    fn setup<'a>(&'a self, ctx: &'a FixtureContext) -> BoxFuture<'a, RunResult<Self::Output>> {
        Box::pin(async move {
            let handle = ctx.get::<BrowserHandle>()?;
            let inherited_state = if self.apply_storage_state && ctx.contains::<StorageState>() {
                Some((*ctx.get::<StorageState>()?).clone())
            } else {
                None
            };
            let context = match (&self.options, inherited_state) {
                (Some(opts), Some(state)) => {
                    let mut merged = opts.clone();
                    if merged.storage_state.is_none() && merged.storage_state_path.is_none() {
                        merged.storage_state = Some(state);
                    }
                    execute::within(
                        self.open_timeout,
                        Box::pin(handle.browser().new_context_with_options(merged)),
                    )
                    .await?
                }
                (Some(opts), None) => {
                    execute::within(
                        self.open_timeout,
                        Box::pin(handle.browser().new_context_with_options(opts.clone())),
                    )
                    .await?
                }
                (None, Some(state)) => {
                    let opts = BrowserContextOptions::builder()
                        .storage_state(state)
                        .build();
                    execute::within(
                        self.open_timeout,
                        Box::pin(handle.browser().new_context_with_options(opts)),
                    )
                    .await?
                }
                (None, None) => {
                    execute::within(self.open_timeout, handle.browser().new_context()).await?
                }
            };
            Ok(context)
        })
    }

    fn teardown<'a>(&'a self, value: Self::Output) -> BoxFuture<'a, RunResult> {
        Box::pin(async move { execute::within(self.close_timeout, value.close()).await })
    }
}

/// [`FixtureScope::Case`] fixture opening a fresh [`Page`] inside the case's [`BrowserContext`].
#[derive(Clone, Debug)]
pub struct PageFixture {
    open_timeout: Duration,
}

impl Default for PageFixture {
    fn default() -> Self {
        Self::new()
    }
}

impl PageFixture {
    /// Creates a case-scoped page fixture with default open timeout.
    pub fn new() -> Self {
        Self {
            open_timeout: DEFAULT_ACTION_TIMEOUT,
        }
    }

    /// Sets the timeout for opening a new page.
    pub fn with_open_timeout(mut self, timeout: Duration) -> Self {
        self.open_timeout = timeout;
        self
    }
}

impl Fixture for PageFixture {
    const SCOPE: FixtureScope = FixtureScope::Case;
    type Output = Page;

    fn dependencies(&self) -> Vec<TypeId> {
        vec![TypeId::of::<BrowserContext>()]
    }

    fn setup<'a>(&'a self, ctx: &'a FixtureContext) -> BoxFuture<'a, RunResult<Self::Output>> {
        Box::pin(async move {
            let context = ctx.get::<BrowserContext>()?;
            execute::within(self.open_timeout, context.new_page()).await
        })
    }

    fn teardown<'a>(&'a self, _value: Self::Output) -> BoxFuture<'a, RunResult> {
        // Closed deterministically by the parent BrowserContext fixture in LIFO order.
        Box::pin(async { Ok(()) })
    }
}

/// Configuration for [`with_trace_on_failure`].
#[derive(Clone, Debug)]
pub struct TraceOnFailureConfig {
    /// Destination path where the Playwright `trace.zip` is written when `work` fails.
    pub trace_path: PathBuf,
    /// Optional destination path + relative report attachment path for a failure PNG screenshot.
    pub screenshot_on_failure: Option<(PathBuf, String)>,
    /// Timeout applied to `tracing().start(...)` and `tracing().stop(...)`.
    pub io_timeout: Duration,
}

impl TraceOnFailureConfig {
    /// Creates a trace-on-failure configuration writing `trace.zip` to `trace_path` only on error.
    pub fn new(trace_path: impl Into<PathBuf>) -> Self {
        Self {
            trace_path: trace_path.into(),
            screenshot_on_failure: None,
            io_timeout: DEFAULT_ACTION_TIMEOUT,
        }
    }

    /// Also captures a PNG screenshot to `disk_path` on failure and records `attachment_path`
    /// (relative POSIX path) on the active [`CaseReporter`].
    pub fn with_screenshot(
        mut self,
        disk_path: impl Into<PathBuf>,
        attachment_path: impl Into<String>,
    ) -> Self {
        self.screenshot_on_failure = Some((disk_path.into(), attachment_path.into()));
        self
    }

    /// Sets the timeout for trace start/stop operations.
    pub fn with_io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }
}

/// Runs `work` with Playwright tracing enabled on `context`, guaranteeing `tracing().stop(...)`
/// executes **before** returning (prior to `context.close()`).
///
/// - When `work` succeeds, the trace is discarded without writing to disk.
/// - When `work` fails, the trace archive is saved to `config.trace_path`, and if
///   `config.screenshot_on_failure` and `page` are provided, a PNG screenshot is captured and
///   recorded via [`CaseReporter::attach`].
pub async fn with_trace_on_failure<T>(
    context: &BrowserContext,
    page: Option<&Page>,
    case_reporter: Option<&CaseReporter<'_>>,
    config: &TraceOnFailureConfig,
    work: impl AsyncFnOnce() -> RunResult<T>,
) -> RunResult<T> {
    let tracing = execute::within(config.io_timeout, context.tracing())
        .await
        .map_err(|err| TypedFailure::new(FailureKind::Startup, err))?;
    let start_opts = TracingStartOptions::default().screenshots(true);
    execute::within(config.io_timeout, tracing.start(Some(start_opts)))
        .await
        .map_err(|err| TypedFailure::new(FailureKind::Startup, err))?;

    let outcome = work().await;

    let stop_result = if outcome.is_err() {
        if let Some((shot_path, rel_path)) = &config.screenshot_on_failure
            && let Some(active_page) = page
        {
            capture_failure_screenshot(
                active_page,
                shot_path,
                rel_path,
                case_reporter,
                config.io_timeout,
            )
            .await;
        }
        save_trace_file(&tracing, &config.trace_path, config.io_timeout).await
    } else {
        execute::within(config.io_timeout, tracing.stop(None)).await
    };

    execute::combine_value(outcome, stop_result)
}

async fn save_trace_file(
    tracing: &playwright_rs::Tracing,
    trace_path: &Path,
    io_timeout: Duration,
) -> RunResult {
    if let Some(parent) = trace_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let path_str = trace_path
        .to_str()
        .ok_or_else(|| format!("Trace path is not valid UTF-8: {}", trace_path.display()))?;
    let stop_opts = TracingStopOptions::default().path(path_str);
    execute::within(io_timeout, tracing.stop(Some(stop_opts)))
        .await
        .map_err(|err| match err.downcast::<playwright_rs::Error>() {
            Ok(pw) => classify_error(*pw),
            Err(other) => other,
        })
}

async fn capture_failure_screenshot(
    page: &Page,
    disk_path: &Path,
    attachment_path: &str,
    case_reporter: Option<&CaseReporter<'_>>,
    io_timeout: Duration,
) {
    if let Some(parent) = disk_path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(bytes) = execute::within(io_timeout, page.screenshot(None)).await
        && std::fs::write(disk_path, bytes).is_ok()
        && let Some(reporter) = case_reporter
    {
        let _ = reporter
            .attach("Failure screenshot", "image/png", attachment_path)
            .await;
    }
}

#[cfg(test)]
mod tests {
    use kat0_pipeline_reporter::FixtureRegistry;

    use super::*;

    #[test]
    fn playwright_fixtures_validate_scope_hierarchy_in_fixture_registry() {
        let mut reg = FixtureRegistry::new();
        reg.register(PageFixture::new()).unwrap();
        reg.register(ContextFixture::new()).unwrap();
        reg.register(BrowserFixture::new(BrowserKind::Firefox))
            .unwrap();
        // Builds cleanly in topological order (BrowserHandle -> BrowserContext -> Page)
        // with valid scope hierarchy (Worker -> Case -> Case).
        let _plan = reg.build().unwrap();

        // Missing BrowserFixture dependency must be rejected upfront.
        let mut incomplete = FixtureRegistry::new();
        incomplete.register(ContextFixture::new()).unwrap();
        assert!(incomplete.build().is_err());
    }
}
