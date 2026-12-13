// SPDX-License-Identifier: AGPL-3.0-only

//! Domain-agnostic scoped fixture registry (`Run`, `Worker`, `Job`, `Case`) with dependency
//! resolution, scope-hierarchy validation, and guaranteed LIFO asynchronous teardown.
//!
//! This module contains zero browser or transport dependencies and can manage any resource
//! (ephemeral databases, local HTTP/gRPC servers, API clients, temporary directories, or optional
//! adapter resources such as Playwright browsers/contexts/pages).

use std::{
    any::{Any, TypeId, type_name},
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    sync::Arc,
};

use crate::{
    error::{BoxError, RunResult},
    execute,
    harness::BoxFuture,
};

/// Lifecycle scope of a registered [`Fixture`], ordered from broadest ([`Self::Run`])
/// to narrowest ([`Self::Case`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FixtureScope {
    /// Initialized once per pipeline run and torn down after all workers/jobs finish.
    Run = 0,
    /// Initialized once per parallel worker and shared across jobs assigned to that worker.
    Worker = 1,
    /// Initialized once per job attempt and torn down when the job attempt finishes.
    Job = 2,
    /// Initialized fresh for every test case attempt (including retries) and torn down immediately after.
    Case = 3,
}

/// Execution metadata describing the active scope when setting up a fixture.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FixtureMeta {
    /// Active lifecycle scope being entered.
    pub scope: Option<FixtureScope>,
    /// Optional 0-based worker index when inside a `Worker`, `Job`, or `Case` scope.
    pub worker_id: Option<usize>,
    /// Optional job identifier when inside a `Job` or `Case` scope.
    pub job_id: Option<String>,
    /// Optional case identifier when inside a `Case` scope.
    pub case_id: Option<String>,
    /// 1-based attempt number (`1` for initial run, `> 1` for retries).
    pub attempt: u16,
}

/// Read-only handle passed to [`Fixture::setup`] to resolve already-initialized upstream fixtures
/// from the current or ancestor scopes.
#[derive(Clone)]
pub struct FixtureContext {
    meta: FixtureMeta,
    values: HashMap<TypeId, Arc<dyn Any + Send + Sync>>,
}

impl std::fmt::Debug for FixtureContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FixtureContext")
            .field("meta", &self.meta)
            .field("value_count", &self.values.len())
            .finish()
    }
}

impl FixtureContext {
    /// Returns metadata for the current execution scope.
    pub fn meta(&self) -> &FixtureMeta {
        &self.meta
    }

    /// Resolves an upstream fixture output of type `T` from the current or an enclosing scope.
    pub fn get<T: Send + Sync + 'static>(&self) -> RunResult<Arc<T>> {
        let Some(raw) = self.values.get(&TypeId::of::<T>()) else {
            return Err(format!(
                "Fixture dependency {} is not available in the current scope",
                type_name::<T>()
            )
            .into());
        };
        Arc::clone(raw).downcast::<T>().map_err(|_| {
            BoxError::from(format!(
                "Internal fixture type mismatch while resolving {}",
                type_name::<T>()
            ))
        })
    }

    /// Returns `true` when an initialized fixture of type `T` is present in this context.
    pub fn contains<T: Send + Sync + 'static>(&self) -> bool {
        self.values.contains_key(&TypeId::of::<T>())
    }
}

/// Typed, composable asynchronous fixture with explicit lifecycle scope and LIFO teardown.
pub trait Fixture: Send + Sync + 'static {
    /// Scope controlling how often this fixture is created and torn down.
    const SCOPE: FixtureScope;

    /// Resource produced by [`Self::setup`] and consumed by [`Self::teardown`].
    type Output: Send + Sync + 'static;

    /// Optional upstream fixture [`TypeId`]s that must be initialized before this fixture.
    fn dependencies(&self) -> Vec<TypeId> {
        Vec::new()
    }

    /// Asynchronously constructs the fixture resource using upstream dependencies from `ctx`.
    fn setup<'a>(&'a self, ctx: &'a FixtureContext) -> BoxFuture<'a, RunResult<Self::Output>>;

    /// Asynchronously releases the fixture resource during LIFO scope teardown.
    fn teardown<'a>(&'a self, value: Self::Output) -> BoxFuture<'a, RunResult>;
}

type ErasedSetup = Arc<
    dyn Fn(&FixtureContext) -> BoxFuture<'_, RunResult<Arc<dyn Any + Send + Sync>>> + Send + Sync,
>;
type ErasedTeardown =
    Arc<dyn Fn(Arc<dyn Any + Send + Sync>) -> BoxFuture<'static, RunResult> + Send + Sync>;

struct RegisteredFixture {
    type_id: TypeId,
    type_name: &'static str,
    scope: FixtureScope,
    dependencies: Vec<TypeId>,
    setup: ErasedSetup,
    teardown: ErasedTeardown,
}

/// Builder that registers typed fixtures and compiles a validated, topologically ordered [`FixturePlan`].
#[derive(Default)]
pub struct FixtureRegistry {
    fixtures: Vec<RegisteredFixture>,
    seen: BTreeSet<TypeId>,
}

impl std::fmt::Debug for FixtureRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FixtureRegistry")
            .field("fixture_count", &self.fixtures.len())
            .finish()
    }
}

impl FixtureRegistry {
    /// Creates an empty fixture registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a typed [`Fixture`] implementation.
    pub fn register<F: Fixture>(&mut self, fixture: F) -> RunResult<&mut Self> {
        let deps = fixture.dependencies();
        self.register_with_deps(fixture, deps)
    }

    /// Registers a typed [`Fixture`] with explicit upstream dependency [`TypeId`]s.
    pub fn register_with_deps<F: Fixture>(
        &mut self,
        fixture: F,
        deps: impl IntoIterator<Item = TypeId>,
    ) -> RunResult<&mut Self> {
        let type_id = TypeId::of::<F::Output>();
        if !self.seen.insert(type_id) {
            return Err(format!(
                "Duplicate fixture registered for output type {}",
                type_name::<F::Output>()
            )
            .into());
        }
        let fixture = Arc::new(fixture);
        let setup_fixture = Arc::clone(&fixture);
        let teardown_fixture = Arc::clone(&fixture);
        let name = type_name::<F::Output>();

        let setup: ErasedSetup = Arc::new(move |ctx: &FixtureContext| {
            let f = Arc::clone(&setup_fixture);
            Box::pin(async move {
                let output = f.setup(ctx).await?;
                Ok(Arc::new(output) as Arc<dyn Any + Send + Sync>)
            })
        });

        let teardown: ErasedTeardown = Arc::new(move |raw: Arc<dyn Any + Send + Sync>| {
            let f = Arc::clone(&teardown_fixture);
            Box::pin(async move {
                let arc = raw.downcast::<F::Output>().map_err(|_| {
                    BoxError::from(format!(
                        "Internal fixture teardown type mismatch for {name}"
                    ))
                })?;
                let owned = Arc::try_unwrap(arc).map_err(|_| {
                    BoxError::from(format!(
                        "Cannot tear down fixture {name}: resource is still borrowed outside its scope"
                    ))
                })?;
                f.teardown(owned).await
            })
        });

        self.fixtures.push(RegisteredFixture {
            type_id,
            type_name: name,
            scope: F::SCOPE,
            dependencies: deps.into_iter().collect(),
            setup,
            teardown,
        });
        Ok(self)
    }

    /// Registers an inline closure-based fixture for resource `T` at `scope`.
    pub fn register_fn<T, S, D>(
        &mut self,
        scope: FixtureScope,
        dependencies: impl IntoIterator<Item = TypeId>,
        setup: S,
        teardown: D,
    ) -> RunResult<&mut Self>
    where
        T: Send + Sync + 'static,
        S: for<'a> Fn(&'a FixtureContext) -> BoxFuture<'a, RunResult<T>> + Send + Sync + 'static,
        D: Fn(T) -> BoxFuture<'static, RunResult> + Send + Sync + 'static,
    {
        let type_id = TypeId::of::<T>();
        if !self.seen.insert(type_id) {
            return Err(format!(
                "Duplicate fixture registered for output type {}",
                type_name::<T>()
            )
            .into());
        }
        let name = type_name::<T>();
        let setup_fn = Arc::new(setup);
        let teardown_fn = Arc::new(teardown);

        let erased_setup: ErasedSetup = Arc::new(move |ctx: &FixtureContext| {
            let f = Arc::clone(&setup_fn);
            Box::pin(async move {
                let value = f(ctx).await?;
                Ok(Arc::new(value) as Arc<dyn Any + Send + Sync>)
            })
        });
        let erased_teardown: ErasedTeardown = Arc::new(move |raw: Arc<dyn Any + Send + Sync>| {
            let f = Arc::clone(&teardown_fn);
            Box::pin(async move {
                let arc = raw.downcast::<T>().map_err(|_| {
                    BoxError::from(format!(
                        "Internal fixture teardown type mismatch for {name}"
                    ))
                })?;
                let owned = Arc::try_unwrap(arc).map_err(|_| {
                    BoxError::from(format!(
                        "Cannot tear down fixture {name}: resource is still borrowed outside its scope"
                    ))
                })?;
                f(owned).await
            })
        });

        self.fixtures.push(RegisteredFixture {
            type_id,
            type_name: name,
            scope,
            dependencies: dependencies.into_iter().collect(),
            setup: erased_setup,
            teardown: erased_teardown,
        });
        Ok(self)
    }

    /// Validates dependency existence, acyclicity, and scope ordering (`Run <= Worker <= Job <= Case`),
    /// returning an immutable [`FixturePlan`] ready for execution.
    pub fn build(self) -> RunResult<Arc<FixturePlan>> {
        let count = self.fixtures.len();
        let mut idx_by_type: HashMap<TypeId, usize> = HashMap::with_capacity(count);
        for (idx, fixture) in self.fixtures.iter().enumerate() {
            idx_by_type.insert(fixture.type_id, idx);
        }

        let mut indegree = vec![0usize; count];
        let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); count];

        for (idx, fixture) in self.fixtures.iter().enumerate() {
            let mut seen_deps = BTreeSet::new();
            for &dep in &fixture.dependencies {
                if dep == fixture.type_id {
                    return Err(
                        format!("Fixture {} cannot depend on itself", fixture.type_name).into(),
                    );
                }
                if !seen_deps.insert(dep) {
                    continue;
                }
                let Some(&dep_idx) = idx_by_type.get(&dep) else {
                    return Err(format!(
                        "Fixture {} depends on an unregistered fixture type",
                        fixture.type_name
                    )
                    .into());
                };
                let Some(dep_fixture) = self.fixtures.get(dep_idx) else {
                    return Err(format!(
                        "Fixture {} references invalid dependency index {dep_idx}",
                        fixture.type_name
                    )
                    .into());
                };
                if dep_fixture.scope > fixture.scope {
                    return Err(format!(
                        "Invalid fixture scope dependency: {} ({:?}) cannot depend on narrower {} ({:?})",
                        fixture.type_name, fixture.scope, dep_fixture.type_name, dep_fixture.scope
                    )
                    .into());
                }
                if let Some(dep_list) = dependents.get_mut(dep_idx) {
                    dep_list.push(idx);
                }
                if let Some(deg) = indegree.get_mut(idx) {
                    *deg += 1;
                }
            }
        }

        // Kahn's topological sort preserving registration order on ties.
        let mut ready = VecDeque::new();
        for (idx, &deg) in indegree.iter().enumerate() {
            if deg == 0 {
                ready.push_back(idx);
            }
        }
        let mut topo = Vec::with_capacity(count);
        while let Some(current) = ready.pop_front() {
            topo.push(current);
            if let Some(children) = dependents.get(current) {
                for &child in children {
                    if let Some(deg) = indegree.get_mut(child) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            ready.push_back(child);
                        }
                    }
                }
            }
        }
        if topo.len() != count {
            let cyclic: Vec<&str> = self
                .fixtures
                .iter()
                .enumerate()
                .filter(|(idx, _)| indegree.get(*idx).copied().unwrap_or(0) > 0)
                .map(|(_, f)| f.type_name)
                .collect();
            return Err(format!(
                "Dependency cycle detected among fixtures: {}",
                cyclic.join(", ")
            )
            .into());
        }

        let mut by_scope: BTreeMap<FixtureScope, Vec<usize>> = BTreeMap::new();
        for idx in topo {
            if let Some(fixture) = self.fixtures.get(idx) {
                by_scope.entry(fixture.scope).or_default().push(idx);
            }
        }

        Ok(Arc::new(FixturePlan {
            fixtures: self.fixtures,
            by_scope,
        }))
    }
}

/// Validated, topologically ordered fixture execution plan.
pub struct FixturePlan {
    fixtures: Vec<RegisteredFixture>,
    by_scope: BTreeMap<FixtureScope, Vec<usize>>,
}

impl std::fmt::Debug for FixturePlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FixturePlan")
            .field("fixture_count", &self.fixtures.len())
            .finish()
    }
}

impl FixturePlan {
    /// Enters a `Run` scope, executes `work`, and guarantees LIFO teardown of all `Run` fixtures.
    pub async fn with_run<T>(
        self: &Arc<Self>,
        work: impl AsyncFnOnce(&FixtureScopeGuard) -> RunResult<T>,
    ) -> RunResult<T> {
        let guard = self.enter_run().await?;
        execute::with_cleanup(
            guard,
            async |scope| work(scope).await,
            async |scope| scope.teardown().await,
        )
        .await
    }

    /// Initializes all [`FixtureScope::Run`] fixtures and returns a guard that owns their teardown.
    pub async fn enter_run(self: &Arc<Self>) -> RunResult<FixtureScopeGuard> {
        let meta = FixtureMeta {
            scope: Some(FixtureScope::Run),
            attempt: 1,
            ..FixtureMeta::default()
        };
        FixtureScopeGuard::enter(Arc::clone(self), FixtureScope::Run, meta, HashMap::new()).await
    }
}

struct LiveFixture {
    type_id: TypeId,
    teardown: ErasedTeardown,
}

/// Active fixture scope holding initialized resources and guaranteeing strict LIFO async teardown.
pub struct FixtureScopeGuard {
    plan: Arc<FixturePlan>,
    scope: FixtureScope,
    meta: FixtureMeta,
    values: HashMap<TypeId, Arc<dyn Any + Send + Sync>>,
    owned: Vec<LiveFixture>,
}

impl std::fmt::Debug for FixtureScopeGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FixtureScopeGuard")
            .field("scope", &self.scope)
            .field("meta", &self.meta)
            .field("owned_count", &self.owned.len())
            .finish()
    }
}

impl FixtureScopeGuard {
    async fn enter(
        plan: Arc<FixturePlan>,
        scope: FixtureScope,
        meta: FixtureMeta,
        inherited: HashMap<TypeId, Arc<dyn Any + Send + Sync>>,
    ) -> RunResult<Self> {
        let mut guard = Self {
            plan: Arc::clone(&plan),
            scope,
            meta: meta.clone(),
            values: inherited,
            owned: Vec::new(),
        };

        let indices = plan.by_scope.get(&scope).cloned().unwrap_or_default();
        for idx in indices {
            let Some(fixture) = plan.fixtures.get(idx) else {
                continue;
            };
            let ctx = FixtureContext {
                meta: meta.clone(),
                values: guard.values.clone(),
            };
            match (fixture.setup)(&ctx).await {
                Ok(value) => {
                    guard.values.insert(fixture.type_id, value);
                    guard.owned.push(LiveFixture {
                        type_id: fixture.type_id,
                        teardown: Arc::clone(&fixture.teardown),
                    });
                }
                Err(setup_err) => {
                    // Roll back every fixture already initialized in this scope in strict LIFO order.
                    drop(ctx);
                    let rollback = guard.teardown().await;
                    return execute::combine_value(Err(setup_err), rollback);
                }
            }
        }
        Ok(guard)
    }

    /// Returns the lifecycle scope of this guard.
    pub fn scope(&self) -> FixtureScope {
        self.scope
    }

    /// Returns the metadata for this active scope.
    pub fn meta(&self) -> &FixtureMeta {
        &self.meta
    }

    /// Resolves an initialized fixture output of type `T` from this scope or any enclosing scope.
    pub fn get<T: Send + Sync + 'static>(&self) -> RunResult<Arc<T>> {
        let Some(raw) = self.values.get(&TypeId::of::<T>()) else {
            return Err(format!(
                "Fixture {} is not initialized in {:?} scope",
                type_name::<T>(),
                self.scope
            )
            .into());
        };
        Arc::clone(raw).downcast::<T>().map_err(|_| {
            BoxError::from(format!(
                "Internal fixture type mismatch while resolving {}",
                type_name::<T>()
            ))
        })
    }

    /// Enters a child [`FixtureScope::Worker`] scope, runs `work`, and guarantees LIFO teardown.
    pub async fn with_worker<T>(
        &self,
        worker_id: usize,
        work: impl AsyncFnOnce(&FixtureScopeGuard) -> RunResult<T>,
    ) -> RunResult<T> {
        let child = self.enter_worker(worker_id).await?;
        execute::with_cleanup(
            child,
            async |scope| work(scope).await,
            async |scope| scope.teardown().await,
        )
        .await
    }

    /// Initializes all [`FixtureScope::Worker`] fixtures inheriting parent scope resources.
    pub async fn enter_worker(&self, worker_id: usize) -> RunResult<Self> {
        self.ensure_child_scope(FixtureScope::Worker)?;
        let meta = FixtureMeta {
            scope: Some(FixtureScope::Worker),
            worker_id: Some(worker_id),
            job_id: None,
            case_id: None,
            attempt: 1,
        };
        Self::enter(
            Arc::clone(&self.plan),
            FixtureScope::Worker,
            meta,
            self.values.clone(),
        )
        .await
    }

    /// Enters a child [`FixtureScope::Job`] scope, runs `work`, and guarantees LIFO teardown.
    pub async fn with_job<T>(
        &self,
        job_id: impl Into<String>,
        attempt: u16,
        work: impl AsyncFnOnce(&FixtureScopeGuard) -> RunResult<T>,
    ) -> RunResult<T> {
        let child = self.enter_job(job_id, attempt).await?;
        execute::with_cleanup(
            child,
            async |scope| work(scope).await,
            async |scope| scope.teardown().await,
        )
        .await
    }

    /// Initializes all [`FixtureScope::Job`] fixtures inheriting parent scope resources.
    pub async fn enter_job(&self, job_id: impl Into<String>, attempt: u16) -> RunResult<Self> {
        self.ensure_child_scope(FixtureScope::Job)?;
        let meta = FixtureMeta {
            scope: Some(FixtureScope::Job),
            worker_id: self.meta.worker_id,
            job_id: Some(job_id.into()),
            case_id: None,
            attempt: attempt.max(1),
        };
        Self::enter(
            Arc::clone(&self.plan),
            FixtureScope::Job,
            meta,
            self.values.clone(),
        )
        .await
    }

    /// Enters a child [`FixtureScope::Case`] scope, runs `work`, and guarantees LIFO teardown.
    pub async fn with_case<T>(
        &self,
        case_id: impl Into<String>,
        attempt: u16,
        work: impl AsyncFnOnce(&FixtureScopeGuard) -> RunResult<T>,
    ) -> RunResult<T> {
        let child = self.enter_case(case_id, attempt).await?;
        execute::with_cleanup(
            child,
            async |scope| work(scope).await,
            async |scope| scope.teardown().await,
        )
        .await
    }

    /// Initializes all [`FixtureScope::Case`] fixtures inheriting parent scope resources.
    pub async fn enter_case(&self, case_id: impl Into<String>, attempt: u16) -> RunResult<Self> {
        self.ensure_child_scope(FixtureScope::Case)?;
        let meta = FixtureMeta {
            scope: Some(FixtureScope::Case),
            worker_id: self.meta.worker_id,
            job_id: self.meta.job_id.clone(),
            case_id: Some(case_id.into()),
            attempt: attempt.max(1),
        };
        Self::enter(
            Arc::clone(&self.plan),
            FixtureScope::Case,
            meta,
            self.values.clone(),
        )
        .await
    }

    /// Tears down all fixtures initialized in THIS scope in strict reverse (LIFO) creation order.
    ///
    /// Every registered teardown runs even if an earlier teardown returns an error; all errors are
    /// combined via [`execute::combine`].
    pub async fn teardown(mut self) -> RunResult {
        let mut outcome: RunResult = Ok(());
        while let Some(live) = self.owned.pop() {
            if let Some(raw) = self.values.remove(&live.type_id) {
                let res = (live.teardown)(raw).await;
                outcome = execute::combine(outcome, res);
            }
        }
        outcome
    }

    fn ensure_child_scope(&self, target: FixtureScope) -> RunResult {
        if target <= self.scope {
            return Err(format!(
                "Cannot enter {:?} fixture scope from {:?} scope",
                target, self.scope
            )
            .into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    struct RunDb {
        url: String,
        events: Arc<Mutex<Vec<String>>>,
    }

    struct WorkerPool {
        db_url: String,
        worker_id: usize,
        events: Arc<Mutex<Vec<String>>>,
    }

    struct CaseTx {
        label: String,
        events: Arc<Mutex<Vec<String>>>,
    }

    struct RunDbFixture(Arc<Mutex<Vec<String>>>);
    impl Fixture for RunDbFixture {
        const SCOPE: FixtureScope = FixtureScope::Run;
        type Output = RunDb;

        fn setup<'a>(&'a self, _ctx: &'a FixtureContext) -> BoxFuture<'a, RunResult<Self::Output>> {
            Box::pin(async move {
                self.0.lock().unwrap().push("setup:run-db".into());
                Ok(RunDb {
                    url: "mem://db".into(),
                    events: Arc::clone(&self.0),
                })
            })
        }

        fn teardown<'a>(&'a self, value: Self::Output) -> BoxFuture<'a, RunResult> {
            Box::pin(async move {
                value.events.lock().unwrap().push("teardown:run-db".into());
                Ok(())
            })
        }
    }

    struct WorkerPoolFixture(Arc<Mutex<Vec<String>>>);
    impl Fixture for WorkerPoolFixture {
        const SCOPE: FixtureScope = FixtureScope::Worker;
        type Output = WorkerPool;

        fn dependencies(&self) -> Vec<TypeId> {
            vec![TypeId::of::<RunDb>()]
        }

        fn setup<'a>(&'a self, ctx: &'a FixtureContext) -> BoxFuture<'a, RunResult<Self::Output>> {
            Box::pin(async move {
                let db = ctx.get::<RunDb>()?;
                let worker_id = ctx.meta().worker_id.unwrap_or(0);
                self.0
                    .lock()
                    .unwrap()
                    .push(format!("setup:worker-{worker_id}"));
                Ok(WorkerPool {
                    db_url: db.url.clone(),
                    worker_id,
                    events: Arc::clone(&self.0),
                })
            })
        }

        fn teardown<'a>(&'a self, value: Self::Output) -> BoxFuture<'a, RunResult> {
            Box::pin(async move {
                value
                    .events
                    .lock()
                    .unwrap()
                    .push(format!("teardown:worker-{}", value.worker_id));
                Ok(())
            })
        }
    }

    struct CaseTxFixture(Arc<Mutex<Vec<String>>>);
    impl Fixture for CaseTxFixture {
        const SCOPE: FixtureScope = FixtureScope::Case;
        type Output = CaseTx;

        fn dependencies(&self) -> Vec<TypeId> {
            vec![TypeId::of::<WorkerPool>()]
        }

        fn setup<'a>(&'a self, ctx: &'a FixtureContext) -> BoxFuture<'a, RunResult<Self::Output>> {
            Box::pin(async move {
                let pool = ctx.get::<WorkerPool>()?;
                let case_id = ctx.meta().case_id.as_deref().unwrap_or("unknown");
                let label = format!(
                    "{}/w{}/{case_id}#{}",
                    pool.db_url,
                    pool.worker_id,
                    ctx.meta().attempt
                );
                self.0.lock().unwrap().push(format!("setup:case:{label}"));
                Ok(CaseTx {
                    label,
                    events: Arc::clone(&self.0),
                })
            })
        }

        fn teardown<'a>(&'a self, value: Self::Output) -> BoxFuture<'a, RunResult> {
            Box::pin(async move {
                value
                    .events
                    .lock()
                    .unwrap()
                    .push(format!("teardown:case:{}", value.label));
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn executes_nested_scopes_and_tears_down_in_strict_lifo_order() {
        let log = Arc::new(Mutex::new(Vec::<String>::new()));
        let mut reg = FixtureRegistry::new();
        // Register out of dependency order to verify topological sorting.
        reg.register(CaseTxFixture(Arc::clone(&log))).unwrap();
        reg.register(WorkerPoolFixture(Arc::clone(&log))).unwrap();
        reg.register(RunDbFixture(Arc::clone(&log))).unwrap();
        let plan = reg.build().unwrap();

        plan.with_run(async |run| {
            run.with_worker(1, async |worker| {
                worker
                    .with_job("auth", 1, async |job| {
                        job.with_case("login", 1, async |case| {
                            let tx = case.get::<CaseTx>()?;
                            assert_eq!(tx.label, "mem://db/w1/login#1");
                            Ok(())
                        })
                        .await?;
                        // Second attempt gets a fresh case fixture instance.
                        job.with_case("login", 2, async |case| {
                            let tx = case.get::<CaseTx>()?;
                            assert_eq!(tx.label, "mem://db/w1/login#2");
                            Ok(())
                        })
                        .await
                    })
                    .await
            })
            .await
        })
        .await
        .unwrap();

        assert_eq!(
            *log.lock().unwrap(),
            vec![
                "setup:run-db",
                "setup:worker-1",
                "setup:case:mem://db/w1/login#1",
                "teardown:case:mem://db/w1/login#1",
                "setup:case:mem://db/w1/login#2",
                "teardown:case:mem://db/w1/login#2",
                "teardown:worker-1",
                "teardown:run-db",
            ]
        );
    }

    #[tokio::test]
    async fn rolls_back_earlier_fixtures_in_lifo_order_when_mid_chain_setup_fails() {
        let log = Arc::new(Mutex::new(Vec::<String>::new()));
        let l1 = Arc::clone(&log);
        let l1_td = Arc::clone(&log);
        let l2 = Arc::clone(&log);
        let l2_td = Arc::clone(&log);
        let l3 = Arc::clone(&log);

        let mut reg = FixtureRegistry::new();
        reg.register_fn::<u32, _, _>(
            FixtureScope::Run,
            [],
            move |_| {
                let l = Arc::clone(&l1);
                Box::pin(async move {
                    l.lock().unwrap().push("setup:1".into());
                    Ok(1u32)
                })
            },
            move |_| {
                let l = Arc::clone(&l1_td);
                Box::pin(async move {
                    l.lock().unwrap().push("teardown:1".into());
                    Ok(())
                })
            },
        )
        .unwrap();
        reg.register_fn::<u64, _, _>(
            FixtureScope::Run,
            [TypeId::of::<u32>()],
            move |ctx| {
                let l = Arc::clone(&l2);
                Box::pin(async move {
                    let _ = ctx.get::<u32>()?;
                    l.lock().unwrap().push("setup:2".into());
                    Ok(2u64)
                })
            },
            move |_| {
                let l = Arc::clone(&l2_td);
                Box::pin(async move {
                    l.lock().unwrap().push("teardown:2".into());
                    Ok(())
                })
            },
        )
        .unwrap();
        reg.register_fn::<String, _, _>(
            FixtureScope::Run,
            [TypeId::of::<u64>()],
            move |ctx| {
                let l = Arc::clone(&l3);
                Box::pin(async move {
                    let _ = ctx.get::<u64>()?;
                    l.lock().unwrap().push("setup:3-fail".into());
                    Err("boom during setup 3".into())
                })
            },
            |_| Box::pin(async { Ok(()) }),
        )
        .unwrap();

        let plan = reg.build().unwrap();
        let err = plan
            .with_run(async |_| Ok(()))
            .await
            .expect_err("mid-chain setup failure must return error");
        assert!(err.to_string().contains("boom during setup 3"));
        assert_eq!(
            *log.lock().unwrap(),
            vec![
                "setup:1",
                "setup:2",
                "setup:3-fail",
                "teardown:2",
                "teardown:1"
            ]
        );
    }

    #[test]
    fn rejects_cycles_missing_dependencies_and_scope_inversions() {
        // Scope inversion: Run depending on Case.
        let mut reg = FixtureRegistry::new();
        reg.register_fn::<u32, _, _>(
            FixtureScope::Case,
            [],
            |_| Box::pin(async { Ok(1u32) }),
            |_| Box::pin(async { Ok(()) }),
        )
        .unwrap();
        reg.register_fn::<u64, _, _>(
            FixtureScope::Run,
            [TypeId::of::<u32>()],
            |_| Box::pin(async { Ok(2u64) }),
            |_| Box::pin(async { Ok(()) }),
        )
        .unwrap();
        assert!(reg.build().is_err());

        // Cycle: u32 -> u64 -> u32.
        let mut cyc = FixtureRegistry::new();
        cyc.register_fn::<u32, _, _>(
            FixtureScope::Run,
            [TypeId::of::<u64>()],
            |_| Box::pin(async { Ok(1u32) }),
            |_| Box::pin(async { Ok(()) }),
        )
        .unwrap();
        cyc.register_fn::<u64, _, _>(
            FixtureScope::Run,
            [TypeId::of::<u32>()],
            |_| Box::pin(async { Ok(2u64) }),
            |_| Box::pin(async { Ok(()) }),
        )
        .unwrap();
        assert!(cyc.build().is_err());

        // Missing dependency.
        let mut missing = FixtureRegistry::new();
        missing
            .register_fn::<u32, _, _>(
                FixtureScope::Run,
                [TypeId::of::<String>()],
                |_| Box::pin(async { Ok(1u32) }),
                |_| Box::pin(async { Ok(()) }),
            )
            .unwrap();
        assert!(missing.build().is_err());
    }
}
