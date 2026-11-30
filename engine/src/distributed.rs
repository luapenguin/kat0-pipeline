// SPDX-License-Identifier: AGPL-3.0-only

//! Pure Layer 1 domain model and deterministic coordination state machine for distributed runners
//! (`kat0-pipeline-hub` + `kat0-pipeline-agent`).
//!
//! Zero I/O, zero Tokio: handles runner label validation/matching (`runs_on`), agent registration,
//! heartbeats, ephemeral job leases with least-privilege artifact and secret scopes, remote NDJSON
//! v3 event ingestion into [`RunState`], lease expiration/re-dispatch, and distributed cancellation.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use kat0_pipeline_protocol::{
    limits::{
        DEFAULT_HEARTBEAT_INTERVAL_MS, DEFAULT_LEASE_TTL_MS, MAX_ACTIVE_DISTRIBUTED_RUNS,
        MAX_AGENT_LABELS, MAX_JOB_LABELS, MAX_LABEL_BYTES, MAX_LEASE_EVENT_BATCH,
        MAX_REGISTERED_AGENTS,
    },
    model::{FailureKind, RunSummary, Snapshot, Status},
    v3::{Event, RunOutcome, RunState, SCHEMA_VERSION, TerminalStatus},
};
use serde::{Deserialize, Serialize};

use crate::{
    EngineError,
    artifact::{ArtifactDescriptor, ArtifactUploadSpec},
    dag::{DagScheduler, JobOutcome, ScheduleAction, SchedulerOptions},
    secret::{SecretAuditRecord, SecretProvider, resolve_job_secrets},
    sha256::{ct_eq, digest as sha256_bytes},
    workflow::{CompiledJob, CompiledWorkflow, StepCommand},
};

/// Validates a single capability or `runs_on` label (`1..=64` ASCII `[A-Za-z0-9._:-]`).
pub fn validate_runner_label(label: &str) -> Result<(), EngineError> {
    if label.is_empty() || label.len() > MAX_LABEL_BYTES {
        return Err(EngineError::new(format!(
            "Runner label {label:?} must be 1..={MAX_LABEL_BYTES} bytes"
        )));
    }
    if !label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(EngineError::new(format!(
            "Runner label {label:?} contains invalid characters (allowed: ASCII alphanumeric, '-', '_', '.', ':')"
        )));
    }
    Ok(())
}

/// Validates a list of `runs_on` labels declared on a workflow job.
pub fn validate_job_labels(labels: &[String]) -> Result<(), EngineError> {
    if labels.len() > MAX_JOB_LABELS {
        return Err(EngineError::new(format!(
            "Job declares {} runs_on labels (maximum {MAX_JOB_LABELS})",
            labels.len()
        )));
    }
    for label in labels {
        validate_runner_label(label)?;
    }
    Ok(())
}

/// Returns `true` when `advertised` contains every label required by `required`.
/// An empty `required` slice matches any agent.
pub fn labels_match(required: &[String], advertised: &BTreeSet<String>) -> bool {
    required.iter().all(|req| advertised.contains(req))
}

/// Request sent by `kat0-pipeline-agent` to `POST /v1/agents/register`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRegisterRequest {
    /// Human-readable agent name (`1..=64` safe ASCII chars).
    pub name: String,
    /// Capability labels advertised by this agent (e.g., `["linux", "x86_64", "firefox"]`).
    #[serde(default)]
    pub labels: Vec<String>,
    /// Maximum concurrent job leases this agent will execute (`1..=32`).
    #[serde(default = "default_one")]
    pub max_concurrency: u16,
    /// One-time or configured registration token (optional when mTLS client cert authenticates).
    #[serde(default)]
    pub registration_token: Option<String>,
}

fn default_one() -> u16 {
    1
}

/// Response returned by `POST /v1/agents/register`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRegisterResponse {
    /// Unique agent identifier assigned by the hub.
    pub agent_id: String,
    /// Rotatable bearer token used by this agent for heartbeats and polling.
    pub agent_token: String,
    /// Recommended heartbeat interval in milliseconds.
    pub heartbeat_interval_ms: u64,
    /// Lease TTL in milliseconds.
    pub lease_ttl_ms: u64,
}

/// Request sent by `kat0-pipeline-agent` to `POST /v1/agents/{agent_id}/heartbeat`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentHeartbeatRequest {
    /// Lease IDs currently being executed by this agent.
    #[serde(default)]
    pub active_lease_ids: Vec<String>,
}

/// Response returned by `POST /v1/agents/{agent_id}/heartbeat`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentHeartbeatResponse {
    /// Subset of `active_lease_ids` that the hub has cancelled and the agent must terminate.
    pub cancelled_lease_ids: Vec<String>,
    /// Hub timestamp in UNIX milliseconds.
    pub server_time_ms: u64,
}

/// Serializable step execution command sent inside a [`JobAssignment`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DistributedStepCommand {
    /// Shell script string executed via platform shell.
    Shell {
        /// Shell command string.
        script: String,
    },
    /// Direct argv vector executed without a shell.
    Argv {
        /// Executable name or path.
        program: String,
        /// Positional arguments.
        args: Vec<String>,
    },
}

/// Serializable step specification sent inside a [`JobAssignment`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistributedStepSpec {
    /// Step identifier.
    pub id: String,
    /// Display title.
    pub title: String,
    /// Validated command invocation.
    pub command: DistributedStepCommand,
    /// Optional per-step timeout in milliseconds.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Merged non-secret environment variables.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

/// Pre-resolved upstream artifact download granted to a single job lease.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactDownloadAssignment {
    /// Artifact descriptor produced by an upstream `needs` job.
    pub descriptor: ArtifactDescriptor,
    /// Validated workspace-relative destination path where the agent writes the file.
    pub into: String,
}

/// Concrete job assignment leased to a matching agent by `POST /v1/agents/{agent_id}/poll`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobAssignment {
    /// Unique lease identifier for this job attempt.
    pub lease_id: String,
    /// Ephemeral bearer token scoped strictly to this `(run_id, job_id, lease_id)`.
    pub lease_token: String,
    /// Distributed run identifier.
    pub run_id: String,
    /// Job identifier within the run.
    pub job_id: String,
    /// 1-based execution attempt number.
    pub attempt: u16,
    /// Lease expiration UNIX timestamp in milliseconds.
    pub lease_expires_at_ms: u64,
    /// Optional relative working directory inside the ephemeral workspace.
    #[serde(default)]
    pub working_dir: Option<String>,
    /// Optional opt-in ephemeral sandbox specification (`native` by default).
    #[serde(default)]
    pub sandbox: crate::sandbox::SandboxSpec,
    /// Ordered executable steps for this job.
    pub steps: Vec<DistributedStepSpec>,
    /// Pre-authorized upstream artifacts readable with `lease_token`.
    #[serde(default)]
    pub required_downloads: Vec<ArtifactDownloadAssignment>,
    /// Artifact uploads declared by this job.
    #[serde(default)]
    pub declared_uploads: Vec<ArtifactUploadSpec>,
    /// Least-privilege secrets explicitly declared by this job (never global).
    #[serde(default)]
    pub secrets: BTreeMap<String, String>,
}

/// Response returned by `POST /v1/agents/{agent_id}/poll`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeasePollResponse {
    /// Leased job assignment, or `None` when no matching ready job is available.
    pub assignment: Option<JobAssignment>,
}

/// Batch of NDJSON v3 events streamed by an agent to `POST /v1/leases/{lease_id}/events`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseEventBatchRequest {
    /// Ordered NDJSON v3 events for the leased job (`1..=MAX_LEASE_EVENT_BATCH`).
    pub events: Vec<Event>,
}

/// Completion payload sent by an agent to `POST /v1/leases/{lease_id}/complete`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseCompleteRequest {
    /// Terminal job status (`Passed`, `Failed`, or `Cancelled`).
    pub status: Status,
    /// Optional failure classification when `status == Status::Failed`.
    #[serde(default)]
    pub failure_kind: Option<FailureKind>,
    /// Redacted job outputs for downstream `needs.<id>.outputs.<key>`.
    #[serde(default)]
    pub outputs: BTreeMap<String, String>,
    /// CAS artifact descriptors uploaded during this lease.
    #[serde(default)]
    pub uploaded_artifacts: Vec<ArtifactDescriptor>,
}

/// Admin request to submit a workflow for distributed execution (`POST /v1/runs`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitRunRequest {
    /// Workflow document text (TOML by default, or JSON when `format == "json"`).
    pub workflow: String,
    /// Optional workflow format (`"toml"` or `"json"`, default `"toml"`).
    #[serde(default)]
    pub format: Option<String>,
    /// Optional `vars.<KEY>` overrides.
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
    /// Optional `event.<KEY>` context fields.
    #[serde(default)]
    pub event: BTreeMap<String, String>,
}

/// Response returned by `POST /v1/runs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitRunResponse {
    /// Assigned distributed run identifier.
    pub run_id: String,
    /// Initial run status.
    pub status: Status,
}

/// Summary of an active or finished distributed run returned by `GET /v1/runs/{run_id}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunStatusResponse {
    /// Run identifier.
    pub run_id: String,
    /// Current overall status.
    pub status: Status,
    /// Current run summary counters.
    pub summary: RunSummary,
    /// Number of currently active leases belonging to this run.
    pub active_leases: usize,
}

/// Public summary of a registered runner agent returned by `GET /v1/agents`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentInfo {
    /// Agent identifier.
    pub agent_id: String,
    /// Agent display name.
    pub name: String,
    /// Advertised capability labels.
    pub labels: BTreeSet<String>,
    /// Max concurrency reported by the agent.
    pub max_concurrency: u16,
    /// Last heartbeat timestamp in UNIX milliseconds.
    pub last_heartbeat_ms: u64,
    /// Number of currently leased jobs on this agent.
    pub active_leases: usize,
}

/// Finished run metadata returned by [`HubCoordinator`] when a distributed run reaches terminal
/// state so the Layer 3 hub can persist `snapshot.json` and SQLite history.
#[derive(Clone, Debug)]
pub struct CompletedDistributedRun {
    /// Run identifier.
    pub run_id: String,
    /// Run start timestamp in UNIX milliseconds.
    pub started_at_ms: u64,
    /// Final validated v2/v3 [`Snapshot`].
    pub snapshot: Snapshot,
    /// All CAS artifacts produced during this run.
    pub artifacts: Vec<ArtifactDescriptor>,
    /// Name-only secret audit records captured when leases were issued.
    pub secret_audits: Vec<SecretAuditRecord>,
}

/// Lease expiration event returned by [`HubCoordinator::reap_expired_leases`].
#[derive(Clone, Debug)]
pub struct ExpiredLeaseEvent {
    /// Expired lease identifier.
    pub lease_id: String,
    /// Run identifier.
    pub run_id: String,
    /// Job identifier.
    pub job_id: String,
    /// Whether the job was automatically re-queued for another healthy agent.
    pub requeued: bool,
    /// Completed run payload if expiration caused the run to terminate.
    pub completed_run: Option<CompletedDistributedRun>,
}

#[derive(Clone, Debug)]
struct AgentRecord {
    agent_id: String,
    name: String,
    labels: BTreeSet<String>,
    token_hash: [u8; 32],
    max_concurrency: u16,
    last_heartbeat_ms: u64,
}

#[derive(Clone, Debug)]
struct ReadyJob {
    run_id: String,
    job_id: String,
    attempt: u16,
    required_labels: Vec<String>,
}

#[derive(Clone, Debug)]
struct LeaseRecord {
    run_id: String,
    job_id: String,
    attempt: u16,
    agent_id: String,
    lease_token_hash: [u8; 32],
    expires_at_ms: u64,
    allowed_read_shas: BTreeSet<String>,
    cancelled: bool,
}

struct DistributedRun {
    run_id: String,
    started_at_ms: u64,
    workflow: CompiledWorkflow,
    scheduler: DagScheduler,
    state: RunState,
    artifacts_by_job: BTreeMap<String, Vec<ArtifactDescriptor>>,
    secret_audits: Vec<SecretAuditRecord>,
    expanded_templates: BTreeSet<String>,
    finalized: bool,
}

/// Configuration for [`HubCoordinator`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoordinatorConfig {
    /// Lease expiration TTL in milliseconds.
    pub lease_ttl_ms: u64,
    /// Recommended agent heartbeat interval in milliseconds.
    pub heartbeat_interval_ms: u64,
    /// Maximum automatic re-dispatches when an agent crashes mid-lease (on top of job retries).
    pub max_lease_redelivery: u16,
}

impl Default for CoordinatorConfig {
    fn default() -> Self {
        Self {
            lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
            max_lease_redelivery: 2,
        }
    }
}

/// Outcome returned by [`HubCoordinator::poll_assignment`].
#[derive(Clone, Debug)]
pub struct PollAssignmentResult {
    /// Leased job assignment if a matching ready job was available.
    pub assignment: Option<JobAssignment>,
    /// Optional `(run_id, Event::JobStarted)` emitted when a lease was created.
    pub started_event: Option<(String, Event)>,
}

/// Outcome returned by [`HubCoordinator::reap_expired_leases`].
#[derive(Clone, Debug, Default)]
pub struct ReapLeasesResult {
    /// Expired lease summaries (re-queued or finalized).
    pub expired: Vec<ExpiredLeaseEvent>,
    /// `(run_id, Event)` transitions emitted during reaping.
    pub events: Vec<(String, Event)>,
}

/// Pure, deterministic distributed control-plane state machine (Layer 1).
pub struct HubCoordinator {
    config: CoordinatorConfig,
    agents: BTreeMap<String, AgentRecord>,
    runs: BTreeMap<String, DistributedRun>,
    ready_queue: VecDeque<ReadyJob>,
    leases: BTreeMap<String, LeaseRecord>,
    lease_redeliveries: BTreeMap<(String, String), u16>,
}

impl HubCoordinator {
    /// Creates an empty [`HubCoordinator`] with the given configuration.
    pub fn new(config: CoordinatorConfig) -> Self {
        Self {
            config,
            agents: BTreeMap::new(),
            runs: BTreeMap::new(),
            ready_queue: VecDeque::new(),
            leases: BTreeMap::new(),
            lease_redeliveries: BTreeMap::new(),
        }
    }

    /// Registers a runner agent with validated labels and stores only the SHA-256 hash of its
    /// rotatable `agent_token`.
    pub fn register_agent(
        &mut self,
        req: &AgentRegisterRequest,
        agent_id: String,
        agent_token: String,
        now_ms: u64,
    ) -> Result<AgentRegisterResponse, EngineError> {
        if self.agents.len() >= MAX_REGISTERED_AGENTS {
            return Err(EngineError::new(format!(
                "Maximum registered agents ({MAX_REGISTERED_AGENTS}) reached"
            )));
        }
        validate_runner_label(&req.name)?;
        if req.labels.len() > MAX_AGENT_LABELS {
            return Err(EngineError::new(format!(
                "Agent advertises {} labels (maximum {MAX_AGENT_LABELS})",
                req.labels.len()
            )));
        }
        if req.max_concurrency == 0 || req.max_concurrency > 32 {
            return Err(EngineError::new(
                "Agent max_concurrency must be within 1..=32",
            ));
        }
        let mut labels = BTreeSet::new();
        for label in &req.labels {
            validate_runner_label(label)?;
            labels.insert(label.clone());
        }

        let token_hash = sha256_bytes(agent_token.as_bytes());
        self.agents.insert(
            agent_id.clone(),
            AgentRecord {
                agent_id: agent_id.clone(),
                name: req.name.clone(),
                labels,
                token_hash,
                max_concurrency: req.max_concurrency,
                last_heartbeat_ms: now_ms,
            },
        );

        Ok(AgentRegisterResponse {
            agent_id,
            agent_token,
            heartbeat_interval_ms: self.config.heartbeat_interval_ms,
            lease_ttl_ms: self.config.lease_ttl_ms,
        })
    }

    /// Verifies an agent's bearer token in constant time.
    pub fn authenticate_agent(&self, agent_id: &str, token: &str) -> Result<(), EngineError> {
        let Some(agent) = self.agents.get(agent_id) else {
            return Err(EngineError::new("Unknown agent ID"));
        };
        let provided = sha256_bytes(token.as_bytes());
        if ct_eq(&agent.token_hash, &provided) {
            Ok(())
        } else {
            Err(EngineError::new("Invalid agent bearer token"))
        }
    }

    /// Returns a snapshot of all registered agents and their active lease counts.
    pub fn list_agents(&self) -> Vec<AgentInfo> {
        self.agents
            .values()
            .map(|agent| {
                let active_leases = self
                    .leases
                    .values()
                    .filter(|l| l.agent_id == agent.agent_id)
                    .count();
                AgentInfo {
                    agent_id: agent.agent_id.clone(),
                    name: agent.name.clone(),
                    labels: agent.labels.clone(),
                    max_concurrency: agent.max_concurrency,
                    last_heartbeat_ms: agent.last_heartbeat_ms,
                    active_leases,
                }
            })
            .collect()
    }

    /// Submits a compiled workflow for distributed execution and queues its initial ready jobs.
    pub fn submit_run(
        &mut self,
        run_id: String,
        workflow: CompiledWorkflow,
        vars_override: BTreeMap<String, String>,
        event_context: BTreeMap<String, String>,
        now_ms: u64,
    ) -> Result<(SubmitRunResponse, Vec<Event>), EngineError> {
        let active_runs = self.runs.values().filter(|r| !r.finalized).count();
        if active_runs >= MAX_ACTIVE_DISTRIBUTED_RUNS {
            return Err(EngineError::new(format!(
                "Maximum active distributed runs ({MAX_ACTIVE_DISTRIBUTED_RUNS}) reached"
            )));
        }
        if self.runs.contains_key(&run_id) {
            return Err(EngineError::new(format!("Duplicate run_id {run_id:?}")));
        }

        // Verify all steps are supported by distributed agents (shell or argv).
        for (job_id, job) in &workflow.jobs {
            for step in &job.steps {
                if matches!(step.command, StepCommand::Adapter { .. }) {
                    return Err(EngineError::new(format!(
                        "Job {job_id:?} step {:?} uses an adapter command not yet supported on remote agents",
                        step.id
                    )));
                }
            }
        }

        let mut vars = workflow.vars.clone();
        vars.extend(vars_override);
        let definition = workflow.plan.definition().clone();
        let start_event = Event::RunStarted {
            schema_version: SCHEMA_VERSION,
            definition,
            workers: Some(workflow.workers),
        };
        let state = RunState::start(start_event.clone())
            .map_err(|err| EngineError::new(format!("Failed to initialize RunState: {err}")))?;

        let scheduler = workflow.plan.scheduler(SchedulerOptions {
            max_workers: workflow.workers,
            fail_fast: workflow.fail_fast,
            retry_budget: workflow.retry_budget.clone(),
            env: workflow.env.clone(),
            vars,
            event: event_context,
            selected_jobs: None,
            shard_excluded_jobs: BTreeSet::new(),
        });

        self.runs.insert(
            run_id.clone(),
            DistributedRun {
                run_id: run_id.clone(),
                started_at_ms: now_ms,
                workflow,
                scheduler,
                state,
                artifacts_by_job: BTreeMap::new(),
                secret_audits: Vec::new(),
                expanded_templates: BTreeSet::new(),
                finalized: false,
            },
        );

        let mut emitted = vec![start_event];
        let (more_events, _) = self.advance_run(&run_id, now_ms)?;
        emitted.extend(more_events);

        let status = self
            .runs
            .get(&run_id)
            .map(|r| r.state.snapshot().status)
            .unwrap_or(Status::Pending);

        Ok((SubmitRunResponse { run_id, status }, emitted))
    }

    /// Polls for the next ready job whose `runs_on` labels match `agent_id`, creating an ephemeral
    /// lease with least-privilege secrets and upstream `needs` artifact read permissions.
    pub fn poll_assignment(
        &mut self,
        agent_id: &str,
        lease_id: String,
        lease_token: String,
        now_ms: u64,
        secret_provider: &dyn SecretProvider,
    ) -> Result<PollAssignmentResult, EngineError> {
        let Some(agent) = self.agents.get_mut(agent_id) else {
            return Err(EngineError::new("Unknown agent ID"));
        };
        agent.last_heartbeat_ms = now_ms;
        let agent_labels = agent.labels.clone();
        let max_conc = usize::from(agent.max_concurrency);

        let current_leases = self
            .leases
            .values()
            .filter(|l| l.agent_id == agent_id)
            .count();
        if current_leases >= max_conc {
            return Ok(PollAssignmentResult {
                assignment: None,
                started_event: None,
            });
        }

        let Some(pos) = self
            .ready_queue
            .iter()
            .position(|job| labels_match(&job.required_labels, &agent_labels))
        else {
            return Ok(PollAssignmentResult {
                assignment: None,
                started_event: None,
            });
        };

        let Some(ready) = self.ready_queue.remove(pos) else {
            return Ok(PollAssignmentResult {
                assignment: None,
                started_event: None,
            });
        };

        let Some(run) = self.runs.get_mut(&ready.run_id) else {
            return Ok(PollAssignmentResult {
                assignment: None,
                started_event: None,
            });
        };
        let Some(compiled_job) = run.workflow.jobs.get(&ready.job_id).cloned() else {
            return Ok(PollAssignmentResult {
                assignment: None,
                started_event: None,
            });
        };

        // Least-privilege secret resolution: strictly only `compiled_job.allowed_secrets`.
        let (resolved_secrets, audits) = resolve_job_secrets(
            secret_provider,
            &ready.job_id,
            &compiled_job.allowed_secrets,
            now_ms,
        )?;
        run.secret_audits.extend(audits);
        let secrets_map: BTreeMap<String, String> = resolved_secrets
            .into_iter()
            .map(|(k, v)| (k, v.expose_secret().to_owned()))
            .collect();

        // Least-privilege artifact read scope: strictly only artifacts produced by upstream `needs`.
        let allowed_upstream: BTreeSet<String> = run
            .workflow
            .plan
            .job(&ready.job_id)
            .map(|spec| spec.needs.iter().cloned().collect())
            .unwrap_or_default();
        let mut required_downloads = Vec::new();
        let mut allowed_read_shas = BTreeSet::new();
        for dl in &compiled_job.artifacts.download {
            if !allowed_upstream.contains(&dl.from_job) {
                return Err(EngineError::new(format!(
                    "Job {:?} attempted to download artifact {:?} from non-dependency job {:?}",
                    ready.job_id, dl.name, dl.from_job
                )));
            }
            if let Some(job_arts) = run.artifacts_by_job.get(&dl.from_job)
                && let Some(desc) = job_arts.iter().find(|a| a.name == dl.name)
            {
                allowed_read_shas.insert(desc.sha256.clone());
                required_downloads.push(ArtifactDownloadAssignment {
                    descriptor: desc.clone(),
                    into: dl.into.clone(),
                });
            }
        }

        let steps = build_distributed_steps(&compiled_job)?;
        let at_ms = now_ms.saturating_sub(run.started_at_ms);
        let start_ev = Event::JobStarted {
            job_id: ready.job_id.clone(),
            at_ms,
            attempt: (ready.attempt > 1).then_some(ready.attempt),
        };
        let _ = run.state.apply(start_ev.clone());

        let expires_at_ms = now_ms.saturating_add(self.config.lease_ttl_ms);
        let lease_token_hash = sha256_bytes(lease_token.as_bytes());
        self.leases.insert(
            lease_id.clone(),
            LeaseRecord {
                run_id: ready.run_id.clone(),
                job_id: ready.job_id.clone(),
                attempt: ready.attempt,
                agent_id: agent_id.to_owned(),
                lease_token_hash,
                expires_at_ms,
                allowed_read_shas,
                cancelled: false,
            },
        );

        let assignment = JobAssignment {
            lease_id,
            lease_token,
            run_id: ready.run_id.clone(),
            job_id: ready.job_id,
            attempt: ready.attempt,
            lease_expires_at_ms: expires_at_ms,
            working_dir: compiled_job.working_dir,
            sandbox: compiled_job.sandbox,
            steps,
            required_downloads,
            declared_uploads: compiled_job.artifacts.upload,
            secrets: secrets_map,
        };

        Ok(PollAssignmentResult {
            assignment: Some(assignment),
            started_event: Some((ready.run_id, start_ev)),
        })
    }

    /// Refreshes an agent's heartbeat, extends its non-cancelled leases, and returns any
    /// `cancelled_lease_ids` that the agent must terminate immediately.
    pub fn heartbeat(
        &mut self,
        agent_id: &str,
        req: &AgentHeartbeatRequest,
        now_ms: u64,
    ) -> Result<AgentHeartbeatResponse, EngineError> {
        let Some(agent) = self.agents.get_mut(agent_id) else {
            return Err(EngineError::new("Unknown agent ID"));
        };
        agent.last_heartbeat_ms = now_ms;

        let mut cancelled_lease_ids = Vec::new();
        for lease_id in &req.active_lease_ids {
            if let Some(lease) = self.leases.get_mut(lease_id)
                && lease.agent_id == agent_id
            {
                if lease.cancelled {
                    cancelled_lease_ids.push(lease_id.clone());
                } else {
                    lease.expires_at_ms = now_ms.saturating_add(self.config.lease_ttl_ms);
                }
            }
        }

        Ok(AgentHeartbeatResponse {
            cancelled_lease_ids,
            server_time_ms: now_ms,
        })
    }

    /// Authenticates an ephemeral lease token and verifies the lease is active.
    pub fn authorize_lease(
        &self,
        lease_id: &str,
        lease_token: &str,
        now_ms: u64,
    ) -> Result<(String, String), EngineError> {
        let Some(lease) = self.leases.get(lease_id) else {
            return Err(EngineError::new("Unknown or expired lease ID"));
        };
        if now_ms > lease.expires_at_ms {
            return Err(EngineError::new("Lease has expired"));
        }
        let provided = sha256_bytes(lease_token.as_bytes());
        if !ct_eq(&lease.lease_token_hash, &provided) {
            return Err(EngineError::new("Invalid lease token"));
        }
        Ok((lease.run_id.clone(), lease.job_id.clone()))
    }

    /// Authorizes reading an artifact SHA-256 using an ephemeral lease token — strictly enforcing
    /// that the digest belongs to an upstream `needs` artifact assigned to this lease.
    pub fn authorize_artifact_read(
        &self,
        lease_id: &str,
        lease_token: &str,
        sha256: &str,
        now_ms: u64,
    ) -> Result<String, EngineError> {
        let (run_id, _) = self.authorize_lease(lease_id, lease_token, now_ms)?;
        let Some(lease) = self.leases.get(lease_id) else {
            return Err(EngineError::new("Unknown lease ID"));
        };
        if !lease.allowed_read_shas.contains(sha256) {
            return Err(EngineError::new(
                "Artifact digest is not within this lease's upstream needs scope",
            ));
        }
        Ok(run_id)
    }

    /// Ingests a batch of remote NDJSON v3 step/case events for `lease_id`, rejecting cross-job
    /// spoofing and applying valid transitions into the run's [`RunState`].
    pub fn ingest_events(
        &mut self,
        lease_id: &str,
        lease_token: &str,
        events: Vec<Event>,
        now_ms: u64,
    ) -> Result<(String, Vec<Event>), EngineError> {
        if events.len() > MAX_LEASE_EVENT_BATCH {
            return Err(EngineError::new(format!(
                "Event batch exceeds maximum of {MAX_LEASE_EVENT_BATCH} events"
            )));
        }
        let (run_id, job_id) = self.authorize_lease(lease_id, lease_token, now_ms)?;
        let Some(run) = self.runs.get_mut(&run_id) else {
            return Err(EngineError::new("Unknown run for lease"));
        };

        let mut accepted = Vec::with_capacity(events.len());
        let elapsed_ms = now_ms.saturating_sub(run.started_at_ms);

        for ev in events {
            if !event_belongs_to_job(&ev, &job_id) {
                return Err(EngineError::new(format!(
                    "Lease for job {job_id:?} attempted to emit event for another scope"
                )));
            }
            let clamped = clamp_event_at(ev, run.state.snapshot().elapsed_ms.max(elapsed_ms));
            if run.state.apply(clamped.clone()).is_ok() {
                accepted.push(clamped);
            }
        }
        Ok((run_id, accepted))
    }

    /// Completes an active lease, records uploaded artifacts, advances the DAG scheduler, and
    /// returns emitted events plus [`CompletedDistributedRun`] if the run finished.
    pub fn complete_lease(
        &mut self,
        lease_id: &str,
        lease_token: &str,
        req: LeaseCompleteRequest,
        now_ms: u64,
    ) -> Result<(String, Vec<Event>, Option<CompletedDistributedRun>), EngineError> {
        let (run_id, job_id) = self.authorize_lease(lease_id, lease_token, now_ms)?;
        let _ = self.leases.remove(lease_id);

        let Some(run) = self.runs.get_mut(&run_id) else {
            return Err(EngineError::new("Unknown run for lease"));
        };

        if !req.uploaded_artifacts.is_empty() {
            run.artifacts_by_job
                .entry(job_id.clone())
                .or_default()
                .extend(req.uploaded_artifacts);
        }

        let terminal_status = match req.status {
            Status::Passed => TerminalStatus::Passed,
            Status::Cancelled => TerminalStatus::Cancelled,
            Status::Skipped => TerminalStatus::Skipped,
            _ => TerminalStatus::Failed,
        };
        let kind = (terminal_status == TerminalStatus::Failed)
            .then(|| req.failure_kind.unwrap_or(FailureKind::Execution));
        let at_ms = now_ms
            .saturating_sub(run.started_at_ms)
            .max(run.state.snapshot().elapsed_ms);

        let finish_ev = Event::JobFinished {
            job_id: job_id.clone(),
            status: terminal_status,
            at_ms,
            kind,
            reason: None,
        };
        let mut emitted = Vec::new();
        if run.state.apply(finish_ev.clone()).is_ok() {
            emitted.push(finish_ev);
        }

        let completed_outputs = req.outputs.clone();
        let outcome = JobOutcome {
            status: req.status,
            failure_kind: kind,
            outputs: req.outputs,
        };
        if let Some(_decision) = run.scheduler.record_outcome(&job_id, outcome)?
            && let Some(next_attempt) = run.scheduler.begin_retry(&job_id)?
        {
            let required_labels = run
                .workflow
                .jobs
                .get(&job_id)
                .map(|j| j.runs_on.clone())
                .unwrap_or_default();
            self.ready_queue.push_back(ReadyJob {
                run_id: run_id.clone(),
                job_id,
                attempt: next_attempt,
                required_labels,
            });
        } else if req.status == Status::Passed {
            let matching_templates: Vec<_> = run
                .workflow
                .dynamic_templates
                .values()
                .filter(|tpl| {
                    tpl.source_job_id == job_id
                        && !run.expanded_templates.contains(&tpl.template_id)
                })
                .cloned()
                .collect();
            for tpl in matching_templates {
                if let Some(raw_json) = completed_outputs.get(&tpl.output_key) {
                    let expanded = run.scheduler.expand_from_output(&job_id, &tpl, raw_json)?;
                    for (dyn_job_id, dyn_job) in &expanded.compiled_jobs {
                        for step in &dyn_job.steps {
                            if matches!(step.command, StepCommand::Adapter { .. }) {
                                return Err(EngineError::new(format!(
                                    "Dynamic job {dyn_job_id:?} step {:?} uses an adapter command not supported on remote agents",
                                    step.id
                                )));
                            }
                        }
                    }
                    run.state.apply(expanded.event.clone()).map_err(|err| {
                        EngineError::new(format!(
                            "Failed to apply GraphExpanded event for template {:?}: {err}",
                            tpl.template_id
                        ))
                    })?;
                    emitted.push(expanded.event);
                    run.workflow.jobs.extend(expanded.compiled_jobs);
                    run.expanded_templates.insert(tpl.template_id);
                }
            }
        }

        let (more_events, completed) = self.advance_run(&run_id, now_ms)?;
        emitted.extend(more_events);
        Ok((run_id, emitted, completed))
    }

    /// Scans all active leases for expired deadlines (`now_ms > lease.expires_at_ms`) and
    /// automatically re-dispatches them to healthy agents (up to `max_lease_redelivery`) or fails
    /// the job with [`FailureKind::Timeout`] if exhausted.
    pub fn reap_expired_leases(&mut self, now_ms: u64) -> Result<ReapLeasesResult, EngineError> {
        let expired_ids: Vec<String> = self
            .leases
            .iter()
            .filter(|(_, lease)| now_ms > lease.expires_at_ms)
            .map(|(id, _)| id.clone())
            .collect();

        let mut results = Vec::new();
        let mut all_events = Vec::new();

        for lease_id in expired_ids {
            let Some(lease) = self.leases.remove(&lease_id) else {
                continue;
            };
            let key = (lease.run_id.clone(), lease.job_id.clone());
            let redeliveries = self.lease_redeliveries.entry(key).or_insert(0);

            if !lease.cancelled && *redeliveries < self.config.max_lease_redelivery {
                *redeliveries += 1;
                let required_labels = self
                    .runs
                    .get(&lease.run_id)
                    .and_then(|r| r.workflow.jobs.get(&lease.job_id))
                    .map(|j| j.runs_on.clone())
                    .unwrap_or_default();

                // Record failed attempt due to agent loss and re-queue with next attempt number.
                if let Some(run) = self.runs.get_mut(&lease.run_id) {
                    let at_ms = now_ms
                        .saturating_sub(run.started_at_ms)
                        .max(run.state.snapshot().elapsed_ms);
                    let fail_ev = Event::JobFinished {
                        job_id: lease.job_id.clone(),
                        status: TerminalStatus::Failed,
                        at_ms,
                        kind: Some(FailureKind::Timeout),
                        reason: None,
                    };
                    if run.state.apply(fail_ev.clone()).is_ok() {
                        all_events.push((lease.run_id.clone(), fail_ev));
                    }
                }
                self.ready_queue.push_front(ReadyJob {
                    run_id: lease.run_id.clone(),
                    job_id: lease.job_id.clone(),
                    attempt: lease.attempt.saturating_add(1),
                    required_labels,
                });
                results.push(ExpiredLeaseEvent {
                    lease_id,
                    run_id: lease.run_id,
                    job_id: lease.job_id,
                    requeued: true,
                    completed_run: None,
                });
            } else {
                // Exhausted redelivery attempts or lease was already cancelled: finalize job.
                let terminal = if lease.cancelled {
                    Status::Cancelled
                } else {
                    Status::Failed
                };
                let failure_kind = (!lease.cancelled).then_some(FailureKind::Timeout);
                let mut completed_run = None;
                if let Some(run) = self.runs.get_mut(&lease.run_id) {
                    let at_ms = now_ms
                        .saturating_sub(run.started_at_ms)
                        .max(run.state.snapshot().elapsed_ms);
                    let ev = Event::JobFinished {
                        job_id: lease.job_id.clone(),
                        status: if lease.cancelled {
                            TerminalStatus::Cancelled
                        } else {
                            TerminalStatus::Failed
                        },
                        at_ms,
                        kind: failure_kind,
                        reason: None,
                    };
                    if run.state.apply(ev.clone()).is_ok() {
                        all_events.push((lease.run_id.clone(), ev));
                    }
                    let _ = run.scheduler.record_outcome(
                        &lease.job_id,
                        JobOutcome {
                            status: terminal,
                            failure_kind,
                            outputs: BTreeMap::new(),
                        },
                    );
                }
                let (more, completed) = self.advance_run(&lease.run_id, now_ms)?;
                for ev in more {
                    all_events.push((lease.run_id.clone(), ev));
                }
                if completed.is_some() {
                    completed_run = completed;
                }
                results.push(ExpiredLeaseEvent {
                    lease_id,
                    run_id: lease.run_id,
                    job_id: lease.job_id,
                    requeued: false,
                    completed_run,
                });
            }
        }

        Ok(ReapLeasesResult {
            expired: results,
            events: all_events,
        })
    }

    /// Cancels an active distributed run, flagging active leases so agents terminate them on next
    /// heartbeat and transitioning queued/unstarted jobs to cancelled/skipped.
    pub fn cancel_run(
        &mut self,
        run_id: &str,
        now_ms: u64,
    ) -> Result<(Vec<Event>, Option<CompletedDistributedRun>), EngineError> {
        let Some(run) = self.runs.get_mut(run_id) else {
            return Err(EngineError::new(format!("Unknown run_id {run_id:?}")));
        };
        run.scheduler.mark_cancelled();

        for lease in self.leases.values_mut() {
            if lease.run_id == run_id {
                lease.cancelled = true;
            }
        }

        // Remove still-queued jobs for this run and record them as Cancelled in scheduler & RunState.
        let mut cancelled_queued = Vec::new();
        self.ready_queue.retain(|job| {
            if job.run_id == run_id {
                cancelled_queued.push(job.job_id.clone());
                false
            } else {
                true
            }
        });

        let mut emitted = Vec::new();
        if let Some(run) = self.runs.get_mut(run_id) {
            let at_ms = now_ms
                .saturating_sub(run.started_at_ms)
                .max(run.state.snapshot().elapsed_ms);
            for job_id in cancelled_queued {
                let start_ev = Event::JobStarted {
                    job_id: job_id.clone(),
                    at_ms,
                    attempt: None,
                };
                if run.state.apply(start_ev.clone()).is_ok() {
                    emitted.push(start_ev);
                }
                let fin_ev = Event::JobFinished {
                    job_id: job_id.clone(),
                    status: TerminalStatus::Cancelled,
                    at_ms,
                    kind: None,
                    reason: None,
                };
                if run.state.apply(fin_ev.clone()).is_ok() {
                    emitted.push(fin_ev);
                }
                let _ = run
                    .scheduler
                    .record_outcome(&job_id, JobOutcome::cancelled());
            }
        }

        let (more, completed) = self.advance_run(run_id, now_ms)?;
        emitted.extend(more);
        Ok((emitted, completed))
    }

    /// Returns the status summary of `run_id`, if known.
    pub fn run_status(&self, run_id: &str) -> Option<RunStatusResponse> {
        let run = self.runs.get(run_id)?;
        let active_leases = self.leases.values().filter(|l| l.run_id == run_id).count();
        Some(RunStatusResponse {
            run_id: run.run_id.clone(),
            status: run.state.snapshot().status,
            summary: run.state.snapshot().summary(),
            active_leases,
        })
    }

    /// Returns a cloned [`Snapshot`] for `run_id`, if known.
    pub fn run_snapshot(&self, run_id: &str) -> Option<Snapshot> {
        self.runs.get(run_id).map(|r| r.state.snapshot().clone())
    }

    fn advance_run(
        &mut self,
        run_id: &str,
        now_ms: u64,
    ) -> Result<(Vec<Event>, Option<CompletedDistributedRun>), EngineError> {
        let mut emitted = Vec::new();
        let Some(run) = self.runs.get_mut(run_id) else {
            return Ok((emitted, None));
        };

        for action in run.scheduler.poll() {
            match action {
                ScheduleAction::Skip { job_id, reason } => {
                    let at_ms = now_ms
                        .saturating_sub(run.started_at_ms)
                        .max(run.state.snapshot().elapsed_ms);
                    let ev = Event::JobFinished {
                        job_id,
                        status: TerminalStatus::Skipped,
                        at_ms,
                        kind: None,
                        reason: Some(reason),
                    };
                    if run.state.apply(ev.clone()).is_ok() {
                        emitted.push(ev);
                    }
                }
                ScheduleAction::Start { job_id, attempt } => {
                    let required_labels = run
                        .workflow
                        .jobs
                        .get(&job_id)
                        .map(|j| j.runs_on.clone())
                        .unwrap_or_default();
                    self.ready_queue.push_back(ReadyJob {
                        run_id: run_id.to_owned(),
                        job_id,
                        attempt,
                        required_labels,
                    });
                }
            }
        }

        let has_active_leases = self.leases.values().any(|l| l.run_id == run_id);
        let has_queued_jobs = self.ready_queue.iter().any(|j| j.run_id == run_id);

        if !has_active_leases && !has_queued_jobs && run.scheduler.is_complete() && !run.finalized {
            run.finalized = true;
            let elapsed_ms = now_ms
                .saturating_sub(run.started_at_ms)
                .max(run.state.snapshot().elapsed_ms);
            let outcome = match run.scheduler.overall_status() {
                Status::Passed => RunOutcome::Passed,
                Status::Cancelled => RunOutcome::Cancelled,
                _ => RunOutcome::Failed,
            };
            let fin_ev = Event::RunFinished {
                status: outcome,
                elapsed_ms,
            };
            if run.state.apply(fin_ev.clone()).is_ok() {
                emitted.push(fin_ev);
            }
            let artifacts = run
                .artifacts_by_job
                .values()
                .flat_map(|v| v.iter().cloned())
                .collect();
            let completed = CompletedDistributedRun {
                run_id: run.run_id.clone(),
                started_at_ms: run.started_at_ms,
                snapshot: run.state.snapshot().clone(),
                artifacts,
                secret_audits: run.secret_audits.clone(),
            };
            return Ok((emitted, Some(completed)));
        }

        Ok((emitted, None))
    }
}

fn build_distributed_steps(job: &CompiledJob) -> Result<Vec<DistributedStepSpec>, EngineError> {
    let mut steps = Vec::with_capacity(job.steps.len());
    for step in &job.steps {
        let command = match &step.command {
            StepCommand::Shell(script) => DistributedStepCommand::Shell {
                script: script.clone(),
            },
            StepCommand::Argv { program, args } => DistributedStepCommand::Argv {
                program: program.clone(),
                args: args.clone(),
            },
            StepCommand::Adapter { name, .. } => {
                return Err(EngineError::new(format!(
                    "Step {:?} adapter {name:?} is not supported on distributed agents",
                    step.id
                )));
            }
        };
        steps.push(DistributedStepSpec {
            id: step.id.clone(),
            title: step.title.clone(),
            command,
            timeout_ms: step.timeout_ms,
            env: step.env.clone(),
        });
    }
    Ok(steps)
}

fn event_belongs_to_job(event: &Event, expected_job_id: &str) -> bool {
    match event {
        Event::CaseStarted { job_id, .. }
        | Event::CaseFinished { job_id, .. }
        | Event::StepStarted { job_id, .. }
        | Event::StepFinished { job_id, .. }
        | Event::AttachmentAdded { job_id, .. } => job_id == expected_job_id,
        // Run-level and JobStarted/JobFinished transitions are controlled exclusively by the hub.
        Event::RunStarted { .. }
        | Event::RunFinished { .. }
        | Event::JobStarted { .. }
        | Event::JobFinished { .. }
        | Event::Tick { .. }
        | _ => false,
    }
}

fn clamp_event_at(event: Event, floor_ms: u64) -> Event {
    match event {
        Event::CaseStarted {
            job_id,
            case_id,
            title,
            at_ms,
            attempt,
        } => Event::CaseStarted {
            job_id,
            case_id,
            title,
            at_ms: at_ms.max(floor_ms),
            attempt,
        },
        Event::CaseFinished {
            job_id,
            case_id,
            status,
            at_ms,
            kind,
            reason,
        } => Event::CaseFinished {
            job_id,
            case_id,
            status,
            at_ms: at_ms.max(floor_ms),
            kind,
            reason,
        },
        Event::StepStarted {
            job_id,
            case_id,
            step_id,
            title,
            at_ms,
            attempt,
        } => Event::StepStarted {
            job_id,
            case_id,
            step_id,
            title,
            at_ms: at_ms.max(floor_ms),
            attempt,
        },
        Event::StepFinished {
            job_id,
            case_id,
            step_id,
            status,
            at_ms,
            kind,
            reason,
        } => Event::StepFinished {
            job_id,
            case_id,
            step_id,
            status,
            at_ms: at_ms.max(floor_ms),
            kind,
            reason,
        },
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MemorySecretProvider, WorkflowDoc};

    #[test]
    fn coordinator_matches_labels_scopes_secrets_and_requeues_expired_leases() {
        let wf = WorkflowDoc::parse_toml(
            r#"
schema_version = 1
title = "Distributed CI"
workers = 2

[jobs.build]
title = "Build"
runs_on = ["linux", "x86_64"]
secrets = ["BUILD_KEY"]
[[jobs.build.steps]]
id = "compile"
title = "Compile"
run = "echo build"

[jobs.test]
title = "Test"
needs = ["build"]
runs_on = ["linux", "firefox"]
[[jobs.test.steps]]
id = "e2e"
title = "E2E"
run = "echo test"
"#,
        )
        .unwrap()
        .compile()
        .unwrap();

        let mut secrets = MemorySecretProvider::new();
        secrets.insert("BUILD_KEY", "s3cr3t-build").unwrap();
        secrets.insert("UNRELATED_SECRET", "must-not-leak").unwrap();

        let mut coord = HubCoordinator::new(CoordinatorConfig {
            lease_ttl_ms: 1_000,
            heartbeat_interval_ms: 250,
            max_lease_redelivery: 2,
        });

        coord
            .register_agent(
                &AgentRegisterRequest {
                    name: "builder-1".into(),
                    labels: vec!["linux".into(), "x86_64".into()],
                    max_concurrency: 1,
                    registration_token: None,
                },
                "agent-build".into(),
                "tok-build".into(),
                100,
            )
            .unwrap();
        coord
            .register_agent(
                &AgentRegisterRequest {
                    name: "runner-ff".into(),
                    labels: vec!["linux".into(), "firefox".into()],
                    max_concurrency: 1,
                    registration_token: None,
                },
                "agent-ff".into(),
                "tok-ff".into(),
                100,
            )
            .unwrap();

        let (sub, _) = coord
            .submit_run("run-1".into(), wf, BTreeMap::new(), BTreeMap::new(), 200)
            .unwrap();
        assert_eq!(sub.status, Status::Running);

        // Firefox agent does NOT match `build`'s `x86_64` label.
        let none_assign = coord
            .poll_assignment("agent-ff", "l-0".into(), "lt-0".into(), 210, &secrets)
            .unwrap()
            .assignment;
        assert!(none_assign.is_none());

        // Builder agent matches `build` and receives ONLY `BUILD_KEY`.
        let build_assign = coord
            .poll_assignment("agent-build", "l-1".into(), "lt-1".into(), 220, &secrets)
            .unwrap()
            .assignment
            .unwrap();
        assert_eq!(build_assign.job_id, "build");
        assert_eq!(build_assign.secrets.len(), 1);
        assert!(build_assign.secrets.contains_key("BUILD_KEY"));
        assert!(!build_assign.secrets.contains_key("UNRELATED_SECRET"));

        // Simulate builder crash (no heartbeat past 220 + 1000 = 1220) -> lease reaped & re-queued!
        let reaped = coord.reap_expired_leases(1_500).unwrap();
        assert_eq!(reaped.expired.len(), 1);
        assert!(reaped.expired[0].requeued);

        // Re-dispatched build lease with attempt 2 completes -> unlocks `test` for `agent-ff`.
        let retry_assign = coord
            .poll_assignment("agent-build", "l-2".into(), "lt-2".into(), 1_600, &secrets)
            .unwrap()
            .assignment
            .unwrap();
        assert_eq!(retry_assign.attempt, 2);

        let (_, _, done_mid) = coord
            .complete_lease(
                "l-2",
                "lt-2",
                LeaseCompleteRequest {
                    status: Status::Passed,
                    failure_kind: None,
                    outputs: BTreeMap::new(),
                    uploaded_artifacts: vec![],
                },
                1_700,
            )
            .unwrap();
        assert!(done_mid.is_none());

        // Now `agent-ff` receives `test` and finishes the distributed run!
        let ff_assign = coord
            .poll_assignment("agent-ff", "l-3".into(), "lt-3".into(), 1_800, &secrets)
            .unwrap()
            .assignment
            .unwrap();
        assert_eq!(ff_assign.job_id, "test");

        let (_, _, completed) = coord
            .complete_lease(
                "l-3",
                "lt-3",
                LeaseCompleteRequest {
                    status: Status::Passed,
                    failure_kind: None,
                    outputs: BTreeMap::new(),
                    uploaded_artifacts: vec![],
                },
                1_900,
            )
            .unwrap();
        let completed = completed.unwrap();
        assert_eq!(completed.snapshot.status, Status::Passed);
        // Audited once per lease issuance (attempt 1 + re-dispatched attempt 2).
        assert_eq!(completed.secret_audits.len(), 2);
        assert!(
            completed
                .secret_audits
                .iter()
                .all(|a| a.secret_name == "BUILD_KEY")
        );
    }

    #[test]
    fn coordinator_expands_dynamic_matrix_from_completed_lease_outputs_and_dispatches_jobs() {
        let toml = r#"
schema_version = 1
title = "Distributed Dynamic DAG"
[jobs.plan]
title = "Plan"
stage = "Plan"
runs_on = ["linux"]
steps = [{ id = "s", title = "Scan", run = "echo plan" }]

[jobs.run_pkg]
title = "Test ${{ matrix.pkg }}"
stage = "Dynamic"
needs = ["plan"]
runs_on = ["linux"]
steps = [{ id = "t", title = "Test", run = "echo ${{ matrix.pkg }}" }]
[jobs.run_pkg.matrix]
from_output = "needs.plan.outputs.targets"
"#;
        let wf = WorkflowDoc::parse_toml(toml).unwrap().compile().unwrap();
        let mut coord = HubCoordinator::new(CoordinatorConfig::default());
        coord
            .register_agent(
                &AgentRegisterRequest {
                    name: "worker-1".into(),
                    labels: vec!["linux".into()],
                    max_concurrency: 4,
                    registration_token: None,
                },
                "agent-1".into(),
                "tok-1".into(),
                10,
            )
            .unwrap();

        let _ = coord
            .submit_run("run-dyn".into(), wf, BTreeMap::new(), BTreeMap::new(), 20)
            .unwrap();
        let secrets = MemorySecretProvider::default();

        let plan_lease = coord
            .poll_assignment("agent-1", "l-plan".into(), "lt-plan".into(), 30, &secrets)
            .unwrap()
            .assignment
            .unwrap();
        assert_eq!(plan_lease.job_id, "plan");

        let mut outputs = BTreeMap::new();
        let raw_payload = r#"{"include":[{"pkg":"alpha"},{"pkg":"beta"}]}"#;
        outputs.insert("targets".into(), raw_payload.into());
        let (_, emitted, done_mid) = coord
            .complete_lease(
                "l-plan",
                "lt-plan",
                LeaseCompleteRequest {
                    status: Status::Passed,
                    failure_kind: None,
                    outputs,
                    uploaded_artifacts: vec![],
                },
                50,
            )
            .unwrap();
        assert!(done_mid.is_none());
        assert!(emitted.iter().any(|ev| matches!(
            ev,
            Event::GraphExpanded {
                parent_job_id,
                added_columns,
                ..
            } if parent_job_id == "plan"
                && added_columns.len() == 1
                && added_columns[0].jobs.len() == 2
        )));

        // Both dynamically appended jobs are immediately dispatchable.
        let mut completed_run = None;
        for idx in 0..2 {
            let assign = coord
                .poll_assignment(
                    "agent-1",
                    format!("l-dyn-{idx}"),
                    format!("lt-dyn-{idx}"),
                    60 + idx * 10,
                    &secrets,
                )
                .unwrap()
                .assignment
                .unwrap();
            assert!(assign.job_id.starts_with("run_pkg__"));
            let (_, _, maybe_done) = coord
                .complete_lease(
                    &format!("l-dyn-{idx}"),
                    &format!("lt-dyn-{idx}"),
                    LeaseCompleteRequest {
                        status: Status::Passed,
                        failure_kind: None,
                        outputs: BTreeMap::new(),
                        uploaded_artifacts: vec![],
                    },
                    65 + idx * 10,
                )
                .unwrap();
            if maybe_done.is_some() {
                completed_run = maybe_done;
            }
        }

        let done = completed_run.expect("run must finish after dynamic jobs pass");
        assert_eq!(done.snapshot.status, Status::Passed);
        assert_eq!(done.snapshot.definition().jobs().count(), 3);
    }
}
